//! Framing of the PostgreSQL protocol, version 3.
//!
//! A message is a one-byte tag and a four-byte length that counts
//! itself; the first packet of a connection has no tag. This module
//! reads the header, bounds the length, and then either reads the
//! body (for the few messages the proxy must understand, all small)
//! or carries it through without holding it (for everything else: a
//! result row or a statement may be as large as the protocol allows).
//!
//! The length is checked before a byte of the body is read. Nothing
//! here interprets SQL.

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

/// Largest first packet, as the engine itself bounds it.
pub const MAX_STARTUP_BYTES: usize = 10_000;

/// Largest body of a message the proxy reads in full to understand
/// it. Larger ones of the same kind are carried through unread.
pub const MAX_PARSED_BYTES: usize = 64 * 1024;

/// Largest length a message may declare: the bound of the protocol.
pub const MAX_MESSAGE_BYTES: u32 = 0x3fff_ffff;

/// Codes of the first packet.
pub const SSL_REQUEST: u32 = 80_877_103;
pub const GSSENC_REQUEST: u32 = 80_877_104;
pub const CANCEL_REQUEST: u32 = 80_877_102;
pub const PROTOCOL_3_0: u32 = 196_608;

/// Why a stream stopped being a PostgreSQL stream.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("the stream ended")]
    Closed,
    #[error("a message declares an impossible length")]
    Length,
    #[error("a message is malformed")]
    Malformed,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// Tag and body length of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub tag: u8,
    /// Bytes of the body: the declared length minus its own four.
    pub body: u32,
}

impl Header {
    /// The five bytes of the header on the wire.
    pub fn encode(self) -> [u8; 5] {
        let len = (self.body + 4).to_be_bytes();
        [self.tag, len[0], len[1], len[2], len[3]]
    }

    /// Bytes of the whole message on the wire.
    pub fn wire_len(self) -> u64 {
        u64::from(self.body) + 5
    }
}

/// Read the header of the next message. `Ok(None)` when the stream
/// ended cleanly between two messages.
pub async fn read_header<R>(reader: &mut R) -> Result<Option<Header>, WireError>
where
    R: AsyncRead + Unpin,
{
    let mut head = [0u8; 5];
    let mut filled = 0;
    while filled < head.len() {
        let n = reader.read(&mut head[filled..]).await?;
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(WireError::Closed)
            };
        }
        filled += n;
    }
    let declared = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if !(4..=MAX_MESSAGE_BYTES).contains(&declared) {
        return Err(WireError::Length);
    }
    Ok(Some(Header {
        tag: head[0],
        body: declared - 4,
    }))
}

/// Read a body in full. The caller has checked `len` against the
/// bound of the kind of message it expects.
pub async fn read_body<R>(reader: &mut R, len: u32) -> Result<Vec<u8>, WireError>
where
    R: AsyncRead + Unpin,
{
    let len = usize::try_from(len).map_err(|_| WireError::Length)?;
    if len > MAX_PARSED_BYTES {
        return Err(WireError::Length);
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            WireError::Closed
        } else {
            WireError::Io(e)
        }
    })?;
    Ok(body)
}

/// Carry `len` bytes of a body from `reader` to `writer` without
/// holding more than the reader's buffer. `each` sees every chunk.
pub async fn carry_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    len: u32,
    mut each: impl FnMut(&[u8]),
) -> Result<(), WireError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut left = u64::from(len);
    while left > 0 {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Err(WireError::Closed);
        }
        let take = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
        each(&chunk[..take]);
        writer.write_all(&chunk[..take]).await?;
        reader.consume(take);
        left -= take as u64;
    }
    Ok(())
}

/// Read the first packet of a connection: its code and what follows.
pub async fn read_first_packet<R>(reader: &mut R) -> Result<(u32, Vec<u8>), WireError>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0u8; 4];
    reader
        .read_exact(&mut len)
        .await
        .map_err(|_| WireError::Closed)?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| WireError::Length)?;
    if !(8..=MAX_STARTUP_BYTES).contains(&len) {
        return Err(WireError::Length);
    }
    let mut rest = vec![0u8; len - 4];
    reader
        .read_exact(&mut rest)
        .await
        .map_err(|_| WireError::Closed)?;
    let code = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    rest.drain(..4);
    Ok((code, rest))
}

/// Split a body made of NUL-terminated strings. The body must end on
/// a terminator; a string that is not UTF-8 is malformed.
pub fn cstrings(body: &[u8]) -> Result<Vec<&str>, WireError> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(WireError::Malformed)?;
        out.push(std::str::from_utf8(&rest[..end]).map_err(|_| WireError::Malformed)?);
        rest = &rest[end + 1..];
    }
    Ok(out)
}

/// Append one message: tag, length, body.
pub fn put_message(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(u32::try_from(body.len() + 4).unwrap_or(u32::MAX)).to_be_bytes());
    out.extend_from_slice(body);
}

/// `ErrorResponse` written by the proxy itself. The text is the
/// proxy's own: nothing an engine wrote is ever put in it.
pub fn error_response(severity: &str, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', sqlstate),
        (b'M', message),
    ] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = Vec::new();
    put_message(&mut out, b'E', &body);
    out
}

/// `AuthenticationOk`.
pub fn authentication_ok() -> Vec<u8> {
    let mut out = Vec::new();
    put_message(&mut out, b'R', &0u32.to_be_bytes());
    out
}

/// `ParameterStatus`.
pub fn parameter_status(name: &str, value: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(value.as_bytes());
    body.push(0);
    let mut out = Vec::new();
    put_message(&mut out, b'S', &body);
    out
}

/// `BackendKeyData`.
pub fn backend_key_data(process_id: i32, secret_key: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&process_id.to_be_bytes());
    body.extend_from_slice(&secret_key.to_be_bytes());
    let mut out = Vec::new();
    put_message(&mut out, b'K', &body);
    out
}

/// `ReadyForQuery` with a transaction status byte.
pub fn ready_for_query(status: u8) -> Vec<u8> {
    let mut out = Vec::new();
    put_message(&mut out, b'Z', &[status]);
    out
}

/// `NegotiateProtocolVersion`: the newest minor version served, and
/// the protocol options that are not.
pub fn negotiate_protocol_version(minor: u32, unrecognized: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&minor.to_be_bytes());
    body.extend_from_slice(&u32::try_from(unrecognized.len()).unwrap_or(0).to_be_bytes());
    for option in unrecognized {
        body.extend_from_slice(option.as_bytes());
        body.push(0);
    }
    let mut out = Vec::new();
    put_message(&mut out, b'v', &body);
    out
}

/// The SQLSTATE of an `ErrorResponse` or `NoticeResponse` body, when
/// it has one of the right shape.
pub fn sqlstate(body: &[u8]) -> Option<[u8; 5]> {
    let mut rest = body;
    while let Some((&field, after)) = rest.split_first() {
        if field == 0 {
            return None;
        }
        let end = after.iter().position(|b| *b == 0)?;
        if field == b'C' {
            let code: [u8; 5] = after[..end].try_into().ok()?;
            return code.iter().all(u8::is_ascii_alphanumeric).then_some(code);
        }
        rest = &after[end + 1..];
    }
    None
}

/// The row count at the end of a `CommandComplete` tag
/// (`SELECT 3`, `INSERT 0 1`, `COPY 42`), when there is one.
pub fn command_rows(body: &[u8]) -> Option<u64> {
    let tag = body.strip_suffix(&[0])?;
    let tag = std::str::from_utf8(tag).ok()?;
    tag.rsplit(' ').next()?.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_message(&mut out, tag, body);
        out
    }

    #[tokio::test]
    async fn a_header_is_read_and_its_length_is_bounded_first() {
        let bytes = message(b'Q', b"select 1\0");
        let mut reader = &bytes[..];
        let header = read_header(&mut reader).await.unwrap().unwrap();
        assert_eq!(header, Header { tag: b'Q', body: 9 });
        assert_eq!(header.encode(), bytes[..5]);
        assert_eq!(header.wire_len(), bytes.len() as u64);
        assert_eq!(
            read_body(&mut reader, header.body).await.unwrap(),
            b"select 1\0"
        );
        // Clean end between two messages.
        assert!(read_header(&mut reader).await.unwrap().is_none());

        // Lengths that cannot be: below the four bytes of the length
        // itself, and above the bound of the protocol.
        for declared in [0u32, 3, MAX_MESSAGE_BYTES + 1, u32::MAX] {
            let mut bytes = vec![b'Q'];
            bytes.extend_from_slice(&declared.to_be_bytes());
            assert!(
                matches!(read_header(&mut &bytes[..]).await, Err(WireError::Length)),
                "{declared}"
            );
        }
        // Cut inside a header.
        assert!(matches!(
            read_header(&mut &b"Q\0\0"[..]).await,
            Err(WireError::Closed)
        ));
    }

    #[tokio::test]
    async fn attack_body_larger_than_the_parse_bound_is_not_read_in_full() {
        let len = u32::try_from(MAX_PARSED_BYTES + 1).unwrap();
        assert!(matches!(
            read_body(&mut tokio::io::empty(), len).await,
            Err(WireError::Length)
        ));
        // A body shorter than declared.
        assert!(matches!(
            read_body(&mut &b"abc"[..], 10).await,
            Err(WireError::Closed)
        ));
    }

    #[tokio::test]
    async fn a_body_is_carried_through_in_chunks_and_seen_once() {
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut source = body.clone();
        source.extend_from_slice(b"next");
        let mut reader = BufReader::with_capacity(4096, &source[..]);
        let mut out = Vec::new();
        let mut seen = 0usize;
        let mut hasher = blake3::Hasher::new();
        carry_body(&mut reader, &mut out, 200_000, |chunk| {
            seen += chunk.len();
            hasher.update(chunk);
        })
        .await
        .unwrap();
        assert_eq!(out, body);
        assert_eq!(seen, body.len());
        assert_eq!(hasher.finalize(), blake3::hash(&body));
        // Exactly the body: what follows is still there.
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"next");

        // A body cut short is an error, not a short copy.
        let mut reader = BufReader::new(&b"abc"[..]);
        assert!(matches!(
            carry_body(&mut reader, &mut Vec::new(), 10, |_| {}).await,
            Err(WireError::Closed)
        ));
    }

    #[tokio::test]
    async fn the_first_packet_is_bounded_like_the_engine_bounds_it() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&8u32.to_be_bytes());
        packet.extend_from_slice(&SSL_REQUEST.to_be_bytes());
        let (code, rest) = read_first_packet(&mut &packet[..]).await.unwrap();
        assert_eq!((code, rest.len()), (SSL_REQUEST, 0));

        for len in [0u32, 7, MAX_STARTUP_BYTES as u32 + 1, u32::MAX] {
            let mut packet = len.to_be_bytes().to_vec();
            packet.extend_from_slice(&[0u8; 16]);
            assert!(
                matches!(
                    read_first_packet(&mut &packet[..]).await,
                    Err(WireError::Length)
                ),
                "{len}"
            );
        }
    }

    #[test]
    fn strings_must_end_on_a_terminator_and_be_text() {
        assert_eq!(cstrings(b"user\0app\0\0").unwrap(), vec!["user", "app", ""]);
        assert!(cstrings(b"").unwrap().is_empty());
        assert!(matches!(cstrings(b"user\0app"), Err(WireError::Malformed)));
        assert!(matches!(cstrings(b"\xff\xfe\0"), Err(WireError::Malformed)));
    }

    #[test]
    fn sqlstate_and_row_count_are_read_or_absent() {
        let error = error_response("ERROR", "42P01", "relation does not exist");
        assert_eq!(sqlstate(&error[5..]), Some(*b"42P01"));
        assert_eq!(sqlstate(b"Mno code\0\0"), None);
        assert_eq!(sqlstate(b"Ctoolong\0\0"), None);
        assert_eq!(sqlstate(b"C42'01\0\0"), None);
        assert_eq!(sqlstate(b"C42P01"), None, "no terminator");
        assert_eq!(sqlstate(b""), None);

        assert_eq!(command_rows(b"SELECT 3\0"), Some(3));
        assert_eq!(command_rows(b"INSERT 0 1\0"), Some(1));
        assert_eq!(command_rows(b"COPY 42\0"), Some(42));
        assert_eq!(command_rows(b"BEGIN\0"), None);
        assert_eq!(command_rows(b"SELECT 3"), None);
        assert_eq!(command_rows(b"\0"), None);
    }

    #[test]
    fn the_proxy_writes_well_formed_messages() {
        assert_eq!(authentication_ok(), [b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
        assert_eq!(ready_for_query(b'I'), [b'Z', 0, 0, 0, 5, b'I']);
        assert_eq!(
            parameter_status("server_version", "18.7"),
            message(b'S', b"server_version\x0018.7\0")
        );
        let key = backend_key_data(7, -2);
        assert_eq!(key.len(), 13);
        assert_eq!(&key[5..9], &7i32.to_be_bytes());
        assert_eq!(&key[9..], &(-2i32).to_be_bytes());
        let negotiate = negotiate_protocol_version(0, &["_pq_.x"]);
        assert_eq!(negotiate[0], b'v');
        assert_eq!(&negotiate[5..13], &[0, 0, 0, 0, 0, 0, 0, 1]);
        let error = error_response("FATAL", "28000", "refused");
        assert_eq!(error[0], b'E');
        assert_eq!(*error.last().unwrap(), 0);
        assert_eq!(
            u32::from_be_bytes(error[1..5].try_into().unwrap()) as usize,
            error.len() - 1
        );
    }
}
