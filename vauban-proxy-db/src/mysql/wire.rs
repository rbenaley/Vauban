//! Framing of the MySQL client/server protocol.
//!
//! A packet is a three-byte length, a sequence number, and that many
//! bytes. A payload of exactly `0xFFFFFF` bytes continues in the next
//! packet: one logical message may span several. This module reads
//! and writes packets, bounds what it holds, and reads the few scalar
//! encodings the proxy needs. Nothing here interprets SQL.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A payload of this length continues in the next packet.
pub const MAX_PAYLOAD: usize = 0xFF_FFFF;

/// Largest payload the proxy reads in full to understand it: the
/// packets of a handshake, and the first packet of a command.
pub const MAX_PARSED_BYTES: usize = 64 * 1024;

/// Why a stream stopped being a MySQL stream.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("the stream ended")]
    Closed,
    #[error("a packet is larger than what is read in full")]
    TooLarge,
    #[error("a packet is malformed")]
    Malformed,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

/// Length and sequence number of one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub len: usize,
    pub seq: u8,
}

impl Header {
    pub fn encode(self) -> [u8; 4] {
        let len = (self.len as u32).to_le_bytes();
        [len[0], len[1], len[2], self.seq]
    }

    /// True when the message goes on in the next packet.
    pub const fn continues(self) -> bool {
        self.len == MAX_PAYLOAD
    }
}

/// Read the header of the next packet. `Ok(None)` when the stream
/// ended cleanly between two packets.
pub async fn read_header<R>(reader: &mut R) -> Result<Option<Header>, WireError>
where
    R: AsyncRead + Unpin,
{
    let mut head = [0u8; 4];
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
    Ok(Some(Header {
        len: usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16,
        seq: head[3],
    }))
}

/// Read a payload in full. Refused beyond [`MAX_PARSED_BYTES`].
pub async fn read_payload<R>(reader: &mut R, len: usize) -> Result<Vec<u8>, WireError>
where
    R: AsyncRead + Unpin,
{
    if len > MAX_PARSED_BYTES {
        return Err(WireError::TooLarge);
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            WireError::Closed
        } else {
            WireError::Io(e)
        }
    })?;
    Ok(payload)
}

/// Read one whole small packet: its sequence number and its payload.
pub async fn read_packet<R>(reader: &mut R) -> Result<(u8, Vec<u8>), WireError>
where
    R: AsyncRead + Unpin,
{
    let header = read_header(reader).await?.ok_or(WireError::Closed)?;
    if header.continues() {
        return Err(WireError::TooLarge);
    }
    Ok((header.seq, read_payload(reader, header.len).await?))
}

/// Write one packet. The payload must be shorter than a full packet:
/// the proxy only writes small ones itself.
pub async fn write_packet<W>(writer: &mut W, seq: u8, payload: &[u8]) -> Result<(), WireError>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() >= MAX_PAYLOAD {
        return Err(WireError::TooLarge);
    }
    let header = Header {
        len: payload.len(),
        seq,
    };
    writer.write_all(&header.encode()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// A cursor over a payload.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(payload: &'a [u8]) -> Self {
        Self { rest: payload }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.rest.len() < n {
            return Err(WireError::Malformed);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A length-encoded integer.
    pub fn lenenc(&mut self) -> Result<u64, WireError> {
        match self.u8()? {
            n @ 0..=0xFA => Ok(u64::from(n)),
            0xFC => Ok(u64::from(self.u16()?)),
            0xFD => {
                let b = self.bytes(3)?;
                Ok(u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16)
            }
            0xFE => {
                let b = self.bytes(8)?;
                let mut le = [0u8; 8];
                le.copy_from_slice(b);
                Ok(u64::from_le_bytes(le))
            }
            _ => Err(WireError::Malformed),
        }
    }

    /// A NUL-terminated string.
    pub fn cstring(&mut self) -> Result<&'a [u8], WireError> {
        let end = self
            .rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(WireError::Malformed)?;
        let (head, tail) = self.rest.split_at(end);
        self.rest = &tail[1..];
        Ok(head)
    }

    /// A string prefixed by its length-encoded length.
    pub fn lenenc_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = usize::try_from(self.lenenc()?).map_err(|_| WireError::Malformed)?;
        self.bytes(len)
    }
}

/// Append a length-encoded integer.
pub fn put_lenenc(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0xFA => out.push(value as u8),
        0xFB..=0xFFFF => {
            out.push(0xFC);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xFF_FFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(value as u32).to_le_bytes()[..3]);
        }
        _ => {
            out.push(0xFE);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

/// `ERR_Packet` written by the proxy itself, protocol 4.1. The text is
/// the proxy's own: nothing an engine wrote is ever put in it.
pub fn err_packet(code: u16, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut out = vec![0xFF];
    out.extend_from_slice(&code.to_le_bytes());
    out.push(b'#');
    let mut state = *b"HY000";
    for (slot, byte) in state.iter_mut().zip(sqlstate.bytes()) {
        *slot = byte;
    }
    out.extend_from_slice(&state);
    out.extend_from_slice(message.as_bytes());
    out
}

/// `OK_Packet` written by the proxy itself, protocol 4.1.
pub fn ok_packet(status: u16) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// What an `ERR_Packet` of the engine says, as codes: the error number
/// and the SQLSTATE. Its text is never kept.
pub fn err_codes(payload: &[u8]) -> Option<(u16, Option<[u8; 5]>)> {
    let mut reader = Reader::new(payload);
    if reader.u8().ok()? != 0xFF {
        return None;
    }
    let code = reader.u16().ok()?;
    let state = match reader.remaining() {
        [b'#', rest @ ..] if rest.len() >= 5 => {
            let state: [u8; 5] = rest[..5].try_into().ok()?;
            state.iter().all(u8::is_ascii_alphanumeric).then_some(state)
        }
        _ => None,
    };
    Some((code, state))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packets_are_read_and_written_with_their_sequence() {
        let mut bytes = Vec::new();
        write_packet(&mut bytes, 3, b"hello").await.unwrap();
        assert_eq!(bytes, [5, 0, 0, 3, b'h', b'e', b'l', b'l', b'o']);
        let mut reader = &bytes[..];
        assert_eq!(
            read_packet(&mut reader).await.unwrap(),
            (3, b"hello".to_vec())
        );
        assert!(read_header(&mut reader).await.unwrap().is_none());
        // Cut inside a header, and inside a payload.
        assert!(matches!(
            read_header(&mut &[5u8, 0][..]).await,
            Err(WireError::Closed)
        ));
        assert!(matches!(
            read_packet(&mut &[5u8, 0, 0, 0, b'h'][..]).await,
            Err(WireError::Closed)
        ));
    }

    #[tokio::test]
    async fn attack_packet_beyond_the_parse_bound_is_not_read_in_full() {
        let len = MAX_PARSED_BYTES + 1;
        let head = Header { len, seq: 0 }.encode();
        assert!(matches!(
            read_packet(&mut &head[..]).await,
            Err(WireError::TooLarge)
        ));
        // A full packet announces a continuation: never a small one.
        let head = Header {
            len: MAX_PAYLOAD,
            seq: 0,
        };
        assert!(head.continues());
        assert!(matches!(
            read_packet(&mut &head.encode()[..]).await,
            Err(WireError::TooLarge)
        ));
        assert!(matches!(
            write_packet(&mut Vec::new(), 0, &vec![0u8; MAX_PAYLOAD]).await,
            Err(WireError::TooLarge)
        ));
    }

    #[test]
    fn scalars_round_trip_and_short_input_is_malformed() {
        for value in [
            0u64,
            250,
            251,
            65_535,
            65_536,
            0xFF_FFFF,
            0x100_0000,
            u64::MAX,
        ] {
            let mut out = Vec::new();
            put_lenenc(&mut out, value);
            let mut reader = Reader::new(&out);
            assert_eq!(reader.lenenc().unwrap(), value, "{value}");
            assert!(reader.is_empty());
        }
        let mut reader = Reader::new(b"abc\0\x03xyz\x34\x12");
        assert_eq!(reader.cstring().unwrap(), b"abc");
        assert_eq!(reader.lenenc_bytes().unwrap(), b"xyz");
        assert_eq!(reader.u16().unwrap(), 0x1234);
        assert!(reader.u8().is_err());
        assert!(Reader::new(b"no terminator").cstring().is_err());
        assert!(Reader::new(&[0xFC, 1]).lenenc().is_err());
        assert!(Reader::new(&[0xFB]).lenenc().is_err(), "NULL is no integer");
        assert!(Reader::new(&[5, b'a']).lenenc_bytes().is_err());
    }

    #[test]
    fn the_proxy_writes_and_reads_error_codes_only() {
        let err = err_packet(1045, "28000", "Vauban: refused");
        assert_eq!(err_codes(&err), Some((1045, Some(*b"28000"))));
        assert!(err.ends_with(b"Vauban: refused"));
        // Without a SQLSTATE marker, and what is not an error.
        assert_eq!(err_codes(&[0xFF, 0x15, 0x04, b'x']), Some((1045, None)));
        assert_eq!(
            err_codes(&[0xFF, 0x15, 0x04, b'#', b'2', b'8']),
            Some((1045, None))
        );
        assert_eq!(err_codes(&ok_packet(2)), None);
        assert_eq!(err_codes(&[0xFF]), None);
        assert_eq!(ok_packet(0x0002), [0, 0, 0, 2, 0, 0, 0]);
    }
}
