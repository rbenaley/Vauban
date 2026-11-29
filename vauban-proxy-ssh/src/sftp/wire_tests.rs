//! Tests of the frame reader and the packet decoder.

use super::*;
use crate::sftp::testkit as tk;
use proptest::prelude::*;

/// Decode one whole packet built by the testkit.
fn dec(raw: &[u8]) -> Packet {
    let mut reader = FrameReader::new();
    reader.push(raw);
    let frame = reader
        .next_frame()
        .expect("within bound")
        .expect("complete");
    assert_eq!(reader.next_frame(), Ok(None), "exactly one packet");
    decode(&frame)
}

// ---------------------------------------------------------------------
// Frame reader
// ---------------------------------------------------------------------

#[test]
fn reader_waits_for_a_complete_packet() {
    let raw = tk::stat(1, b"/etc");
    let mut reader = FrameReader::new();
    for (i, byte) in raw.iter().enumerate() {
        assert_eq!(reader.next_frame(), Ok(None), "after {i} bytes");
        reader.push(&[*byte]);
    }
    let frame = reader.next_frame().unwrap().unwrap();
    assert_eq!(frame.len(), raw.len() - 4);
    assert_eq!(reader.buffered(), 0);
}

#[test]
fn reader_returns_packets_in_order_from_one_chunk() {
    let mut reader = FrameReader::new();
    reader.push(&[tk::stat(1, b"/a"), tk::lstat(2, b"/b"), tk::rmdir(3, b"/c")].concat());
    let kinds: Vec<u8> = std::iter::from_fn(|| reader.next_frame().unwrap())
        .map(|f| f[0])
        .collect();
    assert_eq!(kinds, [kind::STAT, kind::LSTAT, kind::RMDIR]);
}

#[test]
fn reader_accepts_a_packet_of_exactly_the_bound() {
    let mut raw = (limits::MAX_PACKET_BYTES as u32).to_be_bytes().to_vec();
    raw.extend(std::iter::repeat_n(0u8, limits::MAX_PACKET_BYTES));
    let mut reader = FrameReader::new();
    reader.push(&raw);
    assert_eq!(
        reader.next_frame().unwrap().unwrap().len(),
        limits::MAX_PACKET_BYTES
    );
}

#[test]
fn attack_oversized_length_is_refused_before_any_payload() {
    let announced = limits::MAX_PACKET_BYTES as u32 + 1;
    let mut reader = FrameReader::new();
    // Only the length: the refusal does not wait for the payload.
    reader.push(&announced.to_be_bytes());
    assert_eq!(reader.next_frame(), Err(FrameError::Oversized(announced)));
    // The stream has no next packet, whatever follows.
    reader.push(&tk::stat(1, b"/etc"));
    assert_eq!(reader.next_frame(), Err(FrameError::Oversized(announced)));
    assert!(
        reader.buffered() <= 4,
        "nothing of the refused stream is kept"
    );
}

#[test]
fn attack_maximal_length_field_allocates_nothing() {
    let mut reader = FrameReader::new();
    reader.push(&u32::MAX.to_be_bytes());
    assert_eq!(reader.next_frame(), Err(FrameError::Oversized(u32::MAX)));
    assert_eq!(reader.buffered(), 4);
}

#[test]
fn zero_length_packet_is_refused() {
    let mut reader = FrameReader::new();
    reader.push(&[0, 0, 0, 0, 1, 2, 3]);
    assert_eq!(reader.next_frame(), Err(FrameError::Empty));
    assert_eq!(reader.next_frame(), Err(FrameError::Empty));
}

#[test]
fn bound_is_the_shared_constant() {
    assert_eq!(limits::MAX_PACKET_BYTES, 256 * 1024);
}

// ---------------------------------------------------------------------
// Decoder: one test per packet of the catalogue
// ---------------------------------------------------------------------

#[test]
fn decodes_init_and_version() {
    assert_eq!(dec(&tk::init(3)), Packet::Init { version: 3 });
    assert_eq!(dec(&tk::version(3)), Packet::Version { version: 3 });
}

#[test]
fn decodes_open_with_flags_and_mode() {
    assert_eq!(
        dec(&tk::open(7, b"/data.txt", 0x1a, tk::mode_attrs(0o644))),
        Packet::Open {
            id: 7,
            path: b"/data.txt".to_vec(),
            pflags: 0x1a,
            attrs: Attrs {
                permissions: Some(0o644),
                ..Attrs::default()
            },
        }
    );
}

#[test]
fn decodes_open_without_attributes() {
    let Packet::Open { attrs, .. } = dec(&tk::open(1, b"/f", 1, tk::no_attrs())) else {
        panic!("not an open");
    };
    assert!(attrs.is_empty());
}

#[test]
fn decodes_close_read_write() {
    assert_eq!(
        dec(&tk::close(2, b"h1")),
        Packet::Close {
            id: 2,
            handle: b"h1".to_vec()
        }
    );
    assert_eq!(
        dec(&tk::read(3, b"h1", 4096, 32768)),
        Packet::Read {
            id: 3,
            handle: b"h1".to_vec(),
            offset: 4096,
            len: 32768
        }
    );
    assert_eq!(
        dec(&tk::write(4, b"h1", 8, b"abc")),
        Packet::Write {
            id: 4,
            handle: b"h1".to_vec(),
            offset: 8,
            data: b"abc".to_vec()
        }
    );
}

#[test]
fn decodes_the_path_requests() {
    let p = b"/srv/data".to_vec();
    assert_eq!(
        dec(&tk::lstat(1, &p)),
        Packet::Lstat {
            id: 1,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::stat(2, &p)),
        Packet::Stat {
            id: 2,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::opendir(3, &p)),
        Packet::OpenDir {
            id: 3,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::remove(4, &p)),
        Packet::Remove {
            id: 4,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::rmdir(5, &p)),
        Packet::RmDir {
            id: 5,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::realpath(6, &p)),
        Packet::RealPath {
            id: 6,
            path: p.clone()
        }
    );
    assert_eq!(
        dec(&tk::readlink(7, &p)),
        Packet::ReadLink {
            id: 7,
            path: p.clone()
        }
    );
}

#[test]
fn decodes_the_handle_requests() {
    assert_eq!(
        dec(&tk::fstat(1, b"h")),
        Packet::Fstat {
            id: 1,
            handle: b"h".to_vec()
        }
    );
    assert_eq!(
        dec(&tk::readdir(2, b"h")),
        Packet::ReadDir {
            id: 2,
            handle: b"h".to_vec()
        }
    );
}

#[test]
fn decodes_setstat_fsetstat_mkdir_with_every_attribute() {
    let full = Attrs {
        size: Some(1024),
        uid: Some(1000),
        gid: Some(100),
        permissions: Some(0o750),
        atime: Some(1_800_000_000),
        mtime: Some(1_800_000_001),
    };
    let raw = || tk::full_attrs(1024, 1000, 100, 0o750, 1_800_000_000, 1_800_000_001);
    assert_eq!(
        dec(&tk::setstat(1, b"/f", raw())),
        Packet::SetStat {
            id: 1,
            path: b"/f".to_vec(),
            attrs: full
        }
    );
    assert_eq!(
        dec(&tk::fsetstat(2, b"h", raw())),
        Packet::FSetStat {
            id: 2,
            handle: b"h".to_vec(),
            attrs: full
        }
    );
    assert_eq!(
        dec(&tk::mkdir(3, b"/d", tk::mode_attrs(0o775))),
        Packet::MkDir {
            id: 3,
            path: b"/d".to_vec(),
            attrs: Attrs {
                permissions: Some(0o775),
                ..Attrs::default()
            },
        }
    );
}

#[test]
fn decodes_rename_and_symlink() {
    assert_eq!(
        dec(&tk::rename(1, b"/a", b"/b")),
        Packet::Rename {
            id: 1,
            old: b"/a".to_vec(),
            new: b"/b".to_vec()
        }
    );
    assert_eq!(
        dec(&tk::symlink(2, b"/link", b"/target")),
        Packet::Symlink {
            id: 2,
            link: b"/link".to_vec(),
            target: b"/target".to_vec()
        }
    );
}

#[test]
fn decodes_each_named_extension() {
    let two = [tk::s(b"/a"), tk::s(b"/b")].concat();
    for name in ["posix-rename@openssh.com", "hardlink@openssh.com"] {
        assert_eq!(
            dec(&tk::extended(1, name, two.clone())),
            Packet::Extended {
                id: 1,
                name: name.to_string(),
                paths: vec![b"/a".to_vec(), b"/b".to_vec()],
                handle: None,
            },
            "{name}"
        );
    }
    for name in [
        "statvfs@openssh.com",
        "lsetstat@openssh.com",
        "expand-path@openssh.com",
        "home-directory",
    ] {
        assert_eq!(
            dec(&tk::extended(2, name, tk::s(b"/srv"))),
            Packet::Extended {
                id: 2,
                name: name.to_string(),
                paths: vec![b"/srv".to_vec()],
                handle: None,
            },
            "{name}"
        );
    }
    for name in ["fstatvfs@openssh.com", "fsync@openssh.com"] {
        assert_eq!(
            dec(&tk::extended(3, name, tk::s(b"h9"))),
            Packet::Extended {
                id: 3,
                name: name.to_string(),
                paths: Vec::new(),
                handle: Some(b"h9".to_vec()),
            },
            "{name}"
        );
    }
}

#[test]
fn unnamed_extension_is_kept_by_its_name_alone() {
    assert_eq!(
        dec(&tk::extended(4, "vendor-thing@contoso.com", vec![1, 2, 3])),
        Packet::Extended {
            id: 4,
            name: "vendor-thing@contoso.com".to_string(),
            paths: Vec::new(),
            handle: None,
        }
    );
}

#[test]
fn named_extension_with_a_truncated_payload_names_no_path() {
    // Announces a 10-byte string, carries two bytes.
    let short = [tk::u32be(10), b"ab".to_vec()].concat();
    let Packet::Extended { paths, .. } = dec(&tk::extended(5, "posix-rename@openssh.com", short))
    else {
        panic!("not an extended");
    };
    assert!(paths.is_empty());
}

#[test]
fn decodes_the_answers() {
    assert_eq!(
        dec(&tk::handle(1, b"h1")),
        Packet::Handle {
            id: 1,
            handle: b"h1".to_vec()
        }
    );
    assert_eq!(
        dec(&tk::data(2, b"xyz")),
        Packet::Data {
            id: 2,
            data: b"xyz".to_vec()
        }
    );
    assert_eq!(
        dec(&tk::name(3, &[b"a", b"b"])),
        Packet::Name { id: 3, count: 2 }
    );
    assert_eq!(
        dec(&tk::attrs(4, tk::mode_attrs(0o600))),
        Packet::AttrsReply {
            id: 4,
            attrs: Attrs {
                permissions: Some(0o600),
                ..Attrs::default()
            },
        }
    );
    assert_eq!(
        dec(&tk::extended_reply(5, &[9; 12])),
        Packet::ExtendedReply { id: 5, len: 12 }
    );
}

#[test]
fn status_keeps_the_code_received() {
    for code in [0u32, 1, 2, 3, 4, 8, 9, 31, u32::MAX] {
        assert_eq!(
            dec(&tk::status(6, code)),
            Packet::Status { id: 6, code },
            "{code}"
        );
    }
}

#[test]
fn status_names_cover_version_three_and_keep_other_numbers() {
    assert_eq!(status_name(0), "SSH_FX_OK");
    assert_eq!(status_name(1), "SSH_FX_EOF");
    assert_eq!(status_name(2), "SSH_FX_NO_SUCH_FILE");
    assert_eq!(status_name(3), "SSH_FX_PERMISSION_DENIED");
    assert_eq!(status_name(4), "SSH_FX_FAILURE");
    assert_eq!(status_name(8), "SSH_FX_OP_UNSUPPORTED");
    assert_eq!(status_name(11), "SSH_FX_11");
}

#[test]
fn each_open_flag_has_its_name() {
    assert_eq!(open_flag_names(0x01), ["SSH_FXF_READ"]);
    assert_eq!(open_flag_names(0x02), ["SSH_FXF_WRITE"]);
    assert_eq!(open_flag_names(0x04), ["SSH_FXF_APPEND"]);
    assert_eq!(open_flag_names(0x08), ["SSH_FXF_CREAT"]);
    assert_eq!(open_flag_names(0x10), ["SSH_FXF_TRUNC"]);
    assert_eq!(open_flag_names(0x20), ["SSH_FXF_EXCL"]);
    assert_eq!(
        open_flag_names(0x1a),
        ["SSH_FXF_WRITE", "SSH_FXF_CREAT", "SSH_FXF_TRUNC"]
    );
    assert!(open_flag_names(0).is_empty());
    // A bit outside the six is kept, not dropped.
    assert_eq!(open_flag_names(0x41), ["SSH_FXF_READ", "0x00000040"]);
}

#[test]
fn every_catalogue_type_has_a_name() {
    for code in (1u8..=20).chain(101..=105).chain(200..=201) {
        let name = packet_name(code).unwrap_or_else(|| panic!("type {code}"));
        assert!(name.starts_with("SSH_FXP_"));
    }
    for code in [0u8, 21, 100, 106, 199, 202, 255] {
        assert_eq!(packet_name(code), None);
    }
}

#[test]
fn unknown_type_comes_back_with_its_number_and_length() {
    let raw = tk::packet(77, &[vec![1, 2, 3, 4, 5]]);
    assert_eq!(
        dec(&raw),
        Packet::Unknown {
            type_code: 77,
            len: 6
        }
    );
}

#[test]
fn truncated_packet_of_a_known_type_is_unknown_not_an_error() {
    // An OPEN that stops after the identifier.
    let raw = tk::packet(kind::OPEN, &[tk::u32be(1)]);
    assert_eq!(
        dec(&raw),
        Packet::Unknown {
            type_code: kind::OPEN,
            len: 5
        }
    );
    // A status too short for its code.
    let raw = tk::packet(kind::STATUS, &[tk::u32be(1)]);
    assert_eq!(
        dec(&raw),
        Packet::Unknown {
            type_code: kind::STATUS,
            len: 5
        }
    );
}

#[test]
fn attack_inner_length_larger_than_the_packet_is_unknown() {
    // The path announces four gibibytes inside a 13-byte packet.
    let raw = tk::packet(
        kind::STAT,
        &[tk::u32be(1), tk::u32be(u32::MAX), b"/etc".to_vec()],
    );
    assert_eq!(
        dec(&raw),
        Packet::Unknown {
            type_code: kind::STAT,
            len: 13
        }
    );
}

#[test]
fn decode_refuses_a_frame_that_skipped_the_reader() {
    let mut big = vec![kind::DATA];
    big.extend(std::iter::repeat_n(0u8, limits::MAX_PACKET_BYTES));
    let frame = Bytes::from(big);
    assert_eq!(
        decode(&frame),
        Packet::Unknown {
            type_code: kind::DATA,
            len: limits::MAX_PACKET_BYTES + 1
        }
    );
}

#[test]
fn non_utf8_path_bytes_are_kept_exactly() {
    let path = [b'/', 0xff, 0xfe, b'x'];
    assert_eq!(
        dec(&tk::stat(1, &path)),
        Packet::Stat {
            id: 1,
            path: path.to_vec()
        }
    );
}

#[test]
fn paths_lists_every_path_of_a_packet() {
    assert_eq!(
        dec(&tk::rename(1, b"/a", b"/b")).paths(),
        [b"/a".as_slice(), b"/b"]
    );
    assert_eq!(dec(&tk::stat(1, b"/a")).paths(), [b"/a".as_slice()]);
    assert!(dec(&tk::close(1, b"h")).paths().is_empty());
    assert!(
        dec(&tk::write(1, b"h", 0, b"/not/a/path"))
            .paths()
            .is_empty()
    );
}

// ---------------------------------------------------------------------
// Invariants on the source
// ---------------------------------------------------------------------

#[test]
fn only_this_file_names_the_sftp_crate() {
    // The crate is used to parse a delimited packet and for nothing
    // else. Replacing it must touch this file only.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    let mut stack = vec![dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            if name == "wire.rs" || name == "wire_tests.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            if text.contains("russh_sftp") {
                offenders.push(name);
            }
        }
    }
    assert!(offenders.is_empty(), "russh_sftp named in {offenders:?}");
}

#[test]
fn no_client_server_or_session_type_of_the_crate_is_used() {
    let src = include_str!("wire.rs");
    let uses: Vec<&str> = src.lines().filter(|l| l.contains("russh_sftp")).collect();
    // One import, of the packet definitions.
    assert_eq!(
        uses.iter()
            .filter(|l| l.trim_start().starts_with("use "))
            .count(),
        1
    );
    assert!(src.contains("use russh_sftp::protocol as fx;"));
    for forbidden in [
        "russh_sftp::client",
        "russh_sftp::server",
        "SftpSession",
        "RawSftpSession",
        "run_stream",
    ] {
        assert!(!src.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn crate_version_is_pinned_exactly() {
    let manifest = include_str!("../../Cargo.toml");
    let line = manifest
        .lines()
        .find(|l| l.starts_with("russh-sftp"))
        .expect("russh-sftp dependency");
    assert!(line.contains("version = \"=4.0.0\""), "{line}");
    assert!(line.contains("raw-string"), "{line}");
}

// ---------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------

/// A packet of the catalogue with arbitrary field values.
fn catalogue_packet() -> impl Strategy<Value = Vec<u8>> {
    let bytes = || proptest::collection::vec(any::<u8>(), 0..24);
    prop_oneof![
        any::<u32>().prop_map(tk::init),
        (any::<u32>(), bytes(), any::<u32>()).prop_map(|(id, p, f)| tk::open(
            id,
            &p,
            f,
            tk::no_attrs()
        )),
        (any::<u32>(), bytes()).prop_map(|(id, h)| tk::close(id, &h)),
        (any::<u32>(), bytes(), any::<u64>(), any::<u32>())
            .prop_map(|(id, h, o, l)| tk::read(id, &h, o, l)),
        (any::<u32>(), bytes(), any::<u64>(), bytes())
            .prop_map(|(id, h, o, d)| tk::write(id, &h, o, &d)),
        (any::<u32>(), bytes()).prop_map(|(id, p)| tk::stat(id, &p)),
        (any::<u32>(), bytes()).prop_map(|(id, p)| tk::lstat(id, &p)),
        (any::<u32>(), bytes()).prop_map(|(id, p)| tk::remove(id, &p)),
        (any::<u32>(), bytes(), bytes()).prop_map(|(id, a, b)| tk::rename(id, &a, &b)),
        (any::<u32>(), bytes(), bytes()).prop_map(|(id, a, b)| tk::symlink(id, &a, &b)),
        (any::<u32>(), any::<u32>()).prop_map(|(id, c)| tk::status(id, c)),
        (any::<u32>(), bytes()).prop_map(|(id, h)| tk::handle(id, &h)),
        (any::<u32>(), bytes()).prop_map(|(id, d)| tk::data(id, &d)),
    ]
}

proptest! {
    /// No byte sequence makes the reader or the decoder panic, and
    /// nothing beyond the bound ever reaches the decoder.
    #[test]
    fn arbitrary_bytes_never_panic_and_never_exceed_the_bound(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..512), 0..16),
    ) {
        let mut reader = FrameReader::new();
        'outer: for chunk in &chunks {
            reader.push(chunk);
            loop {
                match reader.next_frame() {
                    Ok(Some(frame)) => {
                        prop_assert!(frame.len() <= limits::MAX_PACKET_BYTES);
                        prop_assert!(!frame.is_empty());
                        let _ = decode(&frame);
                    }
                    Ok(None) => break,
                    Err(_) => break 'outer,
                }
            }
            prop_assert!(reader.buffered() <= limits::MAX_PACKET_BYTES + 4 + 512);
        }
    }

    /// Any payload under a known type decodes to something, without a
    /// panic: the crate included.
    #[test]
    fn arbitrary_payload_under_every_type_never_panics(
        type_code in any::<u8>(),
        payload in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut frame = vec![type_code];
        frame.extend_from_slice(&payload);
        let _ = decode(&Bytes::from(frame));
    }

    /// The packets decoded do not depend on how the stream was cut.
    #[test]
    fn decoding_does_not_depend_on_the_cutting(
        packets in proptest::collection::vec(catalogue_packet(), 1..12),
        cuts in proptest::collection::vec(1usize..64, 0..64),
    ) {
        let stream: Vec<u8> = packets.concat();
        let whole: Vec<Packet> = {
            let mut reader = FrameReader::new();
            reader.push(&stream);
            std::iter::from_fn(|| reader.next_frame().unwrap()).map(|f| decode(&f)).collect()
        };
        prop_assert_eq!(whole.len(), packets.len());

        let mut reader = FrameReader::new();
        let mut cut: Vec<Packet> = Vec::new();
        let mut offset = 0;
        let mut cuts = cuts.into_iter();
        while offset < stream.len() {
            let len = cuts.next().unwrap_or(stream.len()).min(stream.len() - offset);
            reader.push(&stream[offset..offset + len]);
            offset += len;
            while let Some(frame) = reader.next_frame().unwrap() {
                cut.push(decode(&frame));
            }
        }
        prop_assert_eq!(cut, whole);
    }

    /// Encoding a parsed packet of the catalogue with the crate gives
    /// back the bytes that were parsed.
    #[test]
    fn parse_then_encode_gives_the_same_bytes(raw in catalogue_packet()) {
        // A status carries a message the testkit fixes; every other
        // packet here has no free text.
        let mut payload = Bytes::copy_from_slice(&raw[4..]);
        let parsed = fx::Packet::try_from(&mut payload);
        prop_assume!(parsed.is_ok());
        let parsed = parsed.unwrap();
        // Unknown status codes are folded by the crate: skip those.
        if let fx::Packet::Status(s) = &parsed {
            let code = u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]);
            prop_assume!(s.status_code as u32 == code);
        }
        // Unknown open flags are dropped by the crate's bitflags.
        if let fx::Packet::Open(o) = &parsed {
            prop_assume!(o.pflags.bits() & !0x3f == 0);
        }
        let encoded = Bytes::try_from(parsed).unwrap();
        prop_assert_eq!(encoded.as_ref(), raw.as_slice());
    }
}
