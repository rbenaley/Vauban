//! SFTP wire decoding for the journal. No I/O.
//!
//! Two steps, and the boundary between them is the point:
//!
//! 1. [`FrameReader`] cuts the byte stream into packets. The four-byte
//!    length is read by this code and compared with
//!    [`limits::MAX_PACKET_BYTES`] **before** a single byte of the
//!    packet is handed to anything else.
//! 2. [`decode`] parses one delimited packet with the packet types of
//!    the `russh-sftp` crate and turns it into a [`Packet`] of ours.
//!
//! This file is the only one that names `russh_sftp`. Nothing of that
//! crate crosses its boundary: no client, no server, no session type is
//! used, and the types returned here are defined here. A packet the
//! crate does not know, or refuses, is not an error: it comes back as
//! [`Packet::Unknown`] with its type number and its length, and the
//! relay goes on, because the relay does not depend on the decoder.

use bytes::{Buf, Bytes, BytesMut};
use russh_sftp::protocol as fx;
use shared::sftp_mandate::limits;

/// SFTP packet type numbers (draft-ietf-secsh-filexfer-02, section 3).
pub mod kind {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const FSTAT: u8 = 8;
    pub const SETSTAT: u8 = 9;
    pub const FSETSTAT: u8 = 10;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    pub const REALPATH: u8 = 16;
    pub const STAT: u8 = 17;
    pub const RENAME: u8 = 18;
    pub const READLINK: u8 = 19;
    pub const SYMLINK: u8 = 20;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
    pub const EXTENDED_REPLY: u8 = 201;
}

/// The name of a packet type as the journal writes it.
pub fn packet_name(type_code: u8) -> Option<&'static str> {
    Some(match type_code {
        kind::INIT => "SSH_FXP_INIT",
        kind::VERSION => "SSH_FXP_VERSION",
        kind::OPEN => "SSH_FXP_OPEN",
        kind::CLOSE => "SSH_FXP_CLOSE",
        kind::READ => "SSH_FXP_READ",
        kind::WRITE => "SSH_FXP_WRITE",
        kind::LSTAT => "SSH_FXP_LSTAT",
        kind::FSTAT => "SSH_FXP_FSTAT",
        kind::SETSTAT => "SSH_FXP_SETSTAT",
        kind::FSETSTAT => "SSH_FXP_FSETSTAT",
        kind::OPENDIR => "SSH_FXP_OPENDIR",
        kind::READDIR => "SSH_FXP_READDIR",
        kind::REMOVE => "SSH_FXP_REMOVE",
        kind::MKDIR => "SSH_FXP_MKDIR",
        kind::RMDIR => "SSH_FXP_RMDIR",
        kind::REALPATH => "SSH_FXP_REALPATH",
        kind::STAT => "SSH_FXP_STAT",
        kind::RENAME => "SSH_FXP_RENAME",
        kind::READLINK => "SSH_FXP_READLINK",
        kind::SYMLINK => "SSH_FXP_SYMLINK",
        kind::STATUS => "SSH_FXP_STATUS",
        kind::HANDLE => "SSH_FXP_HANDLE",
        kind::DATA => "SSH_FXP_DATA",
        kind::NAME => "SSH_FXP_NAME",
        kind::ATTRS => "SSH_FXP_ATTRS",
        kind::EXTENDED => "SSH_FXP_EXTENDED",
        kind::EXTENDED_REPLY => "SSH_FXP_EXTENDED_REPLY",
        _ => return None,
    })
}

/// The name of a status code as the journal writes it. A code outside
/// the version 3 set is written with its number.
pub fn status_name(code: u32) -> String {
    match code {
        0 => "SSH_FX_OK".to_string(),
        1 => "SSH_FX_EOF".to_string(),
        2 => "SSH_FX_NO_SUCH_FILE".to_string(),
        3 => "SSH_FX_PERMISSION_DENIED".to_string(),
        4 => "SSH_FX_FAILURE".to_string(),
        5 => "SSH_FX_BAD_MESSAGE".to_string(),
        6 => "SSH_FX_NO_CONNECTION".to_string(),
        7 => "SSH_FX_CONNECTION_LOST".to_string(),
        8 => "SSH_FX_OP_UNSUPPORTED".to_string(),
        other => format!("SSH_FX_{other}"),
    }
}

/// `SSH_FX_OK`.
pub const STATUS_OK: u32 = 0;
/// `SSH_FX_EOF`.
pub const STATUS_EOF: u32 = 1;

/// `pflags` of an `SSH_FXP_OPEN`, in the order the journal lists them.
pub const OPEN_FLAGS: [(u32, &str); 6] = [
    (0x01, "SSH_FXF_READ"),
    (0x02, "SSH_FXF_WRITE"),
    (0x04, "SSH_FXF_APPEND"),
    (0x08, "SSH_FXF_CREAT"),
    (0x10, "SSH_FXF_TRUNC"),
    (0x20, "SSH_FXF_EXCL"),
];

/// `SSH_FXF_APPEND`.
pub const FLAG_APPEND: u32 = 0x04;

/// Names of the flags set in `pflags`. Bits outside the six known ones
/// are kept as one hexadecimal entry, never dropped.
pub fn open_flag_names(pflags: u32) -> Vec<String> {
    let mut names: Vec<String> = OPEN_FLAGS
        .iter()
        .filter(|(bit, _)| pflags & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect();
    let unknown = pflags & !0x3f;
    if unknown != 0 {
        names.push(format!("0x{unknown:08x}"));
    }
    names
}

/// Why the stream cannot be cut into packets any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The announced length exceeds the bound. Carries the length.
    Oversized(u32),
    /// A packet of length zero has no type byte.
    Empty,
}

/// Cuts a byte stream into SFTP packets.
///
/// Holds at most one incomplete packet, hence at most
/// `MAX_PACKET_BYTES + 4` bytes plus the chunk being pushed.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: BytesMut,
    /// Set once a length was refused: the stream is not read further.
    poisoned: bool,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append bytes read from the channel.
    pub fn push(&mut self, chunk: &[u8]) {
        if !self.poisoned {
            self.buf.extend_from_slice(chunk);
        }
    }

    /// The next complete packet (type byte and payload, without the
    /// length), `None` when more bytes are needed.
    ///
    /// After an error every call returns the same error: a stream whose
    /// length field cannot be trusted has no next packet.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, FrameError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let announced = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        if announced == 0 {
            self.poison();
            return Err(FrameError::Empty);
        }
        // The bound, before anything else sees the packet.
        if announced as usize > limits::MAX_PACKET_BYTES {
            self.poison();
            return Err(FrameError::Oversized(announced));
        }
        let total = 4 + announced as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        self.buf.advance(4);
        Ok(Some(self.buf.split_to(announced as usize).freeze()))
    }

    fn poison(&mut self) {
        self.poisoned = true;
        // Keep the four bytes of the refused length so the error is
        // reported again, drop the rest.
        self.buf.truncate(4);
    }

    /// Bytes held for an incomplete packet.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// The attributes a packet carries, as the journal reports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl Attrs {
    pub fn is_empty(&self) -> bool {
        *self == Attrs::default()
    }
}

impl From<&fx::FileAttributes> for Attrs {
    fn from(a: &fx::FileAttributes) -> Self {
        Self {
            size: a.size,
            uid: a.uid,
            gid: a.gid,
            permissions: a.permissions,
            atime: a.atime,
            mtime: a.mtime,
        }
    }
}

/// One SFTP packet, in the vocabulary of the journal.
///
/// Paths and handles are the bytes received. File content is present
/// only as a borrowed-out `data` of `Write` and `Data`, for the content
/// hash; the journal never serializes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Init {
        version: u32,
    },
    Version {
        version: u32,
    },
    Open {
        id: u32,
        path: Vec<u8>,
        pflags: u32,
        attrs: Attrs,
    },
    Close {
        id: u32,
        handle: Vec<u8>,
    },
    Read {
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        len: u32,
    },
    Write {
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        data: Vec<u8>,
    },
    Lstat {
        id: u32,
        path: Vec<u8>,
    },
    Fstat {
        id: u32,
        handle: Vec<u8>,
    },
    SetStat {
        id: u32,
        path: Vec<u8>,
        attrs: Attrs,
    },
    FSetStat {
        id: u32,
        handle: Vec<u8>,
        attrs: Attrs,
    },
    OpenDir {
        id: u32,
        path: Vec<u8>,
    },
    ReadDir {
        id: u32,
        handle: Vec<u8>,
    },
    Remove {
        id: u32,
        path: Vec<u8>,
    },
    MkDir {
        id: u32,
        path: Vec<u8>,
        attrs: Attrs,
    },
    RmDir {
        id: u32,
        path: Vec<u8>,
    },
    RealPath {
        id: u32,
        path: Vec<u8>,
    },
    Stat {
        id: u32,
        path: Vec<u8>,
    },
    Rename {
        id: u32,
        old: Vec<u8>,
        new: Vec<u8>,
    },
    ReadLink {
        id: u32,
        path: Vec<u8>,
    },
    Symlink {
        id: u32,
        link: Vec<u8>,
        target: Vec<u8>,
    },
    /// `SSH_FXP_EXTENDED`: the extension name and what it names.
    Extended {
        id: u32,
        name: String,
        paths: Vec<Vec<u8>>,
        handle: Option<Vec<u8>>,
    },
    Status {
        id: u32,
        code: u32,
    },
    Handle {
        id: u32,
        handle: Vec<u8>,
    },
    Data {
        id: u32,
        data: Vec<u8>,
    },
    Name {
        id: u32,
        count: usize,
    },
    AttrsReply {
        id: u32,
        attrs: Attrs,
    },
    ExtendedReply {
        id: u32,
        len: usize,
    },
    /// A type the decoder does not know or could not parse.
    Unknown {
        type_code: u8,
        len: usize,
    },
}

impl Packet {
    /// Every path the packet names, for the path length bound.
    pub fn paths(&self) -> Vec<&[u8]> {
        match self {
            Packet::Open { path, .. }
            | Packet::Lstat { path, .. }
            | Packet::SetStat { path, .. }
            | Packet::OpenDir { path, .. }
            | Packet::Remove { path, .. }
            | Packet::MkDir { path, .. }
            | Packet::RmDir { path, .. }
            | Packet::RealPath { path, .. }
            | Packet::Stat { path, .. }
            | Packet::ReadLink { path, .. } => vec![path.as_slice()],
            Packet::Rename { old, new, .. } => vec![old.as_slice(), new.as_slice()],
            Packet::Symlink { link, target, .. } => vec![link.as_slice(), target.as_slice()],
            Packet::Extended { paths, .. } => paths.iter().map(Vec::as_slice).collect(),
            _ => Vec::new(),
        }
    }
}

/// Read one SSH string (`uint32` length, then bytes) from `buf`.
fn take_string(buf: &mut &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let rest = &buf[4..];
    if rest.len() < len {
        return None;
    }
    let (value, tail) = rest.split_at(len);
    *buf = tail;
    Some(value.to_vec())
}

/// What a named extension carries: `(paths, handle)`.
///
/// Extensions of OpenSSH that name a file. Any other extension is
/// journaled by its name alone: its payload has no published shape the
/// decoder could rely on.
fn extended_operands(name: &str, data: &[u8]) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
    let mut cursor = data;
    match name {
        "posix-rename@openssh.com" | "hardlink@openssh.com" => {
            let first = take_string(&mut cursor);
            let second = take_string(&mut cursor);
            match (first, second) {
                (Some(a), Some(b)) => (vec![a, b], None),
                _ => (Vec::new(), None),
            }
        }
        "statvfs@openssh.com"
        | "lsetstat@openssh.com"
        | "expand-path@openssh.com"
        | "home-directory" => match take_string(&mut cursor) {
            Some(path) => (vec![path], None),
            None => (Vec::new(), None),
        },
        "fstatvfs@openssh.com" | "fsync@openssh.com" => (Vec::new(), take_string(&mut cursor)),
        _ => (Vec::new(), None),
    }
}

/// Parse one delimited packet. Never fails: what cannot be parsed is
/// returned as [`Packet::Unknown`].
///
/// `frame` is what [`FrameReader::next_frame`] returned, hence already
/// within the length bound.
pub fn decode(frame: &Bytes) -> Packet {
    let len = frame.len();
    let Some(&type_code) = frame.first() else {
        return Packet::Unknown { type_code: 0, len };
    };
    let unknown = Packet::Unknown { type_code, len };
    // Defense in depth: the reader enforces the bound; a caller that
    // skipped it gets nothing parsed.
    if len > limits::MAX_PACKET_BYTES {
        return unknown;
    }
    // A status carries a code the crate folds into its own enum; the
    // journal writes the number received, so it is read here.
    if type_code == kind::STATUS {
        return match frame.get(1..9) {
            Some(b) => Packet::Status {
                id: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                code: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            },
            None => unknown,
        };
    }
    let mut bytes = frame.clone();
    let Ok(parsed) = fx::Packet::try_from(&mut bytes) else {
        return unknown;
    };
    match parsed {
        fx::Packet::Init(p) => Packet::Init { version: p.version },
        fx::Packet::Version(p) => Packet::Version { version: p.version },
        fx::Packet::Open(p) => Packet::Open {
            id: p.id,
            path: p.filename.into_bytes(),
            pflags: p.pflags.bits(),
            attrs: Attrs::from(&p.attrs),
        },
        fx::Packet::Close(p) => Packet::Close {
            id: p.id,
            handle: p.handle.into_bytes(),
        },
        fx::Packet::Read(p) => Packet::Read {
            id: p.id,
            handle: p.handle.into_bytes(),
            offset: p.offset,
            len: p.len,
        },
        fx::Packet::Write(p) => Packet::Write {
            id: p.id,
            handle: p.handle.into_bytes(),
            offset: p.offset,
            data: p.data,
        },
        fx::Packet::Lstat(p) => Packet::Lstat {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::Fstat(p) => Packet::Fstat {
            id: p.id,
            handle: p.handle.into_bytes(),
        },
        fx::Packet::SetStat(p) => Packet::SetStat {
            id: p.id,
            path: p.path.into_bytes(),
            attrs: Attrs::from(&p.attrs),
        },
        fx::Packet::FSetStat(p) => Packet::FSetStat {
            id: p.id,
            handle: p.handle.into_bytes(),
            attrs: Attrs::from(&p.attrs),
        },
        fx::Packet::OpenDir(p) => Packet::OpenDir {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::ReadDir(p) => Packet::ReadDir {
            id: p.id,
            handle: p.handle.into_bytes(),
        },
        fx::Packet::Remove(p) => Packet::Remove {
            id: p.id,
            path: p.filename.into_bytes(),
        },
        fx::Packet::MkDir(p) => Packet::MkDir {
            id: p.id,
            path: p.path.into_bytes(),
            attrs: Attrs::from(&p.attrs),
        },
        fx::Packet::RmDir(p) => Packet::RmDir {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::RealPath(p) => Packet::RealPath {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::Stat(p) => Packet::Stat {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::Rename(p) => Packet::Rename {
            id: p.id,
            old: p.oldpath.into_bytes(),
            new: p.newpath.into_bytes(),
        },
        fx::Packet::ReadLink(p) => Packet::ReadLink {
            id: p.id,
            path: p.path.into_bytes(),
        },
        fx::Packet::Symlink(p) => Packet::Symlink {
            id: p.id,
            link: p.linkpath.into_bytes(),
            target: p.targetpath.into_bytes(),
        },
        fx::Packet::Extended(p) => {
            let (paths, handle) = extended_operands(&p.request, &p.data);
            Packet::Extended {
                id: p.id,
                name: p.request,
                paths,
                handle,
            }
        }
        // Handled above from the raw bytes.
        fx::Packet::Status(p) => Packet::Status {
            id: p.id,
            code: p.status_code as u32,
        },
        fx::Packet::Handle(p) => Packet::Handle {
            id: p.id,
            handle: p.handle.into_bytes(),
        },
        fx::Packet::Data(p) => Packet::Data {
            id: p.id,
            data: p.data,
        },
        fx::Packet::Name(p) => Packet::Name {
            id: p.id,
            count: p.files.len(),
        },
        fx::Packet::Attrs(p) => Packet::AttrsReply {
            id: p.id,
            attrs: Attrs::from(&p.attrs),
        },
        fx::Packet::ExtendedReply(p) => Packet::ExtendedReply {
            id: p.id,
            len: p.data.len(),
        },
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
