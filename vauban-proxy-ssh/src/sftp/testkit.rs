//! Builders of raw SFTP packets, for tests only.
//!
//! Written by hand from draft-ietf-secsh-filexfer-02, not with the
//! crate the decoder uses: a test that built its input with the code it
//! checks would prove nothing.
#![allow(dead_code)]

/// SSH string: `uint32` length, then the bytes.
pub fn s(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

pub fn u32be(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn u64be(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

/// A whole packet: length, type, payload parts.
pub fn packet(type_code: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = parts.concat();
    let mut out = ((payload.len() + 1) as u32).to_be_bytes().to_vec();
    out.push(type_code);
    out.extend_from_slice(&payload);
    out
}

/// Attributes with nothing set.
pub fn no_attrs() -> Vec<u8> {
    u32be(0)
}

/// Attributes with permissions only.
pub fn mode_attrs(mode: u32) -> Vec<u8> {
    [u32be(0x04), u32be(mode)].concat()
}

/// Attributes with size, uid/gid, permissions and times.
pub fn full_attrs(size: u64, uid: u32, gid: u32, mode: u32, atime: u32, mtime: u32) -> Vec<u8> {
    [
        u32be(0x0f),
        u64be(size),
        u32be(uid),
        u32be(gid),
        u32be(mode),
        u32be(atime),
        u32be(mtime),
    ]
    .concat()
}

pub fn init(version: u32) -> Vec<u8> {
    packet(1, &[u32be(version)])
}

pub fn version(version: u32) -> Vec<u8> {
    packet(2, &[u32be(version)])
}

pub fn open(id: u32, path: &[u8], pflags: u32, attrs: Vec<u8>) -> Vec<u8> {
    packet(3, &[u32be(id), s(path), u32be(pflags), attrs])
}

pub fn close(id: u32, handle: &[u8]) -> Vec<u8> {
    packet(4, &[u32be(id), s(handle)])
}

pub fn read(id: u32, handle: &[u8], offset: u64, len: u32) -> Vec<u8> {
    packet(5, &[u32be(id), s(handle), u64be(offset), u32be(len)])
}

pub fn write(id: u32, handle: &[u8], offset: u64, data: &[u8]) -> Vec<u8> {
    packet(6, &[u32be(id), s(handle), u64be(offset), s(data)])
}

pub fn lstat(id: u32, path: &[u8]) -> Vec<u8> {
    packet(7, &[u32be(id), s(path)])
}

pub fn fstat(id: u32, handle: &[u8]) -> Vec<u8> {
    packet(8, &[u32be(id), s(handle)])
}

pub fn setstat(id: u32, path: &[u8], attrs: Vec<u8>) -> Vec<u8> {
    packet(9, &[u32be(id), s(path), attrs])
}

pub fn fsetstat(id: u32, handle: &[u8], attrs: Vec<u8>) -> Vec<u8> {
    packet(10, &[u32be(id), s(handle), attrs])
}

pub fn opendir(id: u32, path: &[u8]) -> Vec<u8> {
    packet(11, &[u32be(id), s(path)])
}

pub fn readdir(id: u32, handle: &[u8]) -> Vec<u8> {
    packet(12, &[u32be(id), s(handle)])
}

pub fn remove(id: u32, path: &[u8]) -> Vec<u8> {
    packet(13, &[u32be(id), s(path)])
}

pub fn mkdir(id: u32, path: &[u8], attrs: Vec<u8>) -> Vec<u8> {
    packet(14, &[u32be(id), s(path), attrs])
}

pub fn rmdir(id: u32, path: &[u8]) -> Vec<u8> {
    packet(15, &[u32be(id), s(path)])
}

pub fn realpath(id: u32, path: &[u8]) -> Vec<u8> {
    packet(16, &[u32be(id), s(path)])
}

pub fn stat(id: u32, path: &[u8]) -> Vec<u8> {
    packet(17, &[u32be(id), s(path)])
}

pub fn rename(id: u32, old: &[u8], new: &[u8]) -> Vec<u8> {
    packet(18, &[u32be(id), s(old), s(new)])
}

pub fn readlink(id: u32, path: &[u8]) -> Vec<u8> {
    packet(19, &[u32be(id), s(path)])
}

pub fn symlink(id: u32, link: &[u8], target: &[u8]) -> Vec<u8> {
    packet(20, &[u32be(id), s(link), s(target)])
}

pub fn extended(id: u32, name: &str, data: Vec<u8>) -> Vec<u8> {
    packet(200, &[u32be(id), s(name.as_bytes()), data])
}

pub fn status(id: u32, code: u32) -> Vec<u8> {
    packet(101, &[u32be(id), u32be(code), s(b"message"), s(b"en")])
}

pub fn handle(id: u32, handle: &[u8]) -> Vec<u8> {
    packet(102, &[u32be(id), s(handle)])
}

pub fn data(id: u32, bytes: &[u8]) -> Vec<u8> {
    packet(103, &[u32be(id), s(bytes)])
}

/// `SSH_FXP_NAME` with `names.len()` entries without attributes.
pub fn name(id: u32, names: &[&[u8]]) -> Vec<u8> {
    let mut parts = vec![u32be(id), u32be(names.len() as u32)];
    for n in names {
        parts.push(s(n));
        parts.push(s(n));
        parts.push(no_attrs());
    }
    packet(104, &parts)
}

pub fn attrs(id: u32, attrs: Vec<u8>) -> Vec<u8> {
    packet(105, &[u32be(id), attrs])
}

pub fn extended_reply(id: u32, data: &[u8]) -> Vec<u8> {
    packet(201, &[u32be(id), data.to_vec()])
}
