//! From SFTP packets to journal lines. No I/O.
//!
//! One [`ChannelTracker`] per `sftp` channel. It is fed a copy of the
//! bytes relayed in each direction and produces [`Event`]s: journal
//! lines, or the report of a bound that was reached. It never touches
//! a channel and never decides what is relayed; a bound reached is
//! reported to the caller, which closes the connection.
//!
//! A request has one line, written when its answer arrives, with the
//! status. `SSH_FXP_READ`, `SSH_FXP_WRITE` and `SSH_FXP_READDIR` have no
//! line of their own: they are counted on the handle and reported by
//! the line of its `SSH_FXP_CLOSE`. A handle the client never closed
//! gets a close line made here, marked `synthetic`.

use std::collections::HashMap;

use serde_json::Value;
use shared::sftp_mandate::limits;

use super::content_hash::{ContentHash, Omitted};
use super::wire::{
    self, Attrs, FLAG_APPEND, FrameError, FrameReader, Packet, STATUS_EOF, STATUS_OK,
};

/// Status written for a request that never got an answer.
pub const STATUS_NO_RESPONSE: &str = "VAUBAN_NO_RESPONSE";
/// Status written for a request whose identifier was reused before its
/// answer arrived.
pub const STATUS_ID_REUSED: &str = "VAUBAN_ID_REUSED";
/// Packet name of a line that reports a bound.
pub const PACKET_BOUND: &str = "VAUBAN_BOUND";
/// Packet name of a line for a type the decoder does not know.
pub const PACKET_UNKNOWN: &str = "SSH_FXP_UNKNOWN";

/// One journal line: ordered fields, without timestamp and channel
/// (the journal adds both).
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    fields: Vec<(&'static str, Value)>,
}

impl Line {
    pub fn new(packet: &str) -> Self {
        Self {
            fields: vec![("packet", Value::String(packet.to_string()))],
        }
    }

    pub fn with(mut self, key: &'static str, value: impl Into<Value>) -> Self {
        self.set(key, value);
        self
    }

    pub fn set(&mut self, key: &'static str, value: impl Into<Value>) {
        let value = value.into();
        match self.fields.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.fields.push((key, value)),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    pub fn str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }

    pub fn fields(&self) -> &[(&'static str, Value)] {
        &self.fields
    }

    /// Add a path. Bytes that are not UTF-8 are replaced in the readable
    /// field and kept exactly in a second, hexadecimal one.
    fn set_path(&mut self, key: &'static str, hex_key: &'static str, bytes: &[u8]) {
        match std::str::from_utf8(bytes) {
            Ok(text) => self.set(key, text),
            Err(_) => {
                self.set(key, String::from_utf8_lossy(bytes).into_owned());
                self.set(hex_key, to_hex(bytes));
            }
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// What the tracker reports to its caller.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Line(Line),
    /// A bound was reached. The line says which one and the value that
    /// was announced; the caller closes the connection.
    Bound(Line),
}

/// Which bound, as written in the journal.
pub mod bound {
    pub const PACKET_BYTES: &str = "packet_bytes";
    pub const PATH_BYTES: &str = "path_bytes";
    pub const PENDING_REQUESTS: &str = "pending_requests";
    pub const OPEN_HANDLES: &str = "open_handles";
    pub const HANDLE_BYTES: &str = "handle_bytes";
}

/// Longest handle accepted, from the target that issues it or from the
/// client that quotes it. The SFTP draft caps a handle at 256 bytes.
/// Handles are kept in the table of requests awaiting an answer: with
/// no cap, a client could park a packet-sized handle in every slot.
pub const MAX_HANDLE_BYTES: usize = 256;

fn bound_line(which: &'static str, announced: u64, limit: usize, from: &'static str) -> Line {
    Line::new(PACKET_BOUND)
        .with("synthetic", true)
        .with("bound", which)
        .with("announced", announced)
        .with("limit", limit as u64)
        .with("from", from)
}

/// What an open handle has seen.
#[derive(Debug)]
struct HandleState {
    /// Order of opening, for a deterministic end of connection.
    seq: u64,
    path: Vec<u8>,
    is_dir: bool,
    reads: u64,
    writes: u64,
    readdirs: u64,
    bytes_read: u64,
    bytes_written: u64,
    read_hash: ContentHash,
    write_hash: ContentHash,
    /// Smallest offset at which a read answered `SSH_FX_EOF`.
    eof_at: Option<u64>,
}

impl HandleState {
    fn new(seq: u64, path: Vec<u8>, is_dir: bool, pflags: u32) -> Self {
        let mut write_hash = ContentHash::new();
        if pflags & FLAG_APPEND != 0 {
            write_hash.abandon(Omitted::Append);
        }
        Self {
            seq,
            path,
            is_dir,
            reads: 0,
            writes: 0,
            readdirs: 0,
            bytes_read: 0,
            bytes_written: 0,
            read_hash: ContentHash::new(),
            write_hash,
            eof_at: None,
        }
    }

    /// The close line of this handle. `closed_by_client` is false for a
    /// line made at the end of the connection.
    fn close_line(&self, closed_by_client: bool) -> Line {
        let mut line = Line::new("SSH_FXP_CLOSE");
        line.set_path("path", "path_hex", &self.path);
        if self.is_dir {
            line.set("kind", "dir");
            line.set("readdirs", self.readdirs);
            return line;
        }
        line.set("kind", "file");
        line.set("reads", self.reads);
        line.set("writes", self.writes);
        line.set("bytes_read", self.bytes_read);
        line.set("bytes_written", self.bytes_written);
        if self.reads > 0 {
            let outcome = match self.read_hash.finish() {
                Err(reason) => Err(reason),
                Ok(_) if !closed_by_client => Err(Omitted::NotClosed),
                // The file was read to its end only if a read at the
                // position reached answered EOF.
                Ok(hex) if self.eof_at == Some(self.read_hash.position()) => Ok(hex),
                Ok(_) => Err(Omitted::NoEof),
            };
            match outcome {
                Ok(hex) => line.set("blake3_read", hex),
                Err(reason) => line.set("blake3_read_omitted", reason.code()),
            }
        }
        if self.writes > 0 {
            let outcome = match self.write_hash.finish() {
                Ok(_) if !closed_by_client => Err(Omitted::NotClosed),
                other => other,
            };
            match outcome {
                Ok(hex) => line.set("blake3_written", hex),
                Err(reason) => line.set("blake3_written_omitted", reason.code()),
            }
        }
        line
    }
}

/// A request waiting for its answer.
#[derive(Debug)]
enum Pending {
    /// Any request whose line only needs a status.
    Line(Line),
    Open {
        line: Line,
        path: Vec<u8>,
        pflags: u32,
    },
    OpenDir {
        line: Line,
        path: Vec<u8>,
    },
    Close {
        handle: Vec<u8>,
    },
    Read {
        handle: Vec<u8>,
        offset: u64,
    },
    Write {
        handle: Vec<u8>,
        offset: u64,
        len: usize,
    },
    ReadDir {
        handle: Vec<u8>,
    },
}

/// Totals of a channel, reported when the connection ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Request packets received from the client.
    pub requests: u64,
    /// File bytes returned by the target (`SSH_FXP_DATA`).
    pub bytes_read: u64,
    /// File bytes sent by the client (`SSH_FXP_WRITE`).
    pub bytes_written: u64,
}

/// Decoder state of one `sftp` channel.
#[derive(Debug, Default)]
pub struct ChannelTracker {
    from_client: FrameReader,
    from_target: FrameReader,
    pending: HashMap<u32, Pending>,
    pending_init: Option<Line>,
    handles: HashMap<Vec<u8>, HandleState>,
    next_seq: u64,
    counters: Counters,
    /// Set when a bound was reached: nothing more is decoded.
    stopped: bool,
}

/// A bound was reached; the connection must be closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundReached;

impl ChannelTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Requests waiting for an answer.
    pub fn pending_requests(&self) -> usize {
        self.pending.len() + usize::from(self.pending_init.is_some())
    }

    /// Handles currently open.
    pub fn open_handles(&self) -> usize {
        self.handles.len()
    }

    /// Bytes held for incomplete packets, both directions.
    pub fn buffered(&self) -> usize {
        self.from_client.buffered() + self.from_target.buffered()
    }

    /// Bytes the client sent on the channel.
    pub fn on_client_bytes(
        &mut self,
        data: &[u8],
        out: &mut Vec<Event>,
    ) -> Result<(), BoundReached> {
        if self.stopped {
            return Err(BoundReached);
        }
        self.from_client.push(data);
        loop {
            match self.from_client.next_frame() {
                Ok(Some(frame)) => self.on_request(wire::decode(&frame), out)?,
                Ok(None) => return Ok(()),
                Err(e) => return Err(self.frame_error(e, "client", out)),
            }
        }
    }

    /// Bytes the target sent on the channel.
    pub fn on_target_bytes(
        &mut self,
        data: &[u8],
        out: &mut Vec<Event>,
    ) -> Result<(), BoundReached> {
        if self.stopped {
            return Err(BoundReached);
        }
        self.from_target.push(data);
        loop {
            match self.from_target.next_frame() {
                Ok(Some(frame)) => self.on_response(wire::decode(&frame), out)?,
                Ok(None) => return Ok(()),
                Err(e) => return Err(self.frame_error(e, "target", out)),
            }
        }
    }

    fn frame_error(
        &mut self,
        e: FrameError,
        from: &'static str,
        out: &mut Vec<Event>,
    ) -> BoundReached {
        let announced = match e {
            FrameError::Oversized(len) => u64::from(len),
            FrameError::Empty => 0,
        };
        self.stop(
            bound_line(
                bound::PACKET_BYTES,
                announced,
                limits::MAX_PACKET_BYTES,
                from,
            ),
            out,
        )
    }

    fn stop(&mut self, line: Line, out: &mut Vec<Event>) -> BoundReached {
        self.stopped = true;
        out.push(Event::Bound(line));
        BoundReached
    }

    /// Line of a handle-based request: the handle is resolved to the
    /// path of the open that created it.
    fn handle_line(&self, packet: &str, id: u32, handle: &[u8]) -> Line {
        let mut line = Line::new(packet).with("id", id);
        match self.handles.get(handle) {
            Some(state) => line.set_path("path", "path_hex", &state.path),
            None => line.set("handle_unknown", true),
        }
        line
    }

    /// A read or a write whose answer can no longer be attributed: the
    /// handle keeps its counters and loses its content hashes. With an
    /// identifier, the request is also written, since no answer will
    /// ever be matched to it.
    fn distrust_transfer(
        &mut self,
        pending: &Pending,
        displaced: Option<u32>,
        out: &mut Vec<Event>,
    ) {
        let (name, handle) = match pending {
            Pending::Read { handle, .. } => ("SSH_FXP_READ", handle),
            Pending::Write { handle, .. } => ("SSH_FXP_WRITE", handle),
            _ => return,
        };
        if let Some(state) = self.handles.get_mut(handle) {
            state.read_hash.abandon(Omitted::NonContiguous);
            state.write_hash.abandon(Omitted::NonContiguous);
        }
        if let Some(id) = displaced {
            let mut line = self.handle_line(name, id, handle);
            line.set("status", STATUS_ID_REUSED);
            out.push(Event::Line(line));
        }
    }

    fn insert_pending(
        &mut self,
        id: u32,
        pending: Pending,
        out: &mut Vec<Event>,
    ) -> Result<(), BoundReached> {
        if let Some(previous) = self.pending.remove(&id) {
            // The client reused an identifier still waiting. The two
            // answers that will come cannot be told apart, so nothing
            // read or written under this identifier may enter a content
            // hash: both handles lose theirs. The first request is
            // written now, it will never be matched.
            self.distrust_transfer(&pending, None, out);
            self.distrust_transfer(&previous, Some(id), out);
            self.emit_unanswered(previous, STATUS_ID_REUSED, None, out);
        }
        if self.pending.len() >= limits::MAX_PENDING_REQUESTS {
            let announced = self.pending.len() as u64 + 1;
            return Err(self.stop(
                bound_line(
                    bound::PENDING_REQUESTS,
                    announced,
                    limits::MAX_PENDING_REQUESTS,
                    "client",
                ),
                out,
            ));
        }
        self.pending.insert(id, pending);
        Ok(())
    }

    fn on_request(&mut self, packet: Packet, out: &mut Vec<Event>) -> Result<(), BoundReached> {
        for path in packet.paths() {
            if path.len() > limits::MAX_PATH_BYTES {
                let announced = path.len() as u64;
                return Err(self.stop(
                    bound_line(
                        bound::PATH_BYTES,
                        announced,
                        limits::MAX_PATH_BYTES,
                        "client",
                    ),
                    out,
                ));
            }
        }
        let quoted_handle = match &packet {
            Packet::Close { handle, .. }
            | Packet::Read { handle, .. }
            | Packet::Write { handle, .. }
            | Packet::ReadDir { handle, .. } => handle.len(),
            _ => 0,
        };
        if quoted_handle > MAX_HANDLE_BYTES {
            return Err(self.stop(
                bound_line(
                    bound::HANDLE_BYTES,
                    quoted_handle as u64,
                    MAX_HANDLE_BYTES,
                    "client",
                ),
                out,
            ));
        }
        self.counters.requests = self.counters.requests.saturating_add(1);
        match packet {
            Packet::Init { version } => {
                self.pending_init = Some(Line::new("SSH_FXP_INIT").with("version", version));
                Ok(())
            }
            Packet::Open {
                id,
                path,
                pflags,
                attrs,
            } => {
                let mut line = Line::new("SSH_FXP_OPEN").with("id", id);
                line.set_path("path", "path_hex", &path);
                line.set("pflags", wire::open_flag_names(pflags));
                if let Some(mode) = attrs.permissions {
                    line.set(
                        "attrs",
                        attrs_value(&Attrs {
                            permissions: Some(mode),
                            ..Attrs::default()
                        }),
                    );
                }
                self.insert_pending(id, Pending::Open { line, path, pflags }, out)
            }
            Packet::OpenDir { id, path } => {
                let mut line = Line::new("SSH_FXP_OPENDIR").with("id", id);
                line.set_path("path", "path_hex", &path);
                self.insert_pending(id, Pending::OpenDir { line, path }, out)
            }
            Packet::Close { id, handle } => self.insert_pending(id, Pending::Close { handle }, out),
            Packet::Read {
                id, handle, offset, ..
            } => {
                if let Some(state) = self.handles.get_mut(&handle) {
                    state.reads = state.reads.saturating_add(1);
                }
                self.insert_pending(id, Pending::Read { handle, offset }, out)
            }
            Packet::Write {
                id,
                handle,
                offset,
                data,
            } => {
                let len = data.len();
                self.counters.bytes_written =
                    self.counters.bytes_written.saturating_add(len as u64);
                if let Some(state) = self.handles.get_mut(&handle) {
                    state.writes = state.writes.saturating_add(1);
                    state.bytes_written = state.bytes_written.saturating_add(len as u64);
                    // Hashed as it goes by: nothing is kept to hash later.
                    state.write_hash.feed(offset, &data);
                }
                self.insert_pending(
                    id,
                    Pending::Write {
                        handle,
                        offset,
                        len,
                    },
                    out,
                )
            }
            Packet::ReadDir { id, handle } => {
                if let Some(state) = self.handles.get_mut(&handle) {
                    state.readdirs = state.readdirs.saturating_add(1);
                }
                self.insert_pending(id, Pending::ReadDir { handle }, out)
            }
            Packet::Lstat { id, path } => self.path_request("SSH_FXP_LSTAT", id, &path, None, out),
            Packet::Stat { id, path } => self.path_request("SSH_FXP_STAT", id, &path, None, out),
            Packet::Remove { id, path } => {
                self.path_request("SSH_FXP_REMOVE", id, &path, None, out)
            }
            Packet::RmDir { id, path } => self.path_request("SSH_FXP_RMDIR", id, &path, None, out),
            Packet::RealPath { id, path } => {
                self.path_request("SSH_FXP_REALPATH", id, &path, None, out)
            }
            Packet::ReadLink { id, path } => {
                self.path_request("SSH_FXP_READLINK", id, &path, None, out)
            }
            Packet::SetStat { id, path, attrs } => {
                self.path_request("SSH_FXP_SETSTAT", id, &path, Some(attrs), out)
            }
            Packet::MkDir { id, path, attrs } => {
                let only_mode = Attrs {
                    permissions: attrs.permissions,
                    ..Attrs::default()
                };
                self.path_request("SSH_FXP_MKDIR", id, &path, Some(only_mode), out)
            }
            Packet::Fstat { id, handle } => {
                let line = self.handle_line("SSH_FXP_FSTAT", id, &handle);
                self.insert_pending(id, Pending::Line(line), out)
            }
            Packet::FSetStat { id, handle, attrs } => {
                let mut line = self.handle_line("SSH_FXP_FSETSTAT", id, &handle);
                if !attrs.is_empty() {
                    line.set("attrs", attrs_value(&attrs));
                }
                self.insert_pending(id, Pending::Line(line), out)
            }
            Packet::Rename { id, old, new } => {
                let mut line = Line::new("SSH_FXP_RENAME").with("id", id);
                line.set_path("oldpath", "oldpath_hex", &old);
                line.set_path("newpath", "newpath_hex", &new);
                self.insert_pending(id, Pending::Line(line), out)
            }
            Packet::Symlink { id, link, target } => {
                let mut line = Line::new("SSH_FXP_SYMLINK").with("id", id);
                line.set_path("linkpath", "linkpath_hex", &link);
                line.set_path("targetpath", "targetpath_hex", &target);
                self.insert_pending(id, Pending::Line(line), out)
            }
            Packet::Extended {
                id,
                name,
                paths,
                handle,
            } => {
                let mut line = Line::new("SSH_FXP_EXTENDED")
                    .with("id", id)
                    .with("ext", name);
                match paths.as_slice() {
                    [path] => line.set_path("path", "path_hex", path),
                    [old, new] => {
                        line.set_path("oldpath", "oldpath_hex", old);
                        line.set_path("newpath", "newpath_hex", new);
                    }
                    _ => {}
                }
                if let Some(handle) = handle {
                    match self.handles.get(&handle) {
                        Some(state) => line.set_path("path", "path_hex", &state.path),
                        None => line.set("handle_unknown", true),
                    }
                }
                self.insert_pending(id, Pending::Line(line), out)
            }
            Packet::Unknown { type_code, len } => {
                out.push(Event::Line(unknown_line(type_code, len, "client")));
                Ok(())
            }
            // An answer type sent by the client: written, not matched.
            Packet::Version { .. }
            | Packet::Status { .. }
            | Packet::Handle { .. }
            | Packet::Data { .. }
            | Packet::Name { .. }
            | Packet::AttrsReply { .. }
            | Packet::ExtendedReply { .. } => {
                out.push(Event::Line(
                    Line::new(response_name(&packet))
                        .with("from", "client")
                        .with("unexpected", true),
                ));
                Ok(())
            }
        }
    }

    fn path_request(
        &mut self,
        packet: &str,
        id: u32,
        path: &[u8],
        attrs: Option<Attrs>,
        out: &mut Vec<Event>,
    ) -> Result<(), BoundReached> {
        let mut line = Line::new(packet).with("id", id);
        line.set_path("path", "path_hex", path);
        if let Some(attrs) = attrs.filter(|a| !a.is_empty()) {
            line.set("attrs", attrs_value(&attrs));
        }
        self.insert_pending(id, Pending::Line(line), out)
    }

    fn on_response(&mut self, packet: Packet, out: &mut Vec<Event>) -> Result<(), BoundReached> {
        match packet {
            Packet::Version { version } => {
                let mut line = self
                    .pending_init
                    .take()
                    .unwrap_or_else(|| Line::new("SSH_FXP_INIT"));
                line.set("server_version", version);
                line.set("status", wire::status_name(STATUS_OK));
                out.push(Event::Line(line));
                Ok(())
            }
            Packet::Status { id, code } => {
                self.on_status(id, code, out);
                Ok(())
            }
            Packet::Handle { id, handle } => self.on_handle(id, handle, out),
            Packet::Data { id, data } => {
                self.counters.bytes_read =
                    self.counters.bytes_read.saturating_add(data.len() as u64);
                match self.pending.remove(&id) {
                    Some(Pending::Read { handle, offset }) => {
                        if let Some(state) = self.handles.get_mut(&handle) {
                            state.bytes_read = state.bytes_read.saturating_add(data.len() as u64);
                            state.read_hash.feed(offset, &data);
                        }
                    }
                    Some(other) => self.emit_answered(other, "SSH_FXP_DATA".to_string(), out),
                    None => out.push(Event::Line(unsolicited("SSH_FXP_DATA", id))),
                }
                Ok(())
            }
            Packet::Name { id, .. } => {
                match self.pending.remove(&id) {
                    // Entries of a directory: counted on the handle.
                    Some(Pending::ReadDir { .. }) => {}
                    Some(other) => self.emit_answered(other, wire::status_name(STATUS_OK), out),
                    None => out.push(Event::Line(unsolicited("SSH_FXP_NAME", id))),
                }
                Ok(())
            }
            Packet::AttrsReply { id, .. } => {
                match self.pending.remove(&id) {
                    Some(other) => self.emit_answered(other, wire::status_name(STATUS_OK), out),
                    None => out.push(Event::Line(unsolicited("SSH_FXP_ATTRS", id))),
                }
                Ok(())
            }
            Packet::ExtendedReply { id, .. } => {
                match self.pending.remove(&id) {
                    Some(other) => self.emit_answered(other, wire::status_name(STATUS_OK), out),
                    None => out.push(Event::Line(unsolicited("SSH_FXP_EXTENDED_REPLY", id))),
                }
                Ok(())
            }
            Packet::Unknown { type_code, len } => {
                out.push(Event::Line(unknown_line(type_code, len, "target")));
                Ok(())
            }
            // A request type sent by the target: written, not tracked.
            other => {
                let name = match &other {
                    Packet::Init { .. } => "SSH_FXP_INIT",
                    _ => "SSH_FXP_REQUEST",
                };
                out.push(Event::Line(
                    Line::new(name)
                        .with("from", "target")
                        .with("unexpected", true),
                ));
                Ok(())
            }
        }
    }

    fn on_status(&mut self, id: u32, code: u32, out: &mut Vec<Event>) {
        let status = wire::status_name(code);
        match self.pending.remove(&id) {
            Some(Pending::Close { handle }) => {
                let mut line = match self.handles.remove(&handle) {
                    Some(state) => state.close_line(true),
                    None => Line::new("SSH_FXP_CLOSE").with("handle_unknown", true),
                };
                line.set("id", id);
                line.set("status", status);
                out.push(Event::Line(line));
            }
            Some(Pending::Read { handle, offset }) => {
                if code == STATUS_EOF {
                    if let Some(state) = self.handles.get_mut(&handle) {
                        state.eof_at = Some(state.eof_at.map_or(offset, |e| e.min(offset)));
                    }
                } else {
                    // A refused read is a line of its own.
                    let mut line = self.handle_line("SSH_FXP_READ", id, &handle);
                    line.set("offset", offset);
                    line.set("status", status);
                    out.push(Event::Line(line));
                }
            }
            Some(Pending::Write {
                handle,
                offset,
                len,
            }) => {
                if code != STATUS_OK {
                    if let Some(state) = self.handles.get_mut(&handle) {
                        state.write_hash.abandon(Omitted::FailedWrite);
                    }
                    let mut line = self.handle_line("SSH_FXP_WRITE", id, &handle);
                    line.set("offset", offset);
                    line.set("len", len as u64);
                    line.set("status", status);
                    out.push(Event::Line(line));
                }
            }
            Some(Pending::ReadDir { handle }) => {
                if code != STATUS_EOF && code != STATUS_OK {
                    let mut line = self.handle_line("SSH_FXP_READDIR", id, &handle);
                    line.set("status", status);
                    out.push(Event::Line(line));
                }
            }
            Some(other) => self.emit_answered(other, status, out),
            None => out.push(Event::Line(
                unsolicited("SSH_FXP_STATUS", id).with("status", status),
            )),
        }
    }

    fn on_handle(
        &mut self,
        id: u32,
        handle: Vec<u8>,
        out: &mut Vec<Event>,
    ) -> Result<(), BoundReached> {
        let (mut line, path, is_dir, pflags) = match self.pending.remove(&id) {
            Some(Pending::Open { line, path, pflags }) => (line, path, false, pflags),
            Some(Pending::OpenDir { line, path }) => (line, path, true, 0),
            Some(other) => {
                self.emit_answered(other, "SSH_FXP_HANDLE".to_string(), out);
                return Ok(());
            }
            None => {
                out.push(Event::Line(unsolicited("SSH_FXP_HANDLE", id)));
                return Ok(());
            }
        };
        line.set("status", wire::status_name(STATUS_OK));
        out.push(Event::Line(line));
        if handle.len() > MAX_HANDLE_BYTES {
            let announced = handle.len() as u64;
            return Err(self.stop(
                bound_line(bound::HANDLE_BYTES, announced, MAX_HANDLE_BYTES, "target"),
                out,
            ));
        }
        if !self.handles.contains_key(&handle) && self.handles.len() >= limits::MAX_OPEN_HANDLES {
            let announced = self.handles.len() as u64 + 1;
            return Err(self.stop(
                bound_line(
                    bound::OPEN_HANDLES,
                    announced,
                    limits::MAX_OPEN_HANDLES,
                    "client",
                ),
                out,
            ));
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.handles
            .insert(handle, HandleState::new(seq, path, is_dir, pflags));
        Ok(())
    }

    /// Write the line of a request whose answer arrived.
    fn emit_answered(&mut self, pending: Pending, status: String, out: &mut Vec<Event>) {
        self.emit_unanswered(pending, &status, None, out);
    }

    /// Write the line of a request with the given status; `cause` marks
    /// a line made at the end of the connection.
    fn emit_unanswered(
        &mut self,
        pending: Pending,
        status: &str,
        cause: Option<&str>,
        out: &mut Vec<Event>,
    ) {
        let mut line = match pending {
            Pending::Line(line) | Pending::Open { line, .. } | Pending::OpenDir { line, .. } => {
                line
            }
            Pending::Close { handle } => match self.handles.remove(&handle) {
                Some(state) => state.close_line(false),
                None => Line::new("SSH_FXP_CLOSE").with("handle_unknown", true),
            },
            // Counted on the handle; no line unless refused.
            Pending::Read { .. } | Pending::Write { .. } | Pending::ReadDir { .. } => return,
        };
        line.set("status", status);
        if let Some(cause) = cause {
            line.set("synthetic", true);
            line.set("cause", cause);
        }
        out.push(Event::Line(line));
    }

    /// End of the connection: a line for every request still waiting and
    /// a close line for every handle still open, each marked `synthetic`
    /// with the cause of the end. Nothing is forgotten in silence.
    pub fn finish(&mut self, cause: &str, out: &mut Vec<Event>) {
        if let Some(mut line) = self.pending_init.take() {
            line.set("status", STATUS_NO_RESPONSE);
            line.set("synthetic", true);
            line.set("cause", cause);
            out.push(Event::Line(line));
        }
        let mut ids: Vec<u32> = self.pending.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if let Some(pending) = self.pending.remove(&id) {
                self.emit_unanswered(pending, STATUS_NO_RESPONSE, Some(cause), out);
            }
        }
        let mut open: Vec<HandleState> = self.handles.drain().map(|(_, state)| state).collect();
        open.sort_by_key(|state| state.seq);
        for state in open {
            let mut line = state.close_line(false);
            line.set("synthetic", true);
            line.set("cause", cause);
            out.push(Event::Line(line));
        }
    }
}

fn response_name(packet: &Packet) -> &'static str {
    match packet {
        Packet::Version { .. } => "SSH_FXP_VERSION",
        Packet::Status { .. } => "SSH_FXP_STATUS",
        Packet::Handle { .. } => "SSH_FXP_HANDLE",
        Packet::Data { .. } => "SSH_FXP_DATA",
        Packet::Name { .. } => "SSH_FXP_NAME",
        Packet::AttrsReply { .. } => "SSH_FXP_ATTRS",
        Packet::ExtendedReply { .. } => "SSH_FXP_EXTENDED_REPLY",
        _ => "SSH_FXP_REQUEST",
    }
}

fn unknown_line(type_code: u8, len: usize, from: &'static str) -> Line {
    Line::new(PACKET_UNKNOWN)
        .with("type", u64::from(type_code))
        .with("len", len as u64)
        .with("from", from)
}

fn unsolicited(packet: &str, id: u32) -> Line {
    Line::new(packet).with("id", id).with("unsolicited", true)
}

/// Attributes present in a packet. Permissions as octal text, the form
/// an administrator reads.
fn attrs_value(attrs: &Attrs) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(mode) = attrs.permissions {
        map.insert(
            "permissions".into(),
            Value::String(format!("{:04o}", mode & 0o7777)),
        );
    }
    if let Some(size) = attrs.size {
        map.insert("size".into(), Value::from(size));
    }
    if let Some(uid) = attrs.uid {
        map.insert("uid".into(), Value::from(uid));
    }
    if let Some(gid) = attrs.gid {
        map.insert("gid".into(), Value::from(gid));
    }
    if let Some(atime) = attrs.atime {
        map.insert("atime".into(), Value::from(atime));
    }
    if let Some(mtime) = attrs.mtime {
        map.insert("mtime".into(), Value::from(mtime));
    }
    Value::Object(map)
}

#[cfg(test)]
#[path = "tracker_tests.rs"]
mod tests;
