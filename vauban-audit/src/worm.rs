//! WORM (Write-Once-Read-Many) tamper-evident audit log.
//!
//! The audit service is the durable, append-only, inviolable record of every
//! security-relevant action on the bastion. This module implements the on-disk
//! format and the cryptographic integrity it relies on; it is deliberately
//! free of any IPC / supervisor knowledge so it can be unit-tested in full and
//! reused by the `verify` subcommand. Orchestration (obtaining append-only
//! segment FDs from the supervisor broker, deciding when to rotate/seal,
//! unsealing the signing key from the vault) lives in `main.rs`.
//!
//! # On-disk format
//!
//! A segment is a JSON-Lines file: one self-describing JSON object per line.
//! Two record kinds share the same envelope (`WormLine = core + hash`):
//!
//! - `event`: an audit event (auth, session, policy, ...).
//! - `seal`: an Ed25519 signature over the chain head at seal time. Emitted on
//!   a size threshold, on segment rotation, and on drain/shutdown.
//!
//! # Tamper-evidence (defence in depth)
//!
//! 1. **Hash chain (BLAKE3)** -- each record carries `prev` (the previous
//!    record's hash) and its own `hash = BLAKE3(prev_hash || canonical(core))`.
//!    Flipping a byte, deleting a line (sequence gap), or reordering records
//!    breaks the chain and is detected by [`verify_reader`]. The chain head
//!    crosses segment boundaries (a new segment continues the previous head).
//! 2. **Sequence numbers** -- strictly monotonic `seq`, so a removed record
//!    leaves a detectable gap even before the hash check.
//! 3. **Ed25519 seal** -- `seal` records sign the raw chain head with the
//!    audit signing key (seed unsealed from the vault at boot).
//!    [`verify_reader`] takes an **out-of-band** [`VerifyingKey`] (the
//!    `.pub` written by `vauban-vault seal-audit-key`). An attacker who
//!    rewrites the file and embeds a new keypair cannot obtain `OK`:
//!    the in-band `pubkey` field is compared to the pin and a mismatch
//!    is [`VerifyError::PubkeyMismatch`]. Truncation *after* the last
//!    seal remains a known residual (the chain cannot be edited in
//!    place without breaking hashes): a report says how many events no
//!    seal covers ([`VerifyReport::unsealed`]).
//! 4. **Failed writes** -- a segment where a write failed is abandoned
//!    ([`WormLog`]); the next one continues from the last confirmed line,
//!    and [`verify_chain`] counts what was left.
//!
//! The genesis `prev` is 32 zero bytes.

use std::fs::File;
use std::io::{BufRead, Cursor, Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Genesis chain head (the `prev` of the very first record).
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Wire `kind` discriminants.
const KIND_EVENT: &str = "event";
const KIND_SEAL: &str = "seal";

/// An audit event to be appended, borrowed from the caller's message.
///
/// `source_ip` is pre-rendered to a `String` by the caller (the IPC message
/// carries an `IpAddr`) to keep this module dependency-light.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub timestamp: u64,
    pub event_type: String,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub source_ip: Option<String>,
    pub details: String,
    /// Channel label stamped by the audit service. `None` omits the key.
    pub producer: Option<String>,
}

/// The hashed body of a record. Field order is FIXED (struct order) so the
/// canonical serialization is deterministic and reproducible at verify time.
///
/// Every optional except `producer` is always serialized (absent values
/// become JSON `null`) so a deserialize -> reserialize round-trip yields
/// byte-identical canonical bytes. `producer` is omitted when absent: a
/// segment sealed before that field has no key, and reserializing it must
/// not insert one.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordCore {
    /// Strictly monotonic sequence number (starts at 0).
    seq: u64,
    /// `"event"` or `"seal"`.
    kind: String,
    /// Hex of the previous record's hash (genesis = 64 zeros).
    prev: String,
    /// Unix timestamp, in milliseconds (seconds on the seals of a segment
    /// written before 1.0.0).
    timestamp: u64,
    // ---- event payload (null on seal records) ----
    event_type: Option<String>,
    user_id: Option<String>,
    session_id: Option<String>,
    source_ip: Option<String>,
    details: Option<String>,
    // ---- seal payload (null on event records) ----
    /// Hex of the chain head being sealed (equals `prev` on a seal record).
    sealed_head: Option<String>,
    /// Base64 of the Ed25519 public key (for third-party verification).
    pubkey: Option<String>,
    /// Base64 of the Ed25519 signature over the raw 32-byte `sealed_head`.
    signature: Option<String>,
    /// Channel the event arrived on (`web`, `proxy_ssh`, ...). Absent on
    /// seal records and on segments written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    producer: Option<String>,
}

/// One serialized line: the hashed `core` plus its BLAKE3 `hash` (hex).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WormLine {
    #[serde(flatten)]
    core: RecordCore,
    /// Hex of `BLAKE3(prev_hash || canonical(core))`.
    hash: String,
}

/// Errors raised while writing the WORM log.
#[derive(Debug, thiserror::Error)]
pub enum WormError {
    #[error("worm io: {0}")]
    Io(#[from] std::io::Error),
    #[error("worm serialize: {0}")]
    Serialize(#[from] serde_json::Error),
    /// A write failed in this segment: nothing follows what it may have left.
    #[error("a write failed in this segment: a new one is needed")]
    Abandoned,
}

/// Errors raised while verifying a WORM segment.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("line {line}: malformed JSON")]
    Malformed { line: usize },
    #[error("line {line}: sequence gap (expected {expected}, got {got})")]
    SequenceGap {
        line: usize,
        expected: u64,
        got: u64,
    },
    #[error("line {line}: broken chain link (prev mismatch)")]
    BrokenLink { line: usize },
    #[error("line {line}: hash mismatch (record tampered)")]
    HashMismatch { line: usize },
    #[error("line {line}: invalid seal signature")]
    BadSignature { line: usize },
    #[error("line {line}: seal head does not match chain head")]
    SealHeadMismatch { line: usize },
    #[error("line {line}: malformed seal record (missing field)")]
    MalformedSeal { line: usize },
    #[error("line {line}: seal public key does not match the pinned verifying key")]
    PubkeyMismatch { line: usize },
}

/// Outcome of verifying one or more segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: u64,
    pub events: u64,
    pub seals: u64,
    /// Final chain head after the last verified record.
    pub head: [u8; 32],
    /// Highest sequence number seen + 1 (the next expected `seq`).
    pub next_seq: u64,
    /// Events after the last seal: no signature covers them, so the end of
    /// the log may have been cut there.
    pub unsealed: u64,
}

/// Compute `BLAKE3(prev_hash || canonical_core_bytes)`.
fn record_hash(prev_hash: &[u8; 32], canonical_core: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash);
    hasher.update(canonical_core);
    *hasher.finalize().as_bytes()
}

fn hex32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let v = hex::decode(s).ok()?;
    if v.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Some(out)
}

/// What a segment is written to. A trait, so that a disk that fails can be
/// played in a test.
pub trait Segment: Write {
    /// Force what was written to the disk.
    fn make_durable(&mut self) -> std::io::Result<()>;
}

impl Segment for File {
    fn make_durable(&mut self) -> std::io::Result<()> {
        self.sync_all()
    }
}

/// An append-only WORM segment writer with a running hash chain.
///
/// The writer NEVER truncates: the underlying `File` is opened `O_APPEND` by
/// the supervisor broker. `prev_hash`/`seq` survive segment rotation so the
/// chain is continuous across files.
///
/// Nothing is kept in memory: a line is written in one piece or refused. A
/// segment where a write failed may end with a part of a line, or with a
/// line nobody was told is there. It is abandoned: every line is refused
/// until [`Self::rotate`] gives a new file, which continues from the last
/// line that was confirmed.
pub struct WormLog<S: Segment = File> {
    file: S,
    segment_name: String,
    prev_hash: [u8; 32],
    seq: u64,
    records_in_segment: u64,
    abandoned: bool,
}

impl<S: Segment> WormLog<S> {
    /// Open a new segment. `prev_hash`/`start_seq` continue an existing chain
    /// (use [`GENESIS_HASH`] / `0` for a brand-new log).
    #[must_use]
    pub fn new(file: S, segment_name: String, prev_hash: [u8; 32], start_seq: u64) -> Self {
        Self {
            file,
            segment_name,
            prev_hash,
            seq: start_seq,
            records_in_segment: 0,
            abandoned: false,
        }
    }

    /// A write failed here: only [`Self::rotate`] makes the log usable.
    #[must_use]
    pub fn is_abandoned(&self) -> bool {
        self.abandoned
    }

    /// Current chain head (hash of the last written record, or genesis).
    #[must_use]
    pub fn head(&self) -> [u8; 32] {
        self.prev_hash
    }

    /// Next sequence number that will be assigned.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    /// Records written into the CURRENT segment (reset on rotation).
    #[must_use]
    pub fn records_in_segment(&self) -> u64 {
        self.records_in_segment
    }

    /// Current segment file name.
    #[must_use]
    pub fn segment_name(&self) -> &str {
        &self.segment_name
    }

    /// Write a line, fsync, and advance the chain. Durable before returning so
    /// the caller may ack only after this succeeds (fail-closed contract).
    fn write_line(&mut self, core: RecordCore) -> Result<[u8; 32], WormError> {
        if self.abandoned {
            return Err(WormError::Abandoned);
        }
        let canonical = serde_json::to_vec(&core)?;
        let hash = record_hash(&self.prev_hash, &canonical);
        let line = WormLine {
            core,
            hash: hex32(&hash),
        };
        let mut json = serde_json::to_vec(&line)?;
        json.push(b'\n');
        // Durability: the ack means "persisted", so force the bytes to disk.
        let written = self
            .file
            .write_all(&json)
            .and_then(|()| self.file.make_durable());
        if let Err(e) = written {
            self.abandoned = true;
            return Err(e.into());
        }
        self.prev_hash = hash;
        self.seq += 1;
        self.records_in_segment += 1;
        Ok(hash)
    }

    /// Append an audit event and advance the chain. Returns the new head.
    pub fn append_event(&mut self, ev: &AuditRecord) -> Result<[u8; 32], WormError> {
        let core = RecordCore {
            seq: self.seq,
            kind: KIND_EVENT.to_string(),
            prev: hex32(&self.prev_hash),
            timestamp: ev.timestamp,
            event_type: Some(ev.event_type.clone()),
            user_id: ev.user_id.clone(),
            session_id: ev.session_id.clone(),
            source_ip: ev.source_ip.clone(),
            details: Some(ev.details.clone()),
            sealed_head: None,
            pubkey: None,
            signature: None,
            producer: ev.producer.clone(),
        };
        self.write_line(core)
    }

    /// Append an Ed25519 seal over the current chain head.
    pub fn seal(&mut self, key: &SigningKey, timestamp: u64) -> Result<[u8; 32], WormError> {
        let head = self.prev_hash;
        let signature: Signature = key.sign(&head);
        let core = RecordCore {
            seq: self.seq,
            kind: KIND_SEAL.to_string(),
            prev: hex32(&head),
            timestamp,
            event_type: None,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: None,
            sealed_head: Some(hex32(&head)),
            pubkey: Some(BASE64.encode(key.verifying_key().to_bytes())),
            signature: Some(BASE64.encode(signature.to_bytes())),
            producer: None,
        };
        self.write_line(core)
    }

    /// Swap to a fresh append-only segment, continuing the chain. The caller
    /// is expected to have sealed the previous segment first (when a signing
    /// key is available).
    pub fn rotate(&mut self, file: S, segment_name: String) {
        self.file = file;
        self.segment_name = segment_name;
        self.records_in_segment = 0;
        self.abandoned = false;
    }
}

/// Replay and verify a segment from `start_prev`, returning the final report.
///
/// Detects: malformed JSON, sequence gaps, broken chain links, per-record hash
/// tampering, seal pubkey mismatch against `expected`, and invalid Ed25519
/// seals. For a standalone segment pass [`GENESIS_HASH`] and `start_seq = 0`;
/// to chain multiple segments, feed the previous report's `head` / `next_seq`.
///
/// `expected` is the out-of-band audit verifying key (vault `.pub`). The
/// in-band `pubkey` field is never used as the trust anchor.
pub fn verify_reader<R: BufRead>(
    reader: R,
    start_prev: [u8; 32],
    start_seq: u64,
    expected: &VerifyingKey,
) -> Result<VerifyReport, VerifyError> {
    let start = VerifyReport {
        records: 0,
        events: 0,
        seals: 0,
        head: start_prev,
        next_seq: start_seq,
        unsealed: 0,
    };
    let walked = walk(reader, start, expected)?;
    match walked.torn {
        Some(line) => Err(VerifyError::Malformed { line }),
        None => Ok(walked.report),
    }
}

/// What the segments of a log say together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Of all the segments; `unsealed` counts the end of every chain.
    pub report: VerifyReport,
    /// How many times a log began: once at each start of the service.
    pub chains: u64,
    /// Ends of a segment left by a write that failed: a part of a line, or a
    /// line whose sender was told it was not written. The next segment
    /// continues from the line before.
    pub abandoned: u64,
    /// Where each log but the last ends: its next sequence number and its
    /// head. Nothing ties a run of the service to the one before: what was
    /// cut there, or a whole run taken away, shows nowhere else.
    pub ends: Vec<(u64, [u8; 32])>,
}

/// Verify `segments`, in the order they were written.
///
/// Each one continues the one before, or begins a log (the service
/// started). The only other thing accepted is the end of a segment that was
/// abandoned after a failed write: it is counted, and the next segment must
/// continue from the line before it.
pub fn verify_chain<R: BufRead>(
    segments: impl IntoIterator<Item = R>,
    expected: &VerifyingKey,
) -> Result<ChainReport, (usize, VerifyError)> {
    let empty = VerifyReport {
        records: 0,
        events: 0,
        seals: 0,
        head: GENESIS_HASH,
        next_seq: 0,
        unsealed: 0,
    };
    // `before`: the report without the last line, when that line may be one
    // whose sender was told it was not written.
    let (mut report, mut before, mut torn) = (empty, None::<VerifyReport>, None);
    let mut given_up = 0;
    let (mut ends, mut abandoned) = (Vec::new(), 0);
    // Ends of the chains before the current one.
    let mut left_unsealed = 0;
    for (n, mut segment) in segments.into_iter().enumerate() {
        let first = first_line(&mut segment).map_err(|e| (n, e))?;
        let begins = serde_json::from_slice::<WormLine>(&first)
            .ok()
            .and_then(|line| Some((parse_hex32(&line.core.prev)?, line.core.seq)));
        if let Some(begins) = begins {
            torn = None;
            let given_up = std::mem::take(&mut given_up);
            if begins == (report.head, report.next_seq) {
                abandoned += given_up;
            } else if let Some(earlier) = before.take().filter(|b| begins == (b.head, b.next_seq)) {
                report = earlier;
                abandoned += given_up + 1;
            } else if begins == (GENESIS_HASH, 0) && n > 0 {
                abandoned += given_up;
                ends.push((report.next_seq, report.head));
                left_unsealed += report.unsealed;
                (report.head, report.next_seq, report.unsealed) = (GENESIS_HASH, 0, 0);
            }
        }
        let whole = Cursor::new(first).chain(segment);
        let walked = walk(whole, report, expected).map_err(|e| (n, e))?;
        // A whole line followed by a part of one was confirmed, as the log
        // went on after it. A segment without a whole line says nothing of
        // the one before it.
        match (walked.before, walked.torn) {
            (Some(_), Some(line)) => {
                (before, torn) = (None, Some(line));
                given_up += 1;
            }
            (Some(last), None) => before = Some(last),
            (None, Some(line)) => {
                torn = Some(line);
                given_up += 1;
            }
            (None, None) => {}
        }
        report = walked.report;
    }
    if let Some(line) = torn {
        return Err((usize::MAX, VerifyError::Malformed { line }));
    }
    report.unsealed += left_unsealed;
    Ok(ChainReport {
        report,
        chains: ends.len() as u64 + 1,
        abandoned,
        ends,
    })
}

/// The first line that is not blank, with its end. Bytes: a part of a line
/// may stop inside a character.
fn first_line(reader: &mut impl BufRead) -> Result<Vec<u8>, VerifyError> {
    loop {
        let mut line = Vec::new();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|_| VerifyError::Malformed { line: 1 })?;
        if read == 0 || !line.trim_ascii().is_empty() {
            return Ok(line);
        }
    }
}

struct Walked {
    report: VerifyReport,
    /// The report before the last line.
    before: Option<VerifyReport>,
    /// The last line, when it is not a whole one.
    torn: Option<usize>,
}

/// Verify the lines of a segment after those `report` counts.
fn walk<R: BufRead>(
    mut reader: R,
    mut report: VerifyReport,
    expected: &VerifyingKey,
) -> Result<Walked, VerifyError> {
    let (mut before, mut line_no) = (None, 0);
    loop {
        let mut raw = Vec::new();
        line_no += 1;
        let read = reader
            .read_until(b'\n', &mut raw)
            .map_err(|_| VerifyError::Malformed { line: line_no })?;
        if read == 0 {
            return Ok(Walked {
                report,
                before,
                torn: None,
            });
        }
        if raw.trim_ascii().is_empty() {
            continue;
        }
        let parsed: WormLine = match serde_json::from_slice(&raw) {
            Ok(parsed) => parsed,
            Err(_) if raw.last() != Some(&b'\n') => {
                return Ok(Walked {
                    report,
                    before,
                    torn: Some(line_no),
                });
            }
            Err(_) => return Err(VerifyError::Malformed { line: line_no }),
        };
        let next = verify_line(&parsed, line_no, &report, expected)?;
        before = Some(std::mem::replace(&mut report, next));
    }
}

/// Verify one line against what comes before it.
fn verify_line(
    parsed: &WormLine,
    line_no: usize,
    so_far: &VerifyReport,
    expected: &VerifyingKey,
) -> Result<VerifyReport, VerifyError> {
    let (prev, expected_seq) = (so_far.head, so_far.next_seq);
    let mut next = so_far.clone();
    // Sequence continuity.
    if parsed.core.seq != expected_seq {
        return Err(VerifyError::SequenceGap {
            line: line_no,
            expected: expected_seq,
            got: parsed.core.seq,
        });
    }
    // Chain link: the record's declared prev must equal the running head.
    let declared_prev =
        parse_hex32(&parsed.core.prev).ok_or(VerifyError::Malformed { line: line_no })?;
    if declared_prev != prev {
        return Err(VerifyError::BrokenLink { line: line_no });
    }
    // Recompute the hash over the canonical core and compare.
    let canonical =
        serde_json::to_vec(&parsed.core).map_err(|_| VerifyError::Malformed { line: line_no })?;
    let computed = record_hash(&prev, &canonical);
    let declared_hash =
        parse_hex32(&parsed.hash).ok_or(VerifyError::Malformed { line: line_no })?;
    if computed != declared_hash {
        return Err(VerifyError::HashMismatch { line: line_no });
    }

    // Seal-specific cryptographic verification.
    if parsed.core.kind == KIND_SEAL {
        let sealed_head = parsed
            .core
            .sealed_head
            .as_deref()
            .and_then(parse_hex32)
            .ok_or(VerifyError::MalformedSeal { line: line_no })?;
        if sealed_head != prev {
            return Err(VerifyError::SealHeadMismatch { line: line_no });
        }
        let pubkey_b64 = parsed
            .core
            .pubkey
            .as_deref()
            .ok_or(VerifyError::MalformedSeal { line: line_no })?;
        let sig_b64 = parsed
            .core
            .signature
            .as_deref()
            .ok_or(VerifyError::MalformedSeal { line: line_no })?;
        let pubkey_bytes = BASE64
            .decode(pubkey_b64)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or(VerifyError::MalformedSeal { line: line_no })?;
        if pubkey_bytes != expected.to_bytes() {
            return Err(VerifyError::PubkeyMismatch { line: line_no });
        }
        let sig_bytes = BASE64
            .decode(sig_b64)
            .ok()
            .and_then(|v| <[u8; 64]>::try_from(v).ok())
            .ok_or(VerifyError::MalformedSeal { line: line_no })?;
        let sig = Signature::from_bytes(&sig_bytes);
        expected
            .verify(&sealed_head, &sig)
            .map_err(|_| VerifyError::BadSignature { line: line_no })?;
        next.seals += 1;
        next.unsealed = 0;
    } else {
        next.events += 1;
        next.unsealed += 1;
    }

    next.head = computed;
    next.next_seq += 1;
    next.records += 1;
    Ok(next)
}

/// Parse a vault `.pub` file (standard base64) or a 64-char hex string
/// into the pinned [`VerifyingKey`].
pub fn parse_pinned_verifying_key(input: &str) -> Result<VerifyingKey, PinKeyError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PinKeyError::Empty);
    }
    if let Ok(bytes) = hex::decode(trimmed)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return VerifyingKey::from_bytes(&arr).map_err(|_| PinKeyError::Invalid);
    }
    let decoded = BASE64.decode(trimmed).map_err(|_| PinKeyError::Invalid)?;
    let arr = <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| PinKeyError::Invalid)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| PinKeyError::Invalid)
}

/// Error loading the out-of-band WORM verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinKeyError {
    #[error("pinned verifying key file is empty")]
    Empty,
    #[error("pinned verifying key is not 32-byte hex or standard base64")]
    Invalid,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};

    fn signing_key() -> SigningKey {
        // Deterministic test seed (NOT used in production; the real seed is
        // unsealed from the vault).
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn pin() -> VerifyingKey {
        signing_key().verifying_key()
    }

    fn event(seq_hint: u64) -> AuditRecord {
        AuditRecord {
            timestamp: 1_700_000_000 + seq_hint,
            event_type: "AuthFailure".to_string(),
            user_id: Some(format!("user{seq_hint}")),
            session_id: None,
            source_ip: Some("203.0.113.7".to_string()),
            details: "bad password".to_string(),
            producer: None,
        }
    }

    /// Write N events + a final seal into a tempfile, return its bytes.
    fn build_log(n: u64, seal: bool) -> Vec<u8> {
        let tmp = tempfile::tempfile().unwrap();
        let mut log = WormLog::new(tmp, "seg-0".to_string(), GENESIS_HASH, 0);
        for i in 0..n {
            log.append_event(&event(i)).unwrap();
        }
        if seal {
            log.seal(&signing_key(), 1_700_000_999).unwrap();
        }
        let mut file = log.file;
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        buf
    }

    #[test]
    fn build_then_verify_roundtrips() {
        let bytes = build_log(5, true);
        let report = verify_reader(Cursor::new(bytes), GENESIS_HASH, 0, &pin()).unwrap();
        assert_eq!(report.records, 6);
        assert_eq!(report.events, 5);
        assert_eq!(report.seals, 1);
        assert_eq!(report.next_seq, 6);
    }

    #[test]
    fn empty_log_verifies_to_genesis() {
        let bytes = build_log(0, false);
        let report = verify_reader(Cursor::new(bytes), GENESIS_HASH, 0, &pin()).unwrap();
        assert_eq!(report.records, 0);
        assert_eq!(report.head, GENESIS_HASH);
    }

    #[test]
    fn flipping_a_byte_breaks_verification() {
        let mut bytes = build_log(3, true);
        // Flip a byte inside the first record's details payload region.
        let pos = bytes
            .windows(b"bad password".len())
            .position(|w| w == b"bad password")
            .unwrap();
        bytes[pos] ^= 0x20;
        let err = verify_reader(Cursor::new(bytes), GENESIS_HASH, 0, &pin()).unwrap_err();
        assert!(
            matches!(err, VerifyError::HashMismatch { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn deleting_a_line_is_detected_as_sequence_gap() {
        let bytes = build_log(4, false);
        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        // Drop the 2nd record -> seq jumps 0,2,... -> gap (and broken link).
        lines.remove(1);
        let rejoined = lines.join("\n");
        let err =
            verify_reader(Cursor::new(rejoined.into_bytes()), GENESIS_HASH, 0, &pin()).unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::SequenceGap { .. } | VerifyError::BrokenLink { .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn reordering_records_breaks_the_chain() {
        let bytes = build_log(4, false);
        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2);
        let rejoined = lines.join("\n");
        let err =
            verify_reader(Cursor::new(rejoined.into_bytes()), GENESIS_HASH, 0, &pin()).unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::SequenceGap { .. } | VerifyError::BrokenLink { .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn tampering_after_seal_with_wrong_key_is_detected() {
        // Build a sealed log, then forge an extra event + reseal with a DIFFERENT
        // key. The forged seal signature will not verify against its own pubkey?
        // It will (self-consistent), so instead simulate an attacker who edits a
        // sealed record's payload: the seal's signed head no longer matches.
        let mut bytes = build_log(2, true);
        // Corrupt the sealed_head hex inside the seal line.
        let needle = b"\"sealed_head\":\"";
        let start = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
            + needle.len();
        bytes[start] = if bytes[start] == b'0' { b'1' } else { b'0' };
        let err = verify_reader(Cursor::new(bytes), GENESIS_HASH, 0, &pin()).unwrap_err();
        // Editing sealed_head changes the core -> hash mismatch fires first.
        assert!(
            matches!(
                err,
                VerifyError::HashMismatch { .. }
                    | VerifyError::SealHeadMismatch { .. }
                    | VerifyError::BadSignature { .. }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn seal_signature_verifies_against_pinned_pubkey() {
        let bytes = build_log(1, true);
        // A clean sealed log must verify end to end against the out-of-band pin.
        let report = verify_reader(Cursor::new(bytes), GENESIS_HASH, 0, &pin()).unwrap();
        assert_eq!(report.seals, 1);
    }

    #[test]
    fn forged_seal_with_alien_key_is_rejected() {
        let alien = SigningKey::from_bytes(&[9u8; 32]);
        let tmp = tempfile::tempfile().unwrap();
        let mut log = WormLog::new(tmp, "seg-0".to_string(), GENESIS_HASH, 0);
        log.append_event(&event(0)).unwrap();
        log.seal(&alien, 1_700_000_999).unwrap();
        let mut file = log.file;
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        let err = verify_reader(Cursor::new(buf), GENESIS_HASH, 0, &pin()).unwrap_err();
        assert!(
            matches!(err, VerifyError::PubkeyMismatch { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn parse_pinned_verifying_key_accepts_hex_and_base64() {
        let vk = pin();
        let hex_s = hex::encode(vk.to_bytes());
        let b64 = BASE64.encode(vk.to_bytes());
        assert_eq!(parse_pinned_verifying_key(&hex_s).unwrap(), vk);
        assert_eq!(parse_pinned_verifying_key(&b64).unwrap(), vk);
        assert_eq!(
            parse_pinned_verifying_key("not-a-key"),
            Err(PinKeyError::Invalid)
        );
        assert_eq!(parse_pinned_verifying_key("  "), Err(PinKeyError::Empty));
    }

    #[test]
    fn chain_is_continuous_across_segments() {
        // Segment 1: 3 events. Capture head/seq, then continue in segment 2.
        let tmp1 = tempfile::tempfile().unwrap();
        let mut log = WormLog::new(tmp1, "seg-1".to_string(), GENESIS_HASH, 0);
        for i in 0..3 {
            log.append_event(&event(i)).unwrap();
        }
        let head_after_1 = log.head();
        let seq_after_1 = log.next_seq();

        // Rotate into a fresh file (same WormLog -> chain continues).
        let tmp2 = tempfile::tempfile().unwrap();
        log.rotate(tmp2, "seg-2".to_string());
        assert_eq!(log.records_in_segment(), 0);
        for i in 3..5 {
            log.append_event(&event(i)).unwrap();
        }
        log.seal(&signing_key(), 1).unwrap();

        let mut f2 = log.file;
        f2.seek(SeekFrom::Start(0)).unwrap();
        let mut seg2 = Vec::new();
        f2.read_to_end(&mut seg2).unwrap();

        // Verifying segment 2 standalone from genesis MUST fail (the first
        // record's prev points at segment 1's head, not genesis).
        let standalone = verify_reader(Cursor::new(seg2.clone()), GENESIS_HASH, 0, &pin());
        assert!(standalone.is_err());

        // Verifying segment 2 from segment 1's head/seq MUST succeed.
        let report = verify_reader(Cursor::new(seg2), head_after_1, seq_after_1, &pin()).unwrap();
        assert_eq!(report.events, 2);
        assert_eq!(report.seals, 1);
    }

    #[test]
    fn producer_key_is_omitted_when_absent_and_written_when_present() {
        let tmp = tempfile::tempfile().unwrap();
        let mut log = WormLog::new(tmp, "seg".into(), GENESIS_HASH, 0);
        log.append_event(&event(0)).unwrap();
        let mut stamped = event(1);
        stamped.producer = Some("web".into());
        log.append_event(&stamped).unwrap();
        let mut file = log.file;
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = String::new();
        file.read_to_string(&mut buf).unwrap();
        let mut lines = buf.lines();
        let first = lines.next().unwrap();
        let second = lines.next().unwrap();
        assert!(!first.contains("producer"));
        assert!(second.contains("\"producer\":\"web\""));
    }

    /// A line written by the pre-`producer` serializer (no key at all) must
    /// still verify, including its Ed25519 seal.
    #[test]
    fn legacy_segment_without_producer_still_verifies() {
        #[derive(Serialize)]
        struct LegacyCore {
            seq: u64,
            kind: String,
            prev: String,
            timestamp: u64,
            event_type: Option<String>,
            user_id: Option<String>,
            session_id: Option<String>,
            source_ip: Option<String>,
            details: Option<String>,
            sealed_head: Option<String>,
            pubkey: Option<String>,
            signature: Option<String>,
        }
        #[derive(Serialize)]
        struct LegacyLine<T> {
            #[serde(flatten)]
            core: T,
            hash: String,
        }

        let key = signing_key();
        let event_core = LegacyCore {
            seq: 0,
            kind: KIND_EVENT.into(),
            prev: hex32(&GENESIS_HASH),
            timestamp: 10,
            event_type: Some("AuthSuccess".into()),
            user_id: None,
            session_id: None,
            source_ip: None,
            details: Some("ok".into()),
            sealed_head: None,
            pubkey: None,
            signature: None,
        };
        let event_canonical = serde_json::to_vec(&event_core).unwrap();
        assert!(!event_canonical.windows(8).any(|w| w == b"producer"));
        let event_hash = record_hash(&GENESIS_HASH, &event_canonical);
        let event_line = serde_json::to_string(&LegacyLine {
            core: event_core,
            hash: hex32(&event_hash),
        })
        .unwrap();

        let signature: Signature = key.sign(&event_hash);
        let seal_core = LegacyCore {
            seq: 1,
            kind: KIND_SEAL.into(),
            prev: hex32(&event_hash),
            timestamp: 11,
            event_type: None,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: None,
            sealed_head: Some(hex32(&event_hash)),
            pubkey: Some(BASE64.encode(key.verifying_key().to_bytes())),
            signature: Some(BASE64.encode(signature.to_bytes())),
        };
        let seal_canonical = serde_json::to_vec(&seal_core).unwrap();
        let seal_hash = record_hash(&event_hash, &seal_canonical);
        let seal_line = serde_json::to_string(&LegacyLine {
            core: seal_core,
            hash: hex32(&seal_hash),
        })
        .unwrap();

        let segment = format!("{event_line}\n{seal_line}\n");
        assert!(!segment.contains("producer"));
        let report = verify_reader(Cursor::new(segment.into_bytes()), GENESIS_HASH, 0, &pin())
            .expect("a pre-producer segment must still verify");
        assert_eq!(report.events, 1);
        assert_eq!(report.seals, 1);
    }

    #[test]
    fn battle_two_producers_do_not_mix() {
        use std::sync::{Arc, Barrier, Mutex};
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seg.jsonl");
        let file = std::fs::File::create(&path).unwrap();
        let log = Arc::new(Mutex::new(WormLog::new(
            file,
            "seg".into(),
            GENESIS_HASH,
            0,
        )));
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for producer in ["web", "proxy_ssh"] {
            let log = Arc::clone(&log);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for i in 0..24u64 {
                    let record = AuditRecord {
                        timestamp: i,
                        event_type: "AuthSuccess".into(),
                        user_id: None,
                        session_id: None,
                        source_ip: None,
                        details: format!("{producer}-{i}"),
                        producer: Some(producer.into()),
                    };
                    log.lock()
                        .expect("worm lock")
                        .append_event(&record)
                        .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        drop(log);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut web = 0;
        let mut ssh = 0;
        for line in text.lines().filter(|line| !line.is_empty()) {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            let stamped = value["producer"].as_str().unwrap();
            let details = value["details"].as_str().unwrap();
            assert!(
                details.starts_with(stamped),
                "details {details} crossed producer {stamped}"
            );
            match stamped {
                "web" => web += 1,
                "proxy_ssh" => ssh += 1,
                other => panic!("unexpected producer {other}"),
            }
        }
        assert_eq!(web, 24);
        assert_eq!(ssh, 24);
    }

    /// A disk that takes `room` bytes, then fails; its sync fails when
    /// `syncs` is false.
    #[derive(Clone)]
    struct Disk {
        bytes: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        room: usize,
        syncs: bool,
    }

    impl Disk {
        fn new(room: usize, syncs: bool) -> Self {
            Self {
                bytes: Default::default(),
                room,
                syncs,
            }
        }
    }

    impl Write for Disk {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let mut bytes = self.bytes.borrow_mut();
            let fits = data.len().min(self.room - bytes.len());
            if fits == 0 {
                return Err(std::io::Error::other("no space left"));
            }
            bytes.extend_from_slice(&data[..fits]);
            Ok(fits)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Segment for Disk {
        fn make_durable(&mut self) -> std::io::Result<()> {
            if self.syncs {
                Ok(())
            } else {
                Err(std::io::Error::other("sync failed"))
            }
        }
    }

    fn verified(disks: &[&Disk]) -> Result<ChainReport, (usize, VerifyError)> {
        let segments = disks.iter().map(|d| Cursor::new(d.bytes.borrow().clone()));
        verify_chain(segments.collect::<Vec<_>>(), &pin())
    }

    /// A write that failed leaves nothing in memory that a later line would
    /// push to the disk: the sender was told it was not recorded.
    #[test]
    fn attack_a_refused_event_never_comes_back_with_the_next_one() {
        let (full, next) = (Disk::new(700, true), Disk::new(usize::MAX, true));
        let mut log = WormLog::new(full.clone(), "a".into(), GENESIS_HASH, 0);
        log.append_event(&event(0)).unwrap();
        assert!(matches!(log.append_event(&event(1)), Err(WormError::Io(_))));
        let left = full.bytes.borrow().len();
        for _ in 0..3 {
            assert!(matches!(
                log.append_event(&event(2)),
                Err(WormError::Abandoned)
            ));
            assert!(matches!(
                log.seal(&signing_key(), 1),
                Err(WormError::Abandoned)
            ));
        }
        assert_eq!(full.bytes.borrow().len(), left, "nothing more is written");
        log.rotate(next.clone(), "b".into());
        log.append_event(&event(3)).unwrap();
        log.seal(&signing_key(), 1).unwrap();
        let text = String::from_utf8(next.bytes.borrow().clone()).unwrap();
        assert!(text.contains("user3") && !text.contains("user1"));

        let said = verified(&[&full, &next]).unwrap();
        assert_eq!((said.abandoned, said.chains), (1, 1));
        assert_eq!((said.report.events, said.report.unsealed), (2, 0));
    }

    /// The line may be whole on the disk although its sync failed: the next
    /// segment goes on from the line before, and the report says so.
    #[test]
    fn a_line_whose_sync_failed_is_left_out_of_the_chain() {
        let (bad, next) = (Disk::new(usize::MAX, false), Disk::new(usize::MAX, true));
        let first = Disk::new(usize::MAX, true);
        let mut log = WormLog::new(first.clone(), "a".into(), GENESIS_HASH, 0);
        log.append_event(&event(0)).unwrap();
        log.rotate(bad.clone(), "b".into());
        assert!(log.append_event(&event(1)).is_err());
        log.rotate(next.clone(), "c".into());
        log.append_event(&event(2)).unwrap();
        let said = verified(&[&first, &bad, &next]).unwrap();
        assert_eq!((said.abandoned, said.report.events), (1, 2));
        assert_eq!(said.report.unsealed, 2);
    }

    /// Only the last line of a segment may be given up, and only for the
    /// segment that follows it.
    #[test]
    fn attack_two_lines_removed_between_segments_is_rejected() {
        let (a, b) = (Disk::new(usize::MAX, true), Disk::new(usize::MAX, true));
        let mut log = WormLog::new(a.clone(), "a".into(), GENESIS_HASH, 0);
        for n in 0..3 {
            log.append_event(&event(n)).unwrap();
        }
        log.rotate(b.clone(), "b".into());
        log.append_event(&event(3)).unwrap();
        assert!(verified(&[&a, &b]).is_ok());
        let cut = |keep: usize| {
            let text = String::from_utf8(a.bytes.borrow().clone()).unwrap();
            let kept: String = text.lines().take(keep).map(|l| format!("{l}\n")).collect();
            let disk = Disk::new(usize::MAX, true);
            disk.bytes.borrow_mut().extend_from_slice(kept.as_bytes());
            disk
        };
        for keep in [0, 1, 2] {
            assert!(verified(&[&cut(keep), &b]).is_err(), "{keep} lines kept");
        }
        // The segments in the wrong order, and one missing.
        assert!(verified(&[&b, &a]).is_err());
        assert!(verified(&[&b]).is_err());
    }

    /// Ends of a line, as many as there were failed disks, one of them in the
    /// middle of a character: each is counted, and the log still verifies.
    #[test]
    fn every_end_given_up_is_counted() {
        let disks = [
            Disk::new(usize::MAX, true),
            Disk::new(200, true),
            Disk::new(3, true),
            Disk::new(usize::MAX, true),
        ];
        let mut log = WormLog::new(disks[0].clone(), "a".into(), GENESIS_HASH, 0);
        log.append_event(&event(0)).unwrap();
        for disk in &disks[1..3] {
            log.rotate(disk.clone(), "b".into());
            assert!(log.append_event(&event(1)).is_err());
        }
        disks[1].bytes.borrow_mut().push("é".as_bytes()[0]);
        log.rotate(disks[3].clone(), "c".into());
        log.append_event(&event(2)).unwrap();
        let said = verified(&disks.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!((said.abandoned, said.report.events), (2, 2));
    }

    #[test]
    fn a_log_that_begins_again_is_another_chain() {
        let (a, b) = (Disk::new(usize::MAX, true), Disk::new(usize::MAX, true));
        for disk in [&a, &b] {
            let mut log = WormLog::new(disk.clone(), "x".into(), GENESIS_HASH, 0);
            log.append_event(&event(0)).unwrap();
            log.seal(&signing_key(), 1).unwrap();
            log.append_event(&event(1)).unwrap();
        }
        let said = verified(&[&a, &b]).unwrap();
        assert_eq!((said.chains, said.abandoned), (2, 0));
        assert_eq!((said.report.events, said.report.unsealed), (4, 2));
        assert_eq!(said.ends.len(), 1);
        assert_eq!(said.ends[0].0, 3);
    }

    proptest::proptest! {
        /// Whatever the disk does, what was confirmed is in the log once, in
        /// order, and nothing that was refused is.
        #[test]
        fn prop_the_log_holds_what_was_confirmed(
            rooms in proptest::collection::vec((1usize..3000, proptest::bool::weighted(0.8)), 1..5),
            lines in 1usize..25,
        ) {
            let disks: Vec<Disk> = rooms
                .iter()
                .map(|(room, syncs)| Disk::new(*room, *syncs))
                .chain([Disk::new(usize::MAX, true)])
                .collect();
            let mut left = disks.iter();
            let first = left.next().cloned().expect("a disk");
            let mut log = WormLog::new(first, "s".into(), GENESIS_HASH, 0);
            let mut confirmed = 0;
            for n in 0..lines {
                while log.is_abandoned() {
                    log.rotate(left.next().cloned().expect("the last disk never fails"), "s".into());
                }
                confirmed += u64::from(log.append_event(&event(n as u64)).is_ok());
            }
            while log.seal(&signing_key(), 1).is_err() {
                log.rotate(left.next().cloned().expect("the last disk never fails"), "s".into());
            }
            let used: Vec<&Disk> = disks.iter().collect();
            let said = verified(&used).expect("the log verifies");
            proptest::prop_assert_eq!(said.report.events, confirmed);
            proptest::prop_assert_eq!(said.report.unsealed, 0);
        }
    }
}
