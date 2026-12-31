//! Is an MCP recording still what was sealed?
//!
//! A recording lies in files, next to a `meta.json` that carries their
//! digests: whoever can write there can change all three together. The
//! digests are therefore kept in the database too (`mcp_recording_seals`),
//! as the MCP proxy gave them when it sealed the visit, and the files are
//! compared with them every time they are read. A recording that differs is
//! not shown: it is marked for good, and the audit log says so once.

use std::fs::File;
use std::io::{self, Read, Seek};
use std::sync::Arc;

use axum::body::Bytes;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use futures_util::Stream;
use serde_json::json;
use shared::messages::AuditEventType;
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

use crate::AppState;
use crate::db::DbPool;
use crate::error::{AppError, AppResult};
use crate::ipc::{AuditClient, AuditEvent};
use crate::schema::{mcp_recording_seals as seals, proxy_sessions};

/// `event` of the audit line (frozen).
pub const ALTERED_EVENT: &str = "mcp_recording_altered";
/// What an administrator reads instead of the recording.
pub const ALTERED_MESSAGE: &str =
    "This recording was changed after it was sealed. It is not shown as evidence.";

/// What an administrator reads of a recording without digests.
pub const NOT_SEALED_MESSAGE: &str = "This recording is not sealed yet.";
/// `part` of the audit line when the digests given twice differ.
pub const SEAL: &str = "seal";

const CHUNK: usize = 64 * 1024;

/// Who gave the digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedBy {
    /// The MCP proxy, over its own pipe.
    Proxy,
    /// Web read them in the recording's folder: the proxy's own word never
    /// came (web was down, or the proxy was killed).
    File,
}

impl SealedBy {
    fn as_str(self) -> &'static str {
        match self {
            SealedBy::Proxy => "proxy",
            SealedBy::File => "file",
        }
    }
}

/// The digests of a sealed recording.
#[derive(Debug, Clone, PartialEq, Eq, Queryable, Selectable)]
#[diesel(table_name = seals)]
pub struct Seal {
    pub journal_blake3: String,
    pub replay_blake3: Option<String>,
    pub altered_at: Option<DateTime<Utc>>,
    /// [`SealedBy::as_str`].
    pub sealed_by: String,
    /// Two seals disagreed once. The audit log may not have it yet:
    /// `altered_at` says so.
    pub disputed: bool,
}

/// One of the two files of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Journal,
    Replay,
}

impl Part {
    pub fn file_name(self) -> &'static str {
        match self {
            Part::Journal => "session.mcp.jsonl",
            Part::Replay => "session.cast",
        }
    }
}

impl Seal {
    /// The digest `part` must have. `None`: this part was not sealed.
    pub fn of(&self, part: Part) -> Option<&str> {
        match part {
            Part::Journal => Some(&self.journal_blake3),
            Part::Replay => self.replay_blake3.as_deref(),
        }
    }
}

/// What the recording page says of the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// Both files are what the proxy sealed.
    Verified,
    /// Both files are what web read first: the proxy's own seal never came.
    Unchanged,
    /// The journal is; no digest was kept for the replay.
    JournalOnly,
    /// The journal is what web read first, and nothing is known of the replay.
    JournalUnchanged,
    /// One of them is not, or was not at an earlier reading.
    Altered,
    /// No digest to compare with.
    NotSealed,
    /// A file could not be read.
    Unreadable,
}

impl Integrity {
    pub fn label(self) -> &'static str {
        match self {
            Integrity::Verified => "Verified: the files are what was sealed when the visit ended.",
            Integrity::Unchanged => {
                "Unchanged since Vauban first read the files. The seal of the MCP proxy was not received: what happened to them before is not known."
            }
            Integrity::JournalOnly => {
                "Verified: the journal. No digest was kept for the replay, so it is not shown."
            }
            Integrity::JournalUnchanged => {
                "The journal is unchanged since Vauban first read it. The seal of the MCP proxy was not received: what happened to it before is not known. No digest was kept for the replay, so it is not shown."
            }
            Integrity::Altered => ALTERED_MESSAGE,
            Integrity::NotSealed => "Not verified: no digest was kept for this recording.",
            Integrity::Unreadable => "Not verified: the files of this recording could not be read.",
        }
    }

    pub fn class(self) -> &'static str {
        match self {
            Integrity::Verified => {
                "bg-green-50 text-green-800 dark:bg-green-900/30 dark:text-green-200"
            }
            Integrity::Altered => "bg-red-50 text-red-800 dark:bg-red-900/30 dark:text-red-200",
            Integrity::Unchanged
            | Integrity::JournalOnly
            | Integrity::JournalUnchanged
            | Integrity::NotSealed
            | Integrity::Unreadable => {
                "bg-amber-50 text-amber-800 dark:bg-amber-900/30 dark:text-amber-200"
            }
        }
    }
}

/// Keep the digests of a recording. The proxy's own word replaces the
/// others and nothing replaces it. Returns `true` when digests already kept
/// say something else, now or at an earlier reading: one of the two was
/// changed.
pub async fn keep(
    conn: &mut AsyncPgConnection,
    session: Uuid,
    journal: &str,
    replay: Option<&str>,
    by: SealedBy,
) -> QueryResult<bool> {
    let first = diesel::sql_query(
        "INSERT INTO mcp_recording_seals
             (session_uuid, journal_blake3, replay_blake3, sealed_by)
         SELECT uuid, $2, $3, $4 FROM proxy_sessions
          WHERE uuid = $1 AND session_type = 'mcp'
         ON CONFLICT (session_uuid) DO NOTHING",
    )
    .bind::<diesel::sql_types::Uuid, _>(session)
    .bind::<diesel::sql_types::Text, _>(journal)
    .bind::<diesel::sql_types::Nullable<diesel::sql_types::Text>, _>(replay)
    .bind::<diesel::sql_types::Text, _>(by.as_str())
    .execute(conn)
    .await?;
    if first == 1 {
        return Ok(false);
    }
    // No row: no such MCP visit, nothing to keep.
    let Some(kept) = read(conn, session).await? else {
        return Ok(false);
    };
    let differs = kept.journal_blake3 != journal || kept.replay_blake3.as_deref() != replay;
    if differs {
        diesel::update(seals::table.find(session))
            .set(seals::disputed.eq(true))
            .execute(conn)
            .await?;
    }
    if by == SealedBy::Proxy {
        diesel::update(
            seals::table
                .find(session)
                .filter(seals::sealed_by.ne(SealedBy::Proxy.as_str())),
        )
        .set((
            seals::journal_blake3.eq(journal),
            seals::replay_blake3.eq(replay),
            seals::sealed_by.eq(by.as_str()),
        ))
        .execute(conn)
        .await?;
    }
    Ok(differs || kept.disputed)
}

/// When a recording was indexed, and the digest its page shows.
type Indexed = (Option<DateTime<Utc>>, Option<String>);

/// The proxy's word on a recording it just sealed.
pub async fn keep_from_proxy(
    state: &AppState,
    session: &str,
    journal: &str,
    replay: &str,
) -> Result<(), String> {
    let session = Uuid::parse_str(session).map_err(|e| e.to_string())?;
    let replay = Some(replay).filter(|r| !r.is_empty());
    let this = || proxy_sessions::table.filter(proxy_sessions::uuid.eq(session));
    let disputed: Option<Indexed> = {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        // In one write: when web stops here, or the audit log refuses the
        // line, the hydrator reads the recording again and says it until
        // noted.
        conn.transaction::<_, diesel::result::Error, _>(|conn| {
            Box::pin(async move {
                if !keep(conn, session, journal, replay, SealedBy::Proxy).await? {
                    return Ok(None);
                }
                let indexed = this()
                    .select((
                        proxy_sessions::recording_finalized_at,
                        proxy_sessions::recording_blake3,
                    ))
                    .for_update()
                    .first(conn)
                    .await?;
                diesel::update(this())
                    .set((
                        proxy_sessions::recording_finalized_at.eq(None::<DateTime<Utc>>),
                        // Read from the folder: not the digest the page may
                        // show.
                        proxy_sessions::recording_blake3.eq(None::<String>),
                    ))
                    .execute(conn)
                    .await?;
                Ok(Some(indexed))
            })
        })
        .await
        .map_err(|e| e.to_string())?
    };
    let Some((finalized_at, shown)) = disputed else {
        return Ok(());
    };
    if note_alteration(&state.db_pool, state.audit_client.clone(), session, SEAL).await {
        // On record: its page says it at once.
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        diesel::update(this().filter(proxy_sessions::recording_finalized_at.is_null()))
            .set((
                proxy_sessions::recording_finalized_at.eq(finalized_at),
                // The proxy's digest, never the one the folder gave.
                proxy_sessions::recording_blake3.eq(shown.map(|_| journal)),
            ))
            .execute(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The visit whose seals disagree while the audit log does not hold it yet.
/// Locks its seal: inside a transaction, no other word on it comes before the
/// write that follows.
pub async fn unsaid_dispute(
    conn: &mut AsyncPgConnection,
    session_id: i32,
) -> QueryResult<Option<Uuid>> {
    let session = proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_id))
        .select(proxy_sessions::uuid);
    let seal: Option<(Uuid, Seal)> = seals::table
        .filter(seals::session_uuid.eq_any(session))
        .select((seals::session_uuid, Seal::as_select()))
        .for_update()
        .first(conn)
        .await
        .optional()?;
    Ok(seal
        .filter(|(_, seal)| seal.disputed && seal.altered_at.is_none())
        .map(|(session, _)| session))
}

/// The seal of a visit's recording.
pub async fn read(conn: &mut AsyncPgConnection, session: Uuid) -> QueryResult<Option<Seal>> {
    seals::table
        .find(session)
        .select(Seal::as_select())
        .first(conn)
        .await
        .optional()
}

/// Recordings being marked now: readers at the same time write one line.
static MARKING: std::sync::Mutex<std::collections::BTreeSet<Uuid>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The right to mark one recording, given back when dropped.
struct Marking(Uuid);

impl Marking {
    fn claim(session: Uuid) -> Option<Self> {
        let mut marking = MARKING.lock().unwrap_or_else(|e| e.into_inner());
        // Lazy: a `Self` built for nothing takes this lock again when dropped.
        marking.insert(session).then(|| Self(session))
    }
}

impl Drop for Marking {
    fn drop(&mut self) {
        let mut marking = MARKING.lock().unwrap_or_else(|e| e.into_inner());
        marking.remove(&self.0);
    }
}

/// Longest wait to learn that another reader already marked a recording.
const ALTERED_LOOK: std::time::Duration = std::time::Duration::from_secs(2);

/// [`mark_altered`], to its end even when the reader has gone. `true` once
/// the audit log holds the line and the recording is marked.
pub async fn note_alteration(
    pool: &DbPool,
    audit: Option<Arc<AuditClient>>,
    session: Uuid,
    part: &'static str,
) -> bool {
    let pool = pool.clone();
    let marks =
        tokio::spawn(async move { mark_altered(&pool, audit.as_deref(), session, part).await });
    let marked = marks.await;
    if let Err(e) = &marked {
        tracing::error!(session_id = %session, error = %e, "altered MCP recording: marking stopped");
    }
    marked.unwrap_or(false)
}

/// Mark a recording as changed. The audit line comes first; when the audit
/// log refuses it, or web started without it, nothing is marked and the
/// next reading says it again.
async fn mark_altered(
    pool: &DbPool,
    audit: Option<&AuditClient>,
    session: Uuid,
    part: &str,
) -> bool {
    tracing::error!(session_id = %session, part, "MCP recording differs from its seal");
    let Some(_marking) = Marking::claim(session) else {
        return false;
    };
    let noted = async {
        // Another reader may have marked it since this one looked. A database
        // that does not answer never silences the audit line.
        let look = async {
            let mut conn = pool.get().await.ok()?;
            read(&mut conn, session).await.ok()?
        };
        let look = tokio::time::timeout(ALTERED_LOOK, look).await;
        let seal = look.ok().flatten();
        if seal.is_some_and(|seal| seal.altered_at.is_some()) {
            return Ok(0);
        }
        if let Some(audit) = audit {
            let details = json!({
                "event": ALTERED_EVENT,
                "session_id": session.to_string(),
                "part": part,
            });
            audit
                .emit_critical(
                    AuditEvent::new(AuditEventType::McpRecordingFinalized, details.to_string())
                        .session(session.to_string()),
                )
                .await?;
        } else {
            crate::services::audit::without_a_client()?;
        }
        let mut conn = pool.get().await.map_err(|e| e.to_string())?;
        diesel::update(
            seals::table
                .find(session)
                .filter(seals::altered_at.is_null()),
        )
        .set(seals::altered_at.eq(diesel::dsl::now))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = &noted {
        tracing::error!(session_id = %session, error = %e, "altered MCP recording not marked; said again at the next reading");
    }
    noted.is_ok()
}

/// One file of a recording, checked: ready to be sent through [`guarded`].
pub enum Opened {
    Sealed(File, String),
    Altered,
    NotSealed,
    Missing,
}

/// Open `part` of a visit's recording and compare it with its seal.
/// `dir` is the recording's folder, relative to the store.
pub async fn open(state: &AppState, session: Uuid, dir: &str, part: Part) -> AppResult<Opened> {
    let seal = {
        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
        read(&mut conn, session).await.map_err(AppError::Database)?
    };
    let Some(seal) = seal else {
        return Ok(Opened::NotSealed);
    };
    if seal.altered_at.is_some() {
        return Ok(Opened::Altered);
    }
    let Some(sealed) = seal.of(part).map(str::to_string) else {
        return Ok(Opened::NotSealed);
    };
    let supervisor = state
        .supervisor
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("Requires supervisor (SCM_RIGHTS)")))?;
    let answer = supervisor
        .request_recording_file(&session.to_string(), &format!("{dir}{}", part.file_name()))
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Supervisor request failed: {e}")))?;
    let Some(mut file) = answer.file.filter(|_| answer.success) else {
        return Ok(Opened::Missing);
    };
    // Up to 256 MiB: read off the async threads.
    let (file, same, sealed) = tokio::task::spawn_blocking(move || {
        matches(&mut file, &sealed).map(|same| (file, same, sealed))
    })
    .await
    .map_err(io::Error::other)
    .flatten()
    .map_err(|e| AppError::Internal(anyhow::anyhow!("recording not read: {e}")))?;
    if same {
        return Ok(Opened::Sealed(file, sealed));
    }
    note_alteration(
        &state.db_pool,
        state.audit_client.clone(),
        session,
        part.file_name(),
    )
    .await;
    Ok(Opened::Altered)
}

/// `part` as a response body, or the refusal that says why it is not shown.
pub async fn body(
    state: &AppState,
    session: Uuid,
    dir: &str,
    part: Part,
) -> AppResult<axum::body::Body> {
    match open(state, session, dir, part).await? {
        Opened::Sealed(file, sealed) => {
            let state = state.clone();
            let changed = move || {
                std::mem::drop(tokio::spawn(async move {
                    let audit = state.audit_client.clone();
                    note_alteration(&state.db_pool, audit, session, part.file_name()).await;
                }));
            };
            Ok(axum::body::Body::from_stream(guarded(
                file, sealed, changed,
            )))
        }
        Opened::Altered => Err(AppError::Conflict(ALTERED_MESSAGE.into())),
        Opened::NotSealed => Err(AppError::NotFound(NOT_SEALED_MESSAGE.into())),
        Opened::Missing => Err(AppError::NotFound("Recording file missing".into())),
    }
}

/// Both files of a recording against their seal, for its page.
pub async fn check(state: &AppState, session: Uuid, dir: &str) -> Integrity {
    let mut verdict = Integrity::Verified;
    for part in [Part::Journal, Part::Replay] {
        match open(state, session, dir, part).await {
            Ok(Opened::Sealed(..)) => {}
            Ok(Opened::Altered) => return Integrity::Altered,
            Ok(Opened::NotSealed) if part == Part::Replay => {
                if verdict == Integrity::Verified {
                    verdict = Integrity::JournalOnly;
                }
            }
            Ok(Opened::NotSealed) => return Integrity::NotSealed,
            Ok(Opened::Missing) | Err(_) => verdict = Integrity::Unreadable,
        }
    }
    let by_web_alone = match verdict {
        Integrity::Verified => Integrity::Unchanged,
        Integrity::JournalOnly => Integrity::JournalUnchanged,
        said => return said,
    };
    if sealed_by_the_proxy(state, session).await {
        verdict
    } else {
        by_web_alone
    }
}

/// `false` also when it cannot be read: the page then promises less.
async fn sealed_by_the_proxy(state: &AppState, session: Uuid) -> bool {
    let seal = async {
        let mut conn = state.db_pool.get().await.ok()?;
        read(&mut conn, session).await.ok()?
    };
    seal.await
        .is_some_and(|seal| seal.sealed_by == SealedBy::Proxy.as_str())
}

/// Whether `file` holds what was sealed. Reads it whole, then goes back to
/// its start.
pub fn matches(file: &mut File, sealed: &str) -> io::Result<bool> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0; CHUNK];
    file.rewind()?;
    loop {
        match file.read(&mut buf)? {
            0 => break,
            n => hasher.update(buf.get(..n).unwrap_or_default()),
        };
    }
    file.rewind()?;
    Ok(hasher.finalize().to_hex().as_str() == sealed)
}

/// `file` as a response body, compared with its seal as it is sent: the
/// last piece leaves only once the whole is known to match, so a file
/// changed since the first look never arrives complete. `changed` is told.
pub fn guarded(
    file: File,
    sealed: String,
    changed: impl FnOnce() + Send + 'static,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    struct Sending<F> {
        file: tokio::fs::File,
        hasher: blake3::Hasher,
        sealed: String,
        held: Option<Bytes>,
        changed: Option<F>,
    }
    let start = Sending {
        file: tokio::fs::File::from_std(file),
        hasher: blake3::Hasher::new(),
        sealed,
        held: None,
        changed: Some(changed),
    };
    futures_util::stream::unfold(Some(start), |state| async move {
        let mut s = state?;
        loop {
            let mut buf = vec![0; CHUNK];
            let read = match s.file.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => return Some((Err(e), None)),
            };
            if read == 0 {
                if s.hasher.finalize().to_hex().as_str() == s.sealed {
                    return s.held.take().map(|last| (Ok(last), None));
                }
                if let Some(changed) = s.changed.take() {
                    changed();
                }
                return Some((Err(io::Error::other(ALTERED_MESSAGE)), None));
            }
            buf.truncate(read);
            s.hasher.update(&buf);
            if let Some(ready) = s.held.replace(Bytes::from(buf)) {
                return Some((Ok(ready), Some(s)));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt as _;
    use proptest::prelude::*;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn file(content: &[u8]) -> File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content).unwrap();
        f.rewind().unwrap();
        f
    }

    fn hex(content: &[u8]) -> String {
        blake3::hash(content).to_hex().to_string()
    }

    #[test]
    fn a_recording_is_marked_by_one_reader_at_a_time() {
        let session = Uuid::new_v4();
        // On its own thread: a claim that waits for itself fails the test.
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let first = Marking::claim(session);
            let refused = Marking::claim(session).is_none() && Marking::claim(session).is_none();
            let other = Marking::claim(Uuid::new_v4()).is_some();
            let held = first.is_some();
            drop(first);
            let _ = done.send([held, refused, other, Marking::claim(session).is_some()]);
        });
        let got = answer.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(got, Ok([true; 4]));
    }

    /// What a client gets: the bytes, and whether the body ended well.
    async fn received(file: File, sealed: String) -> (Vec<u8>, bool, usize) {
        let told = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&told);
        let mut body = Box::pin(guarded(file, sealed, move || {
            count.fetch_add(1, Ordering::Relaxed);
        }));
        let (mut got, mut whole) = (Vec::new(), true);
        while let Some(piece) = body.next().await {
            match piece {
                Ok(b) => got.extend_from_slice(&b),
                Err(_) => whole = false,
            }
        }
        (got, whole, AtomicUsize::load(&told, Ordering::Relaxed))
    }

    #[test]
    fn a_file_is_compared_whole_and_left_at_its_start() {
        let content = vec![b'a'; CHUNK * 2 + 9];
        let mut f = file(&content);
        assert!(matches(&mut f, &hex(&content)).unwrap());
        assert_eq!(f.stream_position().unwrap(), 0);
        assert!(!matches(&mut f, &hex(b"another")).unwrap());
    }

    /// Attack: the file is rewritten between the first look and the sending.
    #[tokio::test]
    async fn attack_a_file_changed_while_it_is_sent_never_arrives_complete() {
        for size in [1, CHUNK - 1, CHUNK, CHUNK + 1, CHUNK * 3] {
            let sealed = vec![b'a'; size];
            let mut changed = sealed.clone();
            *changed.last_mut().unwrap() = b'b';
            let (got, whole, told) = received(file(&changed), hex(&sealed)).await;
            assert!(!whole, "{size}");
            assert!(got.len() < size, "{size}: the last piece is held back");
            assert_eq!(told, 1);
        }
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_read_ends_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let sent = guarded(File::open(dir.path()).unwrap(), hex(b""), || {
            panic!("unreadable is not altered")
        });
        let pieces: Vec<_> = futures_util::StreamExt::collect(sent).await;
        assert!(matches!(&pieces[..], [Err(_)]));
    }

    #[tokio::test]
    async fn an_empty_file_is_sent_empty() {
        assert_eq!(received(file(b""), hex(b"")).await, (vec![], true, 0));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn prop_only_the_sealed_bytes_arrive_whole(
            content in proptest::collection::vec(any::<u8>(), 0..CHUNK * 2),
            flip in proptest::option::of(any::<proptest::sample::Index>()),
        ) {
            let sealed = hex(&content);
            let mut on_disk = content.clone();
            let changed = flip.is_some() && !content.is_empty();
            if let (Some(i), true) = (flip, changed) {
                on_disk[i.index(content.len())] ^= 1;
            }
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let (got, whole, told) = rt.block_on(received(file(&on_disk), sealed));
            prop_assert_eq!(whole, !changed);
            prop_assert_eq!(told, usize::from(changed));
            if whole {
                prop_assert_eq!(got, content);
            }
        }
    }
}
