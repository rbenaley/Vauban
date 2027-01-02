//! Is the recording of an SSH, RDP, SFTP, SQL or industrial session still
//! what was sealed?
//!
//! A recording lies in files, next to a `meta.json` that carries their
//! digests: whoever can write there changes all of them together. So
//! vauban-audit, which writes `meta.json` from what the proxy said when it
//! closed the files, tells web the digests too, `meta.json` included, and
//! writes them in its own log. Web keeps them in the database
//! (`recording_seals`) and compares a file with its digest every time it is
//! read. A file that differs is not shown: the recording is marked for good,
//! and the audit log says so once.
//!
//! The word of the audit may never come (web was down for long, the recording
//! is older than this table). Web then keeps the digests it finds in the
//! folder the first time it reads it, once they agree with the one it indexed,
//! and promises no more than that: unchanged since.
//!
//! MCP visits have a table of their own ([`super::mcp_evidence`]).

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Body;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use serde_json::json;
use shared::messages::{AuditEventType, SealedFile};
use uuid::Uuid;
use vauban_web_evidence::hydrator::{self, META_MAX_BYTES};

use crate::AppState;
use crate::db::DbPool;
use crate::error::{AppError, AppResult};
use crate::ipc::{AuditClient, AuditEvent};
use crate::models::session::SessionType;
use crate::schema::{proxy_sessions, recording_seals as seals};
use crate::services::mcp_evidence::{ALTERED_MESSAGE, guarded, matches};

/// `event` of the audit line (frozen).
pub const ALTERED_EVENT: &str = "recording_altered";
/// The file that describes the others.
pub const MANIFEST: &str = shared::recording_seal::MANIFEST;
/// `file` of the audit line when two seals disagree.
pub const SEAL: &str = "seal";

/// The most a page reads to check a whole recording. Past it the page says
/// that each file is checked when it is read.
const CHECKED_AT_ONCE: u64 = 1 << 30;

/// Who gave a digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedBy {
    /// vauban-audit, over its own pipe.
    Audit,
    /// Web read it in the folder of the recording.
    File,
}

impl SealedBy {
    fn as_str(self) -> &'static str {
        match self {
            SealedBy::Audit => "audit",
            SealedBy::File => "file",
        }
    }
}

/// The digest of one file.
#[derive(Debug, Clone, PartialEq, Eq, Queryable, Selectable)]
#[diesel(table_name = seals)]
pub struct Seal {
    pub file: String,
    pub blake3: String,
    /// [`SealedBy::as_str`].
    pub sealed_by: String,
    /// Two seals of this file disagreed once.
    pub disputed: bool,
    pub altered_at: Option<DateTime<Utc>>,
}

/// What the pages say of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// Every file is what the audit service sealed.
    Verified,
    /// Every file is what web read first.
    Unchanged,
    /// Too large to be read for a page.
    CheckedWhenRead,
    /// Compared whole, and too long for the page that shows it.
    ShownInPart,
    Altered,
    NotSealed,
    Unreadable,
}

impl Integrity {
    /// Of one file just compared, of which a page shows `part` or the whole.
    pub fn of(seal: Option<&Seal>, part: bool) -> Self {
        match seal {
            None => Integrity::NotSealed,
            Some(_) if part => Integrity::ShownInPart,
            Some(seal) if seal.sealed_by == SealedBy::Audit.as_str() => Integrity::Verified,
            Some(_) => Integrity::Unchanged,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Integrity::Verified => {
                "Verified: the files are what was sealed when the session ended."
            }
            Integrity::Unchanged => {
                "Unchanged since Vauban first read the files. No seal was received when the session ended: what happened to them before is not known."
            }
            Integrity::CheckedWhenRead => {
                "This recording is large: each file is compared with the digest kept of it when it is read."
            }
            Integrity::ShownInPart => {
                "Compared whole with its digest. It is too long for this page, which shows its first part: download it for the rest."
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
            | Integrity::CheckedWhenRead
            | Integrity::ShownInPart
            | Integrity::NotSealed
            | Integrity::Unreadable => {
                "bg-amber-50 text-amber-800 dark:bg-amber-900/30 dark:text-amber-200"
            }
        }
    }
}

/// The digests kept of a recording.
pub async fn read(conn: &mut AsyncPgConnection, session: Uuid) -> QueryResult<Vec<Seal>> {
    seals::table
        .filter(seals::session_uuid.eq(session))
        .order(seals::file)
        .select(Seal::as_select())
        .load(conn)
        .await
}

/// Keep the digests of a recording of this type. The word of the audit
/// replaces what web read, and nothing replaces it. `whole`: the digest of the
/// recording as its folder gives it, compared with the one web indexed.
/// `true`: digests already kept say something else, now or before; that is
/// written with them, so that no later reading misses it.
pub async fn keep(
    conn: &mut AsyncPgConnection,
    (session, of_type): (Uuid, SessionType),
    files: &[SealedFile],
    by: SealedBy,
    whole: Option<&str>,
) -> QueryResult<bool> {
    conn.transaction(|conn| {
        Box::pin(async move {
            // One word on a recording at a time. No such session of this
            // type: a proxy spoke of one it does not serve.
            let known: Option<Option<String>> = proxy_sessions::table
                .filter(proxy_sessions::uuid.eq(session))
                .filter(proxy_sessions::session_type.eq(of_type))
                .select(proxy_sessions::recording_blake3)
                .for_update()
                .first(conn)
                .await
                .optional()?;
            let Some(indexed) = known else {
                return Ok(false);
            };
            let kept = read(conn, session).await?;
            let before = kept.iter().any(|s| s.disputed);
            let audited = kept.iter().any(|s| s.sealed_by == SealedBy::Audit.as_str());
            // Even come in part, the word of the audit is the one each file is
            // compared with.
            if by == SealedBy::File && audited {
                return Ok(before);
            }
            let mut differs = matches!((whole, &indexed), (Some(w), Some(i)) if w != i);
            for file in files {
                let row = || seals::table.find((session, &file.name));
                match kept.iter().find(|s| s.file == file.name) {
                    Some(seal) => {
                        let same = seal.blake3 == file.blake3;
                        differs |= !same;
                        if by == SealedBy::Audit && seal.sealed_by == SealedBy::File.as_str() {
                            diesel::update(row())
                                .set((
                                    seals::blake3.eq(&file.blake3),
                                    seals::sealed_by.eq(by.as_str()),
                                ))
                                .execute(conn)
                                .await?;
                        }
                    }
                    None => {
                        diesel::insert_into(seals::table)
                            .values((
                                seals::session_uuid.eq(session),
                                seals::file.eq(&file.name),
                                seals::blake3.eq(&file.blake3),
                                seals::sealed_by.eq(by.as_str()),
                            ))
                            .execute(conn)
                            .await?;
                    }
                }
            }
            if differs {
                diesel::update(seals::table.filter(seals::session_uuid.eq(session)))
                    .set(seals::disputed.eq(true))
                    .execute(conn)
                    .await?;
            }
            Ok(differs || before)
        })
    })
    .await
}

/// Why the word of the audit service was not kept.
#[derive(Debug)]
pub enum NotKept {
    /// It never will be: it is not well formed.
    Never(&'static str),
    /// The database did not take it.
    Again(String),
}

/// What vauban-audit says of a recording it just sealed.
pub async fn keep_from_audit(
    state: &AppState,
    session: &str,
    protocol: &str,
    files: &[SealedFile],
) -> Result<(), NotKept> {
    let uuid = Uuid::parse_str(session).map_err(|_| NotKept::Never("not a session"))?;
    let of_type = SessionType::try_parse(protocol)
        .filter(|t| *t != SessionType::Mcp)
        .ok_or(NotKept::Never("not a protocol this table is for"))?;
    if !shared::recording_seal::are_well_formed(files) {
        return Err(NotKept::Never("a file is not well described"));
    }
    let again = |e: &dyn std::fmt::Display| NotKept::Again(e.to_string());
    let disputed = {
        let mut conn = state.db_pool.get().await.map_err(|e| again(&e))?;
        keep(&mut conn, (uuid, of_type), files, SealedBy::Audit, None)
            .await
            .map_err(|e| again(&e))?
    };
    if disputed {
        note_alteration(&state.db_pool, state.audit_client.clone(), uuid, SEAL).await;
    }
    Ok(())
}

/// Words of the audit service that wait for the database. Past it one is given
/// up: that recording is only promised unchanged since it was first read.
const SEALS_WAITING: usize = 10_000;

/// How often what waits is tried again.
const SEALS_AGAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Keep what the audit service says, for as long as web runs. What the
/// database does not take waits apart, and holds no other back.
pub async fn follow(
    state: AppState,
    mut seals: tokio::sync::mpsc::UnboundedReceiver<crate::ipc::SealedRecording>,
) {
    let mut waiting = Vec::new();
    let mut again = tokio::time::interval(SEALS_AGAIN);
    again.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let now = tokio::select! {
            sealed = seals.recv() => match sealed {
                Some(sealed) => vec![sealed],
                None => return,
            },
            _ = again.tick() => std::mem::take(&mut waiting),
        };
        for sealed in now {
            let id = &sealed.session_id;
            match keep_from_audit(&state, id, &sealed.protocol, &sealed.files).await {
                Ok(()) => {}
                Err(NotKept::Again(e)) if waiting.len() < SEALS_WAITING => {
                    tracing::warn!(session_id = %id, error = %e, "seal of a recording not kept yet");
                    waiting.push(sealed);
                }
                Err(e) => {
                    tracing::error!(session_id = %id, error = ?e, "seal of a recording given up");
                }
            }
        }
    }
}

/// Recordings being marked now: readers at the same time write one line.
static MARKING: Mutex<std::collections::BTreeSet<Uuid>> =
    Mutex::new(std::collections::BTreeSet::new());

/// The right to mark one recording, given back when dropped.
struct Marking(Uuid);

impl Marking {
    fn claim(session: Uuid) -> Option<Self> {
        let mut marking = MARKING.lock().unwrap_or_else(PoisonError::into_inner);
        marking.insert(session).then(|| Self(session))
    }
}

impl Drop for Marking {
    fn drop(&mut self) {
        let mut marking = MARKING.lock().unwrap_or_else(PoisonError::into_inner);
        marking.remove(&self.0);
    }
}

/// Mark a recording as changed, to the end even when its reader has gone.
/// It is in dispute at once. The audit line comes next; when the audit log
/// refuses it, the recording stays in dispute: every reading is refused and
/// says it again. `true` once it is on record.
pub async fn note_alteration(
    pool: &DbPool,
    audit: Option<Arc<AuditClient>>,
    session: Uuid,
    file: &str,
) -> bool {
    let (pool, file) = (pool.clone(), file.to_string());
    let marks = tokio::spawn(async move {
        tracing::error!(session_id = %session, file, "recording differs from its seal");
        let Some(_marking) = Marking::claim(session) else {
            return false;
        };
        let noted = async {
            let already = async {
                let mut conn = pool.get().await.ok()?;
                let kept = read(&mut conn, session).await.ok()?;
                Some(kept.iter().any(|s| s.altered_at.is_some()))
            };
            // A database that does not answer never silences the line.
            let look = tokio::time::timeout(std::time::Duration::from_secs(2), already).await;
            if look.ok().flatten() == Some(true) {
                return Ok(0);
            }
            // Before the audit answers, or refuses: the files may be put back
            // by then, and what was seen must not be forgotten.
            let disputed = async {
                let mut conn = pool.get().await.map_err(|e| e.to_string())?;
                diesel::update(seals::table.filter(seals::session_uuid.eq(session)))
                    .set(seals::disputed.eq(true))
                    .execute(&mut conn)
                    .await
                    .map_err(|e| e.to_string())
            };
            let wait = std::time::Duration::from_secs(2);
            if let Ok(Err(e)) = tokio::time::timeout(wait, disputed).await {
                tracing::error!(session_id = %session, error = %e, "alteration not noted yet");
            }
            match audit {
                Some(audit) => {
                    let details = json!({
                        "event": ALTERED_EVENT,
                        "session_id": session.to_string(),
                        "file": file,
                    });
                    let kind = AuditEventType::RecordingAltered;
                    let line = AuditEvent::new(kind, details.to_string());
                    audit
                        .emit_critical(line.session(session.to_string()))
                        .await?;
                }
                None => crate::services::audit::without_a_client()?,
            }
            let mut conn = pool.get().await.map_err(|e| e.to_string())?;
            diesel::update(
                seals::table
                    .filter(seals::session_uuid.eq(session))
                    .filter(seals::altered_at.is_null()),
            )
            .set(seals::altered_at.eq(diesel::dsl::now))
            .execute(&mut conn)
            .await
            .map_err(|e| e.to_string())
        }
        .await;
        if let Err(e) = &noted {
            tracing::error!(session_id = %session, error = %e, "altered recording not marked; said again at the next reading");
        }
        noted.is_ok()
    });
    marks.await.unwrap_or(false)
}

/// Where the files of one recording are.
#[derive(Debug, Clone)]
pub struct Place {
    pub session: Uuid,
    pub of_type: SessionType,
    /// Its folder, relative to the store, with the last `/`.
    pub dir: String,
}

/// One file of a recording, compared with its digest.
pub enum Opened {
    /// With its digest: sent through [`body`], it is compared again.
    Sealed(File, Seal),
    /// Nothing was ever kept of this recording, and its folder says nothing:
    /// its proxy did not close it.
    Unsealed(File),
    Altered,
    Missing,
}

/// Files already compared, by what the system says of them. The status change
/// time cannot be set by who writes in a file, so one that was touched since is
/// compared again. Without it, a video read piece by piece would be read whole
/// for each of them.
static COMPARED: Mutex<Option<HashMap<Known, ()>>> = Mutex::new(None);

/// How many are remembered.
const REMEMBERED: usize = 4096;

#[derive(Clone, PartialEq, Eq, Hash)]
struct Known {
    of: (u64, u64, u64),
    changed: (i64, i64),
    blake3: String,
}

impl Known {
    fn of(file: &File, blake3: &str) -> std::io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            of: (meta.dev(), meta.ino(), meta.len()),
            changed: (meta.ctime(), meta.ctime_nsec()),
            blake3: blake3.to_string(),
        })
    }

    fn is_remembered(&self) -> bool {
        let compared = COMPARED.lock().unwrap_or_else(PoisonError::into_inner);
        compared.as_ref().is_some_and(|c| c.contains_key(self))
    }

    fn remember(self) {
        let mut compared = COMPARED.lock().unwrap_or_else(PoisonError::into_inner);
        let compared = compared.get_or_insert_default();
        if compared.len() >= REMEMBERED {
            compared.clear();
        }
        compared.insert(self, ());
    }
}

/// Whether `file` is what `blake3` says, and is left at its start.
fn is_still(file: &mut File, blake3: &str) -> std::io::Result<bool> {
    let known = Known::of(file, blake3)?;
    if known.is_remembered() {
        return Ok(true);
    }
    let same = matches(file, blake3)?;
    // Touched while it was read: compared again next time.
    if same && Known::of(file, blake3)? == known {
        known.remember();
    }
    Ok(same)
}

/// The largest file web reads to compare it (64 GiB): no recorder writes one as
/// long, and reading it holds one of the places of [`HASHING`]. Past it the file
/// is not shown.
const COMPARED_AT_MOST: u64 = 64 << 30;

/// One reader at a time for each file: the next one waits, and finds it
/// compared.
static SAME_FILE: [tokio::sync::Mutex<()>; 16] = [const { tokio::sync::Mutex::const_new(()) }; 16];

/// Files read whole at the same time, whoever asks.
static HASHING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// Do `work` off the async threads, in its turn.
async fn hashing<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> AppResult<T> {
    let turn = HASHING.acquire().await.map_err(internal)?;
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        work()
    })
    .await
    .map_err(std::io::Error::other)
    .flatten()
    .map_err(internal)
}

fn internal(what: impl std::fmt::Display) -> AppError {
    AppError::Internal(anyhow::anyhow!("recording: {what}"))
}

/// A file as the supervisor gives it. `None`: it is not there.
async fn brokered(state: &AppState, place: &Place, name: &str) -> AppResult<Option<File>> {
    let supervisor = state
        .supervisor
        .as_ref()
        .ok_or_else(|| internal("requires the supervisor (SCM_RIGHTS)"))?;
    supervisor
        .request_recording_file(&place.session.to_string(), &format!("{}{name}", place.dir))
        .await
        .map_err(internal)?
        .file_if_any()
        .map_err(internal)
}

/// The digests of a recording nobody sealed, read in its folder and kept. Not
/// before the session has ended; and the folder must agree with the digest web
/// indexed then.
async fn seal_from_folder(state: &AppState, place: &Place) -> AppResult<Vec<Seal>> {
    // Another reader may have done it while this one waited.
    let kept = kept(state, place.session).await?;
    if !kept.is_empty() {
        return Ok(kept);
    }
    let indexed: Option<(Option<DateTime<Utc>>, Option<String>)> = {
        let mut conn = crate::db::get_connection(&state.db_pool).await?;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(place.session))
            .select((
                proxy_sessions::disconnected_at,
                proxy_sessions::recording_blake3,
            ))
            .first(&mut conn)
            .await
            .optional()
            .map_err(AppError::Database)?
    };
    let Some((Some(_), indexed)) = indexed else {
        return Ok(Vec::new());
    };
    let Some(file) = brokered(state, place, MANIFEST).await? else {
        // Web has read it: a recording that lost it is not shown as one that
        // never had it.
        return match indexed {
            Some(_) => Err(AppError::NotFound("Recording file missing".into())),
            None => Ok(Vec::new()),
        };
    };
    let kind = super::recording_hydrator::session_kind_from_session_type(place.of_type);
    let said = whole(file, META_MAX_BYTES).await?.and_then(|raw| {
        let said = hydrator::sealed_files(kind, &String::from_utf8_lossy(&raw)).ok()?;
        Some((raw, said))
    });
    let Some((raw, (digest, named))) = said else {
        if indexed.is_none() {
            return Ok(Vec::new());
        }
        // It was read once, and can be no more. Kept as it is, in dispute: put
        // back, it is refused all the same.
        let unreadable = [SealedFile {
            name: MANIFEST.to_string(),
            blake3: blake3::hash(b"").to_hex().to_string(),
        }];
        {
            let mut conn = crate::db::get_connection(&state.db_pool).await?;
            let of = (place.session, place.of_type);
            keep(&mut conn, of, &unreadable, SealedBy::File, Some(""))
                .await
                .map_err(AppError::Database)?;
        }
        let audit = state.audit_client.clone();
        note_alteration(&state.db_pool, audit, place.session, MANIFEST).await;
        return Err(AppError::Conflict(ALTERED_MESSAGE.to_string()));
    };
    let mut files = Vec::with_capacity(named.len() + 1);
    for (name, blake3) in named {
        let blake3 = match blake3 {
            Some(blake3) => blake3,
            // An old video: what its folder gives is the digest of something
            // else. The one of the file is taken now.
            None => match brokered(state, place, &name).await? {
                Some(file) => digest_of(file).await?,
                None => continue,
            },
        };
        files.push(SealedFile { name, blake3 });
    }
    files.push(SealedFile {
        name: MANIFEST.to_string(),
        blake3: blake3::hash(&raw).to_hex().to_string(),
    });
    let disputed = {
        let mut conn = crate::db::get_connection(&state.db_pool).await?;
        keep(
            &mut conn,
            (place.session, place.of_type),
            &files,
            SealedBy::File,
            Some(&digest),
        )
        .await
        .map_err(AppError::Database)?
    };
    if disputed {
        let audit = state.audit_client.clone();
        note_alteration(&state.db_pool, audit, place.session, SEAL).await;
        return Err(AppError::Conflict(ALTERED_MESSAGE.to_string()));
    }
    self::kept(state, place.session).await
}

/// The digests kept of a recording.
async fn kept(state: &AppState, session: Uuid) -> AppResult<Vec<Seal>> {
    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    read(&mut conn, session).await.map_err(AppError::Database)
}

/// One first reading of a recording at a time.
static FIRST: [tokio::sync::Mutex<()>; 16] = [const { tokio::sync::Mutex::const_new(()) }; 16];

/// [`seal_from_folder`], to its end even when its reader has gone: an old video
/// may take longer to read than a page waits.
async fn first_reading(state: &AppState, place: &Place) -> AppResult<Vec<Seal>> {
    let (state, place) = (state.clone(), place.clone());
    tokio::spawn(async move {
        let slot = usize::from(place.session.as_bytes()[15]) % FIRST.len();
        let _turn = FIRST[slot].lock().await;
        seal_from_folder(&state, &place).await
    })
    .await
    .map_err(internal)?
}

/// The digest of a file, read off the async threads.
async fn digest_of(mut file: File) -> AppResult<String> {
    hashing(move || {
        let mut hasher = blake3::Hasher::new();
        std::io::copy(&mut file, &mut hasher)?;
        Ok(hasher.finalize().to_hex().to_string())
    })
    .await
}

/// Read a file whole. `None`: it is larger than `most`.
async fn whole(file: File, most: u64) -> AppResult<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let mut raw = Vec::new();
    tokio::fs::File::from_std(file)
        .take(most + 1)
        .read_to_end(&mut raw)
        .await
        .map_err(internal)?;
    Ok((raw.len() as u64 <= most).then_some(raw))
}

/// Open one file of a recording and compare it, whole, with its digest.
pub async fn open(state: &AppState, place: &Place, name: &str) -> AppResult<Opened> {
    let kept = kept(state, place.session).await?;
    let kept = if kept.is_empty() {
        match first_reading(state, place).await {
            Ok(kept) => kept,
            Err(AppError::Conflict(_)) => return Ok(Opened::Altered),
            Err(AppError::NotFound(_)) => return Ok(Opened::Missing),
            Err(e) => return Err(e),
        }
    } else {
        kept
    };
    if kept.iter().any(|s| s.altered_at.is_some()) {
        return Ok(Opened::Altered);
    }
    if kept.iter().any(|s| s.disputed) {
        // The audit log did not take it: said again, and refused all the same.
        let audit = state.audit_client.clone();
        note_alteration(&state.db_pool, audit, place.session, SEAL).await;
        return Ok(Opened::Altered);
    }
    let seal = kept.iter().find(|s| s.file == name).cloned();
    if seal.is_none() && !kept.is_empty() {
        // Not one of the files of this recording, whatever its folder holds.
        return Ok(Opened::Missing);
    }
    let Some(mut file) = brokered(state, place, name).await? else {
        return Ok(Opened::Missing);
    };
    let Some(seal) = seal else {
        return Ok(Opened::Unsealed(file));
    };
    let meta = file.metadata().map_err(internal)?;
    if meta.len() > COMPARED_AT_MOST {
        return Err(AppError::Conflict(
            "This file is too large to be compared with its seal, and is not shown.".into(),
        ));
    }
    let slot = usize::try_from(meta.ino()).unwrap_or(0) % SAME_FILE.len();
    let _turn = SAME_FILE[slot].lock().await;
    // A video may be long: read off the async threads.
    let digest = seal.blake3.clone();
    let (file, same) =
        hashing(move || is_still(&mut file, &digest).map(|same| (file, same))).await?;
    if same {
        return Ok(Opened::Sealed(file, seal));
    }
    let audit = state.audit_client.clone();
    note_alteration(&state.db_pool, audit, place.session, name).await;
    Ok(Opened::Altered)
}

/// The video of a recording of before folders and digests: the path of the row
/// is the file itself.
pub async fn flat_file(state: &AppState, place: &Place) -> AppResult<File> {
    brokered(state, place, "")
        .await?
        .ok_or_else(|| AppError::NotFound("Recording file missing".into()))
}

/// [`open`], or the refusal that says why the file is not shown.
pub async fn file(state: &AppState, place: &Place, name: &str) -> AppResult<(File, Option<Seal>)> {
    match open(state, place, name).await? {
        Opened::Sealed(file, seal) => Ok((file, Some(seal))),
        Opened::Unsealed(file) => Ok((file, None)),
        Opened::Altered => Err(AppError::Conflict(ALTERED_MESSAGE.into())),
        Opened::Missing => Err(AppError::NotFound("Recording file missing".into())),
    }
}

/// `meta.json`, compared and read whole.
pub async fn manifest(state: &AppState, place: &Place) -> AppResult<Vec<u8>> {
    let (meta, seal) = file(state, place, MANIFEST).await?;
    let raw = whole(meta, META_MAX_BYTES)
        .await?
        .ok_or_else(|| AppError::Conflict("The index of this recording is too large".into()))?;
    // What is used is what was read last.
    if seal.is_some_and(|seal| blake3::hash(&raw).to_hex().as_str() != seal.blake3) {
        let audit = state.audit_client.clone();
        note_alteration(&state.db_pool, audit, place.session, MANIFEST).await;
        return Err(AppError::Conflict(ALTERED_MESSAGE.into()));
    }
    Ok(raw)
}

/// The start of a file, up to `most` bytes, and whether there is more. Compared
/// whole before, and not touched since.
pub async fn start(
    state: &AppState,
    place: &Place,
    name: &str,
    most: usize,
) -> AppResult<(Vec<u8>, bool, Option<Seal>)> {
    use tokio::io::AsyncReadExt as _;
    let (file, seal) = file(state, place, name).await?;
    let again = file.try_clone().map_err(internal)?;
    let most_read = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
    let mut raw = Vec::new();
    tokio::fs::File::from_std(file)
        .take(most_read)
        .read_to_end(&mut raw)
        .await
        .map_err(internal)?;
    if let Some(seal) = &seal
        && !is_untouched(again, &seal.blake3).await.map_err(internal)?
    {
        let audit = state.audit_client.clone();
        note_alteration(&state.db_pool, audit, place.session, name).await;
        return Err(AppError::Conflict(ALTERED_MESSAGE.into()));
    }
    let more = raw.len() > most;
    raw.truncate(most);
    Ok((raw, more, seal))
}

/// Whether a file compared before it was read still is what it was.
async fn is_untouched(mut file: File, blake3: &str) -> std::io::Result<bool> {
    if Known::of(&file, blake3)?.is_remembered() {
        return Ok(true);
    }
    let digest = blake3.to_string();
    hashing(move || is_still(&mut file, &digest))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))
}

type Pieces = futures_util::stream::BoxStream<'static, std::io::Result<axum::body::Bytes>>;

/// What marks a recording that changed while it was sent.
fn marks(state: &AppState, session: Uuid, name: String) -> impl FnOnce() + Send + 'static {
    let state = state.clone();
    move || {
        std::mem::drop(tokio::spawn(async move {
            let audit = state.audit_client.clone();
            note_alteration(&state.db_pool, audit, session, &name).await;
        }));
    }
}

/// `length` bytes of a file compared before, from `from`. The last of them
/// leave only once the file is known to be untouched since.
pub async fn piece(
    state: &AppState,
    session: Uuid,
    (file, seal): (File, Option<Seal>),
    (from, length): (u64, u64),
) -> AppResult<Pieces> {
    use futures_util::StreamExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    let again = file.try_clone().map_err(internal)?;
    let mut file = tokio::fs::File::from_std(file);
    file.seek(std::io::SeekFrom::Start(from))
        .await
        .map_err(internal)?;
    let read = tokio_util::io::ReaderStream::with_capacity(file.take(length), 64 * 1024);
    let Some(seal) = seal else {
        return Ok(read.boxed());
    };
    let marks = marks(state, session, seal.file);
    let sending = Some((read, None, again, seal.blake3, marks));
    let pieces = futures_util::stream::unfold(sending, |sending| async move {
        let (mut read, mut held, again, blake3, marks) = sending?;
        while let Some(next) = read.next().await {
            if let Some(ready) = held.replace(next) {
                return Some((ready, Some((read, held, again, blake3, marks))));
            }
        }
        match is_untouched(again, &blake3).await {
            Ok(true) => held.map(|last| (last, None)),
            Ok(false) => {
                marks();
                Some((Err(std::io::Error::other(ALTERED_MESSAGE)), None))
            }
            Err(e) => Some((Err(e), None)),
        }
    });
    Ok(pieces.boxed())
}

/// The pieces of a file, compared again as they are sent: the last one leaves
/// only once the whole is known to match.
pub fn pieces(state: &AppState, session: Uuid, file: File, seal: Option<Seal>) -> Pieces {
    use futures_util::StreamExt as _;
    let Some(seal) = seal else {
        let file = tokio::fs::File::from_std(file);
        return tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024).boxed();
    };
    guarded(file, seal.blake3, marks(state, session, seal.file)).boxed()
}

/// One file as the body of an answer.
pub async fn body(state: &AppState, place: &Place, name: &str) -> AppResult<Body> {
    let (file, seal) = file(state, place, name).await?;
    Ok(Body::from_stream(pieces(state, place.session, file, seal)))
}

/// Every file of a recording against its digest, for its page; and whether the
/// audit log has its seal.
pub async fn check(state: &AppState, place: &Place) -> (Integrity, bool) {
    let looked = async {
        match open(state, place, MANIFEST).await? {
            Opened::Altered => return Ok((Integrity::Altered, false)),
            Opened::Missing => return Ok((Integrity::Unreadable, false)),
            Opened::Unsealed(_) => return Ok((Integrity::NotSealed, false)),
            Opened::Sealed(..) => {}
        }
        let kept = kept(state, place.session).await?;
        let audited = kept.iter().all(|s| s.sealed_by == SealedBy::Audit.as_str());
        let mut size = 0u64;
        for seal in kept.iter().filter(|s| s.file != MANIFEST) {
            let Some(file) = brokered(state, place, &seal.file).await? else {
                return Ok((Integrity::Unreadable, audited));
            };
            size = size.saturating_add(file.metadata().map_err(internal)?.len());
        }
        if size > CHECKED_AT_ONCE {
            return Ok((Integrity::CheckedWhenRead, audited));
        }
        for seal in kept.iter().filter(|s| s.file != MANIFEST) {
            match open(state, place, &seal.file).await? {
                Opened::Sealed(..) => {}
                Opened::Altered => return Ok((Integrity::Altered, audited)),
                Opened::Missing | Opened::Unsealed(_) => {
                    return Ok((Integrity::Unreadable, audited));
                }
            }
        }
        let verdict = if audited {
            Integrity::Verified
        } else {
            Integrity::Unchanged
        };
        AppResult::Ok((verdict, audited))
    };
    looked.await.unwrap_or_else(|e| {
        tracing::warn!(session_id = %place.session, error = %e, "recording not checked");
        (Integrity::Unreadable, false)
    })
}

/// The digest to index for a recording, and whether its folder says something
/// else than what the audit sealed. `folder` is what the hydrator read there:
/// the digest of the recording, and the one of its `meta.json`.
pub async fn sealed_digest(
    conn: &mut AsyncPgConnection,
    session: Uuid,
    folder: (&str, Option<&str>),
) -> QueryResult<(String, bool)> {
    let (digest, manifest) = folder;
    let kept = read(conn, session).await?;
    let of = |name: &str| kept.iter().find(|s| s.file == name);
    let differs = kept.iter().any(|s| s.disputed)
        || of(MANIFEST).is_some_and(|seal| Some(seal.blake3.as_str()) != manifest);
    let mut files = kept.iter().filter(|s| s.file != MANIFEST);
    let sealed = match (files.next(), files.next()) {
        // One file: its digest is the one of the recording.
        (Some(only), None) if differs => only.blake3.clone(),
        _ => digest.to_string(),
    };
    Ok((sealed, differs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek as _, Write as _};

    fn temp(content: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    /// SECURITY: a file compared once is compared again when it was touched,
    /// even when its size, its content dates and its name are put back.
    #[test]
    fn attack_a_file_rewritten_after_its_check_is_rejected() {
        let (_dir, path) = temp(b"first");
        let sealed = blake3::hash(b"first").to_hex().to_string();
        let open = || File::open(&path).unwrap();
        assert!(is_still(&mut open(), &sealed).unwrap());
        assert!(Known::of(&open(), &sealed).unwrap().is_remembered());
        let dates = open().metadata().unwrap().modified().unwrap();
        // The clock of the file system may be coarse.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut again = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        again.write_all(b"other").unwrap();
        again.set_modified(dates).unwrap();
        drop(again);
        assert!(!is_still(&mut open(), &sealed).unwrap());
        // Nor is the answer for one digest the answer for another.
        let other = blake3::hash(b"other").to_hex().to_string();
        assert!(is_still(&mut open(), &other).unwrap());
        assert!(!is_still(&mut open(), &sealed).unwrap());
        let mut f = open();
        assert!(is_still(&mut f, &other).unwrap());
        assert_eq!(f.stream_position().unwrap(), 0);
    }

    #[test]
    fn what_is_remembered_is_bounded() {
        let (_dir, path) = temp(b"x");
        let file = File::open(&path).unwrap();
        for n in 0..REMEMBERED + 10 {
            Known::of(&file, &n.to_string()).unwrap().remember();
        }
        let compared = COMPARED.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(compared.as_ref().unwrap().len() <= REMEMBERED);
    }

    #[test]
    fn each_verdict_has_its_words_and_only_a_checked_one_is_green() {
        for verdict in [
            Integrity::Verified,
            Integrity::Unchanged,
            Integrity::CheckedWhenRead,
            Integrity::ShownInPart,
            Integrity::Altered,
            Integrity::NotSealed,
            Integrity::Unreadable,
        ] {
            let green = verdict.class().contains("green");
            let sealed = matches!(verdict, Integrity::Verified);
            assert_eq!(green, sealed, "{verdict:?}");
            assert!(!verdict.label().is_empty());
        }
    }
}
