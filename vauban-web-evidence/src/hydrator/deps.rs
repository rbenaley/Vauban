//! Trait seams for the recording integrity hydrator (no Diesel / IPC / broadcast).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::pipeline::IntegrityBundle;

/// Session kind for meta.json parsing (orthogonal to web `SessionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Ssh,
    Rdp,
    Iacs,
    Mcp,
    /// SFTP connection: `session.sftp.jsonl`, sealed in `meta.json`.
    Sftp,
    /// SQL connection to a MySQL or MariaDB asset:
    /// `session.mysql.jsonl`, sealed in `meta.json`.
    Mysql,
    /// SQL connection to a PostgreSQL asset: `session.postgres.jsonl`.
    Postgres,
}

/// Row selected for hydration (`recording_finalized_at IS NULL`).
#[derive(Debug, Clone)]
pub struct PendingCandidate {
    pub id: i32,
    pub uuid: Uuid,
    pub session_kind: SessionKind,
    pub recording_path: String,
    pub disconnected_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Contents of a successfully opened `meta.json`.
#[derive(Debug, Clone)]
pub struct MetaOpen {
    pub json: String,
}

/// Where a pass stopped.
pub type Cursor = (DateTime<Utc>, i32);

/// Outcome of a supervisor FD read for `meta.json`.
#[derive(Debug, Clone)]
pub enum MetaFdOutcome {
    Found(MetaOpen),
    /// There is no such file.
    Missing,
    /// It could not be opened, and may well be there.
    Refused(String),
    /// It is larger than the most asked for, and was not read whole.
    TooLarge,
}

#[async_trait]
pub trait HydratorDb: Send + Sync {
    /// Recordings of ended sessions not finalized yet, oldest first, from
    /// `after` on (the creation date and the id of the last one looked at).
    async fn load_pending_candidates(
        &self,
        after: Option<Cursor>,
        batch_size: i64,
    ) -> Result<Vec<PendingCandidate>, String>;
    async fn load_pending_by_id(&self, session_id: i32)
    -> Result<Option<PendingCandidate>, String>;
    async fn persist_bundle(&self, session_id: i32, bundle: &IntegrityBundle)
    -> Result<(), String>;
    async fn mark_finalized_corrupt(&self, session_id: i32) -> Result<(), String>;
    async fn mark_finalized_legacy_flat(&self, session_id: i32) -> Result<(), String>;
}

#[async_trait]
pub trait MetaFd: Send + Sync {
    async fn read_meta(
        &self,
        session_uuid: &Uuid,
        meta_relative: &str,
        most_bytes: u64,
    ) -> Result<MetaFdOutcome, String>;

    /// The bytes these files of a recording take, `dir` being its folder. One
    /// that is not there takes none. `None`: this reader cannot tell.
    async fn size_of(
        &self,
        _session_uuid: &Uuid,
        _dir: &str,
        _names: &[&str],
    ) -> Result<Option<u64>, String> {
        Ok(None)
    }

    /// The visit has no seal and none will come (its proxy died): seal
    /// what its journal holds, as incomplete. `None`: no journal to seal.
    async fn seal_journal(
        &self,
        session_uuid: &Uuid,
        meta_relative: &str,
    ) -> Result<Option<IntegrityBundle>, String>;
}

#[async_trait]
pub trait Notify: Send + Sync {
    async fn recording_hydrated(&self, session_uuid: &Uuid);
}
