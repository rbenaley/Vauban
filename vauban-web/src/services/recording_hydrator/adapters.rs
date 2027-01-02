//! Web-side adapters for the evidence hydrator traits.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, RunQueryDsl};
use shared::messages::AuditEventType;
use tokio::io::AsyncReadExt as _;
use tracing::debug;
use uuid::Uuid;
use vauban_web_evidence::hydrator::{
    self, FORMAT_FMP4_FLAT, FORMAT_MCP_JSONL, HydratorDb, IntegrityBundle, MetaFd, MetaFdOutcome,
    MetaOpen, Notify, PendingCandidate, RECORDING_HYDRATED_RETRY_SECS, SessionKind,
    recording_hydrated_json_payload,
};

use crate::db::DbPool;
use crate::ipc::{AuditClient, AuditEvent, SupervisorClient};
use crate::models::session::SessionType;
use crate::services::broadcast::{BroadcastService, WsChannel, WsMessage};
use crate::services::mcp_evidence;
use crate::services::recording_hydrator::mcp_seal;

pub fn session_kind_from_session_type(session_type: SessionType) -> SessionKind {
    match session_type {
        SessionType::Ssh => SessionKind::Ssh,
        SessionType::Rdp => SessionKind::Rdp,
        SessionType::IacsTunnel => SessionKind::Iacs,
        SessionType::Mcp => SessionKind::Mcp,
        SessionType::Sftp => SessionKind::Sftp,
        SessionType::Mysql => SessionKind::Mysql,
        SessionType::Postgres => SessionKind::Postgres,
    }
}

pub struct DieselHydratorDb {
    pool: DbPool,
    audit: Option<Arc<AuditClient>>,
}

impl DieselHydratorDb {
    pub fn new(pool: DbPool) -> Self {
        Self { pool, audit: None }
    }

    /// Where an altered recording is reported.
    #[must_use]
    pub fn with_audit(mut self, audit: Option<Arc<AuditClient>>) -> Self {
        self.audit = audit;
        self
    }

    /// The digest to index for a recording that is no MCP visit, compared
    /// with what the audit service sealed. A difference is in the audit log
    /// before the recording is indexed; its files are then refused.
    async fn agreed_digest(
        &self,
        session_id: i32,
        bundle: &IntegrityBundle,
    ) -> Result<String, String> {
        use crate::schema::proxy_sessions::dsl;
        use crate::services::recording_evidence::{
            SEAL, SealedBy, keep, note_alteration, sealed_digest,
        };
        let (session, digest, differs) = {
            let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
            let (session, of_type): (Uuid, SessionType) = dsl::proxy_sessions
                .find(session_id)
                .select((dsl::uuid, dsl::session_type))
                .first(&mut conn)
                .await
                .map_err(|e| format!("select uuid: {e}"))?;
            // Before the word of the audit, or without it: the folder is read
            // seconds after its session ended, not when somebody asks for it.
            if !bundle.files.is_empty() {
                let whole = Some(bundle.blake3_hex.as_str());
                let by = SealedBy::File;
                keep(&mut conn, (session, of_type), &bundle.files, by, whole)
                    .await
                    .map_err(|e| format!("keep seal: {e}"))?;
            }
            let folder = (
                bundle.blake3_hex.as_str(),
                bundle.manifest_blake3.as_deref(),
            );
            let (digest, differs) = sealed_digest(&mut conn, session, folder)
                .await
                .map_err(|e| format!("read seal: {e}"))?;
            (session, digest, differs)
        };
        if differs && !note_alteration(&self.pool, self.audit.clone(), session, SEAL).await {
            return Err(DISPUTED.into());
        }
        Ok(digest)
    }

    /// Keep the digests of an MCP recording. Returns its visit, and whether
    /// digests already kept say something else.
    async fn keep_mcp_seal(
        &self,
        conn: &mut diesel_async::AsyncPgConnection,
        session_id: i32,
        bundle: &IntegrityBundle,
    ) -> Result<(Uuid, bool), String> {
        use crate::schema::proxy_sessions::dsl;
        let session: Uuid = dsl::proxy_sessions
            .find(session_id)
            .select(dsl::uuid)
            .first(conn)
            .await
            .map_err(|e| format!("select uuid: {e}"))?;
        let differs = mcp_evidence::keep(
            conn,
            session,
            &bundle.blake3_hex,
            bundle.replay_blake3.as_deref(),
            mcp_evidence::SealedBy::File,
        )
        .await
        .map_err(|e| format!("keep seal: {e}"))?;
        Ok((session, differs))
    }
}

/// Why a recording stays pending: each pass says its dispute again.
const DISPUTED: &str = "its seals disagree, and the audit log does not hold it yet";

/// Index a recording with `write`, unless its seals disagree and the audit
/// log does not hold it: indexed, no later pass would say it.
async fn finalize<F>(pool: &DbPool, session_id: i32, write: F) -> Result<usize, String>
where
    F: for<'a> FnOnce(
            &'a mut diesel_async::AsyncPgConnection,
        ) -> futures_util::future::BoxFuture<'a, QueryResult<usize>>
        + Send,
{
    let mut conn = pool.get().await.map_err(|e| format!("pool: {e}"))?;
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        Box::pin(async move {
            if mcp_evidence::unsaid_dispute(conn, session_id)
                .await?
                .is_some()
            {
                return Ok(None);
            }
            write(conn).await.map(Some)
        })
    })
    .await
    .map_err(|e| format!("update: {e}"))?
    .ok_or_else(|| DISPUTED.to_string())
}

#[async_trait]
impl HydratorDb for DieselHydratorDb {
    async fn load_pending_candidates(
        &self,
        after: Option<hydrator::Cursor>,
        batch_size: i64,
    ) -> Result<Vec<PendingCandidate>, String> {
        use crate::schema::proxy_sessions::dsl;

        let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
        type CandidateRow = (
            i32,
            Uuid,
            SessionType,
            Option<String>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let mut pending = dsl::proxy_sessions
            .filter(dsl::is_recorded.eq(true))
            .filter(dsl::recording_path.is_not_null())
            .filter(dsl::recording_finalized_at.is_null())
            // A long tunnel has its folder from the start and its seal at the
            // end: looked at before, it would be given up as lost.
            .filter(dsl::disconnected_at.is_not_null())
            .into_boxed();
        if let Some((created_at, id)) = after {
            let same_date =
                diesel::BoolExpressionMethods::and(dsl::created_at.eq(created_at), dsl::id.gt(id));
            pending = pending.filter(diesel::BoolExpressionMethods::or(
                dsl::created_at.gt(created_at),
                same_date,
            ));
        }
        let rows: Vec<CandidateRow> = pending
            .order((dsl::created_at.asc(), dsl::id.asc()))
            .limit(batch_size)
            .select((
                dsl::id,
                dsl::uuid,
                dsl::session_type,
                dsl::recording_path,
                dsl::disconnected_at,
                dsl::created_at,
            ))
            .load(&mut conn)
            .await
            .map_err(|e| format!("select: {e}"))?;

        Ok(rows
            .into_iter()
            .filter_map(
                |(id, uuid, session_type, recording_path, disconnected_at, created_at)| {
                    Some(PendingCandidate {
                        id,
                        uuid,
                        session_kind: session_kind_from_session_type(session_type),
                        recording_path: recording_path?,
                        disconnected_at,
                        created_at,
                    })
                },
            )
            .collect())
    }

    async fn load_pending_by_id(
        &self,
        session_id: i32,
    ) -> Result<Option<PendingCandidate>, String> {
        use crate::schema::proxy_sessions::dsl;

        let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
        type CandidateRow = (
            i32,
            Uuid,
            SessionType,
            Option<String>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let row: Option<CandidateRow> = dsl::proxy_sessions
            .filter(dsl::id.eq(session_id))
            .filter(dsl::is_recorded.eq(true))
            .filter(dsl::recording_path.is_not_null())
            .filter(dsl::recording_finalized_at.is_null())
            .filter(dsl::disconnected_at.is_not_null())
            .select((
                dsl::id,
                dsl::uuid,
                dsl::session_type,
                dsl::recording_path,
                dsl::disconnected_at,
                dsl::created_at,
            ))
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| format!("select by id: {e}"))?;

        Ok(row.and_then(
            |(id, uuid, session_type, recording_path, disconnected_at, created_at)| {
                Some(PendingCandidate {
                    id,
                    uuid,
                    session_kind: session_kind_from_session_type(session_type),
                    recording_path: recording_path?,
                    disconnected_at,
                    created_at,
                })
            },
        ))
    }

    async fn persist_bundle(
        &self,
        session_id: i32,
        bundle: &IntegrityBundle,
    ) -> Result<(), String> {
        use crate::schema::proxy_sessions::dsl;
        let sealed = if bundle.format == FORMAT_MCP_JSONL {
            let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
            Some(self.keep_mcp_seal(&mut conn, session_id, bundle).await?)
        } else {
            None
        };
        // Audit first: until the difference is on record, the recording stays
        // pending and the next pass says it again. No connection is held.
        if let Some((session, true)) = sealed
            && !mcp_evidence::note_alteration(
                &self.pool,
                self.audit.clone(),
                session,
                mcp_evidence::SEAL,
            )
            .await
        {
            return Err(DISPUTED.into());
        }
        let now: DateTime<Utc> = Utc::now();
        let mut bundle = bundle.clone();
        if sealed.is_none() {
            bundle.blake3_hex = self.agreed_digest(session_id, &bundle).await?;
        }
        let updated = finalize(&self.pool, session_id, move |conn| {
            Box::pin(async move {
                // The digest of the seal as it is now, not of the folder: the
                // proxy's word may have replaced it since it was kept.
                let seal = match sealed {
                    Some((session, _)) => mcp_evidence::read(conn, session).await?,
                    None => None,
                };
                let blake3 = seal.map_or(bundle.blake3_hex, |seal| seal.journal_blake3);
                diesel::update(
                    dsl::proxy_sessions
                        .filter(dsl::id.eq(session_id))
                        .filter(dsl::recording_finalized_at.is_null()),
                )
                .set((
                    dsl::recording_blake3.eq(blake3),
                    dsl::recording_size_bytes.eq(bundle.size_bytes),
                    dsl::recording_duration_ms.eq(bundle.duration_ms),
                    dsl::recording_event_count.eq(bundle.event_count),
                    dsl::recording_format.eq(bundle.format),
                    dsl::recording_width.eq(bundle.width),
                    dsl::recording_height.eq(bundle.height),
                    dsl::recording_segment_count.eq(bundle.segment_count),
                    dsl::recording_codec.eq(bundle.codec),
                    dsl::recording_finalized_at.eq(now),
                    // Only ever set: a loss already noted stays.
                    dsl::recording_lossy.eq(dsl::recording_lossy
                        .or(bundle.incomplete.into_sql::<diesel::sql_types::Bool>())),
                ))
                .execute(conn)
                .await
            })
        })
        .await?;
        if updated == 0 {
            debug!(session_id, "hydrator: row already finalized concurrently");
        }
        Ok(())
    }

    async fn mark_finalized_corrupt(&self, session_id: i32) -> Result<(), String> {
        use crate::schema::proxy_sessions::dsl;
        // Its folder says nothing any more: what it said before still counts.
        let disputed = {
            let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
            mcp_evidence::unsaid_dispute(&mut conn, session_id)
                .await
                .map_err(|e| format!("read seal: {e}"))?
        };
        if let Some(session) = disputed {
            mcp_evidence::note_alteration(
                &self.pool,
                self.audit.clone(),
                session,
                mcp_evidence::SEAL,
            )
            .await;
        }
        let now: DateTime<Utc> = Utc::now();
        finalize(&self.pool, session_id, move |conn| {
            Box::pin(async move {
                diesel::update(
                    dsl::proxy_sessions
                        .filter(dsl::id.eq(session_id))
                        .filter(dsl::recording_finalized_at.is_null()),
                )
                .set((dsl::recording_finalized_at.eq(now),))
                .execute(conn)
                .await
            })
        })
        .await?;
        Ok(())
    }

    async fn mark_finalized_legacy_flat(&self, session_id: i32) -> Result<(), String> {
        use crate::schema::proxy_sessions::dsl;
        let mut conn = self.pool.get().await.map_err(|e| format!("pool: {e}"))?;
        let now: DateTime<Utc> = Utc::now();
        diesel::update(
            dsl::proxy_sessions
                .filter(dsl::id.eq(session_id))
                .filter(dsl::recording_finalized_at.is_null()),
        )
        .set((
            dsl::recording_format.eq(FORMAT_FMP4_FLAT),
            dsl::recording_finalized_at.eq(now),
        ))
        .execute(&mut conn)
        .await
        .map_err(|e| format!("update: {e}"))?;
        Ok(())
    }
}

pub struct SupervisorMetaFd {
    supervisor: Arc<SupervisorClient>,
    audit: Option<Arc<AuditClient>>,
}

impl SupervisorMetaFd {
    pub fn new(supervisor: Arc<SupervisorClient>, audit: Option<Arc<AuditClient>>) -> Self {
        Self { supervisor, audit }
    }
}

/// At most `most` bytes of a `meta.json`. Bytes that are not text are read
/// as such: the seal is then refused as corrupt, not looked at for ever.
async fn bounded_meta(
    file: impl tokio::io::AsyncRead + Unpin,
    most: u64,
) -> Result<MetaFdOutcome, String> {
    let mut raw = Vec::new();
    file.take(most.saturating_add(1))
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("read meta.json: {e}"))?;
    if raw.len() as u64 > most {
        return Ok(MetaFdOutcome::TooLarge);
    }
    Ok(MetaFdOutcome::Found(MetaOpen {
        json: String::from_utf8_lossy(&raw).into_owned(),
    }))
}

#[async_trait]
impl MetaFd for SupervisorMetaFd {
    async fn read_meta(
        &self,
        session_uuid: &Uuid,
        meta_relative: &str,
        most_bytes: u64,
    ) -> Result<MetaFdOutcome, String> {
        let result = self
            .supervisor
            .request_recording_file(&session_uuid.to_string(), meta_relative)
            .await
            .map_err(|e| format!("supervisor: {e}"))?;

        let std_file = match result.file_if_any() {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(MetaFdOutcome::Missing),
            Err(e) => return Ok(MetaFdOutcome::Refused(e)),
        };

        bounded_meta(tokio::fs::File::from_std(std_file), most_bytes).await
    }

    async fn size_of(
        &self,
        session_uuid: &Uuid,
        dir: &str,
        names: &[&str],
    ) -> Result<Option<u64>, String> {
        let mut size = 0u64;
        for name in names {
            let answer = self
                .supervisor
                .request_recording_file(&session_uuid.to_string(), &format!("{dir}{name}"))
                .await
                .map_err(|e| format!("supervisor: {e}"))?;
            if let Some(file) = answer.file_if_any()? {
                let written =
                    shared::recording_open::written_size(&file).map_err(|e| e.to_string())?;
                size = size.saturating_add(written);
            }
        }
        Ok(Some(size))
    }

    async fn seal_journal(
        &self,
        session_uuid: &Uuid,
        meta_relative: &str,
    ) -> Result<Option<IntegrityBundle>, String> {
        let sid = session_uuid.to_string();
        let open = async |relative: String| {
            let result = self
                .supervisor
                .request_recording_file(&sid, &relative)
                .await
                .map_err(|e| format!("supervisor: {e}"))?;
            result
                .file_if_any()
                .map_err(|e| format!("open {relative}: {e}"))
        };
        let dir = meta_relative.strip_suffix("meta.json").unwrap_or_default();
        let path = format!("{dir}{}", mcp_seal::JOURNAL);
        let Some(journal) = open(path.clone()).await? else {
            return Ok(None);
        };
        let cast_path = format!("{dir}{}", mcp_seal::CAST);
        let cast = open(cast_path.clone()).await?;
        // Up to 256 MiB each: read off the async threads.
        let seal = tokio::task::spawn_blocking(move || mcp_seal::read(journal, cast))
            .await
            .map_err(std::io::Error::other)
            .flatten()
            .map_err(|e| format!("read journal: {e}"))?;
        // On record before the page shows a seal.
        if self.audit.is_none() {
            crate::services::audit::without_a_client()?;
        }
        if let Some(audit) = &self.audit {
            let details = seal.details(&sid, &path, &cast_path).to_string();
            audit
                .emit_critical(
                    AuditEvent::new(AuditEventType::McpRecordingFinalized, details).session(sid),
                )
                .await
                .map_err(|e| format!("audit: {e}"))?;
        }
        Ok(Some(seal.bundle()))
    }
}

pub struct BroadcastNotify {
    broadcast: BroadcastService,
}

impl BroadcastNotify {
    pub fn new(broadcast: BroadcastService) -> Self {
        Self { broadcast }
    }
}

#[async_trait]
impl Notify for BroadcastNotify {
    async fn recording_hydrated(&self, session_uuid: &Uuid) {
        // UUID only; sent as an escaped signal like every reload signal.
        let payload: serde_json::Value =
            serde_json::from_str(&recording_hydrated_json_payload(session_uuid))
                .unwrap_or_default();
        match self
            .broadcast
            .send(
                &WsChannel::Notifications,
                WsMessage::signal("jit-notification", &payload),
            )
            .await
        {
            Ok(0) => {
                debug!(
                    session_uuid = %session_uuid,
                    "hydrator: WS notify had zero receivers; will retry"
                );
            }
            Ok(_) => {}
            Err(()) => {
                debug!(
                    session_uuid = %session_uuid,
                    "hydrator: WS notify failed (channel absent); will retry"
                );
            }
        }

        let b_retry = self.broadcast.clone();
        let uuid = *session_uuid;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(RECORDING_HYDRATED_RETRY_SECS)).await;
            if let Err(()) = b_retry
                .send(
                    &WsChannel::Notifications,
                    WsMessage::signal("jit-notification", &payload),
                )
                .await
            {
                debug!(
                    session_uuid = %uuid,
                    "hydrator: WS notify retry failed (still no subscriber); ignoring"
                );
            }
        });
    }
}

pub type WebRecordingHydrator =
    hydrator::RecordingHydrator<DieselHydratorDb, SupervisorMetaFd, BroadcastNotify>;

pub fn build_recording_hydrator(
    pool: DbPool,
    supervisor: Arc<SupervisorClient>,
    batch_size: i64,
    storage_base: String,
    missing_meta_grace: Duration,
    broadcast: Option<BroadcastService>,
    audit: Option<Arc<AuditClient>>,
) -> WebRecordingHydrator {
    hydrator::RecordingHydrator::new(
        DieselHydratorDb::new(pool).with_audit(audit.clone()),
        SupervisorMetaFd::new(supervisor, audit),
        batch_size,
        storage_base,
        missing_meta_grace,
        broadcast.map(|b| Arc::new(BroadcastNotify::new(b))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use vauban_web_evidence::hydrator::recording_detail_ws_filter_matches;

    /// Attack: a `meta.json` without end is not read whole; one at the limit
    /// is, and bytes that are no text are no reason to come back for ever.
    #[tokio::test]
    async fn attack_a_huge_meta_json_is_refused_not_read_whole() {
        let endless = bounded_meta(tokio::io::repeat(b'a'), 64).await;
        assert!(matches!(endless, Ok(MetaFdOutcome::TooLarge)));
        for (n, whole) in [(63, true), (64, true), (65, false)] {
            let read = bounded_meta(&vec![b'a'; n][..], 64).await.unwrap();
            match read {
                MetaFdOutcome::Found(open) => assert!(whole && open.json.len() == n),
                other => assert!(!whole && matches!(other, MetaFdOutcome::TooLarge)),
            }
        }
        let MetaFdOutcome::Found(open) = bounded_meta(&b"{\xff\xfe}"[..], 64).await.unwrap() else {
            panic!("read as text");
        };
        assert!(hydrator::parse_meta(SessionKind::Mcp, &open.json).is_err());
    }

    fn fn_body(source: &str, signature: &str) -> String {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("signature `{signature}` not found in source"));
        let tail = &source[start..];
        let open = tail
            .find('{')
            .unwrap_or_else(|| panic!("no `{{` after signature `{signature}`"));
        let mut depth: i32 = 0;
        let mut end = tail.len();
        for (i, ch) in tail[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        tail[..end].to_string()
    }

    #[tokio::test]
    async fn broadcast_notify_emits_on_notifications_channel() {
        let svc = BroadcastService::new();
        let mut rx = svc.subscribe(&WsChannel::Notifications).await;
        let uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        BroadcastNotify::new(svc.clone())
            .recording_hydrated(&uuid)
            .await;
        let payload = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("WS message must arrive within 200ms")
            .expect("subscriber must not be closed");
        assert!(payload.contains(r#"id="jit-notification""#));
        assert!(payload.contains("hx-swap-oob"));
        assert!(payload.contains("&quot;type&quot;:&quot;recording_hydrated&quot;"));
        assert!(payload.contains("11111111-2222-3333-4444-555555555555"));
    }

    #[tokio::test]
    async fn broadcast_notify_retries_for_late_subscribers() {
        let svc = BroadcastService::new();
        let uuid = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        BroadcastNotify::new(svc.clone())
            .recording_hydrated(&uuid)
            .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut rx = svc.subscribe(&WsChannel::Notifications).await;

        let payload = tokio::time::timeout(
            Duration::from_secs(RECORDING_HYDRATED_RETRY_SECS + 1),
            rx.recv(),
        )
        .await
        .expect("late subscriber must receive the retry push")
        .expect("subscriber must not be closed");
        assert!(recording_detail_ws_filter_matches(&payload, &uuid));
    }

    #[tokio::test]
    async fn battle_live_subscriber_receives_immediate_and_retry() {
        let svc = BroadcastService::new();
        let mut rx = svc.subscribe(&WsChannel::Notifications).await;
        let uuid = Uuid::new_v4();
        BroadcastNotify::new(svc.clone())
            .recording_hydrated(&uuid)
            .await;

        let first = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("immediate push")
            .expect("open");
        assert!(recording_detail_ws_filter_matches(&first, &uuid));

        let second = tokio::time::timeout(
            Duration::from_secs(RECORDING_HYDRATED_RETRY_SECS + 1),
            rx.recv(),
        )
        .await
        .expect("retry push")
        .expect("open");
        assert!(recording_detail_ws_filter_matches(&second, &uuid));
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn battle_concurrent_subscribers_all_see_hydration() {
        let svc = BroadcastService::new();
        let mut rxs = Vec::new();
        for _ in 0..8 {
            rxs.push(svc.subscribe(&WsChannel::Notifications).await);
        }
        let uuid = Uuid::new_v4();
        BroadcastNotify::new(svc).recording_hydrated(&uuid).await;

        for (i, rx) in rxs.iter_mut().enumerate() {
            let payload = tokio::time::timeout(Duration::from_millis(300), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("subscriber {i} missed immediate push"))
                .expect("open");
            assert!(
                recording_detail_ws_filter_matches(&payload, &uuid),
                "subscriber {i} payload must match detail filter"
            );
        }
    }

    #[tokio::test]
    async fn broadcast_notify_payload_carries_no_pii() {
        let svc = BroadcastService::new();
        let mut rx = svc.subscribe(&WsChannel::Notifications).await;
        let uuid = Uuid::nil();
        BroadcastNotify::new(svc.clone())
            .recording_hydrated(&uuid)
            .await;
        let payload = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .unwrap()
            .unwrap();
        for key in &[
            "username",
            "user_id",
            "email",
            "asset_name",
            "hostname",
            "ip",
            "address",
            "credential",
        ] {
            assert!(
                !payload.contains(key),
                "WS hydration payload must not carry `{key}`"
            );
        }
    }

    #[test]
    fn broadcast_notify_schedules_late_subscriber_retry() {
        let body = fn_body(
            include_str!("adapters.rs"),
            "async fn recording_hydrated(&self, session_uuid: &Uuid)",
        );
        assert!(body.contains("RECORDING_HYDRATED_RETRY_SECS"));
        assert!(body.contains("tokio::spawn"));
        assert!(body.contains("recording_hydrated_json_payload"));
    }

    #[test]
    fn broadcast_notify_uses_stable_wire_contract() {
        let body = fn_body(
            include_str!("adapters.rs"),
            "async fn recording_hydrated(&self, session_uuid: &Uuid)",
        );
        assert!(body.contains("WsChannel::Notifications"));
        assert!(body.contains(r#""jit-notification""#));
        assert!(body.contains("recording_hydrated_json_payload"));
    }
}
