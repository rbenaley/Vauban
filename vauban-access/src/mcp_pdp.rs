//! Mission Seal PDP store — live [`MandateState`] owned by vauban-access.
//!
//! Write-through RAM + `mcp_mandates` PostgreSQL. Proxy is PEP; IPC verbs
//! (`CheckStepAuthorized` / `SealMcpMandate` / Commit / Rollback / Clear)
//! are unchanged. Access restart reloads the sealed Contract from DB.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Utc};
use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::mcp_mandate::{self, CheckStepOutcome, MandateState, StepOutcome, is_expired};
use shared::messages::{AccessRequest, AccessResponse};

use crate::db::DbPool;
use crate::schema::mcp_mandates;

static STORE: OnceLock<Mutex<HashMap<String, MandateState>>> = OnceLock::new();

fn store() -> &'static Mutex<HashMap<String, MandateState>> {
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_store() -> MutexGuard<'static, HashMap<String, MandateState>> {
    store().lock().unwrap_or_else(|e| e.into_inner())
}

pub fn is_mandate_request(request: &AccessRequest) -> bool {
    matches!(
        request,
        AccessRequest::SealMcpMandate { .. }
            | AccessRequest::CheckStepAuthorized { .. }
            | AccessRequest::CommitMcpMandateStep { .. }
            | AccessRequest::RollbackMcpMandateStep { .. }
            | AccessRequest::ClearMcpMandate { .. }
            | AccessRequest::SettleMcpMandateStep { .. }
    )
}

/// RAM-only dispatch (unit tests without a pool).
fn ram_handle(request: AccessRequest) -> AccessResponse {
    match request {
        AccessRequest::SealMcpMandate {
            session_id,
            mandate_id,
            asset_id,
            contract_json,
            now_unix,
        } => seal(
            &session_id,
            &mandate_id,
            &asset_id,
            &contract_json,
            now_unix,
        ),
        AccessRequest::CheckStepAuthorized {
            session_id,
            tool,
            arguments_json,
            now_unix,
            mandate_id,
            run_id,
        } => check_step(
            &session_id,
            (&mandate_id, &run_id),
            &tool,
            &arguments_json,
            now_unix,
        ),
        AccessRequest::CommitMcpMandateStep {
            session_id,
            result_json,
        } => commit(&session_id, &result_json),
        AccessRequest::RollbackMcpMandateStep { session_id } => rollback(&session_id),
        AccessRequest::ClearMcpMandate { session_id } => {
            lock_store().remove(&session_id);
            AccessResponse::McpMandateAck
        }
        AccessRequest::SettleMcpMandateStep {
            session_id,
            call_digest,
            outcome,
            result_json,
            mandate_id,
            run_id,
        } => settle(
            &session_id,
            (&mandate_id, &run_id),
            &call_digest,
            &outcome,
            &result_json,
        ),
        _ => AccessResponse::Error("not a mandate request".into()),
    }
}

fn session_id_of(request: &AccessRequest) -> Option<&str> {
    match request {
        AccessRequest::SealMcpMandate { session_id, .. }
        | AccessRequest::CheckStepAuthorized { session_id, .. }
        | AccessRequest::CommitMcpMandateStep { session_id, .. }
        | AccessRequest::RollbackMcpMandateStep { session_id }
        | AccessRequest::ClearMcpMandate { session_id }
        | AccessRequest::SettleMcpMandateStep { session_id, .. } => Some(session_id.as_str()),
        _ => None,
    }
}

/// Production PDP: RAM + PostgreSQL write-through. `pool = None` is RAM-only.
pub async fn handle(pool: Option<&DbPool>, request: AccessRequest) -> AccessResponse {
    let sid = session_id_of(&request).map(str::to_string);
    // Every verb that reads or advances a sealed mission finds it in RAM,
    // even after a restart: a settle on an empty store would otherwise
    // persist "nothing" and delete the row.
    let needs_state = !matches!(
        request,
        AccessRequest::SealMcpMandate { .. } | AccessRequest::ClearMcpMandate { .. }
    );
    // A mission that ended while the database was away left its row: it is
    // erased before anything is read from it.
    if let (Some(pool), Some(session_id), true) = (pool, &sid, needs_state)
        && is_left(session_id)
        && let Err(e) = sync_db(pool, session_id).await
    {
        tracing::error!(session_id = %session_id, error = %e, "ended mcp mandate still not erased");
        return AccessResponse::Error(format!("ended mandate not erased: {e}"));
    }
    if let (Some(pool), Some(session_id), true) = (pool, &sid, needs_state)
        && !lock_store().contains_key(session_id.as_str())
    {
        match load_into_ram(pool, session_id).await {
            Ok(()) => {}
            // The database did not answer: that says nothing of the mission.
            Err(LoadError::Database(e)) => {
                tracing::error!(session_id = %session_id, error = %e, "mcp mandate not read");
                return AccessResponse::Error(format!("mandate not read: {e}"));
            }
            Err(LoadError::Unreadable(e)) => {
                tracing::warn!(session_id = %session_id, error = %e, "mcp mandate load failed");
            }
        }
    }

    let is_seal = matches!(request, AccessRequest::SealMcpMandate { .. });
    let is_clear = matches!(request, AccessRequest::ClearMcpMandate { .. });
    // What an Allow that cannot be stored gives back.
    let allowed_run = match &request {
        AccessRequest::CheckStepAuthorized {
            mandate_id, run_id, ..
        } => Some((mandate_id.clone(), run_id.clone())),
        _ => None,
    };
    let resp = ram_handle(request);

    if let (Some(pool), Some(session_id)) = (pool, sid) {
        // Nothing held in memory: only an end (a clear, an expiry) erases the
        // row, never a request that found no mission it could read.
        let ends = is_clear
            || matches!(&resp, AccessResponse::McpCheckStepDenied { reason } if reason == "mission_expired");
        let skip_persist = !ends && !lock_store().contains_key(&session_id);
        if skip_persist {
            return resp;
        }
        if let Err(e) = sync_db(pool, &session_id).await {
            tracing::error!(session_id = %session_id, error = %e, "mcp mandate persist failed");
            if is_seal || ends {
                leave(&session_id);
            }
            if is_seal {
                lock_store().remove(&session_id);
                return AccessResponse::McpMandateSealDenied {
                    reason: format!("persist_failed: {e}"),
                };
            }
            // The proxy hears an error and sends nothing: the step does not
            // stay in flight for a call that never leaves.
            if let (
                Some((mandate_id, run_id)),
                AccessResponse::McpCheckStepAllowed { call_digest, .. },
            ) = (&allowed_run, &resp)
                && let Some(m) = lock_store().get_mut(&session_id)
            {
                mcp_mandate::settle_run(m, mandate_id, run_id, call_digest, StepOutcome::NotSent);
            }
            return AccessResponse::Error(format!("mandate persist failed: {e}"));
        }
    }
    resp
}

fn mandate_expires_at(m: &MandateState) -> DateTime<Utc> {
    DateTime::from_timestamp(m.expires_at as i64, 0).unwrap_or_else(Utc::now)
}

/// The last version given to a snapshot. Versions grow by one at least
/// and start from the clock (microseconds), so a restarted access writes
/// above the versions its previous run left (and above any row it loads,
/// see [`note_version`]).
static LAST_VERSION: AtomicI64 = AtomicI64::new(0);

/// The version of the next snapshot: above every earlier one.
fn next_version() -> i64 {
    let now = Utc::now().timestamp_micros();
    let bump = |last: i64| last.saturating_add(1).max(now);
    match LAST_VERSION.try_update(Ordering::SeqCst, Ordering::SeqCst, |last| Some(bump(last))) {
        Ok(prev) | Err(prev) => bump(prev),
    }
}

/// A row read back carries `version`: later snapshots go above it.
fn note_version(version: i64) {
    LAST_VERSION.fetch_max(version, Ordering::SeqCst);
}

/// Turns to persist a mission: the snapshot and its write happen in one
/// turn, so one visit's writes reach the table in the order of their
/// snapshots (missions share these turns by hash).
fn write_turn(session_id: &str) -> &'static tokio::sync::Mutex<()> {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    const TURNS: usize = 64;
    static LOCKS: OnceLock<Vec<tokio::sync::Mutex<()>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| (0..TURNS).map(|_| tokio::sync::Mutex::new(())).collect());
    let h = BuildHasherDefault::<DefaultHasher>::default().hash_one(session_id);
    &locks[(h % TURNS as u64) as usize]
}

/// What the table keeps of a mission: neither the secrets of its contract
/// nor the answers of its steps. The server wrote the answers: they may hold
/// a secret, or a character PostgreSQL refuses, and a step that ran would
/// then be said interrupted. That a step answered is kept: read back, it is
/// not run again, and its repeat is told so.
fn stored_copy(m: &MandateState) -> MandateState {
    // Every field is named: a new one is a decision taken here.
    let MandateState {
        mandate_id,
        sealed_digest,
        approval,
        contract_json,
        steps,
        results,
        inflight,
        expires_at,
        interrupted,
        answered,
        inflight_run,
    } = m;
    MandateState {
        mandate_id: mandate_id.clone(),
        sealed_digest: sealed_digest.clone(),
        approval: *approval,
        // The step digests are computed at seal time; the stored contract is
        // for display only.
        contract_json: redacted_contract(contract_json),
        // The agent wrote the intent: it may hold a secret, and no decision
        // reads it.
        steps: steps
            .iter()
            .map(|s| shared::mcp_mandate::SealedStep {
                intent: String::new(),
                ..s.clone()
            })
            .collect(),
        results: results
            .iter()
            .map(|(step, body)| (step.clone(), answer_not_kept(body)))
            .collect(),
        inflight: inflight.clone(),
        expires_at: *expires_at,
        interrupted: interrupted.clone(),
        answered: answered.clone(),
        inflight_run: inflight_run.clone(),
    }
}

/// What the repeat of a step gets once access restarted.
fn answer_not_kept(body: &serde_json::Value) -> serde_json::Value {
    let failed = body.get("error").is_some_and(|e| !e.is_null())
        || body.pointer("/result/isError") == Some(&serde_json::Value::Bool(true));
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "result": {
            "content": [{ "type": "text", "text": ANSWER_NOT_KEPT }],
            "isError": failed,
        },
    })
}

const ANSWER_NOT_KEPT: &str =
    "Vauban: this step already ran. Its answer is no longer available, so it is not repeated.";

/// Persist the mission as it is in memory now. Two requests of one visit
/// persist at once: each write carries a version taken with its snapshot,
/// in turn, and the table keeps only a higher version, so an older state
/// never replaces a newer one (and a restart never reloads a step that is
/// already done).
async fn sync_db(pool: &DbPool, session_id: &str) -> Result<(), String> {
    let _turn = write_turn(session_id).lock().await;
    let (snapshot, version) = {
        let store = lock_store();
        (store.get(session_id).map(stored_copy), next_version())
    };
    let mut conn = pool.get().await.map_err(|e| format!("db pool: {e}"))?;
    if persist(&mut conn, session_id, snapshot.clone(), version).await? == 0 {
        // No row to erase, or one above this version: a former access whose
        // clock was ahead wrote it. This turn is the newest all the same.
        let above: Option<i64> = mcp_mandates::table
            .filter(mcp_mandates::session_id.eq(session_id))
            .select(mcp_mandates::version)
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| format!("select mcp_mandates: {e}"))?;
        if let Some(above) = above {
            note_version(above);
            if persist(&mut conn, session_id, snapshot, next_version()).await? == 0 {
                return Err("mcp_mandates: the row was not replaced".into());
            }
        }
    }
    // The table says what the memory says.
    lock_left().remove(session_id);
    Ok(())
}

/// Visits whose mission ended, or was never told sealed, while its row could
/// not be erased, and since when. Read back, that row would bring the mission
/// to life again. Forgotten once the sweep has erased every such row.
static LEFT: OnceLock<Mutex<HashMap<String, std::time::Instant>>> = OnceLock::new();

/// A row lives no longer than its mission; the sweep passes every minute.
const LEFT_FOR: std::time::Duration =
    std::time::Duration::from_secs(mcp_mandate::MISSION_TTL_DEFAULT_SECS as u64 + 300);

fn lock_left() -> std::sync::MutexGuard<'static, HashMap<String, std::time::Instant>> {
    LEFT.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn leave(session_id: &str) {
    let mut left = lock_left();
    left.retain(|_, since| since.elapsed() < LEFT_FOR);
    left.insert(session_id.to_string(), std::time::Instant::now());
}

fn is_left(session_id: &str) -> bool {
    lock_left().contains_key(session_id)
}

/// Write `snapshot` (or its absence) at `version`: a row of the same or a
/// higher version is left as it is. Returns the number of rows written.
async fn persist(
    conn: &mut diesel_async::AsyncPgConnection,
    session_id: &str,
    snapshot: Option<MandateState>,
    version: i64,
) -> Result<usize, String> {
    use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
    match snapshot {
        Some(m) => {
            let state = serde_json::to_value(&m).map_err(|e| format!("mandate serde: {e}"))?;
            diesel::sql_query(
                "INSERT INTO mcp_mandates \
                 (session_id, mandate_id, state, expires_at, updated_at, version) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (session_id) DO UPDATE SET \
                 mandate_id = EXCLUDED.mandate_id, state = EXCLUDED.state, \
                 expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at, \
                 version = EXCLUDED.version \
                 WHERE mcp_mandates.version < EXCLUDED.version",
            )
            .bind::<Text, _>(session_id)
            .bind::<Text, _>(&m.mandate_id)
            .bind::<Jsonb, _>(&state)
            .bind::<Timestamptz, _>(mandate_expires_at(&m))
            .bind::<Timestamptz, _>(Utc::now())
            .bind::<BigInt, _>(version)
            .execute(conn)
            .await
            .map_err(|e| format!("upsert mcp_mandates: {e}"))
        }
        None => diesel::delete(
            mcp_mandates::table
                .filter(mcp_mandates::session_id.eq(session_id))
                .filter(mcp_mandates::version.lt(version)),
        )
        .execute(conn)
        .await
        .map_err(|e| format!("delete mcp_mandates: {e}")),
    }
}

/// Why a mission was not read back.
#[derive(Debug)]
enum LoadError {
    /// The database did not answer.
    Database(String),
    /// Its row is not a mission.
    Unreadable(String),
}

async fn load_into_ram(pool: &DbPool, session_id: &str) -> Result<(), LoadError> {
    let mut conn = pool
        .get()
        .await
        .map_err(|e| LoadError::Database(format!("db pool: {e}")))?;
    let row: Option<(serde_json::Value, i64)> = mcp_mandates::table
        .filter(mcp_mandates::session_id.eq(session_id))
        .select((mcp_mandates::state, mcp_mandates::version))
        .first::<(serde_json::Value, i64)>(&mut conn)
        .await
        .optional()
        .map_err(|e| LoadError::Database(format!("select mcp_mandates: {e}")))?;
    let Some((state, version)) = row else {
        return Ok(());
    };
    note_version(version);
    let m: MandateState = serde_json::from_value(state)
        .map_err(|e| LoadError::Unreadable(format!("mandate decode: {e}")))?;
    // An expired row is refused (and deleted) by CheckStep, with the
    // caller's clock. A concurrent CheckStep may have loaded and advanced it meanwhile: the
    // state in memory is newer than this row and is never overwritten.
    lock_store().entry(session_id.to_string()).or_insert(m);
    Ok(())
}

/// The contract as stored: secrets in step arguments masked.
fn redacted_contract(contract_json: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(contract_json) {
        Ok(v) => shared::json_redact::redact_sensitive_json(&v).to_string(),
        Err(_) => "{}".to_string(),
    }
}

/// Every minute: forget expired missions, in memory and in `mcp_mandates`.
/// A row whose visit ended while the proxy could not send `Clear` goes too.
pub fn spawn_expiry_sweep(
    handle: &tokio::runtime::Handle,
    pool: DbPool,
) -> tokio::task::JoinHandle<()> {
    spawn_expiry_sweep_every(handle, pool, std::time::Duration::from_secs(60), Utc::now)
}

/// [`spawn_expiry_sweep`] every `period`, reading the time from `clock`
/// (tests pass a fixed clock: the store is shared with the tests running
/// alongside, which seal at fixed past times).
fn spawn_expiry_sweep_every(
    handle: &tokio::runtime::Handle,
    pool: DbPool,
    period: std::time::Duration,
    clock: fn() -> DateTime<Utc>,
) -> tokio::task::JoinHandle<()> {
    shared::tasks::spawn_periodic(handle, "mcp_mandate_sweep", period, move || {
        let pool = pool.clone();
        async move {
            if let Err(e) = sweep_expired(&pool, clock()).await {
                tracing::warn!(error = %e, "mcp mandate sweep failed");
            }
        }
    })
}

/// How long an idle sweep may hold the thread that serves every protocol.
const IDLE_SWEEP_LIMIT: std::time::Duration = std::time::Duration::from_millis(250);

/// The sweep while no request comes. The runtime runs on the thread that
/// waits for requests, so the task of [`spawn_expiry_sweep`] moves only
/// while one is served: the main loop calls [`IdleSweep::turn`] when it has
/// none to serve.
pub struct IdleSweep {
    last: std::time::Instant,
    period: std::time::Duration,
    clock: fn() -> DateTime<Utc>,
}

impl Default for IdleSweep {
    fn default() -> Self {
        Self {
            last: std::time::Instant::now(),
            period: std::time::Duration::from_secs(60),
            clock: Utc::now,
        }
    }
}

impl IdleSweep {
    /// Sweep if the last one is a period old, within [`IDLE_SWEEP_LIMIT`].
    pub fn turn(&mut self, rt: Option<&tokio::runtime::Runtime>, pool: Option<&DbPool>) {
        let (Some(rt), Some(pool)) = (rt, pool) else {
            return;
        };
        if self.last.elapsed() < self.period {
            return;
        }
        self.last = std::time::Instant::now();
        let swept = rt.block_on(async {
            tokio::time::timeout(IDLE_SWEEP_LIMIT, sweep_expired(pool, (self.clock)())).await
        });
        match swept {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "idle mcp mandate sweep failed"),
            Err(_) => tracing::warn!("idle mcp mandate sweep gave up: the database is slow"),
        }
    }
}

/// Remove missions expired at `now`. Returns the rows deleted.
pub async fn sweep_expired(pool: &DbPool, now: DateTime<Utc>) -> Result<usize, String> {
    let unix = now.timestamp() as f64;
    lock_store().retain(|_, m| !is_expired(m, unix));
    let mut conn = pool.get().await.map_err(|e| format!("db pool: {e}"))?;
    diesel::delete(mcp_mandates::table.filter(mcp_mandates::expires_at.lt(now)))
        .execute(&mut conn)
        .await
        .map_err(|e| format!("sweep mcp_mandates: {e}"))
}

fn seal(
    session_id: &str,
    mandate_id: &str,
    asset_id: &str,
    contract_json: &str,
    now: f64,
) -> AccessResponse {
    let raw: serde_json::Value = match serde_json::from_str(contract_json) {
        Ok(v) => v,
        Err(e) => {
            return AccessResponse::McpMandateSealDenied {
                reason: format!("invalid_contract: {e}"),
            };
        }
    };
    let contract = match mcp_mandate::parse_contract(&raw) {
        Ok(c) => c,
        Err(e) => return AccessResponse::McpMandateSealDenied { reason: e },
    };
    match mcp_mandate::seal_mandate(mandate_id, session_id, asset_id, &contract, now) {
        Ok(m) => {
            let digest = m.sealed_digest.clone();
            let expires_at = m.expires_at;
            lock_store().insert(session_id.to_string(), m);
            AccessResponse::McpMandateSealed {
                sealed_digest: digest,
                expires_at,
            }
        }
        Err(e) => AccessResponse::McpMandateSealDenied { reason: e },
    }
}

fn check_step(
    session_id: &str,
    (mandate_id, run_id): (&str, &str),
    tool: &str,
    arguments_json: &str,
    now: f64,
) -> AccessResponse {
    let args: serde_json::Value = match serde_json::from_str(arguments_json) {
        Ok(v) => v,
        Err(_) => serde_json::Value::Null,
    };
    let mut g = lock_store();
    let Some(m) = g.get_mut(session_id) else {
        return AccessResponse::McpCheckStepDenied {
            reason: "no_mandate".into(),
        };
    };
    if m.mandate_id == mandate_id && is_expired(m, now) {
        g.remove(session_id);
        return AccessResponse::McpCheckStepDenied {
            reason: "mission_expired".into(),
        };
    }
    match mcp_mandate::check_run(m, mandate_id, run_id, tool, Some(&args)) {
        CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } => AccessResponse::McpCheckStepAllowed {
            step_id,
            call_digest,
        },
        CheckStepOutcome::Replay { step_id, cached } => AccessResponse::McpCheckStepReplay {
            step_id,
            cached_json: cached.to_string(),
        },
        CheckStepOutcome::Deny { reason } => AccessResponse::McpCheckStepDenied {
            reason: reason.to_string(),
        },
    }
}

/// Legacy verb: the step in flight succeeded.
fn commit(session_id: &str, result_json: &str) -> AccessResponse {
    let body: serde_json::Value =
        serde_json::from_str(result_json).unwrap_or(serde_json::Value::Null);
    if let Some(m) = lock_store().get_mut(session_id) {
        mcp_mandate::settle_inflight(m, StepOutcome::Committed(body));
    }
    AccessResponse::McpMandateAck
}

/// Legacy verb: the call of the step in flight never left Vauban.
fn rollback(session_id: &str) -> AccessResponse {
    if let Some(m) = lock_store().get_mut(session_id) {
        mcp_mandate::settle_inflight(m, StepOutcome::NotSent);
    }
    AccessResponse::McpMandateAck
}

/// Settle the run named by its mission and id; an unknown outcome string is
/// refused and changes nothing.
fn settle(
    session_id: &str,
    (mandate_id, run_id): (&str, &str),
    call_digest: &str,
    outcome: &str,
    result_json: &str,
) -> AccessResponse {
    let Some(outcome) = StepOutcome::from_wire(outcome, result_json) else {
        return AccessResponse::Error(format!("unknown mandate step outcome: {outcome}"));
    };
    if let Some(m) = lock_store().get_mut(session_id) {
        mcp_mandate::settle_run(m, mandate_id, run_id, call_digest, outcome);
    }
    AccessResponse::McpMandateAck
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn contract_json() -> String {
        json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Echo the sealed lab message now",
                "operation": "echo",
                "mode": "literal",
                "arguments": { "message": "access-pdp" }
            }]
        })
        .to_string()
    }

    /// The mission a visit has in memory.
    pub(super) fn mission_of(session_id: &str) -> String {
        lock_store()
            .get(session_id)
            .map(|m| m.mandate_id.clone())
            .unwrap_or_default()
    }

    pub(super) fn sid() -> String {
        format!("sess-{}", uuid::Uuid::new_v4())
    }

    #[test]
    fn gwt_mandate_postgres_write_through() {
        let src = include_str!("mcp_pdp.rs");
        // Its production half: this test must not find its own words.
        let src = src.split("\nmod tests {").next().unwrap();
        assert!(
            src.contains("mcp_mandates")
                && src.contains("load_into_ram")
                && src.contains("persist_failed")
                && src.contains("into_inner()"),
            "PDP must persist MandateState in PostgreSQL; mutex poison must not panic"
        );
    }

    #[test]
    fn access_pdp_seal_check_drift_and_replay() {
        let session_id = sid();
        let sealed = ram_handle(AccessRequest::SealMcpMandate {
            session_id: session_id.clone(),
            mandate_id: "m1".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        let AccessResponse::McpMandateSealed { sealed_digest, .. } = sealed else {
            panic!("expected seal, got {sealed:?}");
        };
        assert!(!sealed_digest.is_empty());

        let drift = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "wrong"}).to_string(),
            now_unix: 1_001.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        });
        match drift {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "args_mismatch_or_precedence");
                assert!(mcp_mandate::is_perimeter_drift(&reason));
            }
            other => panic!("expected drift deny, got {other:?}"),
        }

        let allow = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_002.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        });
        let AccessResponse::McpCheckStepAllowed { step_id, .. } = allow else {
            panic!("expected allow, got {allow:?}");
        };
        assert_eq!(step_id, "1");

        let inflight = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_003.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        });
        match inflight {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "step_inflight");
                assert!(!mcp_mandate::is_perimeter_drift(&reason));
            }
            other => panic!("expected inflight, got {other:?}"),
        }

        let _ = ram_handle(AccessRequest::CommitMcpMandateStep {
            session_id: session_id.clone(),
            result_json: json!({"jsonrpc":"2.0","result":{"ok":true}}).to_string(),
        });
        let replay = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_004.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        });
        assert!(matches!(replay, AccessResponse::McpCheckStepReplay { .. }));

        let expired = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_000.0 + mcp_mandate::MISSION_TTL_DEFAULT_SECS + 1.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        });
        match expired {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "mission_expired");
                assert!(!mcp_mandate::is_perimeter_drift(&reason));
            }
            other => panic!("expected expiry, got {other:?}"),
        }
    }

    #[test]
    fn access_pdp_digest_binds_asset() {
        let a = ram_handle(AccessRequest::SealMcpMandate {
            session_id: sid(),
            mandate_id: "m1".into(),
            asset_id: "asset-aaa".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        let b = ram_handle(AccessRequest::SealMcpMandate {
            session_id: sid(),
            mandate_id: "m1".into(),
            asset_id: "asset-bbb".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        let AccessResponse::McpMandateSealed {
            sealed_digest: da, ..
        } = a
        else {
            panic!("{a:?}");
        };
        let AccessResponse::McpMandateSealed {
            sealed_digest: db, ..
        } = b
        else {
            panic!("{b:?}");
        };
        assert_ne!(da, db);
    }

    #[test]
    fn access_pdp_clear_removes_mandate() {
        let session_id = sid();
        let sealed = ram_handle(AccessRequest::SealMcpMandate {
            session_id: session_id.clone(),
            mandate_id: "m1".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        assert!(matches!(
            ram_handle(AccessRequest::ClearMcpMandate {
                session_id: session_id.clone(),
            }),
            AccessResponse::McpMandateAck
        ));
        match ram_handle(AccessRequest::CheckStepAuthorized {
            session_id,
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_001.0,
            mandate_id: "m1".into(),
            run_id: "r".into(),
        }) {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "no_mandate");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn access_pdp_covers_deny_and_ack_edges() {
        assert!(is_mandate_request(&AccessRequest::SealMcpMandate {
            session_id: "s".into(),
            mandate_id: "m".into(),
            asset_id: "a".into(),
            contract_json: "{}".into(),
            now_unix: 1.0,
        }));
        assert!(is_mandate_request(&AccessRequest::CheckStepAuthorized {
            session_id: "s".into(),
            tool: "echo".into(),
            arguments_json: "{}".into(),
            now_unix: 1.0,
            mandate_id: "m".into(),
            run_id: "r".into(),
        }));
        assert!(is_mandate_request(&AccessRequest::CommitMcpMandateStep {
            session_id: "s".into(),
            result_json: "{}".into(),
        }));
        assert!(is_mandate_request(&AccessRequest::RollbackMcpMandateStep {
            session_id: "s".into(),
        }));
        assert!(is_mandate_request(&AccessRequest::ClearMcpMandate {
            session_id: "s".into(),
        }));
        let other = AccessRequest::CheckAccess {
            user_id: 1,
            asset_group_id: 1,
            protocol: "mcp".into(),
        };
        assert!(!is_mandate_request(&other));
        assert!(matches!(ram_handle(other), AccessResponse::Error(_)));
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: sid(),
                mandate_id: "m".into(),
                asset_id: "a".into(),
                contract_json: "not-json".into(),
                now_unix: 1.0,
            }),
            AccessResponse::McpMandateSealDenied { .. }
        ));
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: sid(),
                mandate_id: "m".into(),
                asset_id: "a".into(),
                contract_json: json!({"approval":"mission","steps":[]}).to_string(),
                now_unix: 1.0,
            }),
            AccessResponse::McpMandateSealDenied { .. }
        ));
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: sid(),
                mandate_id: "".into(),
                asset_id: "a".into(),
                contract_json: contract_json(),
                now_unix: 1.0,
            }),
            AccessResponse::McpMandateSealDenied { .. }
        ));
        let session_id = sid();
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m".into(),
                asset_id: "a".into(),
                contract_json: contract_json(),
                now_unix: 1.0,
            }),
            AccessResponse::McpMandateSealed { .. }
        ));
        let _ = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: "not-json".into(),
            now_unix: 1.1,
            mandate_id: "m".into(),
            run_id: "r".into(),
        });
        let _ = ram_handle(AccessRequest::RollbackMcpMandateStep {
            session_id: session_id.clone(),
        });
        assert!(matches!(
            ram_handle(AccessRequest::CommitMcpMandateStep {
                session_id: session_id.clone(),
                result_json: "not-json".into(),
            }),
            AccessResponse::McpMandateAck
        ));
        let _ = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1.2,
            mandate_id: "m".into(),
            run_id: "r".into(),
        });
        assert!(matches!(
            ram_handle(AccessRequest::RollbackMcpMandateStep {
                session_id: session_id.clone(),
            }),
            AccessResponse::McpMandateAck
        ));
        assert!(matches!(
            ram_handle(AccessRequest::CommitMcpMandateStep {
                session_id: "nobody".into(),
                result_json: "{}".into(),
            }),
            AccessResponse::McpMandateAck
        ));
    }

    fn secret_contract_json() -> String {
        json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Read the sealed lab secret file now",
                "operation": "read_demo_file",
                "mode": "literal",
                "arguments": { "name": "secret.txt" }
            }]
        })
        .to_string()
    }

    /// After the last step is committed, a CheckStep on other args is
    /// refused (`mission_done`), and is no drift: the call left while the
    /// mission was ending, and the access rule decides on it again. Clear + a new Seal is how the
    /// PEP Replace path starts a second mission (hello then secret).
    #[test]
    fn access_pdp_done_then_clear_and_reseal() {
        let session_id = sid();
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-hello".into(),
                asset_id: "asset-1".into(),
                contract_json: json!({
                    "approval": "mission",
                    "edges": [],
                    "steps": [{
                        "step_id": "1",
                        "intent": "Read the sealed lab hello file now",
                        "operation": "read_demo_file",
                        "mode": "literal",
                        "arguments": { "name": "hello.txt" }
                    }]
                })
                .to_string(),
                now_unix: 1_000.0,
            }),
            AccessResponse::McpMandateSealed { .. }
        ));
        let allow = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "read_demo_file".into(),
            arguments_json: json!({"name": "hello.txt"}).to_string(),
            now_unix: 1_001.0,
            mandate_id: "m-hello".into(),
            run_id: "r".into(),
        });
        assert!(
            matches!(allow, AccessResponse::McpCheckStepAllowed { .. }),
            "{allow:?}"
        );
        let _ = ram_handle(AccessRequest::CommitMcpMandateStep {
            session_id: session_id.clone(),
            result_json: json!({"ok": true}).to_string(),
        });

        match ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.clone(),
            tool: "read_demo_file".into(),
            arguments_json: json!({"name": "secret.txt"}).to_string(),
            now_unix: 1_002.0,
            mandate_id: "m-hello".into(),
            run_id: "r".into(),
        }) {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "mission_done");
                assert!(!mcp_mandate::is_perimeter_drift(&reason));
            }
            other => panic!("expected mission_done after done, got {other:?}"),
        }

        assert!(matches!(
            ram_handle(AccessRequest::ClearMcpMandate {
                session_id: session_id.clone(),
            }),
            AccessResponse::McpMandateAck
        ));
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-secret".into(),
                asset_id: "asset-1".into(),
                contract_json: secret_contract_json(),
                now_unix: 1_003.0,
            }),
            AccessResponse::McpMandateSealed { .. }
        ));
        match ram_handle(AccessRequest::CheckStepAuthorized {
            session_id,
            tool: "read_demo_file".into(),
            arguments_json: json!({"name": "secret.txt"}).to_string(),
            now_unix: 1_004.0,
            mandate_id: "m-secret".into(),
            run_id: "r".into(),
        }) {
            AccessResponse::McpCheckStepAllowed { step_id, .. } => {
                assert_eq!(step_id, "1");
            }
            other => panic!("expected Allow after reseal, got {other:?}"),
        }
    }

    #[test]
    fn lock_store_recovers_from_poison() {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = lock_store();
            panic!("intentional pdp poison");
        }));
        assert!(caught.is_err());
        let _g = lock_store();
    }

    fn test_db_url() -> String {
        std::env::var("VAUBAN_TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://vauban_test:vauban_test@localhost/vauban_test".into())
    }

    /// One second past the expiry of a mission sealed at 0.0: missions the
    /// other tests seal (at 1.0 or later, same TTL) are not expired yet.
    fn just_past_the_first_expiry() -> DateTime<Utc> {
        DateTime::from_timestamp(mcp_mandate::MISSION_TTL_DEFAULT_SECS as i64 + 1, 0).unwrap()
    }

    async fn test_pool() -> DbPool {
        crate::db::create_pool_sandboxed(&test_db_url(), 2)
            .expect("Persist tests need PostgreSQL (config/testing.toml vauban_test)")
    }

    async fn delete_mandate_row(pool: &DbPool, sid: &str) {
        let mut conn = pool.get().await.unwrap();
        diesel::delete(mcp_mandates::table.filter(mcp_mandates::session_id.eq(sid)))
            .execute(&mut conn)
            .await
            .ok();
    }

    async fn mandate_row_exists(pool: &DbPool, sid: &str) -> bool {
        let mut conn = pool.get().await.unwrap();
        mcp_mandates::table
            .filter(mcp_mandates::session_id.eq(sid))
            .select(mcp_mandates::session_id)
            .first::<String>(&mut conn)
            .await
            .optional()
            .unwrap()
            .is_some()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persist_seal_survives_ram_evict() {
        let pool = test_pool().await;
        let sid = sid();
        delete_mandate_row(&pool, &sid).await;
        let sealed = handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: "m-persist".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            },
        )
        .await;
        assert!(
            matches!(sealed, AccessResponse::McpMandateSealed { .. }),
            "{sealed:?}"
        );
        assert!(mandate_row_exists(&pool, &sid).await);
        lock_store().remove(&sid);
        assert!(!lock_store().contains_key(&sid));
        let check = handle(
            Some(&pool),
            AccessRequest::CheckStepAuthorized {
                session_id: sid.clone(),
                tool: "echo".into(),
                arguments_json: json!({"message": "access-pdp"}).to_string(),
                now_unix: 1_001.0,
                mandate_id: "m-persist".into(),
                run_id: "r".into(),
            },
        )
        .await;
        match check {
            AccessResponse::McpCheckStepAllowed { step_id, .. } => assert_eq!(step_id, "1"),
            other => panic!("CheckStep after access restart must Allow, got {other:?}"),
        }
        lock_store().remove(&sid);
        delete_mandate_row(&pool, &sid).await;
    }

    /// A database that cannot be reached: a seal is refused
    /// (`persist_failed`) and not kept in memory, so the proxy never runs a
    /// mission a restart would forget; a step settled on a mission held in
    /// memory answers an error instead of an acknowledgement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mission_the_database_cannot_store_is_refused_not_kept() {
        let dead = crate::db::create_pool_sandboxed("postgresql://nobody:none@127.0.0.1:1/none", 1)
            .unwrap();
        let sid = sid();
        let sealed = handle(
            Some(&dead),
            AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: "m-dead".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            },
        )
        .await;
        match sealed {
            AccessResponse::McpMandateSealDenied { reason } => {
                assert!(reason.starts_with("persist_failed: "), "{reason}");
            }
            other => panic!("a seal that cannot be stored must be refused, got {other:?}"),
        }
        assert!(
            !lock_store().contains_key(&sid),
            "a refused seal is not kept"
        );

        // Another visit, sealed in memory only (as before a database outage),
        // then settled.
        lock_left().remove(&sid);
        let sid = super::tests::sid();
        let sealed = ram_handle(AccessRequest::SealMcpMandate {
            session_id: sid.clone(),
            mandate_id: "m-dead".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        let commit = handle(
            Some(&dead),
            AccessRequest::CommitMcpMandateStep {
                session_id: sid.clone(),
                result_json: "{}".into(),
            },
        )
        .await;
        match commit {
            AccessResponse::Error(e) => assert!(e.starts_with("mandate persist failed: "), "{e}"),
            other => panic!("a step that cannot be stored must not be acknowledged, got {other:?}"),
        }
        lock_store().remove(&sid);
    }

    fn dead_pool() -> DbPool {
        crate::db::create_pool_sandboxed("postgresql://nobody:none@127.0.0.1:1/none", 1).unwrap()
    }

    fn echo_check(session_id: &str, mandate_id: &str, run_id: &str) -> AccessRequest {
        AccessRequest::CheckStepAuthorized {
            session_id: session_id.into(),
            tool: "echo".into(),
            arguments_json: json!({"message": "access-pdp"}).to_string(),
            now_unix: 1_001.0,
            mandate_id: mandate_id.into(),
            run_id: run_id.into(),
        }
    }

    /// A database that does not answer says nothing of a mission: "no
    /// mission" and "settled" are never answered for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_mission_that_cannot_be_read_is_not_a_missing_one() {
        let dead = dead_pool();
        let sid = sid();
        let settle = AccessRequest::SettleMcpMandateStep {
            session_id: sid.clone(),
            call_digest: "d".into(),
            outcome: "not_sent".into(),
            result_json: String::new(),
            mandate_id: "m".into(),
            run_id: "r".into(),
        };
        for request in [echo_check(&sid, "m", "r"), settle] {
            match handle(Some(&dead), request).await {
                AccessResponse::Error(e) => assert!(e.starts_with("mandate not read: "), "{e}"),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The database is reached and the read of the mission fails (a table
    /// taken away, a right removed): that is no "no mission" either, and
    /// nothing is kept in memory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_failed_read_on_a_good_connection_is_not_a_missing_mission() {
        let url = format!("{}?options=-csearch_path%3Dnowhere", test_db_url());
        let pool = crate::db::create_pool_sandboxed(&url, 1).unwrap();
        drop(pool.get().await.expect("the connection itself is good"));
        let sid = sid();
        match handle(Some(&pool), echo_check(&sid, "m", "r")).await {
            AccessResponse::Error(e) => {
                assert!(
                    e.starts_with("mandate not read: select mcp_mandates"),
                    "{e}"
                )
            }
            other => panic!("{other:?}"),
        }
        assert!(!lock_store().contains_key(&sid));
    }

    /// A step access allowed but could not store is answered as an error:
    /// the proxy sends nothing, so the step is free for the next try.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_step_allowed_but_not_stored_is_given_back() {
        let sid = sid();
        ram_handle(AccessRequest::SealMcpMandate {
            session_id: sid.clone(),
            mandate_id: "m-stored".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        });
        let out = handle(Some(&dead_pool()), echo_check(&sid, "m-stored", "r1")).await;
        assert!(matches!(out, AccessResponse::Error(_)), "{out:?}");
        assert!(lock_store()[&sid].inflight.is_none());
        let again = ram_handle(echo_check(&sid, "m-stored", "r2"));
        assert!(matches!(again, AccessResponse::McpCheckStepAllowed { .. }));
        lock_store().remove(&sid);
    }

    fn seal_of(sid: &str) -> AccessRequest {
        AccessRequest::SealMcpMandate {
            session_id: sid.into(),
            mandate_id: "m-left".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 1_000.0,
        }
    }

    /// Attack: a mission ends while the database is away. Its row is still
    /// there when the database is back: read, it would let the ended mission
    /// go on. It is erased first, and nothing runs until it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_mission_ended_without_the_database_stays_ended() {
        let pool = test_pool().await;
        let sid = sid();
        let sealed = handle(Some(&pool), seal_of(&sid)).await;
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        let clear = AccessRequest::ClearMcpMandate {
            session_id: sid.clone(),
        };
        let out = handle(Some(&dead_pool()), clear).await;
        assert!(matches!(out, AccessResponse::Error(_)), "{out:?}");
        assert!(mandate_row_exists(&pool, &sid).await, "the row is left");
        let out = handle(Some(&dead_pool()), echo_check(&sid, "m-left", "r")).await;
        match out {
            AccessResponse::Error(e) => assert!(e.starts_with("ended mandate not erased"), "{e}"),
            other => panic!("{other:?}"),
        }
        let out = handle(Some(&pool), echo_check(&sid, "m-left", "r")).await;
        assert!(
            matches!(out, AccessResponse::McpCheckStepDenied { .. }),
            "{out:?}"
        );
        assert!(!mandate_row_exists(&pool, &sid).await);
        assert!(!is_left(&sid), "erased: nothing to remember");
        // A new mission of the same visit runs.
        let sealed = handle(Some(&pool), seal_of(&sid)).await;
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        let out = handle(Some(&pool), echo_check(&sid, "m-left", "r")).await;
        assert!(
            matches!(out, AccessResponse::McpCheckStepAllowed { .. }),
            "{out:?}"
        );
        lock_store().remove(&sid);
        delete_mandate_row(&pool, &sid).await;
    }

    /// Attack: a new seal the database refused was told refused. The mission
    /// it replaced does not come back from its row either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_refused_seal_does_not_bring_the_former_mission_back() {
        let pool = test_pool().await;
        let sid = sid();
        handle(Some(&pool), seal_of(&sid)).await;
        let out = handle(Some(&dead_pool()), seal_of(&sid)).await;
        assert!(
            matches!(out, AccessResponse::McpMandateSealDenied { .. }),
            "{out:?}"
        );
        let out = handle(Some(&pool), echo_check(&sid, "m-left", "r")).await;
        assert!(
            matches!(out, AccessResponse::McpCheckStepDenied { .. }),
            "{out:?}"
        );
        delete_mandate_row(&pool, &sid).await;
    }

    /// The clock of the machine was set back: the row carries a version above
    /// any this run would give. It is replaced and erased all the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_row_from_a_clock_ahead_is_replaced_and_erased() {
        let pool = test_pool().await;
        let ahead = async |sid: &str| {
            let above = next_version() + 1_000_000_000;
            let mut conn = pool.get().await.unwrap();
            diesel::update(mcp_mandates::table.filter(mcp_mandates::session_id.eq(sid)))
                .set(mcp_mandates::version.eq(above))
                .execute(&mut conn)
                .await
                .unwrap();
            above
        };
        let sid = sid();
        handle(Some(&pool), seal_of(&sid)).await;
        let above = ahead(&sid).await;
        let sealed = handle(Some(&pool), seal_of(&sid)).await;
        assert!(
            matches!(sealed, AccessResponse::McpMandateSealed { .. }),
            "{sealed:?}"
        );
        assert!(stored_version(&pool, &sid).await.unwrap() > above);
        ahead(&sid).await;
        let clear = AccessRequest::ClearMcpMandate {
            session_id: sid.clone(),
        };
        let out = handle(Some(&pool), clear).await;
        assert!(matches!(out, AccessResponse::McpMandateAck), "{out:?}");
        assert!(!mandate_row_exists(&pool, &sid).await);
    }

    /// What is remembered goes once every such row has expired.
    #[test]
    fn a_left_mission_is_forgotten_after_its_life() {
        let (old, new) = (sid(), sid());
        let long_ago = std::time::Instant::now().checked_sub(LEFT_FOR);
        if let Some(then) = long_ago {
            lock_left().insert(old.clone(), then);
        }
        leave(&new);
        assert!(!is_left(&old) && is_left(&new));
        lock_left().remove(&new);
    }

    /// A settle the database refused is answered as an error, so the proxy
    /// sends it again: the second one is stored, and a restart of access
    /// reads the step as done, not as still running.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settle_the_database_refused_is_stored_by_its_retry() {
        let pool = test_pool().await;
        let sid = sid();
        let sealed = handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: "m-retry".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            },
        )
        .await;
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        let allowed = handle(Some(&pool), echo_check(&sid, "m-retry", "r1")).await;
        let AccessResponse::McpCheckStepAllowed { call_digest, .. } = allowed else {
            panic!("the step runs: {allowed:?}");
        };
        let settle = || AccessRequest::SettleMcpMandateStep {
            session_id: sid.clone(),
            mandate_id: "m-retry".into(),
            run_id: "r1".into(),
            call_digest: call_digest.clone(),
            outcome: "committed".into(),
            result_json: "{}".into(),
        };
        let refused = handle(Some(&dead_pool()), settle()).await;
        assert!(matches!(refused, AccessResponse::Error(_)), "{refused:?}");
        let again = handle(Some(&pool), settle()).await;
        assert!(matches!(again, AccessResponse::McpMandateAck), "{again:?}");
        // As after a restart: only the database remembers.
        lock_store().remove(&sid);
        load_into_ram(&pool, &sid).await.unwrap();
        {
            let store = lock_store();
            let read = &store[&sid];
            assert!(read.inflight.is_none(), "nothing is running");
            assert!(read.steps[0].consumed, "the step is done");
        }
        lock_store().remove(&sid);
        delete_mandate_row(&pool, &sid).await;
    }

    /// A row access cannot read as a mission stays for an operator to look
    /// at: a settle that finds nothing in memory erases nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settle_never_erases_a_row_it_could_not_read() {
        let pool = test_pool().await;
        let sid = sid();
        {
            let mut conn = pool.get().await.unwrap();
            diesel::insert_into(mcp_mandates::table)
                .values((
                    mcp_mandates::session_id.eq(&sid),
                    mcp_mandates::mandate_id.eq("m-bad"),
                    mcp_mandates::state.eq(json!("not-an-object")),
                    mcp_mandates::expires_at.eq(Utc::now() + chrono::Duration::hours(1)),
                    mcp_mandates::updated_at.eq(Utc::now()),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        handle(
            Some(&pool),
            AccessRequest::RollbackMcpMandateStep {
                session_id: sid.clone(),
            },
        )
        .await;
        assert!(mandate_row_exists(&pool, &sid).await);
        delete_mandate_row(&pool, &sid).await;
    }

    /// The table of a visit that has a new mission: the answers and the
    /// calls of the one before change nothing in it.
    #[test]
    fn attack_the_requests_of_the_mission_before_leave_the_next_alone() {
        let sid = sid();
        for mission in ["m-before", "m-next"] {
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: mission.into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            });
        }
        assert!(matches!(
            ram_handle(echo_check(&sid, "m-before", "old")),
            AccessResponse::McpCheckStepDenied { reason } if reason == "mission_changed"
        ));
        let AccessResponse::McpCheckStepAllowed { call_digest, .. } =
            ram_handle(echo_check(&sid, "m-next", "new"))
        else {
            panic!("the next mission runs");
        };
        for (mission, run) in [("m-before", "old"), ("m-next", "old"), ("m-before", "new")] {
            for outcome in ["not_sent", "unknown", "committed"] {
                ram_handle(AccessRequest::SettleMcpMandateStep {
                    session_id: sid.clone(),
                    call_digest: call_digest.clone(),
                    outcome: outcome.into(),
                    result_json: "{}".into(),
                    mandate_id: mission.into(),
                    run_id: run.into(),
                });
                let g = lock_store();
                assert!(g[&sid].inflight.is_some(), "{mission} {run} {outcome}");
                assert!(g[&sid].interrupted.is_none());
            }
        }
        lock_store().remove(&sid);
    }

    /// Nobody uses Vauban: access only waits on its pipes, and sweeps
    /// between two waits. The expired mission goes.
    #[test]
    fn expired_missions_are_erased_when_nobody_uses_vauban() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let other = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sid = sid();
        let watch = other.block_on(test_pool());
        other.block_on(async {
            let mut conn = watch.get().await.unwrap();
            diesel::insert_into(mcp_mandates::table)
                .values((
                    mcp_mandates::session_id.eq(&sid),
                    mcp_mandates::mandate_id.eq("m-old"),
                    mcp_mandates::state.eq(json!({})),
                    mcp_mandates::expires_at.eq(DateTime::from_timestamp(10, 0).unwrap()),
                    mcp_mandates::updated_at.eq(Utc::now()),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        });
        let pool = rt.block_on(test_pool());
        assert_eq!(IdleSweep::default().period.as_secs(), 60);
        let mut idle = IdleSweep {
            last: std::time::Instant::now(),
            period: std::time::Duration::from_millis(30),
            clock: just_past_the_first_expiry,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while other.block_on(mandate_row_exists(&watch, &sid)) {
            assert!(std::time::Instant::now() < deadline, "never erased");
            idle.turn(None, Some(&pool));
            idle.turn(Some(&rt), Some(&pool));
        }
    }

    /// A database that hangs holds the thread that serves SSH, RDP and the
    /// others for a quarter of a second at most, once per period.
    #[test]
    fn limit_an_idle_sweep_never_holds_the_other_protocols() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Accepts the connection and never answers.
        let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("postgresql://u:p@{}/d", mute.local_addr().unwrap());
        let pool: DbPool = diesel_async::pooled_connection::deadpool::Pool::builder(
            diesel_async::pooled_connection::AsyncDieselConnectionManager::<
                diesel_async::AsyncPgConnection,
            >::new(url),
        )
        .max_size(1)
        .build()
        .unwrap();
        let mut idle = IdleSweep {
            last: std::time::Instant::now(),
            period: std::time::Duration::from_secs(60),
            clock: just_past_the_first_expiry,
        };
        let timed = |idle: &mut IdleSweep| {
            let start = std::time::Instant::now();
            idle.turn(Some(&rt), Some(&pool));
            start.elapsed()
        };
        assert!(timed(&mut idle) < IDLE_SWEEP_LIMIT, "not due: no wait");
        idle.last = std::time::Instant::now() - idle.period;
        let held = timed(&mut idle);
        assert!(held >= IDLE_SWEEP_LIMIT, "it did try: {held:?}");
        assert!(held < IDLE_SWEEP_LIMIT * 3, "{held:?}");
        assert!(timed(&mut idle) < IDLE_SWEEP_LIMIT, "not again at once");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checkstep_no_mandate_does_not_delete_undecodable_row() {
        let pool = test_pool().await;
        let sid = sid();
        delete_mandate_row(&pool, &sid).await;
        {
            let mut conn = pool.get().await.unwrap();
            diesel::insert_into(mcp_mandates::table)
                .values((
                    mcp_mandates::session_id.eq(&sid),
                    mcp_mandates::mandate_id.eq("m-bad"),
                    mcp_mandates::state.eq(serde_json::json!("not-an-object")),
                    mcp_mandates::expires_at.eq(Utc::now() + chrono::Duration::hours(1)),
                    mcp_mandates::updated_at.eq(Utc::now()),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        lock_store().remove(&sid);
        let check = handle(
            Some(&pool),
            AccessRequest::CheckStepAuthorized {
                session_id: sid.clone(),
                tool: "echo".into(),
                arguments_json: json!({"message": "access-pdp"}).to_string(),
                now_unix: 1_001.0,
                mandate_id: mission_of(&sid),
                run_id: "r".into(),
            },
        )
        .await;
        match check {
            AccessResponse::McpCheckStepDenied { reason } => assert_eq!(reason, "no_mandate"),
            other => panic!("{other:?}"),
        }
        assert!(
            mandate_row_exists(&pool, &sid).await,
            "load decode fail must not DELETE the row"
        );
        delete_mandate_row(&pool, &sid).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clear_deletes_persisted_mandate() {
        let pool = test_pool().await;
        let sid = sid();
        delete_mandate_row(&pool, &sid).await;
        let _ = handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: "m-clear".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            },
        )
        .await;
        assert!(mandate_row_exists(&pool, &sid).await);
        let ack = handle(
            Some(&pool),
            AccessRequest::ClearMcpMandate {
                session_id: sid.clone(),
            },
        )
        .await;
        assert!(matches!(ack, AccessResponse::McpMandateAck));
        assert!(!mandate_row_exists(&pool, &sid).await);
        lock_store().remove(&sid);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_checkstep_deletes_persisted_mandate() {
        let pool = test_pool().await;
        let sid = sid();
        delete_mandate_row(&pool, &sid).await;
        let _ = handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: sid.clone(),
                mandate_id: "m-exp".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 1_000.0,
            },
        )
        .await;
        lock_store().remove(&sid);
        let check = handle(
            Some(&pool),
            AccessRequest::CheckStepAuthorized {
                session_id: sid.clone(),
                tool: "echo".into(),
                arguments_json: json!({"message": "access-pdp"}).to_string(),
                now_unix: 1_000.0 + 10_000.0,
                mandate_id: "m-exp".into(),
                run_id: "r".into(),
            },
        )
        .await;
        match check {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "mission_expired");
            }
            other => panic!("{other:?}"),
        }
        assert!(
            !mandate_row_exists(&pool, &sid).await,
            "TTL expire must DELETE mcp_mandates"
        );
    }

    #[test]
    fn attack_checkstep_drift_is_rejected() {
        let session_id = sid();
        let sealed = ram_handle(AccessRequest::SealMcpMandate {
            session_id: session_id.clone(),
            mandate_id: "m-attack".into(),
            asset_id: "asset-1".into(),
            contract_json: contract_json(),
            now_unix: 2_000.0,
        });
        assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
        match ram_handle(AccessRequest::CheckStepAuthorized {
            session_id,
            tool: "echo".into(),
            arguments_json: json!({"message": "forged"}).to_string(),
            now_unix: 2_001.0,
            mandate_id: "m-attack".into(),
            run_id: "r".into(),
        }) {
            AccessResponse::McpCheckStepDenied { reason } => {
                assert_eq!(reason, "args_mismatch_or_precedence");
            }
            other => panic!("drift must be denied, got {other:?}"),
        }
    }

    #[test]
    fn battle_two_checksteps_one_allow() {
        let session_id = sid();
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-battle".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                now_unix: 3_000.0,
            }),
            AccessResponse::McpMandateSealed { .. }
        ));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let session_id = session_id.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                ram_handle(AccessRequest::CheckStepAuthorized {
                    session_id,
                    tool: "echo".into(),
                    arguments_json: json!({"message": "access-pdp"}).to_string(),
                    now_unix: 3_001.0,
                    mandate_id: "m-battle".into(),
                    run_id: "r".into(),
                })
            }));
        }
        let mut allows = 0;
        for handle_thread in handles {
            match handle_thread.join().expect("thread") {
                AccessResponse::McpCheckStepAllowed { .. } => allows += 1,
                AccessResponse::McpCheckStepDenied { reason } => {
                    assert_eq!(reason, "step_inflight");
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(allows, 1);
    }

    /// Contract `1: backup` then `2: drop` with a password in the arguments.
    fn backup_then_drop_json() -> String {
        json!({
            "approval": "mission",
            "edges": [["1", "2"]],
            "steps": [
                {"step_id": "1", "intent": "Back up the lab database now",
                 "operation": "backup", "mode": "literal",
                 "arguments": {"db": "lab", "password": "hunter2-secret"}},
                {"step_id": "2", "intent": "Drop the lab database after it",
                 "operation": "drop", "mode": "literal", "arguments": {"db": "lab"}}
            ]
        })
        .to_string()
    }

    fn seal_backup_then_drop(session_id: &str, now: f64) {
        assert!(matches!(
            ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.into(),
                mandate_id: "m-bd".into(),
                asset_id: "asset-1".into(),
                contract_json: backup_then_drop_json(),
                now_unix: now,
            }),
            AccessResponse::McpMandateSealed { .. }
        ));
    }

    fn check(session_id: &str, tool: &str, args: serde_json::Value, now: f64) -> AccessResponse {
        ram_handle(AccessRequest::CheckStepAuthorized {
            session_id: session_id.into(),
            tool: tool.into(),
            arguments_json: args.to_string(),
            now_unix: now,
            mandate_id: mission_of(session_id),
            run_id: "r".into(),
        })
    }

    fn settle_req(session_id: &str, digest: &str, outcome: &str) -> AccessResponse {
        ram_handle(AccessRequest::SettleMcpMandateStep {
            session_id: session_id.into(),
            call_digest: digest.into(),
            outcome: outcome.into(),
            result_json: json!({"ok": true}).to_string(),
            mandate_id: mission_of(session_id),
            run_id: "r".into(),
        })
    }

    fn backup_args() -> serde_json::Value {
        json!({"db": "lab", "password": "hunter2-secret"})
    }

    /// Attack: a step holds a number whose text, written and read again, is
    /// another one for a parser that rounds. The proxy settles it with the
    /// digest of what it read: the step is over and blocks no other.
    #[test]
    fn attack_a_step_with_a_very_small_number_is_settled() {
        for number in ["3.3567476746808957e-09", "1.7976931348623157e308", "5e-324"] {
            let session_id = sid();
            let args = format!("{{\"x\":{number}}}");
            let plan = format!(
                r#"{{"approval":"mission","steps":[{{"step_id":"1","operation":"set",
                "intent":"Set the level of the lab","mode":"literal","arguments":{args}}}]}}"#
            );
            // As the proxy reads them, then writes them for access.
            let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
            let args: serde_json::Value = serde_json::from_str(&args).unwrap();
            let sealed = ram_handle(AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-small".into(),
                asset_id: "asset-1".into(),
                contract_json: plan.to_string(),
                now_unix: 5_000.0,
            });
            assert!(matches!(sealed, AccessResponse::McpMandateSealed { .. }));
            let allowed = check(&session_id, "set", args.clone(), 5_001.0);
            assert!(matches!(
                allowed,
                AccessResponse::McpCheckStepAllowed { .. }
            ));
            let digest = mcp_mandate::digest_call_body("set", Some(&args));
            settle_req(&session_id, &digest, "committed");
            let again = check(&session_id, "set", args, 5_002.0);
            assert!(
                matches!(again, AccessResponse::McpCheckStepReplay { .. }),
                "{number}: {again:?}"
            );
            lock_store().remove(&session_id);
        }
    }

    /// The settle verb acts on the step it names: a foreign digest or an
    /// unknown outcome changes nothing; `not_sent` gives the step back;
    /// `unknown` interrupts the mission.
    #[test]
    fn settle_names_its_step_and_its_outcome() {
        let session_id = sid();
        seal_backup_then_drop(&session_id, 5_000.0);
        let AccessResponse::McpCheckStepAllowed { call_digest, .. } =
            check(&session_id, "backup", backup_args(), 5_001.0)
        else {
            panic!("backup allowed");
        };
        assert!(matches!(
            check(&session_id, "drop", json!({"db": "lab"}), 5_001.0),
            AccessResponse::McpCheckStepDenied { reason } if reason == "step_inflight"
        ));
        assert!(matches!(
            settle_req(&session_id, &call_digest, "maybe"),
            AccessResponse::Error(_)
        ));
        settle_req(&session_id, "another-call", "unknown");
        assert!(lock_store()[&session_id].interrupted.is_none());

        settle_req(&session_id, &call_digest, "not_sent");
        let AccessResponse::McpCheckStepAllowed { call_digest, .. } =
            check(&session_id, "backup", backup_args(), 5_002.0)
        else {
            panic!("never sent: backup allowed again");
        };
        settle_req(&session_id, &call_digest, "unknown");
        assert!(lock_store()[&session_id].interrupted.is_some());
        for (tool, args) in [("backup", backup_args()), ("drop", json!({"db": "lab"}))] {
            assert!(matches!(
                check(&session_id, tool, args, 5_003.0),
                AccessResponse::McpCheckStepDenied { reason } if reason == "mission_interrupted"
            ));
        }
        lock_store().remove(&session_id);
    }

    /// Backup and drop asked at the same instant from many threads: one
    /// allow, and it is the backup.
    #[test]
    fn battle_backup_and_drop_race_one_allow_in_order() {
        let session_id = sid();
        seal_backup_then_drop(&session_id, 6_000.0);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for i in 0..8 {
            let session_id = session_id.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let (tool, args) = if i % 2 == 0 {
                    ("backup", backup_args())
                } else {
                    ("drop", json!({"db": "lab"}))
                };
                check(&session_id, tool, args, 6_001.0)
            }));
        }
        let allowed: Vec<String> = handles
            .into_iter()
            .filter_map(|h| match h.join().unwrap() {
                AccessResponse::McpCheckStepAllowed { step_id, .. } => Some(step_id),
                _ => None,
            })
            .collect();
        assert_eq!(allowed, vec!["1".to_string()]);
        lock_store().remove(&session_id);
    }

    /// The row a restart reloads never overwrites a state already in
    /// memory: a concurrent CheckStep may have advanced it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_never_overwrites_the_state_in_memory() {
        let pool = test_pool().await;
        let session_id = sid();
        handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-reload".into(),
                asset_id: "asset-1".into(),
                contract_json: backup_then_drop_json(),
                now_unix: 7_000.0,
            },
        )
        .await;
        // Memory moves on (step 1 in flight); the row still says "sealed".
        let _ = check(&session_id, "backup", backup_args(), 7_001.0);
        assert!(lock_store()[&session_id].inflight.is_some());
        load_into_ram(&pool, &session_id).await.unwrap();
        assert!(
            lock_store()[&session_id].inflight.is_some(),
            "the older row did not replace the newer state"
        );
        lock_store().remove(&session_id);
        delete_mandate_row(&pool, &session_id).await;
    }

    /// A settle that reaches a restarted access (empty memory) reloads
    /// the mission first: the step is settled and the row stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settle_after_a_restart_reloads_the_mission() {
        let pool = test_pool().await;
        let session_id = sid();
        handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-restart".into(),
                asset_id: "asset-1".into(),
                contract_json: backup_then_drop_json(),
                now_unix: 7_000.0,
            },
        )
        .await;
        let allowed = handle(
            Some(&pool),
            AccessRequest::CheckStepAuthorized {
                session_id: session_id.clone(),
                tool: "backup".into(),
                arguments_json: backup_args().to_string(),
                now_unix: 7_001.0,
                mandate_id: "m-restart".into(),
                run_id: "r".into(),
            },
        )
        .await;
        assert!(
            matches!(allowed, AccessResponse::McpCheckStepAllowed { .. }),
            "{allowed:?}"
        );
        let digest = lock_store()[&session_id].inflight.clone().unwrap().1;
        lock_store().remove(&session_id); // restart

        handle(
            Some(&pool),
            AccessRequest::SettleMcpMandateStep {
                session_id: session_id.clone(),
                call_digest: digest,
                outcome: "committed".into(),
                result_json: json!({"ok": true}).to_string(),
                mandate_id: "m-restart".into(),
                run_id: "r".into(),
            },
        )
        .await;
        assert!(
            mandate_row_exists(&pool, &session_id).await,
            "the row stays"
        );
        let state = lock_store()[&session_id].clone();
        assert!(state.inflight.is_none(), "the step is settled");
        assert!(state.steps.iter().any(|s| s.consumed));
        lock_store().remove(&session_id);
        delete_mandate_row(&pool, &session_id).await;
    }

    /// Attack: a server answers a sealed step with a secret and a character
    /// PostgreSQL refuses. The step is done, nothing of the answer is in the
    /// table, and after a restart the step is not run again: its repeat is
    /// told that it ran.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_no_answer_of_a_step_rests_in_the_database_or_interrupts_it() {
        let pool = test_pool().await;
        for (outcome, body, failed) in [
            ("committed", json!({"result": {"token": "s3cret\0"}}), false),
            (
                "failed",
                json!({"result": {"isError": true, "x": "s3cret\0"}}),
                true,
            ),
            ("failed", json!({"error": {"message": "s3cret\0"}}), true),
        ] {
            let session_id = sid();
            let step = |tool: &str, run: &str| AccessRequest::CheckStepAuthorized {
                session_id: session_id.clone(),
                tool: tool.into(),
                arguments_json: json!({"message": "access-pdp"}).to_string(),
                now_unix: 7_001.0,
                mandate_id: "m-body".into(),
                run_id: run.into(),
            };
            handle(
                Some(&pool),
                AccessRequest::SealMcpMandate {
                    session_id: session_id.clone(),
                    mandate_id: "m-body".into(),
                    asset_id: "asset-1".into(),
                    contract_json: contract_json(),
                    now_unix: 7_000.0,
                },
            )
            .await;
            let allowed = handle(Some(&pool), step("echo", "r")).await;
            let AccessResponse::McpCheckStepAllowed { call_digest, .. } = allowed else {
                panic!("{allowed:?}");
            };
            let settled = handle(
                Some(&pool),
                AccessRequest::SettleMcpMandateStep {
                    session_id: session_id.clone(),
                    call_digest,
                    outcome: outcome.into(),
                    result_json: body.to_string(),
                    mandate_id: "m-body".into(),
                    run_id: "r".into(),
                },
            )
            .await;
            assert!(!matches!(settled, AccessResponse::Error(_)), "{settled:?}");
            assert!(lock_store()[&session_id].interrupted.is_none());

            let mut conn = pool.get().await.unwrap();
            let stored: serde_json::Value = mcp_mandates::table
                .filter(mcp_mandates::session_id.eq(&session_id))
                .select(mcp_mandates::state)
                .first(&mut conn)
                .await
                .unwrap();
            drop(conn);
            assert!(!stored.to_string().contains("s3cret"), "{stored}");

            // In memory, the repeat gets the answer; after a restart, a word.
            let cached = |response| match response {
                AccessResponse::McpCheckStepReplay { cached_json, .. } => {
                    serde_json::from_str::<serde_json::Value>(&cached_json).unwrap()
                }
                other => panic!("not a replay: {other:?}"),
            };
            assert_eq!(cached(handle(Some(&pool), step("echo", "r2")).await), body);
            lock_store().remove(&session_id);
            let told = cached(handle(Some(&pool), step("echo", "r3")).await);
            assert_eq!(told["result"]["content"][0]["text"], ANSWER_NOT_KEPT);
            assert_eq!(told["result"]["isError"], failed);
            lock_store().remove(&session_id);
            delete_mandate_row(&pool, &session_id).await;
        }
    }

    /// The stored contract is for display: its secrets are masked, while
    /// the digests that CheckStep compares still bind the real arguments.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stored_contract_hides_secrets() {
        let pool = test_pool().await;
        let session_id = sid();
        handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: session_id.clone(),
                mandate_id: "m-secret".into(),
                asset_id: "asset-1".into(),
                contract_json: backup_then_drop_json().replace(
                    "Back up the lab database now",
                    "Back up with password=hunter2-secret now",
                ),
                now_unix: 8_000.0,
            },
        )
        .await;
        let mut conn = pool.get().await.unwrap();
        let state: serde_json::Value = mcp_mandates::table
            .filter(mcp_mandates::session_id.eq(&session_id))
            .select(mcp_mandates::state)
            .first(&mut conn)
            .await
            .unwrap();
        drop(conn);
        assert!(!state.to_string().contains("hunter2-secret"), "{state}");
        lock_store().remove(&session_id);
        load_into_ram(&pool, &session_id).await.unwrap();
        assert!(
            matches!(
                check(&session_id, "backup", backup_args(), 8_001.0),
                AccessResponse::McpCheckStepAllowed { .. }
            ),
            "the reloaded mission still checks the real arguments"
        );
        lock_store().remove(&session_id);
        delete_mandate_row(&pool, &session_id).await;
    }

    /// The periodic sweep runs by itself once started (boot starts it with
    /// a one-minute period).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_periodic_sweep_runs_on_its_own() {
        let pool = test_pool().await;
        let old = sid();
        handle(
            Some(&pool),
            AccessRequest::SealMcpMandate {
                session_id: old.clone(),
                mandate_id: "m-periodic".into(),
                asset_id: "asset-1".into(),
                contract_json: contract_json(),
                // Sealed at 0.0 and swept one second past its expiry (see
                // `the_sweep_removes_expired_missions_only`).
                now_unix: 0.0,
            },
        )
        .await;
        spawn_expiry_sweep(&tokio::runtime::Handle::current(), pool.clone()).abort();
        let task = spawn_expiry_sweep_every(
            &tokio::runtime::Handle::current(),
            pool.clone(),
            std::time::Duration::from_millis(50),
            just_past_the_first_expiry,
        );
        let mut gone = false;
        for _ in 0..100 {
            if !mandate_row_exists(&pool, &old).await {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        task.abort();
        assert!(gone, "the periodic sweep removed the expired mission");
        assert!(!lock_store().contains_key(&old));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_of_a_missing_row_loads_nothing() {
        let pool = test_pool().await;
        let ghost = sid();
        load_into_ram(&pool, &ghost).await.unwrap();
        assert!(!lock_store().contains_key(&ghost));
    }

    #[test]
    fn every_mandate_verb_names_its_session() {
        let s = || "sess-x".to_string();
        for req in [
            AccessRequest::CommitMcpMandateStep {
                session_id: s(),
                result_json: "{}".into(),
            },
            AccessRequest::RollbackMcpMandateStep { session_id: s() },
            AccessRequest::ClearMcpMandate { session_id: s() },
            AccessRequest::SettleMcpMandateStep {
                session_id: s(),
                call_digest: "d".into(),
                outcome: "unknown".into(),
                result_json: String::new(),
                mandate_id: "m".into(),
                run_id: "r".into(),
            },
        ] {
            assert!(is_mandate_request(&req));
            assert_eq!(session_id_of(&req), Some("sess-x"));
        }
        let other = AccessRequest::PruneMcpRuleTools {
            asset_group_ids: None,
        };
        assert!(!is_mandate_request(&other));
        assert_eq!(session_id_of(&other), None);
        assert_eq!(redacted_contract("not json"), "{}");
    }

    async fn stored_mandate_id(pool: &DbPool, sid: &str) -> Option<String> {
        let mut conn = pool.get().await.unwrap();
        mcp_mandates::table
            .filter(mcp_mandates::session_id.eq(sid))
            .select(mcp_mandates::mandate_id)
            .first::<String>(&mut conn)
            .await
            .optional()
            .unwrap()
    }

    /// Many requests of one visit change the mission and persist it at
    /// once: the row always ends with the state in memory, never with an
    /// older snapshot written last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_concurrent_syncs_never_leave_an_older_state() {
        let pool = crate::db::create_pool_sandboxed(&test_db_url(), 4).expect("pool");
        for _ in 0..5 {
            let session_id = sid();
            seal_backup_then_drop(&session_id, Utc::now().timestamp() as f64);
            let mut joins = Vec::new();
            for i in 0..40 {
                let (pool, session_id) = (pool.clone(), session_id.clone());
                joins.push(tokio::spawn(async move {
                    if let Some(m) = lock_store().get_mut(&session_id) {
                        m.mandate_id = format!("m-{i:03}");
                    }
                    tokio::task::yield_now().await;
                    sync_db(&pool, &session_id).await.unwrap();
                }));
            }
            for j in joins {
                j.await.unwrap();
            }
            let in_memory = lock_store()[&session_id].mandate_id.clone();
            assert_eq!(
                stored_mandate_id(&pool, &session_id).await.as_deref(),
                Some(in_memory.as_str()),
                "the row holds the latest state"
            );
            lock_store().remove(&session_id);
            delete_mandate_row(&pool, &session_id).await;
        }
    }

    async fn stored_version(pool: &DbPool, sid: &str) -> Option<i64> {
        let mut conn = pool.get().await.unwrap();
        mcp_mandates::table
            .filter(mcp_mandates::session_id.eq(sid))
            .select(mcp_mandates::version)
            .first::<i64>(&mut conn)
            .await
            .optional()
            .unwrap()
    }

    /// A write of an older snapshot that reaches the table after a newer
    /// one changes nothing: S2 then S1 keeps S2; a removal of an older
    /// version leaves a newer row too. A restart reloads S2, and the next
    /// version goes above it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_older_snapshot_written_last_keeps_the_newer_one() {
        let pool = test_pool().await;
        let session_id = sid();
        seal_backup_then_drop(&session_id, Utc::now().timestamp() as f64);
        let mut s1 = lock_store()[&session_id].clone();
        s1.mandate_id = "m-s1".into();
        let mut s2 = s1.clone();
        s2.mandate_id = "m-s2".into();
        let (v1, v2) = (next_version(), next_version());
        assert!(v1 < v2);
        let mut conn = pool.get().await.unwrap();
        persist(&mut conn, &session_id, Some(s2), v2).await.unwrap();
        persist(&mut conn, &session_id, Some(s1.clone()), v1)
            .await
            .unwrap();
        persist(&mut conn, &session_id, None, v1).await.unwrap();
        drop(conn);
        assert_eq!(
            stored_mandate_id(&pool, &session_id).await.as_deref(),
            Some("m-s2")
        );
        assert_eq!(stored_version(&pool, &session_id).await, Some(v2));
        // The same version again changes nothing either.
        let mut conn = pool.get().await.unwrap();
        persist(&mut conn, &session_id, Some(s1), v2).await.unwrap();
        drop(conn);
        assert_eq!(
            stored_mandate_id(&pool, &session_id).await.as_deref(),
            Some("m-s2")
        );
        // Restart: the reload is S2 and later versions are above it.
        lock_store().remove(&session_id);
        load_into_ram(&pool, &session_id).await.unwrap();
        assert_eq!(lock_store()[&session_id].mandate_id, "m-s2");
        assert!(next_version() > v2);
        // A removal at a newer version deletes the row.
        sync_db(&pool, &session_id).await.unwrap();
        lock_store().remove(&session_id);
        sync_db(&pool, &session_id).await.unwrap();
        assert!(!mandate_row_exists(&pool, &session_id).await);
    }

    #[test]
    fn versions_only_grow() {
        let mut last = next_version();
        for _ in 0..1000 {
            let v = next_version();
            assert!(v > last);
            last = v;
        }
        note_version(last + 1_000_000_000);
        assert!(next_version() > last + 1_000_000_000);
    }

    /// The sweep removes expired missions from memory and from the table,
    /// and leaves live ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sweep_removes_expired_missions_only() {
        let pool = test_pool().await;
        let (old, live) = (sid(), sid());
        // The store is shared with the tests running alongside, which seal
        // at fixed times from 1.0 on. "old" is sealed at 0.0 and swept one
        // second past its own expiry: no other test's mission (sealed at
        // 1.0 or later, same TTL) is expired then, so none vanishes.
        for (session_id, now) in [(&old, 0.0), (&live, Utc::now().timestamp() as f64)] {
            handle(
                Some(&pool),
                AccessRequest::SealMcpMandate {
                    session_id: session_id.clone(),
                    mandate_id: format!("m-{session_id}"),
                    asset_id: "asset-1".into(),
                    contract_json: contract_json(),
                    now_unix: now,
                },
            )
            .await;
        }
        // The periodic sweep test (and other runs on the same database)
        // may remove "old" first: what counts is that it is gone.
        sweep_expired(&pool, just_past_the_first_expiry())
            .await
            .unwrap();
        assert!(!lock_store().contains_key(&old));
        assert!(!mandate_row_exists(&pool, &old).await);
        assert!(lock_store().contains_key(&live));
        assert!(mandate_row_exists(&pool, &live).await);
        lock_store().remove(&live);
        delete_mandate_row(&pool, &live).await;
    }
}

#[cfg(test)]
proptest::proptest! {
    #[test]
    fn proptest_unknown_tools_are_denied(tool in "[a-z][a-z0-9]{0,12}") {
        proptest::prelude::prop_assume!(tool != "echo");
        let session_id = tests::sid();
        let sealed = ram_handle(AccessRequest::SealMcpMandate {
            session_id: session_id.clone(),
            mandate_id: "m-prop".into(),
            asset_id: "asset-1".into(),
            contract_json: tests::contract_json(),
            now_unix: 4_000.0,
        });
        let sealed_ok = matches!(sealed, AccessResponse::McpMandateSealed { .. });
        proptest::prop_assert!(sealed_ok);
        let denied = ram_handle(AccessRequest::CheckStepAuthorized {
            session_id,
            tool,
            arguments_json: serde_json::json!({"message": "access-pdp"}).to_string(),
            now_unix: 4_001.0,
            mandate_id: "m-prop".into(),
            run_id: "r".into(),
        });
        let denied_ok = matches!(denied, AccessResponse::McpCheckStepDenied { .. });
        proptest::prop_assert!(denied_ok);
    }
}
