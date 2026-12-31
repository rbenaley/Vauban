//! Comparing an MCP server's tool cards with the approved copies.
//!
//! [`server_watch`](crate::server_watch) decides *when*; this module reads
//! the server's list through a live visit (one per caller when visits
//! forward their caller's identity), quarantines what changed, and
//! reports it. Comparisons start from a signal: a change announced by the
//! server, the first `initialize` of each visit, or every
//! [`COMPARE_PERIOD`](crate::server_watch::COMPARE_PERIOD) while a visit of
//! the server is open. They catch an honest server that changes; against a
//! hostile server, the modes, HITL and missions protect.

use super::*;

/// Most `tools/list` pages one comparison reads before giving up.
pub(crate) const MAX_COMPARE_PAGES: usize = 32;

/// A signal for the server of `sess`. Compares at most once a minute per
/// server; signals inside the minute are grouped. `true` when the signal
/// started or planned a comparison (and was written to `sess`'s JSONL).
pub(crate) fn raise_signal(
    state: &GatewayState,
    sess: &Session,
    signal: server_watch::Signal,
) -> bool {
    let Some(asset) = sess.asset_id.clone().filter(|a| !a.is_empty()) else {
        return false;
    };
    let verdict = state
        .server_watch
        .signal(&asset, signal, std::time::Instant::now());
    let noisy = verdict
        .noisy
        .then(|| (sess.session_id.clone(), sess.user_id.clone()));
    let at = match verdict.action {
        server_watch::Action::Grouped => None,
        server_watch::Action::CompareNow => Some(None),
        server_watch::Action::CompareAt(t) => Some(Some(t)),
    };
    if noisy.is_none() && at.is_none() {
        // Grouped into a planned comparison: a signal costs no more.
        return false;
    }
    let planned = at.is_some();
    if at.is_some()
        && let Err(e) = state.audit.record_method(
            &sess.session_id,
            "mcp_server_signal",
            json!({ "signal": signal.as_str() }),
        )
    {
        warn!(session_id = %sess.session_id, error = %e, "MCP server signal not written to the audit");
    }
    let state = state.clone();
    tokio::spawn(async move {
        if let Some((session_id, user_id)) = noisy {
            warn!(session_id = %session_id, asset_id = %asset, "MCP server sends change signals in bursts");
            if let Err(e) = state
                .audit
                .record_server_noisy(
                    &session_id,
                    user_id.as_deref(),
                    &asset,
                    server_watch::NOISY_SIGNALS_PER_MINUTE,
                )
                .await
            {
                warn!(session_id = %session_id, error = %e, "noisy MCP server not accepted by the audit pipe");
            }
        }
        let Some(at) = at else {
            return;
        };
        if let Some(t) = at {
            tokio::time::sleep_until(t.into()).await;
            state.server_watch.fire(&asset, std::time::Instant::now());
        }
        compare_server_cards(&state, &asset).await;
    });
    planned
}

/// What a comparison found is written to the JSONL of every visit it
/// compared, not only the one it read through: each visit's recording
/// shows when its server was checked.
pub(crate) fn record_on_visits(
    state: &GatewayState,
    visits: &[Session],
    event: &str,
    payload: &Value,
) {
    for v in visits {
        if let Err(e) = state
            .audit
            .record_method(&v.session_id, event, payload.clone())
        {
            warn!(session_id = %v.session_id, error = %e, "MCP comparison event not written to the audit");
        }
    }
}

/// A comparison planned again: the signal goes to every visit compared.
fn retry_on_visits(state: &GatewayState, visits: &[Session]) {
    if raise_signal(state, &visits[0], server_watch::Signal::Retry) {
        record_on_visits(
            state,
            &visits[1..],
            "mcp_server_signal",
            &json!({ "signal": server_watch::Signal::Retry.as_str() }),
        );
    }
}

/// Compare the cards of `asset` every [`GatewayState::compare_period`]
/// while a visit of it is open (suspended included), one task per server.
/// A visit opened as the task ends finds it still marked running; the task
/// looks again after clearing its mark, and keeps going for that visit.
pub(crate) fn watch_periodically(state: &GatewayState, asset: &str) {
    if !state.server_watch.start_periodic(asset) {
        return;
    }
    let state = state.clone();
    let asset = asset.to_string();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(state.compare_period).await;
            state.server_watch.note_periodic_turn();
            if let Some(v) = live_visits_of(&state, &asset).first() {
                raise_signal(&state, v, server_watch::Signal::Periodic);
                continue;
            }
            if has_open_visits(&state, &asset) || resumes_watch(&state, &asset) {
                // Only suspended visits (nothing to read through now), or
                // one opened as the task was stopping: keep watching.
                continue;
            }
            break;
        }
        info!(asset_id = %asset, "no visit of the MCP server left; periodic comparison stops");
    });
}

/// The periodic task of `asset` stops, unless a visit opened meanwhile
/// (it found the task still marked running): then it goes on (`true`).
pub(crate) fn resumes_watch(state: &GatewayState, asset: &str) -> bool {
    state.server_watch.stop_periodic(asset);
    has_open_visits(state, asset) && state.server_watch.start_periodic(asset)
}

/// A visit of `asset` that has not ended nor expired (suspended included).
fn has_open_visits(state: &GatewayState, asset: &str) -> bool {
    let now = unix_now();
    state
        .lock_inner()
        .sessions
        .values()
        .any(|s| s.asset_id.as_deref() == Some(asset) && !s.terminated && now <= s.expires_at)
}

/// Live visits of `asset` that can still reach the server: not ended,
/// not expired (the sweep may not have seen it yet), not paused.
pub(crate) fn live_visits_of(state: &GatewayState, asset: &str) -> Vec<Session> {
    let now = unix_now();
    let g = state.lock_inner();
    let mut v: Vec<Session> = g
        .sessions
        .values()
        .filter(|s| {
            s.asset_id.as_deref() == Some(asset)
                && !s.terminated
                && !s.suspended
                && now <= s.expires_at
        })
        .map(Session::clone_snapshot)
        .collect();
    v.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    v
}

/// Comparisons that may run at once in the whole proxy: with
/// [`MAX_COMPARE_MEMORY`], at most 256 MiB of servers' lists in memory.
pub(crate) const COMPARE_CONCURRENCY: usize = 4;
/// Longest one comparison may read before it has failed.
pub(crate) const COMPARE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Most bytes of tool cards one comparison reads, all pages together.
pub(crate) const MAX_COMPARE_BYTES: usize = 4 << 20;
/// Most tools one comparison reads, all pages together.
pub(crate) const MAX_COMPARE_TOOLS: usize = 1000;

/// Most memory the tool cards of one comparison may take once parsed.
pub(crate) const MAX_COMPARE_MEMORY: usize = 64 << 20;

/// Counts the bytes a value serializes to, without keeping them.
pub(crate) struct ByteCount(pub(crate) usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialized size of `v` in bytes.
pub(crate) fn json_bytes(v: &Value) -> usize {
    let mut n = ByteCount(0);
    // Writing a `Value` to a counter cannot fail.
    let _ = serde_json::to_writer(&mut n, v);
    n.0
}

/// Why a visit could not read the server's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadFail {
    /// The agent holds the connection (a long call): nothing was asked.
    /// No failure of the server.
    Busy,
    /// The server did not give its whole list, within the budgets.
    Failed,
}

/// The server's whole tool list, page by page, through the visit's
/// connection. `Failed` when it cannot be read entirely, or when it goes
/// past [`MAX_COMPARE_BYTES`] or [`MAX_COMPARE_TOOLS`] (a comparison that
/// failed: retried, then the server is unverifiable); `Busy` when an
/// agent's call held the connection past the comparison's turn.
pub(crate) async fn read_server_tools(
    state: &GatewayState,
    sess: &Session,
    turn: Duration,
) -> Result<Vec<Value>, ReadFail> {
    let mut tools = Vec::new();
    let (mut bytes, mut memory) = (0usize, 0usize);
    let mut cursor: Option<Value> = None;
    for page in 0..MAX_COMPARE_PAGES {
        let mut body = json!({
            "jsonrpc": "2.0",
            "id": format!("vauban-compare-{page}"),
            "method": "tools/list",
        });
        if let Some(c) = cursor.take() {
            body["params"] = json!({ "cursor": c });
        }
        let (_, out) = match post_json_on_brokered_fd(
            state,
            sess,
            "tools/list",
            &body,
            None,
            Some(turn),
        )
        .await
        {
            Ok(v) => v,
            Err(UpstreamError::Busy(_)) => return Err(ReadFail::Busy),
            Err(e) => {
                warn!(session_id = %sess.session_id, error = %e, "MCP comparison read failed");
                return Err(ReadFail::Failed);
            }
        };
        let page_tools = out
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                warn!(session_id = %sess.session_id, "MCP comparison read failed: the answer has no tools array");
                ReadFail::Failed
            })?;
        bytes = bytes.saturating_add(json_bytes(&out["result"]["tools"]));
        memory = memory.saturating_add(upstream_http::value_memory(&out["result"]["tools"]));
        let count = tools.len() + page_tools.len();
        if bytes > MAX_COMPARE_BYTES || memory > MAX_COMPARE_MEMORY || count > MAX_COMPARE_TOOLS {
            warn!(
                session_id = %sess.session_id,
                bytes,
                tools = count,
                "MCP server's tool list is over the comparison budget"
            );
            return Err(ReadFail::Failed);
        }
        tools.extend(page_tools.iter().cloned());
        match out["result"].get("nextCursor") {
            Some(c) if !c.is_null() => cursor = Some(c.clone()),
            _ => return Ok(tools),
        }
    }
    Err(ReadFail::Failed)
}

/// The visits one read of the list is compared with. When a visit
/// forwards its caller's identity, the server may list tools per caller:
/// each caller's visits are compared with that caller's own list. The
/// visits that forward no identity share one list. Groups keep the order
/// of their first visit.
pub(crate) fn reader_groups(visits: &[Session]) -> Vec<Vec<&Session>> {
    let mut groups: Vec<(Option<&str>, Vec<&Session>)> = Vec::new();
    for v in visits {
        let caller = v
            .identity
            .as_ref()
            .map(|_| v.user_id.as_deref().unwrap_or_default());
        match groups.iter_mut().find(|(k, _)| *k == caller) {
            Some((_, g)) => g.push(v),
            None => groups.push((caller, vec![v])),
        }
    }
    groups.into_iter().map(|(_, g)| g).collect()
}

/// Read the list through one visit of `group`, trying the next one when a
/// read fails, the connection is busy, or the visit does not answer in its
/// share of the time left: a visit whose connection is silent (an agent
/// gone without ending it) never takes the whole deadline from the others.
/// `Busy` only when every visit with a connection was busy.
async fn read_through<'a>(
    state: &GatewayState,
    group: &[&'a Session],
    deadline: tokio::time::Instant,
) -> Result<(Vec<Value>, &'a Session), ReadFail> {
    let (mut busy, mut failed) = (false, false);
    let readers: Vec<&&Session> = group
        .iter()
        .filter(|v| v.upstream_stream.is_some())
        .collect();
    for (i, v) in readers.iter().enumerate() {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let share = left / u32::try_from(readers.len() - i).unwrap_or(u32::MAX);
        // The wait for the connection ends (busy, nothing sent) by half the
        // share: a read sent is never cancelled for time spent waiting, which
        // would close the visit's connection under its agent.
        let turn = (state.compare_deadline / 4).min(share / 2);
        match tokio::time::timeout(share, read_server_tools(state, v, turn)).await {
            Ok(Ok(tools)) => return Ok((tools, v)),
            Ok(Err(ReadFail::Busy)) => busy = true,
            Ok(Err(ReadFail::Failed)) => failed = true,
            Err(_elapsed) => {
                warn!(session_id = %v.session_id, "MCP comparison read failed: no answer in its share of the deadline");
                failed = true;
            }
        }
    }
    Err(if busy && !failed {
        ReadFail::Busy
    } else {
        ReadFail::Failed
    })
}

/// The changed cards one comparison holds until every caller's list is read:
/// one text for all the visits that saw the same card, and
/// [`MAX_KEPT_TEXTS`] in all. Past it a change is still refused and
/// reported, without its text.
#[derive(Default)]
pub(crate) struct KeptTexts {
    texts: HashMap<(String, String), Arc<str>>,
    bytes: usize,
}

/// As much as one list may weigh.
const MAX_KEPT_TEXTS: usize = 4 << 20;

impl KeptTexts {
    pub(crate) fn keep(&mut self, d: &mut tool_drift::ToolDrift) {
        let key = (d.tool.clone(), d.live_fp.clone());
        if let Some(known) = self.texts.get(&key) {
            d.live_definition_json = Arc::clone(known);
            return;
        }
        let size = d.live_definition_json.len();
        if self.bytes + size > MAX_KEPT_TEXTS {
            d.live_definition_json = "{}".into();
            return;
        }
        self.bytes += size;
        self.texts.insert(key, Arc::clone(&d.live_definition_json));
    }
}

/// Compare the server's cards with the approved copies of every live visit
/// of `asset`. A changed or missing tool is quarantined in all of them and
/// reported once per approval they hold.
pub(crate) async fn compare_server_cards(state: &GatewayState, asset: &str) {
    // A few comparisons at a time in the whole proxy: hostile servers'
    // lists cost a bounded memory, never one budget per server at once.
    let _turn = state.compare_gate.acquire().await;
    let visits = live_visits_of(state, asset);
    if visits.is_empty() {
        // No visit to read through: the next visit to reach the server
        // compares.
        info!(asset_id = %asset, "MCP comparison owed to the next visit");
        state.server_watch.owe_unread(asset);
        return;
    }
    // All the reads have one deadline: a slow server holds a turn of the
    // gate for [`COMPARE_DEADLINE`] at most, then its comparison failed.
    // One list is held at a time.
    let deadline = tokio::time::Instant::now() + state.compare_deadline;
    let (mut busy, mut failed) = (false, false);
    let mut first_reader: Option<&Session> = None;
    let mut listed = 0usize;
    let mut changed: Vec<(&Session, tool_drift::ToolDrift, bool)> = Vec::new();
    // Approvals a caller's list matches again: released only once every
    // caller's list is read, and only if no list still justifies the hold.
    let mut matched: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut texts = KeptTexts::default();
    // A visit whose agent never said `initialize` may be refused by the
    // server: its silence says nothing of the server, and its cards are
    // compared when it says it. Read through one only when no visit did.
    let mut groups = reader_groups(&visits);
    if visits.iter().any(|v| v.compared_at_open) {
        groups.retain(|g| g.iter().any(|v| v.compared_at_open));
        for g in &mut groups {
            // Those that did are asked first; all are compared.
            g.sort_by_key(|v| !v.compared_at_open);
        }
    }
    // Callers whose own list could not be read.
    let mut unread: Vec<&Session> = Vec::new();
    for group in groups {
        let (tools, reader) = match read_through(state, &group, deadline).await {
            Ok(read) => read,
            Err(ReadFail::Busy) => {
                busy = true;
                continue;
            }
            Err(ReadFail::Failed) => {
                failed = true;
                unread.extend(group);
                continue;
            }
        };
        first_reader.get_or_insert(reader);
        listed += tools.len();
        // A tool missing from a caller's own list says only that this
        // caller cannot see it: it is taken away from the caller's visits
        // and reported to no one. A card that changed is a change.
        let per_caller = reader.identity.is_some();
        // Each listed card is fingerprinted once, not once per visit.
        let live = tool_drift::LiveTools::new(&tools);
        // Each visit is compared with the cards it was granted: two visits
        // may hold different approvals (before and after a re-approval),
        // and a card that matches one visit's approval must not quarantine
        // the tool there.
        for v in group {
            let drifts = live.detect(&v.tool_constraints);
            // An approval this visit holds that the server matches again
            // is no longer stale (the server went back).
            for (tool, c) in &v.tool_constraints {
                if let Some(fp) = tool_drift::approved_fp(c)
                    && !drifts.iter().any(|d| &d.tool == tool)
                {
                    matched.push((tool.clone(), fp));
                }
            }
            for mut d in drifts {
                texts.keep(&mut d);
                seen.insert(d.tool.clone());
                changed.push((v, d, per_caller));
            }
        }
    }
    let mut only_callers = false;
    if failed {
        if state.server_watch.failed(asset) {
            warn!(asset_id = %asset, "MCP server cards could not be read; trying again");
            retry_on_visits(state, &visits);
        } else {
            // Out of retries: nothing of this server is callable until a
            // comparison succeeds (fail-closed), and the next visit to
            // reach it compares again. A server that answered another
            // caller is refused only to the callers it did not answer.
            state.server_watch.owe(asset);
            if first_reader.is_some() && unread.iter().all(|v| v.identity.is_some()) {
                refuse_unread_callers(state, &unread, asset);
                // A caller whose connection was busy was neither compared
                // nor refused: the hold stays until its list is read.
                if busy {
                    retry_on_visits(state, &visits);
                } else {
                    only_callers = true;
                }
            } else {
                server_unverifiable(state, &visits[0], asset).await;
            }
        }
    } else if busy {
        // The agents hold the connections: no failure of the server.
        info!(asset_id = %asset, "MCP connections busy; comparison planned again");
        retry_on_visits(state, &visits);
    } else {
        state.server_watch.succeeded(asset);
    }
    // Every caller's verdict is in: a hold goes only when the whole
    // comparison read every list and none of them holds the card changed.
    if !failed && !busy {
        for (tool, fp) in &matched {
            let still_changed = changed.iter().any(|(_, d, per_caller)| {
                &d.tool == tool
                    && &d.approved_fp == fp
                    && !(*per_caller && d.live_fp == tool_drift::ABSENT_LIVE_FP)
            });
            if !still_changed {
                state.asset_holds.release(asset, tool, fp);
            }
        }
    }
    if first_reader.is_none() {
        return;
    }
    // The server answers again, be it not to every caller: those it does
    // not answer were refused above, one by one.
    if (only_callers || (!failed && !busy)) && state.asset_holds.verified(asset) {
        info!(asset_id = %asset, "MCP server verified again; its tools are served");
        record_on_visits(
            state,
            &visits,
            "mcp_server_verified",
            &json!({ "asset_id": asset }),
        );
    }
    record_on_visits(
        state,
        &visits,
        "mcp_server_compared",
        &json!({ "tools": listed, "changed": seen.len() }),
    );
    let mut reported = std::collections::HashSet::new();
    for (v, d, per_caller) in changed {
        let hidden_for_caller = per_caller && d.live_fp == tool_drift::ABSENT_LIVE_FP;
        // Visits opened later with the same approval are refused too. The
        // first hold is news even for a visit that had lost the tool for
        // another reason: hidden from its caller, then shown changed.
        let newly_held =
            !hidden_for_caller && state.asset_holds.hold(asset, &d.tool, &d.approved_fp);
        let fresh = state
            .lock_inner()
            .sessions
            .get_mut(&v.session_id)
            .filter(|live| !live.terminated)
            .is_some_and(|live| live.quarantined.insert(d.tool.clone()));
        if hidden_for_caller {
            if fresh {
                info!(
                    session_id = %v.session_id,
                    tool = %d.tool,
                    "MCP tool not listed for this caller; taken away from the caller's visits"
                );
            }
            continue;
        }
        if (fresh || newly_held) && reported.insert((d.tool.clone(), d.approved_fp.clone())) {
            warn!(
                asset_id = %asset,
                tool = %d.tool,
                "MCP tool card changed on the server since approval; quarantined"
            );
            report_definition_drift(state, v, d);
        }
    }
}

/// `event` of a visit whose caller could not read the server's list, while
/// other callers could (JSONL, frozen).
pub(crate) const CALLER_UNVERIFIABLE: &str = "mcp_caller_unverifiable";

/// The server forgot a visit's session (it restarted) and Vauban said the
/// visit's `initialize` again (JSONL event, frozen).
pub(crate) const SERVER_SESSION_RENEWED: &str = "mcp_server_session_renewed";

/// The server answered other callers, not these: their visits lose their
/// tools until they are opened again, and nobody else's do.
fn refuse_unread_callers(state: &GatewayState, unread: &[&Session], asset: &str) {
    for v in unread {
        let fresh = state
            .lock_inner()
            .sessions
            .get_mut(&v.session_id)
            .filter(|live| !live.terminated)
            .is_some_and(|live| {
                let before = live.quarantined.len();
                live.quarantined
                    .extend(live.tool_constraints.keys().cloned());
                live.quarantined.len() > before
            });
        if fresh {
            warn!(asset_id = %asset, session_id = %v.session_id, "MCP server unreadable for this caller; the visit's tools are refused");
            record_on_visits(
                state,
                &[v.clone_snapshot()],
                CALLER_UNVERIFIABLE,
                &json!({ "asset_id": asset }),
            );
        }
    }
}

/// The server's tools could not be compared after the retries: every tool
/// of it is refused until a comparison succeeds. Recorded (JSONL and WORM)
/// and told to web, which mails the approvers, once per transition.
pub(crate) async fn server_unverifiable(state: &GatewayState, sess: &Session, asset: &str) {
    const DETAIL: &str = "the server's tool list could not be read after the retries";
    if !state.asset_holds.mark_unverifiable(asset, DETAIL) {
        return;
    }
    error!(asset_id = %asset, "MCP server cannot be verified; every tool refused");
    // Resent until web acknowledges it and the audit accepted it, like a
    // drift: the admins' mail must not hang on one lost message.
    let key = (
        asset.to_string(),
        shared::mcp_tool_fingerprint::SERVER_UNVERIFIABLE_KEY.to_string(),
        String::new(),
        String::new(),
    );
    let msg = Message::McpServerUnverifiable {
        session_id: sess.session_id.clone(),
        asset_id: asset.to_string(),
        detail: DETAIL.to_string(),
    };
    let (sid, user, asset) = (
        sess.session_id.clone(),
        sess.user_id.clone(),
        asset.to_string(),
    );
    resend_until_acked(state, key, msg, move |state: GatewayState| {
        let (sid, user, asset) = (sid.clone(), user.clone(), asset.clone());
        async move {
            state
                .audit
                .record_server_unverifiable(&sid, user.as_deref(), &asset, DETAIL)
                .await
        }
    });
}

/// Unapproved or changed upstream instructions were omitted: report it
/// once per visit so web sets them back to pending.
pub(crate) async fn report_instructions_drift(
    state: &GatewayState,
    sess: &Session,
    live_fp: String,
    text: &str,
) {
    {
        let mut g = state.lock_inner();
        match g.sessions.get_mut(&sess.session_id) {
            Some(live) if !live.instructions_drift_notified => {
                live.instructions_drift_notified = true;
            }
            _ => return,
        }
    }
    warn!(session_id = %sess.session_id, "upstream instructions not approved; omitted");
    report_definition_drift(
        state,
        sess,
        tool_drift::ToolDrift {
            tool: shared::mcp_tool_fingerprint::INSTRUCTIONS_KEY.to_string(),
            approved_fp: sess.approved_instructions_fp.clone().unwrap_or_default(),
            live_fp,
            live_definition_json: tool_drift::capped_json(&json!({ "instructions": text })).into(),
        },
    );
}

/// Report a drift to web and the audit, resent until web acknowledges it
/// and the audit accepted it (`drift_report`). The tool is already
/// refused: a lost report must not leave the catalogue approved.
pub(crate) fn report_definition_drift(
    state: &GatewayState,
    sess: &Session,
    d: tool_drift::ToolDrift,
) {
    // A visit without an asset has no catalogue to put back to pending:
    // the tool stays refused, and no report names an empty asset.
    let Some(asset) = sess.asset_id.clone() else {
        warn!(session_id = %sess.session_id, tool = %d.tool, "MCP drift on a visit without an asset: not reported");
        return;
    };
    let key = (
        asset.clone(),
        d.tool.clone(),
        d.live_fp.clone(),
        d.approved_fp.clone(),
    );
    let msg = Message::McpToolDefinitionDrift {
        session_id: sess.session_id.clone(),
        asset_id: asset,
        tool: d.tool.clone(),
        approved_fp: d.approved_fp.clone(),
        live_fp: d.live_fp.clone(),
        live_definition_json: d.live_definition_json.to_string(),
    };
    let (sid, user) = (sess.session_id.clone(), sess.user_id.clone());
    resend_until_acked(state, key, msg, move |state: GatewayState| {
        let (sid, user, d) = (sid.clone(), user.clone(), d.clone());
        async move {
            state
                .audit
                .record_tool_definition_drift(
                    &sid,
                    user.as_deref(),
                    &d.tool,
                    &d.approved_fp,
                    &d.live_fp,
                )
                .await
        }
    });
}

/// Send `msg` to web now, then resend it (waits doubling up to a minute)
/// until web acknowledges `key` and `audit` was accepted. One report per
/// key at a time (`drift_report`).
fn resend_until_acked<A, F>(state: &GatewayState, key: drift_report::Key, msg: Message, audit: A)
where
    A: Fn(GatewayState) -> F + Send + 'static,
    F: std::future::Future<Output = std::io::Result<()>> + Send,
{
    let Some(acked) = state.drift_reports.start(&key) else {
        return;
    };
    // The first send is now: web learns at once, the task only resends.
    state.notify_web(msg.clone());
    let state = state.clone();
    tokio::spawn(async move {
        let (mut audited, mut delivered) = (false, false);
        for attempt in 0..state.drift_reports.max_attempts() {
            if !audited {
                match audit(state.clone()).await {
                    Ok(()) => audited = true,
                    Err(e) => {
                        warn!(asset_id = %key.0, tool = %key.1, error = %e, "MCP report not accepted by the audit pipe; retrying");
                    }
                }
            }
            if audited && delivered {
                break;
            }
            let wait = state.drift_reports.retry_after(attempt);
            if delivered {
                tokio::time::sleep(wait).await;
            } else {
                delivered = tokio::time::timeout(wait, acked.notified()).await.is_ok();
                if !delivered {
                    state.notify_web(msg.clone());
                }
            }
        }
        if !(audited && delivered) {
            error!(asset_id = %key.0, tool = %key.1, audited, delivered, "MCP report given up; the tools stay refused");
        }
        state.drift_reports.finish(&key);
    });
}
