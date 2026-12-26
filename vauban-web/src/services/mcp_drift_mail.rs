//! Admin mails for changed MCP tool cards: at most one per server per hour.
//!
//! A changed card is critical: the tool is quarantined and back to
//! pending, and approvers are mailed. A server that keeps changing must
//! not flood them: the first change of a quiet server is mailed after
//! [`GROUPING_DELAY`] (so one comparison's changes share a mail); later
//! changes wait until an hour after that mail and leave together.
//!
//! The changes waiting for their mail are kept in the asset's
//! `connection_config` under [`MAIL_KEY`], written in the same
//! compare-and-swap as the drift itself, so a restart of web loses none:
//! [`send_due`] runs when the mail is due and [`spawn_sweep`] (every
//! minute, and once at start) sends any mail left due.

use chrono::Utc;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

use crate::AppState;
use crate::models::asset::{Asset, AssetType};
use crate::schema::assets;

/// At most one drift mail per server in this interval.
pub const MAIL_INTERVAL: Duration = Duration::from_secs(3600);
/// Changes reported together (one comparison) share the first mail.
pub const GROUPING_DELAY: Duration = Duration::from_secs(5);
/// Where the changes waiting for their mail are kept in `connection_config`.
pub const MAIL_KEY: &str = "mcp_drift_mail";
/// How often [`spawn_sweep`] looks for a mail left due.
pub const SWEEP_PERIOD: Duration = Duration::from_secs(60);

/// One changed card, as the mail lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftChange {
    /// Tool name, or "upstream instructions".
    pub tool: String,
    /// e.g. "description, input schema"; empty when unknown.
    pub fields: String,
}

impl DriftChange {
    /// Whether an administrator can approve this change: a tool that is
    /// gone, that nobody can approve, or a server that cannot be read is
    /// not brought back by an approval.
    pub fn awaits_approval(&self) -> bool {
        use crate::services::mcp_tool_drift as d;
        self.fields != d::FIELDS_NOT_OFFERED
            && !self.fields.starts_with(d::FIELDS_NOT_APPROVABLE)
            && self.fields != d::UNVERIFIABLE_CHANGE_FIELDS
    }
}

/// A mail that is due: its changes, its window (names the mail, so a
/// repeat is a duplicate), and the one owner to leave out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueMail {
    pub due: i64,
    pub changes: Vec<DriftChange>,
    /// Set only when one person's visits saw every change: they get a
    /// sidebar notice instead. Changes seen by several people reach every
    /// approver.
    pub owner: Option<String>,
    /// The waiting entries this mail carries, as kept: [`mark_sent`]
    /// removes these and nothing else.
    pub sent: Vec<Value>,
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// [`note_after`] with the default [`GROUPING_DELAY`].
pub fn note(config: Value, change: &DriftChange, owner: Option<&str>, now: i64) -> (Value, i64) {
    note_after(config, change, owner, now, GROUPING_DELAY)
}

/// Note `change` (seen by `owner`'s visit) in `config` at `now` (unix
/// seconds); a quiet server's first change is mailed `grouping` later
/// (`[mcp] drift_mail_grouping_seconds`). Returns the new config and when
/// its mail is due.
pub fn note_after(
    mut config: Value,
    change: &DriftChange,
    owner: Option<&str>,
    now: i64,
    grouping: Duration,
) -> (Value, i64) {
    let Some(obj) = config.as_object_mut() else {
        return (config, now);
    };
    let mail = obj.entry(MAIL_KEY).or_insert_with(|| json!({}));
    if !mail.is_object() {
        *mail = json!({});
    }
    let entry = json!({"tool": change.tool, "fields": change.fields, "owner": owner});
    let pending = mail
        .as_object_mut()
        .map(|m| m.entry("pending").or_insert_with(|| json!([])))
        .and_then(Value::as_array_mut);
    if let Some(list) = pending
        && !list.contains(&entry)
    {
        list.push(entry);
    }
    let due = match mail.get("due").and_then(Value::as_i64) {
        Some(due) => due,
        None => {
            let soon = now + secs(grouping);
            let due = mail
                .get("last_sent")
                .and_then(Value::as_i64)
                .map_or(soon, |t| (t + secs(MAIL_INTERVAL)).max(soon));
            mail["due"] = json!(due);
            due
        }
    };
    (config, due)
}

/// The mail `config` holds, if it is due at `now`.
pub fn due_mail(config: &Value, now: i64) -> Option<DueMail> {
    let mail = config.get(MAIL_KEY)?;
    let due = mail.get("due").and_then(Value::as_i64)?;
    if due > now {
        return None;
    }
    let pending = mail.get("pending").and_then(Value::as_array)?;
    let mut changes = Vec::new();
    let mut owners = Vec::new();
    for p in pending {
        let change = DriftChange {
            tool: p.get("tool").and_then(Value::as_str)?.to_string(),
            fields: p
                .get("fields")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        };
        if !changes.contains(&change) {
            changes.push(change);
        }
        owners.push(p.get("owner").and_then(Value::as_str).map(str::to_string));
    }
    let owner = match owners.split_first() {
        Some((first, rest)) if rest.iter().all(|o| o == first) => first.clone(),
        _ => None,
    };
    Some(DueMail {
        due,
        changes,
        owner,
        sent: pending.clone(),
    })
}

impl DueMail {
    /// What names this mail in the outbox: its window and the entries it
    /// carries. A repeat of the same mail is a duplicate; a mail of the
    /// same window that carries a change more is a new mail.
    pub fn batch(&self) -> String {
        let entries = serde_json::to_vec(&self.sent).unwrap_or_default();
        let digest = blake3::hash(&entries).to_hex();
        format!("{}-{}", self.due, &digest[..16])
    }
}

/// `mail` was queued at `now`: the entries it carried leave the config
/// and the next hour starts. A change noted while it was being queued
/// stays, due an hour after this mail. A config whose window moved on is
/// left as it is.
pub fn mark_sent(mut config: Value, mail: &DueMail, now: i64) -> Value {
    let Some(kept) = config.get_mut(MAIL_KEY) else {
        return config;
    };
    if kept.get("due").and_then(Value::as_i64) != Some(mail.due) {
        return config;
    }
    let left: Vec<Value> = kept
        .get("pending")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| !mail.sent.contains(p))
        .cloned()
        .collect();
    *kept = if left.is_empty() {
        json!({"last_sent": now, "pending": []})
    } else {
        json!({"last_sent": now, "pending": left, "due": now + secs(MAIL_INTERVAL)})
    };
    config
}

/// Send `asset_uuid`'s drift mail when it is due ([`note`] said when).
pub fn schedule(state: &AppState, asset_uuid: Uuid, due: i64) {
    let state = state.clone();
    tokio::spawn(async move {
        let wait = u64::try_from(due - Utc::now().timestamp()).unwrap_or(0);
        tokio::time::sleep(Duration::from_secs(wait)).await;
        if let Err(e) = send_due(&state, asset_uuid).await {
            tracing::warn!(asset = %asset_uuid, error = %e, "mcp.tool_definition_drift mail not sent; the sweep retries");
        }
    });
}

/// Queue the mail `asset_uuid` holds if it is due, then clear it. A
/// failure leaves it in place for the next sweep; a repeat of the same
/// window is a duplicate in the outbox, never a second mail.
pub async fn send_due(state: &AppState, asset_uuid: Uuid) -> Result<bool, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let asset: Asset = assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| format!("asset lookup: {e}"))?;
    drop(conn);
    let Some(mail) = due_mail(&asset.connection_config, Utc::now().timestamp()) else {
        return Ok(false);
    };
    crate::services::mcp_mail::queue_tool_definition_drift(
        state,
        asset_uuid,
        &asset.name,
        &mail.changes,
        &mail.batch(),
        mail.owner.as_deref(),
    )
    .await?;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    crate::models::asset::update_connection_config_with(&mut conn, asset.id, |current| {
        Some(mark_sent(current.clone(), &mail, Utc::now().timestamp()))
    })
    .await
    .map_err(|e| format!("asset update: {e}"))?;
    Ok(true)
}

/// Every MCP asset's uuid and `connection_config`.
async fn mcp_asset_configs(state: &AppState) -> Result<Vec<(Uuid, Value)>, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    assets::table
        .filter(assets::asset_type.eq(AssetType::Mcp))
        .select((assets::uuid, assets::connection_config))
        .load(&mut conn)
        .await
        .map_err(|e| e.to_string())
}

/// Send every drift mail left due (after a restart, or a failed send).
pub async fn send_all_due(state: &AppState) -> usize {
    // Database down: nothing sent now, the sweep tries again in a minute.
    let rows = mcp_asset_configs(state)
        .await
        .inspect_err(|e| tracing::warn!(error = %e, "drift mail sweep: MCP assets not read"))
        .unwrap_or_default();
    let now = Utc::now().timestamp();
    let mut sent = 0;
    for (uuid, config) in rows {
        if due_mail(&config, now).is_none() {
            continue;
        }
        match send_due(state, uuid).await {
            Ok(one) => sent += usize::from(one),
            Err(e) => tracing::warn!(asset = %uuid, error = %e, "drift mail sweep: not sent"),
        }
    }
    sent
}

/// Every [`SWEEP_PERIOD`], and once at start, send the drift mails left
/// due.
pub fn spawn_sweep(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SWEEP_PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            send_all_due(&state).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(t: &str) -> DriftChange {
        DriftChange {
            tool: t.into(),
            fields: "description".into(),
        }
    }

    const T0: i64 = 1_800_000_000;
    const HOUR: i64 = 3600;
    const GROUP: i64 = 5;

    #[test]
    fn one_mail_per_server_per_hour_grouping_the_changes() {
        let (cfg, due) = note(json!({}), &change("x"), Some("o1"), T0);
        assert_eq!(due, T0 + GROUP);
        let (cfg, again) = note(cfg, &change("y"), Some("o1"), T0 + 1);
        assert_eq!(again, due, "a planned mail carries the next change");
        let (cfg, _) = note(cfg, &change("y"), Some("o1"), T0 + 2);
        assert!(due_mail(&cfg, T0).is_none(), "not due yet");
        let mail = due_mail(&cfg, due).unwrap();
        assert_eq!(mail.changes, vec![change("x"), change("y")]);
        assert_eq!(mail.owner.as_deref(), Some("o1"));
        let cfg = mark_sent(cfg, &mail, due);
        assert!(due_mail(&cfg, due + 10 * HOUR).is_none(), "nothing left");

        let (cfg, next) = note(cfg, &change("z"), None, due + 10);
        assert_eq!(next, due + HOUR, "an hour after the last mail");
        let (cfg, _) = note(cfg, &change("w"), None, due + 20);
        let mail = due_mail(&cfg, next).unwrap();
        assert_eq!(mail.changes, vec![change("z"), change("w")]);
        let cfg = mark_sent(cfg, &mail, next);
        let (_, quiet) = note(cfg, &change("v"), None, next + 3 * HOUR);
        assert_eq!(quiet, next + 3 * HOUR + GROUP);
    }

    /// A recipient is left out only for a mail whose every change their
    /// own visits saw.
    #[test]
    fn the_owner_is_left_out_only_when_every_change_is_theirs() {
        let (cfg, due) = note(json!({}), &change("x"), Some("alice"), T0);
        let (cfg, _) = note(cfg, &change("y"), Some("bob"), T0);
        assert_eq!(due_mail(&cfg, due).unwrap().owner, None);
        let (cfg, due) = note(json!({}), &change("x"), Some("alice"), T0);
        let (cfg, _) = note(cfg, &change("y"), None, T0);
        assert_eq!(due_mail(&cfg, due).unwrap().owner, None);
    }

    /// A mail queued for an older window does not clear a newer one; a
    /// config that is not an object or holds a broken entry is left alone.
    #[test]
    fn only_the_sent_window_is_cleared() {
        let (cfg, due) = note(json!({"other": 1}), &change("x"), None, T0);
        let mut older = due_mail(&cfg, due).unwrap();
        older.due = due - 1;
        assert_eq!(mark_sent(cfg.clone(), &older, T0), cfg);
        assert_eq!(mark_sent(json!({}), &older, T0), json!({}));
        assert_eq!(cfg["other"], 1, "other keys are kept");
        assert_eq!(note(Value::Null, &change("x"), None, T0).0, Value::Null);
        let (cfg, _) = note(json!({MAIL_KEY: "broken"}), &change("x"), None, T0);
        assert!(cfg[MAIL_KEY]["pending"].is_array());
        assert!(due_mail(&json!({MAIL_KEY: {"due": T0, "pending": [{"x": 1}]}}), T0).is_none());
    }

    /// A change noted while the mail was being queued is not cleared with
    /// it: it stays, due an hour after that mail, and leaves in the next.
    #[test]
    fn a_change_noted_during_the_send_waits_for_the_next_mail() {
        let (cfg, due) = note(json!({}), &change("x"), Some("o1"), T0);
        let mail = due_mail(&cfg, due).unwrap();
        // Meanwhile (the mail is being queued), another change arrives.
        let (cfg, same) = note(cfg, &change("y"), None, due + 1);
        assert_eq!(same, due, "it joins the window being sent");
        let cfg = mark_sent(cfg, &mail, due + 2);
        let next = due_mail(&cfg, due + 2 + HOUR).expect("y still waits");
        assert_eq!(next.changes, vec![change("y")]);
        assert_eq!(next.due, due + 2 + HOUR, "an hour after the mail");
        assert!(due_mail(&cfg, due + 2 + HOUR - 1).is_none());
        let cfg = mark_sent(cfg, &next, next.due);
        assert_eq!(cfg[MAIL_KEY]["pending"], json!([]));
        assert!(cfg[MAIL_KEY].get("due").is_none());
    }

    /// Two reads of one window name the same mail when they carry the same
    /// changes, and different mails when one carries a change more (the
    /// outbox would otherwise drop the second as a duplicate).
    #[test]
    fn a_mail_carrying_a_change_more_is_a_new_mail() {
        let (cfg, due) = note(json!({}), &change("x"), None, T0);
        let first = due_mail(&cfg, due).unwrap();
        assert_eq!(first.batch(), due_mail(&cfg, due).unwrap().batch());
        assert!(first.batch().starts_with(&format!("{due}-")));
        let (cfg, _) = note(cfg, &change("y"), None, due + 1);
        let second = due_mail(&cfg, due).unwrap();
        assert_eq!(second.due, first.due);
        assert_ne!(second.batch(), first.batch());
    }

    /// Any interleaving of notes, reads of the due mail and their marks:
    /// every change noted is mailed, or still waits; none is lost.
    #[test]
    fn prop_no_change_is_lost_whatever_the_interleaving() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        #[derive(Debug, Clone)]
        enum Op {
            Note,
            Read,
            Mark(usize),
            Wait(i64),
        }
        let op = prop_oneof![
            Just(Op::Note),
            Just(Op::Read),
            (0usize..4).prop_map(Op::Mark),
            (0i64..2 * HOUR).prop_map(Op::Wait),
        ];
        TestRunner::new(Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        })
        .run(&proptest::collection::vec(op, 0..60), |ops| {
            let mut cfg = json!({});
            let mut now = T0;
            let mut reads: Vec<DueMail> = Vec::new();
            let mut noted = std::collections::HashSet::new();
            let mut mailed = std::collections::HashSet::new();
            // Every change has its own name: a change noted again under a
            // name already mailed could otherwise be lost unseen.
            let mut next = 0u32;
            for op in ops {
                match op {
                    Op::Note => {
                        let tool = format!("t{next}");
                        next += 1;
                        cfg = note(cfg, &change(&tool), None, now).0;
                        noted.insert(tool);
                    }
                    Op::Read => reads.extend(due_mail(&cfg, now)),
                    Op::Mark(i) if i < reads.len() => {
                        let mail = reads.remove(i);
                        let before = cfg.clone();
                        cfg = mark_sent(cfg, &mail, now);
                        if cfg != before {
                            mailed.extend(mail.changes.into_iter().map(|c| c.tool));
                        }
                    }
                    Op::Mark(_) => {}
                    Op::Wait(d) => now += d,
                }
            }
            let waiting: std::collections::HashSet<String> = cfg[MAIL_KEY]["pending"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| p["tool"].as_str().map(str::to_string))
                .collect();
            for t in &noted {
                prop_assert!(mailed.contains(t) || waiting.contains(t), "{t} lost");
            }
            if !waiting.is_empty() {
                prop_assert!(
                    cfg[MAIL_KEY]["due"].is_i64(),
                    "waiting changes have a due mail"
                );
            }
            Ok(())
        })
        .unwrap();
    }
}
