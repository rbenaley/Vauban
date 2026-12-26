//! TRUSTED R2.1 — human-readable before→after diffs for MCP attributes.
//!
//! Enriches existing WORM events (`AccessRuleUpdated`, `AssetUpdated`)
//! with a `changes` object; does not invent a parallel history table.

use serde_json::{Value, json};
use shared::messages::{AccessRuleData, AccessRuleInfo};

/// Normalize optional tool lists for stable JSON comparison. `None` (NULL)
/// stays distinct from `Some([])` so the WORM diff shows the stored value.
pub fn normalize_tools(tools: Option<&[String]>) -> Option<Vec<String>> {
    tools.map(|t| {
        let mut v = t.to_vec();
        v.sort();
        v.dedup();
        v
    })
}

/// Build a `changes` object for MCP rule tool attributes (only keys that differ).
pub fn mcp_rule_tool_changes(
    before_allowed: Option<&[String]>,
    after_allowed: Option<&[String]>,
    before_hitl: Option<&[String]>,
    after_hitl: Option<&[String]>,
    before_plan: Option<&[String]>,
    after_plan: Option<&[String]>,
) -> Value {
    let mut changes = serde_json::Map::new();
    for (key, before, after) in [
        ("mcp_allowed_tools", before_allowed, after_allowed),
        ("mcp_hitl_tools", before_hitl, after_hitl),
        ("mcp_require_plan_tools", before_plan, after_plan),
    ] {
        let (b, a) = (normalize_tools(before), normalize_tools(after));
        if b != a {
            changes.insert(key.into(), json!({ "before": b, "after": a }));
        }
    }
    Value::Object(changes)
}

/// A date as one instant, however it is written (`None` when unset).
fn instant(raw: Option<&str>) -> Value {
    raw.map_or(Value::Null, |r| {
        chrono::DateTime::parse_from_rfc3339(r).map_or_else(
            |_| json!(r),
            |t| json!(t.with_timezone(&chrono::Utc).to_rfc3339()),
        )
    })
}

/// Everything an MCP access rule decides, tools apart.
fn rule_settings(d: &AccessRuleData) -> [(&'static str, Value); 13] {
    [
        ("name", json!(d.name)),
        ("description", json!(d.description)),
        ("allowed_protocols", json!(d.allowed_protocols)),
        ("user_group_id", json!(d.user_group_id)),
        ("asset_group_id", json!(d.asset_group_id)),
        ("valid_from", instant(d.valid_from.as_deref())),
        ("valid_until", instant(d.valid_until.as_deref())),
        ("is_active", json!(d.is_active)),
        ("priority", json!(d.priority)),
        ("require_approval", json!(d.require_approval)),
        ("require_mfa", json!(d.require_mfa)),
        ("max_session_duration", json!(d.max_session_duration)),
        ("mcp_drift_iam", json!(d.mcp_drift_iam)),
    ]
}

/// Every setting an edit of an MCP rule changed: tools, name, protocols,
/// groups, dates, activation, priority, approval, second factor, duration,
/// drift sanction.
pub fn mcp_rule_changes(before: &AccessRuleData, after: &AccessRuleData) -> Value {
    let mut changes = mcp_rule_tool_changes(
        before.mcp_allowed_tools.as_deref(),
        after.mcp_allowed_tools.as_deref(),
        before.mcp_hitl_tools.as_deref(),
        after.mcp_hitl_tools.as_deref(),
        before.mcp_require_plan_tools.as_deref(),
        after.mcp_require_plan_tools.as_deref(),
    );
    for ((key, b), (_, a)) in rule_settings(before).into_iter().zip(rule_settings(after)) {
        if b != a {
            changes[key] = json!({ "before": b, "after": a });
        }
    }
    changes
}

/// Details of a rule created or deleted: what it grants, whole.
pub fn mcp_rule_whole_details(rule_uuid: &str, d: &AccessRuleData) -> String {
    let mut out = json!({
        "rule": rule_uuid,
        "mcp_allowed_tools": normalize_tools(d.mcp_allowed_tools.as_deref()),
        "mcp_hitl_tools": normalize_tools(d.mcp_hitl_tools.as_deref()),
        "mcp_require_plan_tools": normalize_tools(d.mcp_require_plan_tools.as_deref()),
    });
    for (key, value) in rule_settings(d) {
        out[key] = value;
    }
    out.to_string()
}

/// The rule vauban-access holds, as the data an edit sends.
pub fn rule_data(info: &AccessRuleInfo) -> AccessRuleData {
    AccessRuleData {
        name: info.name.clone(),
        description: info.description.clone(),
        user_group_id: info.user_group_id,
        asset_group_id: info.asset_group_id,
        allowed_protocols: info.allowed_protocols.clone(),
        valid_from: info.valid_from.clone(),
        valid_until: info.valid_until.clone(),
        require_mfa: info.require_mfa,
        require_approval: info.require_approval,
        max_session_duration: info.max_session_duration,
        is_active: info.is_active,
        priority: info.priority,
        mcp_allowed_tools: info.mcp_allowed_tools.clone(),
        mcp_hitl_tools: info.mcp_hitl_tools.clone(),
        mcp_require_plan_tools: info.mcp_require_plan_tools.clone(),
        mcp_drift_iam: info.mcp_drift_iam.clone(),
    }
}

/// Full AccessRuleUpdated details JSON (rule id, name, optional changes).
pub fn access_rule_updated_details(rule_uuid: &str, name: &str, changes: &Value) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("rule".into(), json!(rule_uuid));
    obj.insert("name".into(), json!(name));
    if let Value::Object(map) = changes
        && !map.is_empty()
    {
        obj.insert("changes".into(), changes.clone());
    }
    Value::Object(obj).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_diff_only_emits_changed_keys() {
        let changes = mcp_rule_tool_changes(
            Some(&["echo".into(), "delete_row".into()]),
            Some(&["echo".into()]),
            Some(&["echo".into()]),
            Some(&["echo".into()]),
            None,
            None,
        );
        let obj = changes.as_object().unwrap();
        assert!(obj.contains_key("mcp_allowed_tools"));
        assert!(!obj.contains_key("mcp_hitl_tools"));
        let allowed = &obj["mcp_allowed_tools"];
        assert_eq!(allowed["before"], json!(["delete_row", "echo"]));
        assert_eq!(allowed["after"], json!(["echo"]));
    }

    fn rule() -> AccessRuleData {
        AccessRuleData {
            name: "Rule".into(),
            description: None,
            user_group_id: 1,
            asset_group_id: 2,
            allowed_protocols: vec!["mcp".into()],
            valid_from: None,
            valid_until: Some("2027-01-01T00:00:00Z".into()),
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            mcp_allowed_tools: Some(vec!["echo".into()]),
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "terminate".into(),
        }
    }

    /// Wire: what an auditor reads of each setting an edit changed.
    #[test]
    fn every_changed_setting_is_named_and_no_other() {
        // The same instant written another way is no change.
        let same = AccessRuleData {
            valid_until: Some("2027-01-01T01:00:00+01:00".into()),
            ..rule()
        };
        assert_eq!(mcp_rule_changes(&rule(), &same), json!({}));
        let edited = AccessRuleData {
            name: "New".into(),
            description: Some("why".into()),
            allowed_protocols: vec!["mcp".into(), "ssh".into()],
            require_mfa: true,
            max_session_duration: Some(600),
            user_group_id: 3,
            asset_group_id: 4,
            valid_from: Some("soon".into()),
            valid_until: None,
            require_approval: true,
            is_active: false,
            priority: 9,
            mcp_allowed_tools: Some(vec![]),
            mcp_drift_iam: "soft_delete_user".into(),
            ..rule()
        };
        assert_eq!(
            access_rule_updated_details("r1", "New", &mcp_rule_changes(&rule(), &edited)),
            r#"{"changes":{"allowed_protocols":{"after":["mcp","ssh"],"before":["mcp"]},"asset_group_id":{"after":4,"before":2},"description":{"after":"why","before":null},"is_active":{"after":false,"before":true},"max_session_duration":{"after":600,"before":null},"mcp_allowed_tools":{"after":[],"before":["echo"]},"mcp_drift_iam":{"after":"soft_delete_user","before":"terminate"},"name":{"after":"New","before":"Rule"},"priority":{"after":9,"before":0},"require_approval":{"after":true,"before":false},"require_mfa":{"after":true,"before":false},"user_group_id":{"after":3,"before":1},"valid_from":{"after":"soon","before":null},"valid_until":{"after":null,"before":"2027-01-01T00:00:00+00:00"}},"name":"New","rule":"r1"}"#
        );
    }

    /// Wire: the line of a rule created or deleted.
    #[test]
    fn a_created_or_deleted_rule_is_written_whole() {
        assert_eq!(
            mcp_rule_whole_details("r1", &rule()),
            r#"{"allowed_protocols":["mcp"],"asset_group_id":2,"description":null,"is_active":true,"max_session_duration":null,"mcp_allowed_tools":["echo"],"mcp_drift_iam":"terminate","mcp_hitl_tools":null,"mcp_require_plan_tools":null,"name":"Rule","priority":0,"require_approval":false,"require_mfa":false,"rule":"r1","user_group_id":1,"valid_from":null,"valid_until":"2027-01-01T00:00:00+00:00"}"#
        );
    }

    #[test]
    fn unrestricted_and_deny_all_are_different_changes() {
        let empty: [String; 0] = [];
        let changes = mcp_rule_tool_changes(None, Some(&empty), None, None, None, None);
        assert_eq!(
            changes["mcp_allowed_tools"],
            json!({ "before": null, "after": [] })
        );
        let back = mcp_rule_tool_changes(Some(&empty), None, None, None, None, None);
        assert_eq!(
            back["mcp_allowed_tools"],
            json!({ "before": [], "after": null })
        );
    }

    #[test]
    fn details_omit_empty_changes() {
        let changes = mcp_rule_tool_changes(None, None, None, None, None, None);
        let s = access_rule_updated_details("r1", "Rule", &changes);
        assert!(!s.contains("changes"));
        assert!(s.contains("r1"));
    }

    fn column() -> impl proptest::strategy::Strategy<Value = Option<Vec<String>>> {
        use proptest::prelude::*;
        prop::option::of(prop::collection::vec("[a-c]", 0..4))
    }

    proptest::proptest! {
        /// A change is logged exactly when the stored meaning changes:
        /// order and duplicates never count, NULL vs empty always does.
        #[test]
        fn diff_tracks_meaning_not_spelling(
            ba in column(), aa in column(), bh in column(), ah in column(), bp in column(), ap in column(),
        ) {
            let changes = mcp_rule_tool_changes(
                ba.as_deref(), aa.as_deref(), bh.as_deref(), ah.as_deref(), bp.as_deref(), ap.as_deref(),
            );
            for (key, b, a) in [("mcp_allowed_tools", &ba, &aa), ("mcp_hitl_tools", &bh, &ah), ("mcp_require_plan_tools", &bp, &ap)] {
                let (nb, na) = (normalize_tools(b.as_deref()), normalize_tools(a.as_deref()));
                proptest::prop_assert_eq!(changes.get(key).is_some(), nb != na, "{}", key);
                if nb != na {
                    proptest::prop_assert_eq!(&changes[key], &json!({ "before": nb, "after": na }));
                }
            }
            let mut shuffled = aa.clone();
            if let Some(v) = shuffled.as_mut() {
                v.reverse();
                v.extend(v.clone());
            }
            let same = mcp_rule_tool_changes(aa.as_deref(), shuffled.as_deref(), None, None, None, None);
            proptest::prop_assert!(same.as_object().unwrap().is_empty());
        }
    }
}
