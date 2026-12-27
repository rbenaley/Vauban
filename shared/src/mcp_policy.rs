//! MCP access-rule callable set. One copy for hop-1 mint (`vauban-access`)
//! and web session preview (`vauban-web`).

use std::collections::BTreeSet;

pub fn flatten_pg_text_array(raw: Option<Vec<Option<String>>>) -> BTreeSet<String> {
    raw.into_iter()
        .flatten()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// JSON-RPC methods the PEP may relay. Anything else is refused before upstream.
pub fn mcp_method_allowed(method: &str) -> bool {
    const RELAYED: [&str; 4] = [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
    ];
    RELAYED.contains(&method)
}

/// Intersection of per-rule Allow sets. An empty input is deny-all.
pub fn intersect_allow_sets<'a>(
    sets: impl IntoIterator<Item = &'a BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut iter = sets.into_iter();
    let Some(first) = iter.next() else {
        return BTreeSet::new();
    };
    let mut acc = first.clone();
    for set in iter {
        acc = acc.intersection(set).cloned().collect();
    }
    acc
}

/// Union of per-rule HITL force-lists.
pub fn union_hitl_sets<'a>(
    sets: impl IntoIterator<Item = &'a BTreeSet<String>>,
) -> BTreeSet<String> {
    sets.into_iter().fold(BTreeSet::new(), |mut acc, set| {
        acc.extend(set.iter().cloned());
        acc
    })
}

/// Callable set for one rule: `allow ∪ HITL ∪ require_plan`.
/// `None` = the rule names no tool (NULL allow, no gates): it grants nothing.
/// `Some([])` = empty allow-list and no gates: also grants nothing.
pub fn mcp_rule_callable_tools(
    allow: Option<Vec<Option<String>>>,
    hitl: Option<Vec<Option<String>>>,
    plan: Option<Vec<Option<String>>>,
) -> Option<BTreeSet<String>> {
    let mut gates = flatten_pg_text_array(hitl);
    gates.extend(flatten_pg_text_array(plan));
    match allow {
        None if gates.is_empty() => None,
        None => Some(gates),
        Some(list) => {
            let mut set = flatten_pg_text_array(Some(list));
            set.extend(gates);
            Some(set)
        }
    }
}

/// One applicable access rule: `(mcp_allowed_tools, mcp_hitl_tools,
/// mcp_require_plan_tools)` as loaded from Postgres.
pub type McpRuleToolColumns = (
    Option<Vec<Option<String>>>,
    Option<Vec<Option<String>>>,
    Option<Vec<Option<String>>>,
);

/// Effective callable set for one (user, asset): a tool is callable only if
/// every applicable rule names it AND the asset catalogue approves it.
///
/// A rule that names no tool (NULL columns) grants nothing, so it empties the
/// intersection. Zero rules, or no approved catalogue, is deny-all.
pub fn effective_callable_tools(
    rows: impl IntoIterator<Item = McpRuleToolColumns>,
    catalog: Option<BTreeSet<String>>,
) -> BTreeSet<String> {
    let Some(catalog) = catalog else {
        return BTreeSet::new();
    };
    // Catalogue names are read like rule names: trimmed, blanks dropped.
    let catalog: BTreeSet<String> = catalog
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut effective: Option<BTreeSet<String>> = None;
    for (allow, hitl, plan) in rows {
        let set = mcp_rule_callable_tools(allow, hitl, plan).unwrap_or_default();
        effective = Some(match effective {
            None => set,
            Some(prev) => prev.intersection(&set).cloned().collect(),
        });
    }
    effective
        .map(|rule_set| rule_set.intersection(&catalog).cloned().collect())
        .unwrap_or_default()
}

/// Prefix of the vauban-access refusal when a rule names a tool that is not
/// approved on its asset group. vauban-web shows the message as-is.
pub const RULE_TOOLS_NOT_APPROVED: &str = "tool(s) not approved on this asset group";

/// The vauban-access refusal of an edit made from an older version of the
/// rule. vauban-web answers a conflict to it.
pub const RULE_CHANGED_SINCE: &str =
    "This access rule was changed since it was read: nothing was saved, try again";

/// `McpSessionOpened.error` when the visit was ended while the proxy was
/// opening it. vauban-web answers 409 to it, not an internal error.
pub const OPEN_TERMINATED: &str = "Session terminated";

/// `McpSessionOpened.error` when the proxy holds no connection to the MCP
/// server for the visit.
pub const OPEN_UPSTREAM_UNAVAILABLE: &str = "Upstream connection unavailable";

/// What `McpSessionOpened.error` holds when the vault did not answer.
pub const OPEN_VAULT_UNAVAILABLE: &str = "the vault is unavailable, try again";

/// Start of `McpSessionOpened.error` when the TLS handshake with the MCP
/// server failed or did not end: a server that starts, stops, or does not
/// speak HTTPS.
pub const OPEN_TLS_FAILED: &str = "MCP upstream TLS failed";

/// Start of `McpSessionOpened.error` when the MCP server presented another
/// certificate than the pinned one.
pub const OPEN_CERTIFICATE_CHANGED: &str = "MCP upstream certificate changed";

/// What the caller reads when an open failed on the MCP server or the
/// vault, or `None` for any other refusal. `error` is
/// `McpSessionOpened.error`; its detail stays in the logs.
#[must_use]
pub fn open_retry_sentence(error: &str) -> Option<&'static str> {
    if error == OPEN_UPSTREAM_UNAVAILABLE || error.starts_with(OPEN_TLS_FAILED) {
        Some(SERVER_UNREACHABLE)
    } else if error.starts_with(OPEN_CERTIFICATE_CHANGED) {
        Some(SERVER_CERTIFICATE_CHANGED)
    } else if error.contains(OPEN_VAULT_UNAVAILABLE) {
        Some(VAULT_NOT_ANSWERING)
    } else {
        None
    }
}

/// An open refused because the MCP server does not take connections.
pub const SERVER_UNREACHABLE: &str =
    "The MCP server cannot be reached. Try again in a moment; if it lasts, tell an administrator.";

/// An open refused because the MCP server is not the one an administrator
/// pinned, or changed its key.
pub const SERVER_CERTIFICATE_CHANGED: &str = "The MCP server does not present the certificate Vauban expects, so nothing was sent to it. Tell an administrator: they must check the server, then pin its new certificate.";

/// An open given up because it lasted too long.
pub const OPEN_TOO_SLOW: &str = "The visit took too long to open and was closed. Try again in a moment; if it lasts, tell an administrator.";

/// A discovery answers the administrator within this many seconds, before
/// the page's own limit (30 s) cuts it without a word.
pub const DISCOVER_LIMIT_SECS: u64 = 18;

/// `McpDiscovered.error`, shown as it is: the server did not answer in time.
pub const DISCOVER_TOO_SLOW: &str = "The MCP server did not give its tool list in time. Nothing was saved. Try again in a moment; if it lasts, check the server.";

/// `McpDiscovered.error`, shown as it is: the server answers in a protocol
/// version Vauban does not speak.
pub const DISCOVER_UNKNOWN_VERSION: &str = "The MCP server speaks a version of the protocol that Vauban does not know. Nothing was saved. Vauban speaks 2024-11-05 and 2025-03-26.";

/// `McpDiscovered.error`, shown as it is: the server's list does not end or
/// is over the limits.
pub const DISCOVER_LIST_TOO_LARGE: &str = "The MCP server's tool list is too long for Vauban to read whole. Nothing was saved. Ask the server for fewer tools or shorter definitions.";

/// The list fits, not with what the server says of itself.
pub const DISCOVER_TEXT_TOO_LARGE: &str = "The MCP server's instructions and tool list are too long together for Vauban to read whole. Nothing was saved. Ask the server for shorter instructions.";

/// What the administrator reads when a discovery failed for a reason they
/// can act on, or `None`: `error` can hold text chosen by the server, so
/// only a sentence of Vauban's own is ever shown.
#[must_use]
pub fn discover_sentence(error: &str) -> Option<&'static str> {
    [
        DISCOVER_TOO_SLOW,
        DISCOVER_UNKNOWN_VERSION,
        DISCOVER_LIST_TOO_LARGE,
        DISCOVER_TEXT_TOO_LARGE,
    ]
    .into_iter()
    .find(|s| *s == error)
    .or_else(|| open_retry_sentence(error))
}

/// An open refused because the vault did not open the asset's secret.
pub const VAULT_NOT_ANSWERING: &str =
    "The Vauban vault is not answering. Try again in a moment; if it lasts, tell an administrator.";

/// Tool names a rule names (any of its three columns) that `approved`
/// does not contain. Blank entries are not names and are ignored.
pub fn rule_tools_outside(
    cols: &McpRuleToolColumns,
    approved: &BTreeSet<String>,
) -> BTreeSet<String> {
    let (allow, hitl, plan) = cols;
    [allow, hitl, plan]
        .into_iter()
        .flat_map(|col| flatten_pg_text_array(col.clone()))
        .filter(|name| !approved.contains(name))
        .collect()
}

/// Rule columns with every name outside `approved` removed.
///
/// A NULL column stays NULL. The allow column keeps `Some([])` when every
/// name goes (it grants nothing either way). HITL and Require plan become
/// NULL when empty, as vauban-web writes them.
pub fn prune_rule_tools(
    cols: McpRuleToolColumns,
    approved: &BTreeSet<String>,
) -> McpRuleToolColumns {
    let keep = |col: Option<Vec<Option<String>>>| -> Option<Vec<Option<String>>> {
        col.map(|items| {
            let mut seen = BTreeSet::new();
            items
                .into_iter()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| approved.contains(s) && seen.insert(s.clone()))
                .map(Some)
                .collect()
        })
    };
    let (allow, hitl, plan) = cols;
    let gate = |col| keep(col).filter(|v: &Vec<Option<String>>| !v.is_empty());
    (keep(allow), gate(hitl), gate(plan))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_and_rule_names_meet_after_trim() {
        let rows = vec![(
            Some(vec![Some(" echo ".into()), Some("list".into())]),
            None,
            None,
        )];
        let catalog: BTreeSet<String> = [" list", "echo\t", "  "]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let got = effective_callable_tools(rows, Some(catalog));
        assert_eq!(
            got,
            ["echo", "list"].iter().map(|s| (*s).to_string()).collect()
        );
    }

    #[test]
    fn unions_hitl_and_require_plan() {
        assert_eq!(mcp_rule_callable_tools(None, None, None), None);
        assert_eq!(
            mcp_rule_callable_tools(Some(vec![]), None, None),
            Some(BTreeSet::new())
        );
        let set = mcp_rule_callable_tools(
            Some(vec![Some("echo".into())]),
            Some(vec![Some("hitl_demo".into())]),
            Some(vec![Some("read_demo_file".into())]),
        )
        .expect("legacy checkbox rule must stay callable");
        assert!(set.contains("echo"));
        assert!(set.contains("hitl_demo"));
        assert!(set.contains("read_demo_file"));
        let gates_only = mcp_rule_callable_tools(
            None,
            Some(vec![Some("hitl_demo".into()), Some("".into())]),
            Some(vec![Some("  ".into()), Some("read_demo_file".into())]),
        )
        .expect("NULL allow + gates must write a callable set");
        assert_eq!(
            gates_only,
            ["hitl_demo", "read_demo_file"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        assert_eq!(
            flatten_pg_text_array(Some(vec![None, Some(" echo ".into())])),
            ["echo"].into_iter().map(str::to_string).collect()
        );
    }

    fn col(names: &[&str]) -> Option<Vec<Option<String>>> {
        Some(names.iter().map(|n| Some((*n).to_string())).collect())
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    #[test]
    fn rule_tools_outside_lists_unapproved_names_from_every_column() {
        let approved = set(&["echo"]);
        assert!(rule_tools_outside(&(None, None, None), &approved).is_empty());
        assert!(rule_tools_outside(&(Some(vec![]), None, None), &approved).is_empty());
        assert!(
            rule_tools_outside(&(col(&[" echo ", "", "  "]), None, None), &approved).is_empty()
        );
        assert_eq!(
            rule_tools_outside(
                &(
                    col(&["echo", "create_task"]),
                    col(&["purge"]),
                    col(&["read_file"])
                ),
                &approved,
            ),
            set(&["create_task", "purge", "read_file"])
        );
        assert_eq!(
            rule_tools_outside(&(col(&["echo"]), None, None), &BTreeSet::new()),
            set(&["echo"])
        );
    }

    #[test]
    fn prune_rule_tools_keeps_null_and_only_approved_names() {
        let approved = set(&["echo", "purge"]);
        assert_eq!(
            prune_rule_tools((None, None, None), &approved),
            (None, None, None)
        );
        assert_eq!(
            prune_rule_tools((Some(vec![]), Some(vec![]), Some(vec![])), &approved),
            (Some(vec![]), None, None)
        );
        assert_eq!(
            prune_rule_tools(
                (
                    col(&["echo", "create_task", "echo", " purge "]),
                    col(&["purge", "create_task"]),
                    col(&["create_task"]),
                ),
                &approved,
            ),
            (col(&["echo", "purge"]), col(&["purge"]), None)
        );
        assert_eq!(
            prune_rule_tools((col(&["create_task"]), None, None), &approved),
            (Some(vec![]), None, None)
        );
        assert_eq!(
            prune_rule_tools((col(&["echo"]), col(&["purge"]), None), &BTreeSet::new()),
            (Some(vec![]), None, None)
        );
    }
}
