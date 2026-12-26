// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! Vauban Access Control Service - Library crate
//!
//! Exposes access control logic for in-process use by integration tests.
//! The binary crate (`main.rs`) is the production entry point.

pub mod admin_count;
pub mod db;
pub mod db_mandate;
pub mod handlers;
pub mod iacs;
pub mod mandate;
mod mandate_grant;
pub mod mcp_pdp;
pub mod mcp_rule_tools;
pub mod peer_authz;
pub mod secrets;
pub mod sftp_mandate;
pub mod virtual_group;
pub mod virtual_secret_group;
pub use vauban_db::schema;

/// How long one turn of the background tasks lasts.
const DRIVE_FOR: std::time::Duration = std::time::Duration::from_millis(20);

/// Give the runtime's background tasks (the expired missions' sweep, the
/// connections of the pool) a turn. The runtime runs on this thread, so a
/// task spawned on it moves only while something is waited for on it:
/// without this turn it would run only when a request comes.
pub fn drive_background(rt: Option<&tokio::runtime::Runtime>) {
    if let Some(rt) = rt {
        rt.block_on(async { tokio::time::sleep(DRIVE_FOR).await });
    }
}

#[cfg(test)]
mod approval_audit_tests;
#[cfg(test)]
mod iacs_audit_tests;

/// Locks shared by tests of every module of this crate.
#[cfg(test)]
pub(crate) mod test_isolation {
    /// The boot prune rewrites the MCP tool names of every rule of the
    /// database: a test that runs it holds this for writing, alone. Any
    /// test that writes or counts MCP tool names on rules holds it for
    /// reading, so the prune never does its work under it.
    pub(crate) static RULE_CATALOGUE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    /// The attribute of an async test, spelled apart so this file is not
    /// read as holding one.
    const TOKIO_TEST: &str = concat!("#[tokio", "::test");

    /// Calls that write or count MCP tool names on rules.
    const TOUCHES: [&str; 7] = [
        "mcp_allowed_tools.eq(",
        "mcp_hitl_tools.eq(",
        "mcp_require_plan_tools.eq(",
        "prune_mcp_rule_tools",
        "prune_at_boot",
        "set_allowed_tools(",
        "mcp_fixture(",
    ];

    /// The tests of `src` that touch MCP tool names on rules without
    /// holding the catalogue lock in a named guard
    /// (`let _shared = ...RULE_CATALOGUE.read().await;`). `let _ = ` drops
    /// the guard at once, and a lock taken in no binding is no lock; both
    /// are refused. Returns `(tests touching, offenders)`.
    fn unlocked_tests(src: &str) -> (usize, Vec<String>) {
        let mut checked = 0;
        let mut offenders = Vec::new();
        for test in src.split(TOKIO_TEST).skip(1) {
            let Some(at) = test.find("async fn ") else {
                continue;
            };
            // The fn ends at the first `}` line indented as its `async fn`.
            let line_start = test[..at].rfind('\n').map_or(0, |i| i + 1);
            let end = format!("\n{}}}\n", &test[line_start..at]);
            let body = test.split(end.as_str()).next().unwrap_or(test);
            if !TOUCHES.iter().any(|t| body.contains(t)) {
                continue;
            }
            checked += 1;
            if !body.lines().any(holds_the_lock) {
                let name = body
                    .split("async fn ")
                    .nth(1)
                    .and_then(|s| s.split('(').next())
                    .unwrap_or("?");
                offenders.push(name.to_string());
            }
        }
        (checked, offenders)
    }

    /// `let _<name> = <path::>RULE_CATALOGUE.<read|write>().await;`
    fn holds_the_lock(line: &str) -> bool {
        let Some(rest) = line.trim().strip_prefix("let _") else {
            return false;
        };
        let Some((name, value)) = rest.split_once(" = ") else {
            return false;
        };
        let named = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let value = value.rsplit("::").next().unwrap_or(value);
        named
            && (value == "RULE_CATALOGUE.read().await;" || value == "RULE_CATALOGUE.write().await;")
    }

    /// Every `src/**/*.rs` of this crate.
    fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("src is readable") {
            let path = entry.expect("src entry").path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let src = std::fs::read_to_string(&path).expect("source is readable");
                out.push((path.display().to_string(), src));
            }
        }
    }

    /// A test fn that touches the MCP tool names of rules takes the lock:
    /// a new one cannot forget it and flake only when the prune runs. Every
    /// source of the crate holding an async test is scanned.
    #[test]
    fn every_test_touching_rule_tool_names_takes_the_catalogue_lock() {
        let mut files = Vec::new();
        sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let mut checked = 0;
        let mut scanned = 0;
        for (file, src) in files.iter().filter(|(_, s)| s.contains(TOKIO_TEST)) {
            scanned += 1;
            let (n, offenders) = unlocked_tests(src);
            checked += n;
            assert!(
                offenders.is_empty(),
                "{file}: {offenders:?} touch MCP tool names on rules without the catalogue lock"
            );
        }
        assert!(scanned >= 5, "the scan read {scanned} files");
        assert!(
            checked >= 6,
            "the scan found {checked} tests: it no longer reads them"
        );
    }

    /// The scan refuses a lock dropped at once, a lock in no binding, and
    /// no lock; it accepts a named guard, for reading or writing.
    #[test]
    fn the_catalogue_lock_scan_refuses_the_regressed_forms() {
        let test = |lock: &str| {
            format!(
                "{TOKIO_TEST}]\n    async fn t() {{\n        {lock}\n        set_allowed_tools(x);\n    }}\n"
            )
        };
        for good in [
            "let _shared = RULE_CATALOGUE.read().await;",
            "let _alone = crate::test_isolation::RULE_CATALOGUE.write().await;",
        ] {
            assert_eq!(unlocked_tests(&test(good)), (1, vec![]), "{good}");
        }
        for bad in [
            "let _ = RULE_CATALOGUE.read().await;",
            "let _ = crate::test_isolation::RULE_CATALOGUE.write().await;",
            "RULE_CATALOGUE.read().await;",
            "drop(RULE_CATALOGUE.read().await);",
            "let _shared = RULE_CATALOGUE.read();",
            "",
        ] {
            assert_eq!(
                unlocked_tests(&test(bad)),
                (1, vec!["t".to_string()]),
                "{bad:?}"
            );
        }
    }
}
