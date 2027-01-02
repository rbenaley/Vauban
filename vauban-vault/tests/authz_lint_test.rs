//! VAU-002 -- Rust pin for the vault authorization lint script.
//!
//! `vauban-vault/scripts/check_vault_authz.sh` enforces the structural
//! invariants of the per-peer capability matrix (gate before crypto,
//! fail-closed catch-all, anomaly counter, no unguarded forwarding arm).
//! A developer running `cargo test --workspace` should trip the same
//! invariants without shelling out manually. Mirrors
//! `vauban-web/tests/web/rdp_cert_lints_test.rs`.

// Integration-test crate: unwrap/expect/panic are idiomatic here (the
// workspace denies them in production code).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("check_vault_authz.sh")
}

#[test]
fn check_vault_authz_passes() {
    let script = script_path();
    assert!(
        script.exists(),
        "lint script not found: {}",
        script.display()
    );

    let out = Command::new("bash")
        .arg(&script)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {}", script.display(), e));

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "check_vault_authz.sh failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// The script must exist and be executable (catches a `git reset` dropping
/// the executable bit).
#[test]
fn vault_authz_lint_script_exists_and_executable() {
    use std::os::unix::fs::PermissionsExt;
    let path = script_path();
    assert!(path.exists(), "missing lint script: {}", path.display());
    let meta = std::fs::metadata(&path).expect("metadata");
    let mode = meta.permissions().mode();
    assert!(
        mode & 0o111 != 0,
        "lint script not executable: {} (mode={:o})",
        path.display(),
        mode
    );
}

/// The script body must keep guarding against the core VAU-002 regressions.
/// A future cleanup that loosens these greps must update this list
/// deliberately.
#[test]
fn vault_authz_lint_script_covers_core_invariants() {
    let body = std::fs::read_to_string(script_path()).expect("read script");
    for needle in [
        "fn is_authorized",
        "VaultPeer::Supervisor",
        "_ => false",
        "_ => true",
        "requests_denied",
        "fn deny_vault_request",
        "authz::is_authorized",
        "handle_vault_request",
        "ProxySsh => \"DOMAIN_SSH\"",
        "ProxyRdp => \"DOMAIN_RDP\"",
        "ProxyMcp => \"DOMAIN_MCP\"",
        "ProxyDb => \"DOMAIN_SQL || domain == DOMAIN_GATEWAY\"",
    ] {
        assert!(
            body.contains(needle),
            "check_vault_authz.sh must still reference `{needle}` -- \
             removing the grep loosens a VAU-002 invariant."
        );
    }
}

/// Runs the script with the file named by `var` replaced by `body`.
fn lint_with(var: &str, body: &str) -> std::process::Output {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("authz-fixture-{}-{n}.rs", std::process::id()));
    std::fs::write(&path, body).expect("write fixture");
    let out = Command::new("bash")
        .arg(script_path())
        .env(var, &path)
        .output()
        .expect("spawn lint");
    let _ = std::fs::remove_file(&path);
    out
}

fn source(file: &str) -> String {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    std::fs::read_to_string(src.join(file)).expect("read source")
}

/// The proxy_mcp arm of the real matrix.
const MCP_ARM: &str =
    "(VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_MCP,";

/// The script's output with the proxy_mcp arm replaced by `arms`.
fn lint_with_arms(arms: &str) -> std::process::Output {
    let real = source("authz.rs");
    assert!(real.contains(MCP_ARM), "the fixture anchor moved");
    lint_with("VAULT_AUTHZ_FILE", &real.replacen(MCP_ARM, arms, 1))
}

fn passes(arms: &str) {
    let out = lint_with_arms(arms);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "refused:\n{arms}\n{stdout}");
}

fn refused(arms: &str) {
    let out = lint_with_arms(arms);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "passed with:\n{arms}\n{stdout}");
    assert!(
        stdout.contains("grants a proxy more than the secrets of its protocol"),
        "{stdout}"
    );
}

/// Check 1b reads match arms, not lines: anything more than the decrypt of
/// `credentials` is refused however rustfmt wraps it.
#[test]
fn check_1b_refuses_any_wider_grant_to_proxy_mcp_however_it_is_wrapped() {
    passes(MCP_ARM);
    passes(
        "(\n            VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. },\n        ) => {\n            domain == DOMAIN_MCP\n        }",
    );
    for grant in [
        "(VaultPeer::ProxyMcp, Message::VaultDecrypt { .. }) => true,",
        "(VaultPeer::ProxyMcp, Message::VaultEncrypt { domain, .. }) => domain == DOMAIN_MCP,",
        "(VaultPeer::ProxyMcp, Message::VaultMfaGetSecret { .. }) => true,",
        "(\n            VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. },\n        ) => domain == DOMAIN_MCP || domain == DOMAIN_SECRETS,",
        "(VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => {\n            domain == DOMAIN_MCP\n                || domain == \"mfa\"\n        }",
        "(\n            VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. } | Message::VaultEncrypt { domain, .. },\n        ) => domain == DOMAIN_MCP,",
        // Shared with another peer's arm.
        "(\n            VaultPeer::Web | VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. },\n        ) => domain == DOMAIN_SECRETS,",
    ] {
        refused(&format!("{MCP_ARM}\n        {grant}"));
    }
    // A block-bodied arm of another peer right before is not read as part
    // of the proxy_mcp arm.
    passes(&format!(
        "(VaultPeer::Audit, Message::VaultEncrypt {{ domain, .. }}) => {{\n            domain == DOMAIN_MFA\n        }}\n        {MCP_ARM}"
    ));
}

/// The same for every proxy: the domain of another protocol, one of its own
/// behind another peer, or one that is not its own alone, is refused.
#[test]
fn attack_a_proxy_granted_the_domain_of_another_protocol_is_rejected() {
    for (peer, other) in [
        ("ProxySsh", "DOMAIN_GATEWAY"),
        ("ProxySsh", "DOMAIN_SQL"),
        ("ProxyRdp", "DOMAIN_SSH"),
        ("ProxyDb", "DOMAIN_SSH"),
        ("ProxyDb", "DOMAIN_SQL"),
        ("ProxyDb", "DOMAIN_SQL || domain == DOMAIN_SSH"),
        ("ProxyIacs", "DOMAIN_SSH"),
    ] {
        refused(&format!(
            "(VaultPeer::{peer}, Message::VaultDecrypt {{ domain, .. }}) => domain == {other},\n        {MCP_ARM}"
        ));
    }
    refused(&format!(
        "(VaultPeer::ProxySsh | VaultPeer::ProxyRdp, Message::VaultDecrypt {{ domain, .. }}) => domain == DOMAIN_SSH,\n        {MCP_ARM}"
    ));
}

/// The comment strip reads string literals: a `//` inside one (a URL) is
/// not a comment, and does not hide the arms after it.
#[test]
fn check_1b_reads_a_string_literal_holding_a_double_slash_as_code() {
    refused(
        "(VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => {\n            domain == \"https://\" || domain == DOMAIN_MCP\n        }",
    );
    refused(&format!(
        "(VaultPeer::Web, Message::VaultMfaGetSecret {{ .. }}) => \"a//b\".is_empty(),\n        (VaultPeer::ProxyMcp, Message::VaultMfaVerify {{ .. }}) => true,\n        {MCP_ARM}"
    ));
    // A real comment still hides what it says; strings and char literals
    // around it are kept.
    passes(&format!(
        "// (VaultPeer::ProxyMcp, Message::VaultEncrypt {{ .. }}) => true,\n        /* (VaultPeer::ProxyMcp, Message::VaultEncrypt {{ .. }}) => true, */\n        (VaultPeer::Web, Message::VaultMfaVerify {{ .. }}) => '\"' != 'x' && \"//\" != r#\"//\"#,\n        {MCP_ARM}"
    ));
}

/// An arm whose peer is a wildcard or a binding grants every peer,
/// proxy_mcp included: refused unless it denies.
#[test]
fn check_1b_refuses_a_wildcard_peer_grant() {
    for grant in [
        "(_, Message::VaultDecrypt { .. }) => true,",
        "(_, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_MCP,",
        "(\n            _,\n            Message::VaultDecrypt { domain, .. },\n        ) => {\n            domain == DOMAIN_AUDIT\n        }",
        "(peer, Message::VaultMfaVerify { .. }) if peer != VaultPeer::Web => true,",
        "(_, Message::VaultEncrypt { domain, .. }) => domain == \"credentials\",",
    ] {
        refused(&format!("{grant}\n        {MCP_ARM}"));
    }
    for deny in [
        "(_, Message::VaultDecrypt { .. }) => false,",
        "(VaultPeer::Web, _) => false,",
    ] {
        passes(&format!("{deny}\n        {MCP_ARM}"));
    }
}

/// Check 2b: the service that would derive the former MCP keys again, or
/// read their format, is refused; its tests may name them.
#[test]
fn check_2b_refuses_a_service_that_reads_the_former_mcp_format() {
    let real = source("main.rs");
    for line in [
        "use vauban_vault::legacy_mcp_seal;",
        "const OLD: &str = \"mcp_credentials\";",
        "const OLD: &str = \"mcp_identity\";",
        "const OLD: &str = \"credentials\";",
        "use shared::asset_secret::FORMER_DOMAIN;",
    ] {
        let out = lint_with("VAULT_MAIN_FILE", &format!("{line}\n{real}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "passed with {line}");
        assert!(
            stdout.contains("uses a former domain of asset secrets"),
            "{stdout}"
        );
        assert!(
            lint_with("VAULT_MAIN_FILE", &format!("{real}\n// {line}"))
                .status
                .success()
        );
    }
}
