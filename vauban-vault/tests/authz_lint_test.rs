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
        "VaultPeer::ProxyMcp",
    ] {
        assert!(
            body.contains(needle),
            "check_vault_authz.sh must still reference `{needle}` -- \
             removing the grep loosens a VAU-002 invariant."
        );
    }
}

/// Runs the script with `authz.rs` replaced by `authz` (main.rs stays).
fn lint_with_authz(authz: &str) -> std::process::Output {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("authz-fixture-{}-{n}.rs", std::process::id()));
    std::fs::write(&path, authz).expect("write fixture");
    let out = Command::new("bash")
        .arg(script_path())
        .env("VAULT_AUTHZ_FILE", &path)
        .output()
        .expect("spawn lint");
    let _ = std::fs::remove_file(&path);
    out
}

fn real_authz() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("authz.rs"),
    )
    .expect("read authz.rs")
}

/// The proxy_mcp arm of the real matrix.
const MCP_ARM: &str =
    "(VaultPeer::ProxyMcp, Message::VaultDecryptBound { domain, .. }) => is_mcp_domain(domain),";

/// Check 1b reads match arms, not lines (audit: a grant rustfmt wraps
/// over several lines slipped past a per-line grep). Each bad fixture
/// fails the script; the real matrix and a lookalike pass.
#[test]
fn check_1b_refuses_a_credentials_grant_to_proxy_mcp_however_it_is_wrapped() {
    let real = real_authz();
    assert!(real.contains(MCP_ARM), "the fixture anchor moved");
    assert!(
        lint_with_authz(&real).status.success(),
        "the real matrix passes"
    );
    for grant in [
        // One line, as the old grep read it.
        "(VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_CREDENTIALS,",
        // Wrapped by rustfmt: the peer and the domain on different lines.
        "(\n            VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. },\n        ) => domain == DOMAIN_CREDENTIALS,",
        // The verb on one line, the literal domain on another.
        "(VaultPeer::ProxyMcp, Message::VaultDecryptBound { domain, .. }) => {\n            is_mcp_domain(domain)\n                || domain == \"credentials\"\n        }",
        // Shared with another proxy's arm.
        "(\n            VaultPeer::ProxySsh | VaultPeer::ProxyMcp,\n            Message::VaultDecrypt { domain, .. },\n        ) => domain == DOMAIN_CREDENTIALS,",
    ] {
        let out = lint_with_authz(&real.replacen(MCP_ARM, grant, 1));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "passed with:\n{grant}\n{stdout}");
        assert!(
            stdout.contains("grants proxy_mcp the shared credentials domain"),
            "{stdout}"
        );
    }
    // A block-bodied credentials arm of another proxy right before the
    // proxy_mcp arm is not read as part of it.
    let lookalike = format!(
        "(VaultPeer::ProxyRdp, Message::VaultEncrypt {{ domain, .. }}) => {{\n            domain == DOMAIN_CREDENTIALS\n        }}\n        {MCP_ARM}"
    );
    let out = lint_with_authz(&real.replacen(MCP_ARM, &lookalike, 1));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

fn refused_for_proxy_mcp(authz: &str) -> bool {
    let out = lint_with_authz(authz);
    let stdout = String::from_utf8_lossy(&out.stdout);
    !out.status.success() && stdout.contains("grants proxy_mcp the shared credentials domain")
}

/// The comment strip reads string literals: a `//` inside one (a URL) is
/// not a comment. Audit: cutting the line there left an unterminated
/// string that hid every arm after it, a credentials grant included.
#[test]
fn check_1b_reads_a_string_literal_holding_a_double_slash_as_code() {
    let real = real_authz();
    assert!(real.contains(MCP_ARM), "the fixture anchor moved");
    // On the grant's own line.
    let same_line = "(VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => {\n            domain == \"https://\" || domain == DOMAIN_CREDENTIALS\n        }";
    assert!(
        refused_for_proxy_mcp(&real.replacen(MCP_ARM, same_line, 1)),
        "{same_line}"
    );
    // On an earlier arm, the grant further down.
    let earlier = format!(
        "(VaultPeer::Web, Message::VaultMfaGetSecret {{ .. }}) => \"a//b\".is_empty(),\n        (VaultPeer::ProxyMcp, Message::VaultDecrypt {{ domain, .. }}) => domain == DOMAIN_CREDENTIALS,\n        {MCP_ARM}"
    );
    assert!(
        refused_for_proxy_mcp(&real.replacen(MCP_ARM, &earlier, 1)),
        "{earlier}"
    );
    // A real comment still hides what it says; strings and char literals
    // around it are kept.
    let commented = format!(
        "// (VaultPeer::ProxyMcp, Message::VaultDecrypt {{ .. }}) => true,\n        /* (VaultPeer::ProxyMcp, Message::VaultDecrypt {{ .. }}) => true, */\n        (VaultPeer::Web, Message::VaultMfaVerify {{ .. }}) => '\"' != 'x' && \"//\" != r#\"//\"#,\n        {MCP_ARM}"
    );
    let out = lint_with_authz(&real.replacen(MCP_ARM, &commented, 1));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// An arm whose peer is a wildcard or a binding grants every peer,
/// proxy_mcp included: one naming the unbound verb or the shared domain
/// is refused unless it denies.
#[test]
fn check_1b_refuses_a_wildcard_peer_grant_of_the_unbound_verb() {
    let real = real_authz();
    assert!(real.contains(MCP_ARM), "the fixture anchor moved");
    for grant in [
        "(_, Message::VaultDecrypt { .. }) => true,",
        "(_, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_CREDENTIALS,",
        "(\n            _,\n            Message::VaultDecrypt { domain, .. },\n        ) => {\n            domain == DOMAIN_AUDIT\n        }",
        "(peer, Message::VaultDecrypt { .. }) if peer != VaultPeer::Web => true,",
        "(_, Message::VaultEncrypt { domain, .. }) => domain == \"credentials\",",
    ] {
        let fixture = real.replacen(MCP_ARM, &format!("{grant}\n        {MCP_ARM}"), 1);
        assert!(refused_for_proxy_mcp(&fixture), "passed with:\n{grant}");
    }
    for deny in [
        "(_, Message::VaultDecrypt { .. }) => false,",
        "(VaultPeer::Web, _) => false,",
    ] {
        let fixture = real.replacen(MCP_ARM, &format!("{deny}\n        {MCP_ARM}"), 1);
        let out = lint_with_authz(&fixture);
        assert!(
            out.status.success(),
            "{deny}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
