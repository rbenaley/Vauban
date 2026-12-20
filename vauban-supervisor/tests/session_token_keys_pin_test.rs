//! Who can name the session-token issuer key.
//!
//! A session token is signed by `vauban-access` and verified by the
//! supervisor and by each protocol proxy. The property that matters is
//! structural: no proxy, and not `vauban-web`, holds anything that
//! signs. These tests read the sources of every service and fail if
//! one of them starts naming the issuer key, its variable, or the
//! symmetric key this design replaced.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Production sources of a crate: everything under `src/`. Test
/// modules live there too; a test that plays `vauban-access` may hold
/// an issuer key, so lines are filtered by the caller where needed.
fn sources(krate: &str) -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(&workspace().join(krate).join("src"), &mut files);
    assert!(!files.is_empty(), "{krate}: no source found");
    files
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).expect("readable source");
            (p, text)
        })
        .collect()
}

/// The part of a file that ships: what precedes its first test
/// module. Files that are test-only by name are skipped entirely.
fn shipped(path: &Path, text: &str) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with("_tests.rs") || name.starts_with("test_") {
        return None;
    }
    Some(
        text.split("\n#[cfg(test)]")
            .next()
            .unwrap_or(text)
            .to_string(),
    )
}

const VERIFIERS: &[&str] = &[
    "vauban-proxy-ssh",
    "vauban-proxy-rdp",
    "vauban-proxy-iacs",
    "vauban-proxy-mcp",
];

const KEYLESS: &[&str] = &[
    "vauban-web",
    "vauban-auth",
    "vauban-vault",
    "vauban-audit",
    "vauban-mailer",
    "vauban-mcp",
];

/// No proxy and no key-less service names the issuer key in what it
/// ships: not the type, not the variable.
#[test]
fn attack_no_proxy_names_the_issuer_key() {
    for krate in VERIFIERS.iter().chain(KEYLESS) {
        for (path, text) in sources(krate) {
            let Some(prod) = shipped(&path, &text) else {
                continue;
            };
            for needle in [
                "TokenIssuerKey",
                "SESSION_TOKEN_ISSUER_KEY_ENV",
                "VAUBAN_SESSION_TOKEN_ISSUER_KEY",
                "HybridSigningKey",
                "mint_routed(",
                "SessionToken::mint",
            ] {
                assert!(
                    !prod.contains(needle),
                    "{}: {krate} must not name {needle}",
                    path.display()
                );
            }
        }
    }
}

/// The key-less services do not read the verifying key either: they
/// verify nothing, they carry bytes.
#[test]
fn keyless_services_read_no_session_token_key() {
    for krate in KEYLESS {
        for (path, text) in sources(krate) {
            let Some(prod) = shipped(&path, &text) else {
                continue;
            };
            for needle in [
                "TokenVerifyingKey",
                "SESSION_TOKEN_VERIFYING_KEY_ENV",
                "VAUBAN_SESSION_TOKEN_VERIFYING_KEY",
                "session_token::proxy_gate",
            ] {
                assert!(
                    !prod.contains(needle),
                    "{}: {krate} must not name {needle}",
                    path.display()
                );
            }
        }
    }
}

/// Each proxy loads the verifying key through the shared gate, before
/// it serves anything, and through nothing else.
#[test]
fn every_proxy_loads_the_verifying_key_through_the_shared_gate() {
    for krate in VERIFIERS {
        // The whole file: a proxy may carry a test-only item before
        // its start-up code.
        let main = fs::read_to_string(workspace().join(krate).join("src/main.rs")).unwrap();
        assert!(
            main.contains("session_token_gate::init_from_env()"),
            "{krate} loads the verifying key at start"
        );
        for (path, text) in sources(krate) {
            let Some(prod) = shipped(&path, &text) else {
                continue;
            };
            assert!(
                !prod.contains("TokenVerifyingKey::from_env"),
                "{}: the key is read by the shared gate only",
                path.display()
            );
        }
    }
}

/// `vauban-access` is the one service that reads the issuer key.
#[test]
fn access_is_the_only_service_that_reads_the_issuer_key() {
    let main = fs::read_to_string(workspace().join("vauban-access/src/main.rs")).unwrap();
    assert!(main.contains("TokenIssuerKey::from_env()"));
    let mut readers = Vec::new();
    let mut crates: Vec<&str> = VERIFIERS.iter().chain(KEYLESS).copied().collect();
    crates.extend(["vauban-access", "vauban-supervisor"]);
    for krate in crates {
        for (path, text) in sources(krate) {
            if text.contains("TokenIssuerKey::from_env") {
                readers.push(path.strip_prefix(workspace()).unwrap().to_path_buf());
            }
        }
    }
    assert_eq!(readers, vec![PathBuf::from("vauban-access/src/main.rs")]);
}

/// The symmetric key, its variable and its MAC are gone from every
/// service and from the shared crate.
#[test]
fn the_symmetric_key_is_gone_everywhere() {
    let mut crates: Vec<&str> = VERIFIERS.iter().chain(KEYLESS).copied().collect();
    crates.extend(["vauban-access", "vauban-supervisor", "shared"]);
    for krate in crates {
        for (path, text) in sources(krate) {
            // What ships. Tests that assert the absence name the
            // strings, and are not what this test is about.
            let Some(prod) = shipped(&path, &text) else {
                continue;
            };
            for line in prod.lines() {
                assert!(
                    !line.contains("VAUBAN_SESSION_TOKEN_KEY\"")
                        && !line.contains("SESSION_TOKEN_KEY_ENV"),
                    "{}: the symmetric key variable is gone: {line}",
                    path.display()
                );
                assert!(
                    !line.contains("TokenKey::generate") && !line.contains("TokenKey::from_bytes"),
                    "{}: the symmetric key type is gone: {line}",
                    path.display()
                );
            }
        }
    }
    let token = fs::read_to_string(workspace().join("shared/src/session_token/mod.rs")).unwrap();
    let prod = token.split("\n#[cfg(test)]\nmod tests").next().unwrap();
    assert!(!prod.contains("blake3") && !prod.contains("ct_eq"));
    assert!(prod.contains("pub const TOKEN_VERSION: u8 = 2;"));
}

/// The supervisor hands the issuer key to one service by name.
#[test]
fn supervisor_hands_the_issuer_key_to_access_alone() {
    let main = fs::read_to_string(workspace().join("vauban-supervisor/src/main.rs")).unwrap();
    let prod = main.split("\n#[cfg(test)]").next().unwrap();
    let signer = prod
        .split("fn service_signs_session_tokens(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("service_signs_session_tokens");
    assert!(signer.contains("service_key == \"access\""));
    assert_eq!(signer.matches('"').count(), 2, "one name, no list");
    assert_eq!(
        prod.matches("SESSION_TOKEN_ISSUER_KEY_ENV.to_string()")
            .count(),
        1,
        "the issuer variable is pushed at one place"
    );
    // The supervisor never puts either key in its own environment.
    assert!(!prod.contains("set_var(SESSION_TOKEN"));
}
