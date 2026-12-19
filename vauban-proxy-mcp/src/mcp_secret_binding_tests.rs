//! The secrets of an MCP open are sealed for its asset, through the real
//! open handler: a forged open carrying an SSH password or another asset's
//! identity key is refused before the vault is asked and before the
//! upstream is touched, and the refusal is audited.

use super::*;
use crate::mcp_fix_e2e_tests::{
    OPEN_ASSET, TEST_IDENTITY_SEED, granting_access_guard, mint_open_token, open_message,
};
use crate::test_upstream::{FakeUpstream, Mode};
use crate::vault::{SECRET_NOT_SEALED_FOR_ASSET, SECRET_OF_ANOTHER_ASSET, test_sealed_for};
use shared::messages::{AuditEventType, SensitiveString};

/// Another asset of the appliance.
const OTHER_ASSET: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

/// What an SSH asset's password looks like in the database: a vault
/// envelope of the shared `credentials` domain (nonce first, no seal).
const SSH_PASSWORD_CT: &[u8] = b"v1:CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

/// What a test vault saw: every message the proxy sent it. Checked in
/// the test body (a failed assert inside the vault thread would only stop
/// the vault, and the test would wait for its answer).
#[derive(Clone, Default)]
struct VaultSeen(Arc<std::sync::Mutex<Vec<Message>>>);

impl VaultSeen {
    /// How many decrypts were asked, each the bound verb, an MCP domain and
    /// the open's asset.
    fn count(&self) -> usize {
        let seen = self.0.lock().unwrap();
        for msg in seen.iter() {
            let Message::VaultDecryptBound {
                domain, asset_id, ..
            } = msg
            else {
                panic!("the proxy sent {msg:?}");
            };
            assert!(
                domain == "mcp_credentials" || domain == "mcp_identity",
                "{domain}"
            );
            assert_eq!(asset_id, OPEN_ASSET);
        }
        seen.len()
    }
}

/// A test vault that answers every bound decrypt with `answer(ciphertext)`
/// (a plaintext, or the vault's error) and keeps what it saw.
fn answering_vault(
    answer: impl Fn(&str) -> Result<String, String> + Send + 'static,
) -> (Arc<VaultDecryptClient>, VaultSeen) {
    let (client_ch, vault_ch) = shared::ipc::IpcChannel::pair().unwrap();
    let client = VaultDecryptClient::new(client_ch).unwrap();
    tokio::spawn(Arc::clone(&client).process_incoming());
    let seen = VaultSeen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        while let Ok(msg) = vault_ch.recv() {
            log.0.lock().unwrap().push(msg.clone());
            if let Message::VaultDecryptBound {
                request_id,
                ciphertext,
                ..
            } = msg
            {
                let (plaintext, error) = match answer(&ciphertext) {
                    Ok(p) => (Some(SensitiveString::new(p)), None),
                    Err(e) => (None, Some(e)),
                };
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext,
                    error,
                });
            }
        }
    });
    (client, seen)
}

/// A test vault that opens every bound decrypt to `plaintext`.
fn counting_vault(plaintext: &'static str) -> (Arc<VaultDecryptClient>, VaultSeen) {
    answering_vault(move |_| Ok(plaintext.into()))
}

/// A gateway whose WORM lines land in the returned receiver.
fn audited_state(tag: &str) -> (GatewayState, tokio::sync::mpsc::Receiver<Message>) {
    let dir = std::env::temp_dir().join(format!("mcp-secret-{tag}-{}", std::process::id()));
    let rec = crate::mcp_recording::McpRecording::with_storage_base(dir);
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let state = GatewayState::new(
        crate::audit::McpAudit::with_recording(rec).with_audit_tx(tx),
        None,
    );
    (state, rx)
}

/// An open of `sid` with this bearer, forwarding identity when a key is
/// given (kept for the open, as web sends it first).
fn open_with(
    state: &GatewayState,
    up: &FakeUpstream,
    sid: &str,
    bearer: Vec<u8>,
    identity_key: Option<Vec<u8>>,
) -> Message {
    let port = up.addr.port();
    let mut msg = open_message(
        port,
        Some(up.spki_pin.clone()),
        sid.into(),
        mint_open_token(sid, port),
        "direct",
        false,
        "{}",
    );
    if let Message::McpSessionOpen {
        credential_blob,
        forward_identity_headers,
        user_name,
        ..
    } = &mut msg
    {
        *credential_blob = bearer;
        if let Some(key) = identity_key {
            *forward_identity_headers = true;
            *user_name = "alice".into();
            state.keep_signing_key(sid.into(), key, unix_now());
        }
    }
    msg
}

/// Deliver an open with its brokered FD; returns the reply and whether
/// the FD is still unclaimed (the upstream never touched).
async fn deliver(
    state: &GatewayState,
    up: &FakeUpstream,
    msg: Message,
    vault: Arc<VaultDecryptClient>,
) -> (Message, bool) {
    let Message::McpSessionOpen { session_id, .. } = &msg else {
        panic!("expected an open");
    };
    let sid = session_id.clone();
    let fd = std::os::fd::OwnedFd::from(up.tcp().await.into_std().unwrap());
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    pending.lock().await.insert(sid.clone(), fd.into());
    let reply = handle_mcp_session_open(
        state,
        Some(granting_access_guard()),
        Some(Arc::clone(&pending)),
        Some(vault),
        msg,
    )
    .await
    .unwrap();
    let unclaimed = pending.lock().await.contains_key(&sid);
    (reply, unclaimed)
}

fn refusal(reply: &Message) -> String {
    match reply {
        Message::McpSessionOpened {
            success: false,
            error: Some(e),
            ..
        } => e.clone(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The `mcp_secret_refused` WORM lines received so far.
fn refused_lines(rx: &mut tokio::sync::mpsc::Receiver<Message>) -> Vec<(AuditEventType, Value)> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        if let Message::AuditEvent {
            event_type,
            details,
            ..
        } = m
        {
            let d: Value = serde_json::from_str(&details).unwrap();
            if d["event"] == "mcp_secret_refused" {
                out.push((event_type, d));
            }
        }
    }
    out
}

/// A compromised web hands the proxy an SSH asset's password ciphertext as
/// an MCP bearer: refused before any decrypt, the upstream FD never
/// claimed, nothing sent upstream, a WORM line names the refusal.
#[tokio::test]
async fn attack_an_ssh_password_in_an_mcp_open_is_refused_before_any_decrypt() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("ssh");
    let (vault, asked) = counting_vault("root-password");
    let msg = open_with(&state, &up, "s-ssh-ct", SSH_PASSWORD_CT.to_vec(), None);
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert_eq!(
        refusal(&reply),
        format!("Credential refused: {SECRET_NOT_SEALED_FOR_ASSET}")
    );
    assert_eq!(asked.count(), 0, "the vault is never asked");
    assert!(unclaimed, "the upstream connection is never used");
    assert!(up.received().is_empty(), "nothing reaches the upstream");
    assert!(state.lock_inner().sessions.is_empty());
    let lines = refused_lines(&mut rx);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let (kind, d) = &lines[0];
    assert_eq!(*kind, AuditEventType::McpPrivilegeEscalationAttempt);
    assert_eq!(d["reason_code"], "mcp_secret_not_sealed_for_asset");
    assert_eq!(d["secret_kind"], "bearer");
    assert_eq!(d["reason"], "not_sealed_for_asset");
    assert_eq!(d["asset_id"], OPEN_ASSET);
    assert_eq!(d["session_id"], "s-ssh-ct");
    assert!(!d.to_string().contains("CQkJ"), "no ciphertext in the log");
}

/// Another asset's identity seed (or bearer) handed to this asset's open
/// is refused the same way: nothing is signed with a key not its own.
#[tokio::test]
async fn attack_another_assets_secret_is_refused_before_any_decrypt() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("other");
    let (vault, asked) = counting_vault(TEST_IDENTITY_SEED);
    let msg = open_with(
        &state,
        &up,
        "s-other-seed",
        Vec::new(),
        Some(test_sealed_for(OTHER_ASSET)),
    );
    let (reply, unclaimed) = deliver(&state, &up, msg, Arc::clone(&vault)).await;
    assert_eq!(
        refusal(&reply),
        format!("Identity cannot be signed: {SECRET_OF_ANOTHER_ASSET}")
    );
    let msg = open_with(
        &state,
        &up,
        "s-other-bearer",
        test_sealed_for(OTHER_ASSET),
        None,
    );
    let (reply2, unclaimed2) = deliver(&state, &up, msg, vault).await;
    assert_eq!(
        refusal(&reply2),
        format!("Credential refused: {SECRET_OF_ANOTHER_ASSET}")
    );
    assert_eq!(asked.count(), 0);
    assert!(unclaimed && unclaimed2);
    assert!(up.received().is_empty());
    assert!(
        state.lock_inner().signing_keys.is_empty(),
        "no key left behind"
    );
    let lines = refused_lines(&mut rx);
    let got: Vec<(&str, &str)> = lines
        .iter()
        .map(|(_, d)| {
            (
                d["secret_kind"].as_str().unwrap(),
                d["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("identity_key", "sealed_for_another_asset"),
            ("bearer", "sealed_for_another_asset")
        ]
    );
}

/// The legitimate path: secrets sealed for the asset are opened through
/// the bound verb (asserted by the vault), and the upstream gets the bearer
/// and a signed identity.
#[tokio::test]
async fn e2e_secrets_sealed_for_the_asset_open_and_reach_the_upstream() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("ok");
    let (vault, asked) = counting_vault(TEST_IDENTITY_SEED);
    let mut msg = open_with(
        &state,
        &up,
        "s-sealed-ok",
        test_sealed_for(OPEN_ASSET),
        Some(test_sealed_for(OPEN_ASSET)),
    );
    if let Message::McpSessionOpen { api_key_id, .. } = &mut msg {
        *api_key_id = "key-sealed".into();
    }
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert!(
        matches!(reply, Message::McpSessionOpened { success: true, .. }),
        "{reply:?}"
    );
    assert!(!unclaimed);
    assert_eq!(asked.count(), 2, "bearer and identity key");
    let sess = state.lock_inner().sessions["s-sealed-ok"].clone_snapshot();
    assert_eq!(sess.api_key_id.as_deref(), Some("key-sealed"));
    let list = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"});
    post_json_on_brokered_fd(&state, &sess, "tools/list", &list, None, None)
        .await
        .unwrap();
    let rx_up = up.received();
    assert_eq!(
        rx_up[0].headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {TEST_IDENTITY_SEED}").as_str())
    );
    assert!(rx_up[0].headers.contains_key("x-vauban-identity"));
    assert!(refused_lines(&mut rx).is_empty());
}

/// Battle: opens read while the migration re-seals the asset race opens
/// read after it, on one gateway and one vault pipe (forced to interleave
/// by a barrier). Every stale open is refused with the operator sentence
/// and audited; every re-sealed one opens; the vault sees only the latter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_opens_racing_the_reseal_fail_closed_until_it_lands() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("race");
    let (vault, asked) = counting_vault("upstream-secret");
    const N: usize = 6;
    let barrier = Arc::new(tokio::sync::Barrier::new(2 * N));
    let mut tasks = Vec::new();
    for i in 0..2 * N {
        let stale = i % 2 == 0;
        let sid = format!("s-race-{i}");
        let blob = if stale {
            SSH_PASSWORD_CT.to_vec()
        } else {
            test_sealed_for(OPEN_ASSET)
        };
        let msg = open_with(&state, &up, &sid, blob, None);
        let fd = std::os::fd::OwnedFd::from(up.tcp().await.into_std().unwrap());
        let (state, vault, barrier) = (state.clone(), Arc::clone(&vault), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
            pending.lock().await.insert(sid.clone(), fd.into());
            barrier.wait().await;
            let reply = handle_mcp_session_open(
                &state,
                Some(granting_access_guard()),
                Some(pending),
                Some(vault),
                msg,
            )
            .await
            .unwrap();
            (stale, reply)
        }));
    }
    for t in tasks {
        let (stale, reply) = t.await.unwrap();
        if stale {
            assert_eq!(
                refusal(&reply),
                format!("Credential refused: {SECRET_NOT_SEALED_FOR_ASSET}")
            );
        } else {
            assert!(
                matches!(reply, Message::McpSessionOpened { success: true, .. }),
                "{reply:?}"
            );
        }
    }
    assert_eq!(asked.count(), N);
    assert_eq!(state.lock_inner().sessions.len(), N);
    for sess in state.lock_inner().sessions.values() {
        assert_eq!(
            sess.upstream_bearer.as_deref().map(|b| b.as_str()),
            Some("upstream-secret")
        );
    }
    assert_eq!(refused_lines(&mut rx).len(), N);
}

/// A refusal is still a refusal when the WORM line cannot be written (the
/// audit pipe not attached): the open fails closed, nothing is decrypted.
#[tokio::test]
async fn a_refusal_the_audit_cannot_record_still_refuses() {
    let up = FakeUpstream::start(Mode::default()).await;
    let dir = std::env::temp_dir().join(format!("mcp-secret-noaudit-{}", std::process::id()));
    let rec = crate::mcp_recording::McpRecording::with_storage_base(dir);
    let state = GatewayState::new(crate::audit::McpAudit::with_recording(rec), None);
    let (vault, asked) = counting_vault("root-password");
    let msg = open_with(&state, &up, "s-no-audit", SSH_PASSWORD_CT.to_vec(), None);
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert_eq!(
        refusal(&reply),
        format!("Credential refused: {SECRET_NOT_SEALED_FOR_ASSET}")
    );
    assert_eq!(asked.count(), 0);
    assert!(unclaimed);
    assert!(state.lock_inner().sessions.is_empty());
}

/// What an open or a discovery reads when the vault refuses a secret's
/// seal (wire, frozen in `mcp_wire_tests.rs` too).
const SEAL_REFUSED: &str = "the vault cannot open the secret with this asset's key \
(forged or damaged secret, refused): enter the secret again";

/// What an open or a discovery reads first when the vault cannot answer.
const VAULT_UNAVAILABLE: &str = "the vault is unavailable, try again: ";

/// The vault's answer to a ciphertext whose header names the asset but
/// whose sealed part was not sealed with it: AES-GCM fails the tag
/// (`vauban-vault` `KeyError::CryptoError(CryptoError::DecryptionFailed)`).
const VAULT_TAG_REFUSAL: &str = "crypto error: decryption failed (wrong key or tampered data)";

/// A test vault that refuses every decrypt, as the real one does a forged
/// header (the asset's header over another ciphertext).
fn refusing_vault() -> (Arc<VaultDecryptClient>, VaultSeen) {
    answering_vault(|_| Err(VAULT_TAG_REFUSAL.into()))
}

/// A ciphertext sealed for `asset_id` whose sealed part is `fill`: two
/// fills are two different secrets of the same asset.
fn sealed_for_with(asset_id: &str, fill: u8) -> Vec<u8> {
    use base64::Engine as _;
    let mut raw = shared::vault_envelope::bound_header(asset_id)
        .unwrap()
        .to_vec();
    raw.extend_from_slice(&[fill; 44]);
    format!(
        "v1:{}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
    .into_bytes()
}

/// Every WORM line received so far, by `event`.
fn worm_lines(rx: &mut tokio::sync::mpsc::Receiver<Message>) -> Vec<(AuditEventType, Value)> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        if let Message::AuditEvent {
            event_type,
            details,
            ..
        } = m
        {
            out.push((event_type, serde_json::from_str(&details).unwrap()));
        }
    }
    out
}

/// The one line of a seal the vault refused, checked field by field (no
/// ciphertext, no vault sentence in it); nothing else was written.
fn the_vault_refusal_line(rx: &mut tokio::sync::mpsc::Receiver<Message>, sid: &str, kind: &str) {
    let lines = worm_lines(rx);
    assert_eq!(lines.len(), 1, "{sid}: {lines:?}");
    let (event_type, d) = &lines[0];
    assert_eq!(*event_type, AuditEventType::McpPrivilegeEscalationAttempt);
    assert_eq!(d["event"], "mcp_secret_refused");
    assert_eq!(d["reason_code"], "mcp_secret_not_sealed_for_asset");
    assert_eq!(d["reason"], "vault_refused_seal");
    assert_eq!(d["secret_kind"], kind);
    assert_eq!(d["asset_id"], OPEN_ASSET);
    assert_eq!(d["session_id"], sid);
    let text = d.to_string();
    assert!(!text.contains("v1:") && !text.contains("Wlpa"), "{text}");
    assert!(!text.contains("crypto error"), "{text}");
}

/// The one `mcp_secret_unopened` line of a secret the vault did not open
/// (no forgery line beside it), checked field by field.
fn the_unopened_line(
    rx: &mut tokio::sync::mpsc::Receiver<Message>,
    sid: &str,
    kind: &str,
    reason: &str,
) -> Value {
    let lines = worm_lines(rx);
    assert_eq!(lines.len(), 1, "{sid}: {lines:?}");
    let (event_type, d) = lines.into_iter().next().unwrap();
    assert_eq!(event_type, AuditEventType::AccessDenied, "never a forgery");
    assert_eq!(d["event"], "mcp_secret_unopened");
    assert_eq!(d["reason"], reason);
    assert_eq!(d["secret_kind"], kind);
    assert_eq!(d["asset_id"], OPEN_ASSET);
    assert_eq!(d["session_id"], sid);
    assert!(!d.to_string().contains("v1:"));
    d
}

/// Attack: a compromised web forges a bearer whose plaintext header names
/// this asset over another ciphertext. The key-free header check passes
/// it; the vault fails the AES-GCM tag. The open is refused with a clear
/// sentence (the vault's words stay in the log), a critical WORM line says
/// the vault refused the seal, and the upstream is never touched: the
/// secret is opened before the brokered connection is claimed.
#[tokio::test]
async fn attack_a_forged_bearer_the_vault_refuses_is_audited_before_the_upstream() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("tag");
    let (vault, asked) = refusing_vault();
    let msg = open_with(&state, &up, "s-bad-tag", test_sealed_for(OPEN_ASSET), None);
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert_eq!(
        refusal(&reply),
        format!("Credential refused: {SEAL_REFUSED}")
    );
    assert_eq!(asked.count(), 1);
    assert!(unclaimed, "the upstream connection is never used");
    assert!(up.received().is_empty());
    assert!(state.lock_inner().sessions.is_empty());
    the_vault_refusal_line(&mut rx, "s-bad-tag", "bearer");
}

/// The same forgery on the identity key of a visit that forwards identity
/// (the bearer is genuine): refused, audited as `identity_key`, nothing
/// signed, the upstream never touched.
#[tokio::test]
async fn attack_a_forged_identity_key_the_vault_refuses_is_audited_before_the_upstream() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("tag-id");
    let genuine = String::from_utf8(sealed_for_with(OPEN_ASSET, 0x11)).unwrap();
    let (vault, asked) = answering_vault(move |ct| {
        if ct == genuine {
            Ok("upstream-bearer".into())
        } else {
            Err(VAULT_TAG_REFUSAL.into())
        }
    });
    let msg = open_with(
        &state,
        &up,
        "s-bad-key",
        sealed_for_with(OPEN_ASSET, 0x11),
        Some(test_sealed_for(OPEN_ASSET)),
    );
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert_eq!(
        refusal(&reply),
        format!("Identity cannot be signed: {SEAL_REFUSED}")
    );
    assert_eq!(asked.count(), 2, "bearer, then the identity key");
    assert!(unclaimed, "the upstream connection is never used");
    assert!(up.received().is_empty());
    assert!(state.lock_inner().sessions.is_empty());
    assert!(state.lock_inner().signing_keys.is_empty());
    the_vault_refusal_line(&mut rx, "s-bad-key", "identity_key");
}

/// A vault error that is not about the seal (a capability denied, an
/// unknown key version) refuses the open and the discovery, fail closed,
/// the upstream never touched; the WORM line says `vault_error`, an
/// access denied, never a forgery, without the vault's sentence.
#[tokio::test]
async fn a_vault_error_refuses_the_open_with_a_line_that_is_no_forgery() {
    for (tag, error) in [
        ("denied", "unauthorized: vault capability denied"),
        (
            "version",
            "unknown key version 9 for domain 'mcp_credentials'",
        ),
    ] {
        let up = FakeUpstream::start(Mode::default()).await;
        let (state, mut rx) = audited_state(&format!("vault-error-{tag}"));
        let (vault, asked) = answering_vault(move |_| Err(error.into()));
        let sid = format!("s-vault-error-{tag}");
        let msg = open_with(&state, &up, &sid, test_sealed_for(OPEN_ASSET), None);
        let (reply, unclaimed) = deliver(&state, &up, msg, Arc::clone(&vault)).await;
        assert_eq!(
            refusal(&reply),
            format!("Credential decrypt failed: vault decrypt error: {error}")
        );
        assert_eq!(asked.count(), 1);
        assert!(unclaimed, "the upstream connection is never used");
        assert!(up.received().is_empty());
        assert!(state.lock_inner().sessions.is_empty());
        let d = the_unopened_line(&mut rx, &sid, "bearer", "vault_error");
        assert!(d.get("discovery").is_none());
        assert!(
            !d.to_string().contains(error),
            "the vault's sentence stays out"
        );

        let dsid = format!("mcp-discover-vault-error-{tag}");
        let (reply, unclaimed) =
            discover_through_web(&state, &up, &dsid, test_sealed_for(OPEN_ASSET), vault).await;
        assert_eq!(
            discover_refusal(&reply),
            format!("credential decrypt: vault decrypt error: {error}")
        );
        assert!(unclaimed);
        let d = the_unopened_line(&mut rx, &dsid, "bearer", "vault_error");
        assert_eq!(d["discovery"], true);
    }
}

/// A vault error the audit cannot record (the audit pipe not attached)
/// still refuses the open: fail closed, the upstream never touched.
#[tokio::test]
async fn a_vault_error_the_audit_cannot_record_still_refuses() {
    let up = FakeUpstream::start(Mode::default()).await;
    let dir = std::env::temp_dir().join(format!("mcp-vault-error-noaudit-{}", std::process::id()));
    let rec = crate::mcp_recording::McpRecording::with_storage_base(dir);
    let state = GatewayState::new(crate::audit::McpAudit::with_recording(rec), None);
    for (sid, vault) in [
        (
            "s-vault-error-no-audit",
            answering_vault(|_| Err("unauthorized: vault capability denied".into())).0,
        ),
        ("s-forged-no-audit", refusing_vault().0),
    ] {
        let msg = open_with(&state, &up, sid, test_sealed_for(OPEN_ASSET), None);
        let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
        assert!(refusal(&reply).starts_with("Credential "), "{reply:?}");
        assert!(unclaimed, "the upstream connection is never used");
    }
    assert!(up.received().is_empty());
    assert!(state.lock_inner().sessions.is_empty());
}

/// A vault that takes the request then goes away (its pipe closes) fails
/// the open at once with a retryable sentence, never a hang; the WORM
/// line says `vault_unavailable`, no forgery. A discovery whose vault is
/// already gone is refused the same way.
#[tokio::test]
async fn a_vault_that_goes_away_fails_the_open_promptly_with_a_retryable_reason() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("vault-gone");
    let (client_ch, vault_ch) = shared::ipc::IpcChannel::pair().unwrap();
    let vault = VaultDecryptClient::new(client_ch).unwrap();
    tokio::spawn(Arc::clone(&vault).process_incoming());
    let gone = std::thread::spawn(move || {
        let asked = vault_ch.recv().is_ok();
        drop(vault_ch);
        asked
    });
    let msg = open_with(
        &state,
        &up,
        "s-vault-gone",
        test_sealed_for(OPEN_ASSET),
        None,
    );
    let (reply, unclaimed) = tokio::time::timeout(
        crate::test_support::WAIT_LIMIT,
        deliver(&state, &up, msg, Arc::clone(&vault)),
    )
    .await
    .expect("a closed vault pipe answers the open, it does not hang");
    assert_eq!(
        refusal(&reply),
        format!("Credential decrypt failed: {VAULT_UNAVAILABLE}vault response channel dropped")
    );
    assert!(gone.join().unwrap(), "the request reached the vault");
    assert!(unclaimed, "the upstream connection is never used");
    assert!(up.received().is_empty());
    assert!(state.lock_inner().sessions.is_empty());
    the_unopened_line(&mut rx, "s-vault-gone", "bearer", "vault_unavailable");

    let (reply, unclaimed) = tokio::time::timeout(
        crate::test_support::WAIT_LIMIT,
        discover_through_web(
            &state,
            &up,
            "mcp-discover-gone",
            test_sealed_for(OPEN_ASSET),
            vault,
        ),
    )
    .await
    .expect("the discovery is answered");
    assert!(
        discover_refusal(&reply).starts_with(&format!("credential decrypt: {VAULT_UNAVAILABLE}")),
        "{reply:?}"
    );
    assert!(unclaimed);
    let d = the_unopened_line(&mut rx, "mcp-discover-gone", "bearer", "vault_unavailable");
    assert_eq!(d["discovery"], true);
}

/// A vault that reads the identity key and never answers (its pipe kept
/// open) fails the open past the decrypt deadline, with a retryable
/// sentence and a `vault_unavailable` line; nothing is signed.
#[tokio::test]
async fn a_silent_vault_fails_the_open_past_the_deadline() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("vault-silent");
    let (client_ch, vault_ch) = shared::ipc::IpcChannel::pair().unwrap();
    let vault = VaultDecryptClient::new(client_ch)
        .unwrap()
        .with_deadline(Duration::from_millis(100));
    tokio::spawn(Arc::clone(&vault).process_incoming());
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let silent = std::thread::spawn(move || {
        let asked = vault_ch.recv().is_ok();
        let _ = stop_rx.recv();
        asked
    });
    let msg = open_with(
        &state,
        &up,
        "s-vault-silent",
        Vec::new(),
        Some(test_sealed_for(OPEN_ASSET)),
    );
    let (reply, unclaimed) = tokio::time::timeout(
        crate::test_support::WAIT_LIMIT,
        deliver(&state, &up, msg, vault),
    )
    .await
    .expect("the deadline answers the open");
    assert_eq!(
        refusal(&reply),
        format!("Identity cannot be signed: {VAULT_UNAVAILABLE}vault did not answer in time")
    );
    stop_tx.send(()).unwrap();
    assert!(silent.join().unwrap(), "the request reached the vault");
    assert!(unclaimed);
    assert!(state.lock_inner().sessions.is_empty());
    the_unopened_line(
        &mut rx,
        "s-vault-silent",
        "identity_key",
        "vault_unavailable",
    );
}

/// Battle: forged and genuine opens race on one gateway and one vault
/// pipe (a barrier forces them to interleave). Each genuine open gets its
/// own secret, never another's answer; each forged one is refused with
/// its own critical line; the upstream sees only the genuine ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_forged_and_genuine_opens_on_one_vault_pipe_each_get_their_own_verdict() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("forged-race");
    const N: usize = 6;
    let (vault, asked) = answering_vault(|ct| {
        let raw = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(ct.trim_start_matches("v1:"))
                .unwrap()
        };
        let fill = *raw.last().unwrap();
        if fill % 2 == 0 {
            Ok(format!("secret-{fill}"))
        } else {
            Err(VAULT_TAG_REFUSAL.into())
        }
    });
    let barrier = Arc::new(tokio::sync::Barrier::new(2 * N));
    let mut tasks = Vec::new();
    for i in 0..2 * N {
        let sid = format!("s-forged-race-{i}");
        let msg = open_with(
            &state,
            &up,
            &sid,
            sealed_for_with(OPEN_ASSET, i as u8),
            None,
        );
        let fd = std::os::fd::OwnedFd::from(up.tcp().await.into_std().unwrap());
        let (state, vault, barrier) = (state.clone(), Arc::clone(&vault), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
            pending.lock().await.insert(sid.clone(), fd.into());
            barrier.wait().await;
            let reply = handle_mcp_session_open(
                &state,
                Some(granting_access_guard()),
                Some(pending),
                Some(vault),
                msg,
            )
            .await
            .unwrap();
            (i, reply)
        }));
    }
    for t in tasks {
        let (i, reply) = tokio::time::timeout(crate::test_support::WAIT_LIMIT, t)
            .await
            .expect("every open is answered")
            .unwrap();
        if i % 2 == 0 {
            assert!(
                matches!(reply, Message::McpSessionOpened { success: true, .. }),
                "{i}: {reply:?}"
            );
        } else {
            assert_eq!(
                refusal(&reply),
                format!("Credential refused: {SEAL_REFUSED}")
            );
        }
    }
    assert_eq!(asked.count(), 2 * N);
    {
        let inner = state.lock_inner();
        assert_eq!(inner.sessions.len(), N);
        for (sid, sess) in &inner.sessions {
            let i: usize = sid.rsplit('-').next().unwrap().parse().unwrap();
            assert_eq!(
                sess.upstream_bearer.as_deref().map(|b| b.as_str()),
                Some(format!("secret-{i}").as_str()),
                "{sid} got another open's secret"
            );
        }
    }
    let lines = worm_lines(&mut rx);
    let forged: Vec<&Value> = lines
        .iter()
        .filter(|(_, d)| d["event"] == "mcp_secret_refused")
        .map(|(_, d)| d)
        .collect();
    assert_eq!(forged.len(), N, "{lines:?}");
    for d in forged {
        assert_eq!(d["reason"], "vault_refused_seal");
        let i: usize = d["session_id"]
            .as_str()
            .unwrap()
            .rsplit('-')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(i % 2, 1, "only a forged open is audited as one");
    }
}

/// An identity key the vault opens to something that is no signing seed
/// refuses the open; no session is kept.
#[tokio::test]
async fn an_identity_key_that_opens_to_no_seed_refuses_the_open() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, _rx) = audited_state("bad-seed");
    let (vault, asked) = counting_vault("not a seed");
    let msg = open_with(
        &state,
        &up,
        "s-bad-seed",
        Vec::new(),
        Some(test_sealed_for(OPEN_ASSET)),
    );
    let (reply, unclaimed) = deliver(&state, &up, msg, vault).await;
    assert!(
        refusal(&reply).starts_with("Identity cannot be signed: "),
        "{reply:?}"
    );
    assert_eq!(asked.count(), 1);
    assert!(unclaimed, "the upstream connection is never used");
    assert!(state.lock_inner().sessions.is_empty());
}

/// An admin's discovery of `OPEN_ASSET` with this bearer, sent to the web
/// channel's handler as web sends it, the FD to `up` brokered first.
/// Returns the reply and whether the FD is still unclaimed.
async fn discover_through_web(
    state: &GatewayState,
    up: &FakeUpstream,
    sid: &str,
    bearer: Vec<u8>,
    vault: Arc<VaultDecryptClient>,
) -> (Message, bool) {
    let port = up.addr.port();
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let fd = std::os::fd::OwnedFd::from(up.tcp().await.into_std().unwrap());
    pending.lock().await.insert(sid.into(), fd.into());
    let (replies, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let ctx = WebIpc {
        state: state.clone(),
        access_guard: None,
        pending: Some(Arc::clone(&pending)),
        vault: Some(vault),
        replies,
    };
    on_web_message(
        &ctx,
        Message::McpDiscover {
            request_id: 9,
            session_id: sid.into(),
            asset_id: OPEN_ASSET.into(),
            user_id: "user-o".into(),
            upstream_host: "localhost".into(),
            upstream_port: port,
            credential_blob: bearer,
            session_token: mint_open_token(sid, port),
            upstream_tls_spki_pin: Some(up.spki_pin.clone()),
        },
    )
    .await;
    let reply = tokio::time::timeout(crate::test_support::WAIT_LIMIT, rx.recv())
        .await
        .expect("the discovery is answered")
        .expect("a reply");
    let unclaimed = pending.lock().await.contains_key(sid);
    (reply, unclaimed)
}

fn discover_refusal(reply: &Message) -> String {
    match reply {
        Message::McpDiscovered {
            request_id: 9,
            success: false,
            tools_json: None,
            error: Some(e),
            ..
        } => e.clone(),
        other => panic!("expected a refused discovery, got {other:?}"),
    }
}

/// A compromised web hands the proxy an SSH password ciphertext, or
/// another asset's bearer, in a discovery: refused before any decrypt, the
/// upstream FD never claimed, nothing sent upstream, and a WORM line says
/// it was a discovery (no ciphertext in it).
#[tokio::test]
async fn attack_a_secret_not_sealed_for_the_asset_in_a_discovery_is_refused_and_audited() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("discover");
    let (vault, asked) = counting_vault("root-password");
    let cases = [
        (
            "mcp-discover-ssh",
            SSH_PASSWORD_CT.to_vec(),
            SECRET_NOT_SEALED_FOR_ASSET,
            "not_sealed_for_asset",
        ),
        (
            "mcp-discover-other",
            test_sealed_for(OTHER_ASSET),
            SECRET_OF_ANOTHER_ASSET,
            "sealed_for_another_asset",
        ),
        (
            "mcp-discover-plain",
            b"Bearer sk-live".to_vec(),
            "credential_blob is not a vault envelope (plaintext refused)",
            "plaintext",
        ),
    ];
    for (sid, blob, why, reason) in cases.clone() {
        let (reply, unclaimed) =
            discover_through_web(&state, &up, sid, blob, Arc::clone(&vault)).await;
        assert_eq!(
            discover_refusal(&reply),
            format!("Credential refused: {why}")
        );
        assert!(unclaimed, "{sid}: the upstream connection is never used");
        let lines = refused_lines(&mut rx);
        assert_eq!(lines.len(), 1, "{sid}: {lines:?}");
        let (kind, d) = &lines[0];
        assert_eq!(*kind, AuditEventType::McpPrivilegeEscalationAttempt);
        assert_eq!(d["discovery"], true);
        assert_eq!(d["secret_kind"], "bearer");
        assert_eq!(d["reason"], reason);
        assert_eq!(d["asset_id"], OPEN_ASSET);
        assert_eq!(d["session_id"], sid);
        let text = d.to_string();
        assert!(!text.contains("CQkJ") && !text.contains("v1:") && !text.contains("sk-live"));
    }
    assert_eq!(asked.count(), 0, "the vault is never asked");
    assert!(up.received().is_empty(), "nothing reaches the upstream");
    assert!(state.lock_inner().sessions.is_empty());
}

/// Attack on a discovery: the forged bearer (this asset's header over
/// another ciphertext) is refused by the vault before the upstream is
/// touched, and the critical line says it was a discovery.
#[tokio::test]
async fn attack_a_forged_bearer_in_a_discovery_is_audited_before_the_upstream() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("discover-tag");
    let (vault, asked) = refusing_vault();
    let (reply, unclaimed) = discover_through_web(
        &state,
        &up,
        "mcp-discover-tag",
        test_sealed_for(OPEN_ASSET),
        vault,
    )
    .await;
    assert_eq!(
        discover_refusal(&reply),
        format!("Credential refused: {SEAL_REFUSED}")
    );
    assert_eq!(asked.count(), 1);
    assert!(unclaimed, "the upstream connection is never used");
    assert!(up.received().is_empty());
    let lines = worm_lines(&mut rx);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let (event_type, d) = &lines[0];
    assert_eq!(*event_type, AuditEventType::McpPrivilegeEscalationAttempt);
    assert_eq!(d["event"], "mcp_secret_refused");
    assert_eq!(d["reason"], "vault_refused_seal");
    assert_eq!(d["discovery"], true);
    assert_eq!(d["session_id"], "mcp-discover-tag");
}

/// A discovery refused when the WORM line cannot be written (audit pipe
/// not attached) is still refused, before any decrypt.
#[tokio::test]
async fn a_discovery_refusal_the_audit_cannot_record_still_refuses() {
    let up = FakeUpstream::start(Mode::default()).await;
    let dir = std::env::temp_dir().join(format!("mcp-secret-disc-noaudit-{}", std::process::id()));
    let rec = crate::mcp_recording::McpRecording::with_storage_base(dir);
    let state = GatewayState::new(crate::audit::McpAudit::with_recording(rec), None);
    let (vault, asked) = counting_vault("root-password");
    let (reply, unclaimed) = discover_through_web(
        &state,
        &up,
        "mcp-discover-noaudit",
        SSH_PASSWORD_CT.to_vec(),
        vault,
    )
    .await;
    assert_eq!(
        discover_refusal(&reply),
        format!("Credential refused: {SECRET_NOT_SEALED_FOR_ASSET}")
    );
    assert_eq!(asked.count(), 0);
    assert!(unclaimed);
    assert!(up.received().is_empty());
}

/// The legitimate discovery: a bearer sealed for the asset is opened by the
/// vault (bound verb, this asset) and reaches the upstream; no refusal line.
#[tokio::test]
async fn e2e_a_discovery_with_a_bearer_sealed_for_the_asset_lists_the_tools() {
    let up = FakeUpstream::start(Mode::default()).await;
    let (state, mut rx) = audited_state("discover-ok");
    let (vault, asked) = counting_vault("upstream-bearer");
    let (reply, unclaimed) = discover_through_web(
        &state,
        &up,
        "mcp-discover-ok",
        test_sealed_for(OPEN_ASSET),
        vault,
    )
    .await;
    let Message::McpDiscovered {
        success: true,
        tools_json: Some(tools),
        ..
    } = reply
    else {
        panic!("expected a listed discovery, got {reply:?}");
    };
    let listed: Value = serde_json::from_str(&tools).unwrap();
    assert_eq!(listed["result"]["tools"][0]["name"], "echo");
    assert!(!unclaimed);
    assert_eq!(asked.count(), 1);
    assert_eq!(
        up.received()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer upstream-bearer")
    );
    assert!(refused_lines(&mut rx).is_empty());
}

/// Invariant: every production place that decrypts an MCP secret runs the
/// key-free header check first and audits its refusal. The decrypting
/// helpers are called from `main.rs` only; each function of `main.rs` that
/// calls one (or `sign_identity`, which wraps the identity seed) calls
/// `vault::check_open_secrets(` and a `record_*secret_refused(` before it.
#[test]
fn every_mcp_secret_decrypt_is_preceded_by_the_audited_header_check() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // The production part: up to the first inline test module (a
    // `#[cfg(test)] mod name;` declaration is not one).
    let prod_of = |body: &str| -> String {
        let marker = "\n#[cfg(test)]\nmod ";
        let end = body
            .match_indices(marker)
            .map(|(i, _)| i)
            .find(|&i| {
                let line = body[i + marker.len()..].lines().next().unwrap_or("");
                line.ends_with('{')
            })
            .unwrap_or(body.len());
        body[..end].to_string()
    };
    for entry in std::fs::read_dir(&src_dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name == "main.rs" || name == "vault.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        let body = prod_of(&std::fs::read_to_string(&path).unwrap());
        for helper in [
            "materialise_upstream_bearer(",
            "materialise_identity_seed(",
            "decrypt_bound(",
        ] {
            assert!(!body.contains(helper), "{name} calls {helper}");
        }
    }
    let main = prod_of(include_str!("main.rs"));
    let mut starts: Vec<usize> = main
        .match_indices("\nasync fn ")
        .chain(main.match_indices("\nfn "))
        .chain(main.match_indices("\npub(crate) async fn "))
        .map(|(i, _)| i)
        .collect();
    starts.sort_unstable();
    starts.push(main.len());
    let mut checked = Vec::new();
    for w in starts.windows(2) {
        let f = &main[w[0]..w[1]];
        let name: String = f
            .trim_start()
            .split('(')
            .next()
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_string();
        if name == "sign_identity" {
            assert!(f.contains("vault::materialise_identity_seed("));
            continue;
        }
        let call = [
            "materialise_upstream_bearer(",
            "materialise_identity_seed(",
            "sign_identity(",
        ]
        .iter()
        .filter_map(|h| f.find(h))
        .min();
        let Some(call) = call else { continue };
        let check = f
            .find("vault::check_open_secrets(")
            .unwrap_or_else(|| panic!("{name} decrypts without the header check"));
        let audit = f
            .find("secret_refused(")
            .unwrap_or_else(|| panic!("{name} does not audit a refused secret"));
        assert!(
            check < audit && audit < call,
            "{name}: check, audit, then decrypt"
        );
        checked.push(name);
    }
    checked.sort();
    assert_eq!(checked, ["handle_mcp_discover", "open_with_parts"]);
}
