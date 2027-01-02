//! End-to-end tests of the SFTP listener: transfer, journal, lifecycle.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sftp_support;

use sftp_support::*;
use shared::messages::{Message, SftpCloseCause};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_upload_and_download_are_byte_identical_and_journaled() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    target.state.put("/etc/motd", b"welcome\n");

    let (client, sftp) = bench.sftp(&secret).await;
    // Upload.
    let payload = content(300 * 1024);
    let mut file = sftp.create("/upload.bin").await.expect("create");
    file.write_all(&payload).await.expect("write");
    file.shutdown().await.expect("close");
    // Download.
    let mut file = sftp.open("/etc/motd").await.expect("open");
    let mut got = Vec::new();
    file.read_to_end(&mut got).await.expect("read");
    file.shutdown().await.expect("close");
    assert_eq!(got, b"welcome\n");
    // A few metadata operations.
    sftp.create_dir("/data").await.expect("mkdir");
    sftp.rename("/upload.bin", "/data.bin")
        .await
        .expect("rename");
    assert!(sftp.remove_file("/forbidden/x").await.is_err());
    sftp.close().await.ok();
    client
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .ok();

    // The target holds exactly what was sent.
    assert_eq!(
        target.state.file("/data.bin").as_deref(),
        Some(payload.as_slice())
    );

    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::ClientClosed);
    assert_eq!(bench.backend.opened(), std::slice::from_ref(&session_id));

    let journal = bench.backend.journal(&session_id);
    let packets = journal.packets();
    assert_eq!(packets.first().map(String::as_str), Some("SSH_FXP_INIT"));
    assert_eq!(
        packets.last().map(String::as_str),
        Some("VAUBAN_SESSION_END")
    );
    for expected in [
        "SSH_FXP_OPEN",
        "SSH_FXP_CLOSE",
        "SSH_FXP_MKDIR",
        "SSH_FXP_RENAME",
        "SSH_FXP_REMOVE",
    ] {
        assert!(
            packets.iter().any(|p| p == expected),
            "{expected} in {packets:?}"
        );
    }
    // The upload: one close line, with the hash of what was sent.
    let closes = journal.of("SSH_FXP_CLOSE");
    let upload = closes
        .iter()
        .find(|l| l["path"] == "/upload.bin")
        .expect("close line of the upload");
    assert_eq!(upload["bytes_written"], payload.len());
    assert_eq!(upload["blake3_written"], blake3_hex(&payload));
    // The download: read to EOF, hash of the file.
    let download = closes
        .iter()
        .find(|l| l["path"] == "/etc/motd")
        .expect("close line of the download");
    assert_eq!(download["bytes_read"], 8);
    assert_eq!(download["blake3_read"], blake3_hex(b"welcome\n"));
    // The refusal of the target is a line with its status.
    let refused = &journal.of("SSH_FXP_REMOVE")[0];
    assert_eq!(refused["path"], "/forbidden/x");
    assert_eq!(refused["status"], "SSH_FX_PERMISSION_DENIED");
    let rename = &journal.of("SSH_FXP_RENAME")[0];
    assert_eq!(rename["oldpath"], "/upload.bin");
    assert_eq!(rename["newpath"], "/data.bin");
    assert_eq!(journal.lines().last().unwrap()["cause"], "client_closed");
    // No file content in the journal: it is far smaller than the file.
    assert!(journal.bytes.lock().unwrap().len() < 8 * 1024);

    // What vauban-audit receives describes the journal file.
    let recordings = bench.backend.recordings.lock().unwrap().clone();
    let [
        Message::SftpRecordingEnd {
            session_id: recorded,
            blake3_hex: sealed,
            total_bytes,
            total_events,
            partial,
            meta_json_relative_path,
            ..
        },
    ] = recordings.as_slice()
    else {
        panic!("expected one SftpRecordingEnd, got {recordings:?}");
    };
    assert_eq!(recorded, &session_id);
    let file = journal.bytes.lock().unwrap().clone();
    assert_eq!(sealed, &blake3_hex(&file));
    assert_eq!(*total_bytes, file.len() as u64);
    assert_eq!(*total_events as usize, journal.lines().len());
    assert!(!partial);
    assert!(meta_json_relative_path.ends_with(&format!("/{session_id}/meta.json")));

    // And the totals reach vauban-web.
    let closed = bench
        .backend
        .reports()
        .into_iter()
        .find_map(|m| match m {
            Message::SftpSessionClosed {
                bytes_read,
                bytes_written,
                requests,
                recording_dir,
                ..
            } => Some((bytes_read, bytes_written, requests, recording_dir)),
            _ => None,
        })
        .unwrap();
    assert_eq!(closed.0, 8);
    assert_eq!(closed.1, payload.len() as u64);
    assert!(closed.2 > 10);
    assert!(closed.3.ends_with(&session_id));

    // The target was asked for the sftp subsystem and nothing else.
    assert_eq!(target.state.sftp_channels.load(Ordering::SeqCst), 1);
    assert_eq!(target.state.shell_requests.load(Ordering::SeqCst), 0);
    assert_eq!(target.state.exec_requests.load(Ordering::SeqCst), 0);
    assert_eq!(target.state.pty_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relayed_bytes_are_the_bytes_received_for_many_sizes() {
    // Sizes around the packet and window boundaries of both hops.
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_client, sftp) = bench.sftp(&secret).await;
    for (n, len) in [
        0usize, 1, 255, 4096, 32_767, 32_768, 32_769, 65_536, 200_001, 1_048_577,
    ]
    .into_iter()
    .enumerate()
    {
        let payload = content(len);
        let path = format!("/f{n}");
        let mut file = sftp.create(path.as_str()).await.expect("create");
        file.write_all(&payload).await.expect("write");
        file.shutdown().await.expect("close");
        assert_eq!(
            target.state.file(&path).as_deref(),
            Some(payload.as_slice()),
            "upload {len}"
        );

        let mut file = sftp.open(path.as_str()).await.expect("open");
        let mut got = Vec::new();
        file.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, payload, "download {len}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_order_is_pinned() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let _client = bench.login(&secret).await;
    assert_eq!(
        bench.backend.calls(),
        ["resolve", "broker_connect", "lease_journal", "authenticate"],
        "mandate, socket against the token, journal, target, then the client"
    );
    assert_eq!(bench.backend.opened().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_failure_of_the_opening_reads_like_a_wrong_password() {
    let target = spawn_target().await;

    // No socket from the broker.
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1", &target);
    bench.backend.broker_fails.store(true, Ordering::SeqCst);
    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(!matches!(outcome, Ok(r) if r.success()));
    assert_eq!(
        bench.backend.wait_closed().await.1,
        SftpCloseCause::TargetFailed
    );
    assert_eq!(bench.backend.count("lease_journal"), 0);
    assert_eq!(bench.backend.count("authenticate"), 0);
    assert!(bench.backend.opened().is_empty());
    assert_eq!(bench.listener.connections(), 0);

    // No journal: the target hears nothing.
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1", &target);
    bench.backend.lease_fails.store(true, Ordering::SeqCst);
    let before = target.state.auth_attempts.load(Ordering::SeqCst);
    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(!matches!(outcome, Ok(r) if r.success()));
    assert_eq!(
        bench.backend.wait_closed().await.1,
        SftpCloseCause::JournalLost
    );
    assert_eq!(bench.backend.count("authenticate"), 0);
    assert_eq!(target.state.auth_attempts.load(Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_target_host_key_mismatch_closes_both_sides() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    // The asset row pins another key: someone answers in its place.
    let secret = bench.backend.issue_spec(MandateSpec {
        mandate_uuid: "m1".into(),
        target: target.addr,
        expected_host_key: pinned(&fresh_key()),
        deadline: None,
    });
    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(
        !matches!(outcome, Ok(r) if r.success()),
        "the client is refused"
    );

    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::HostKeyMismatch);
    // The password of the target was never sent to the impostor.
    assert_eq!(target.state.auth_attempts.load(Ordering::SeqCst), 0);
    assert!(bench.backend.opened().is_empty());
    assert_eq!(bench.listener.connections(), 0);
    // The attempt is on record: a journal with its cause, sealed.
    let journal = bench.backend.journal(&session_id);
    assert_eq!(
        journal.lines().last().unwrap()["cause"],
        "host_key_mismatch"
    );
    assert_eq!(bench.backend.recordings.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_client_cannot_choose_the_target() {
    let bench = Bench::start().await;
    let (a, b) = (spawn_target().await, spawn_target().await);
    let secret_a = bench.backend.issue("mandate-a", &a);
    b.state.put("/only-on-b", b"secret of b");

    // Naming the other target in the user name does nothing but fail.
    for user in [
        format!("vauban@{}", b.addr),
        format!("{TARGET_USER}@{}", b.addr),
        "deploy".to_string(),
        format!("vauban%{}", b.addr.port()),
    ] {
        let mut client = bench.connect().await;
        let outcome = client
            .authenticate_password(user.as_str(), secret_a.as_str())
            .await;
        assert!(!matches!(outcome, Ok(r) if r.success()), "{user}");
    }
    assert_eq!(
        bench.backend.count("resolve"),
        0,
        "no resolution for another user name"
    );

    // With the mandate of A, everything lands on A.
    let (_client, sftp) = bench.sftp(&secret_a).await;
    assert!(sftp.open("/only-on-b").await.is_err());
    let mut file = sftp.create("/written").await.expect("create");
    file.write_all(b"x").await.unwrap();
    file.shutdown().await.unwrap();
    assert!(a.state.file("/written").is_some());
    assert!(b.state.file("/written").is_none());
    assert_eq!(b.state.auth_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(b.state.sftp_channels.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_connection_survives_no_deadline() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let secret = bench.backend.issue_spec(MandateSpec {
        mandate_uuid: "m1".into(),
        target: target.addr,
        expected_host_key: target.host_key_pin.clone(),
        deadline: Some(now + 2),
    });
    let (_client, sftp) = bench.sftp(&secret).await;
    // A transfer is under way when the deadline falls.
    let mut file = sftp.create("/long.bin").await.expect("create");
    file.write_all(&content(64 * 1024)).await.expect("write");

    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::Deadline);
    // The client is cut: the next request fails.
    assert!(sftp.metadata("/long.bin").await.is_err());
    // The handle the client never closed has its line, with the volume.
    let journal = bench.backend.journal(&session_id);
    let close = journal
        .of("SSH_FXP_CLOSE")
        .into_iter()
        .find(|l| l["path"] == "/long.bin")
        .expect("synthetic close");
    assert_eq!(close["synthetic"], true);
    assert_eq!(close["cause"], "deadline");
    assert_eq!(close["bytes_written"], 64 * 1024);
    assert_eq!(bench.listener.connections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_without_deadline_stays_open() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_client, sftp) = bench.sftp(&secret).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(sftp.metadata("/").await.is_ok());
    assert!(bench.backend.closed().is_empty());
}

/// The revocation reaches the proxy while a connection of the mandate
/// is not registered yet. vauban-access (here the double) answered the
/// resolution before it saw the revocation: the proxy alone must refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_connection_resolved_before_a_revocation_is_rejected() {
    let bench = Bench::start_with(2, Duration::from_secs(30), false).await;
    bench.announce("m1");
    // A second mandate keeps the address announced.
    bench.announce("m2");
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);

    assert!(
        bench
            .listener
            .handle_web_message(&Message::SftpMandateRevoke {
                mandate_uuid: "m1".into(),
            })
    );
    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_password("vauban", &secret)
        .await
        .expect("authentication exchange");
    assert!(!outcome.success(), "a revoked mandate opens nothing");
    assert_eq!(bench.backend.count("broker_connect"), 0);
    assert_eq!(bench.listener.connections(), 0);
    let (_, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::BoundExceeded);
}

/// The session is terminated while the target is still authenticating.
/// The session row exists and the journal is leased: both must be
/// closed, not left `connecting` with a journal that has no end. The
/// same path serves the authentication deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_abandoned_midway_reports_its_end_and_seals_the_journal() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("bench", &target);
    bench
        .backend
        .authenticate_stalls
        .store(true, Ordering::SeqCst);

    let mut client = bench.connect().await;
    let attempt = tokio::spawn(async move {
        let _ = client.authenticate_password("vauban", &secret).await;
    });
    // Wait until the opening reached the target, then close it.
    for _ in 0..200 {
        if bench.backend.count("authenticate") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(bench.backend.count("authenticate"), 1);
    let session_id = bench
        .backend
        .journals
        .lock()
        .unwrap()
        .keys()
        .next()
        .cloned()
        .expect("the journal was leased before the target");
    assert!(
        bench
            .listener
            .handle_web_message(&Message::SftpSessionClose {
                session_id: session_id.clone(),
            })
    );

    let (closed_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(closed_id, session_id);
    assert_eq!(cause, SftpCloseCause::Terminated);
    assert!(
        bench.backend.opened().is_empty(),
        "never reported as opened"
    );
    attempt.abort();
    let journal = bench.backend.journal(&session_id);
    assert_eq!(
        journal.packets().last().map(String::as_str),
        Some("VAUBAN_SESSION_END")
    );
    assert_eq!(bench.listener.connections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_revoked_mandate_closes_open_connections() {
    let bench = Bench::start_with(2, Duration::from_secs(30), false).await;
    bench.announce("m1");
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_c1, sftp1) = bench.sftp(&secret).await;
    let (_c2, sftp2) = bench.sftp(&secret).await;
    assert_eq!(bench.listener.connections(), 2);

    // vauban-web relays the revocation.
    assert!(
        bench
            .listener
            .handle_web_message(&Message::SftpMandateRevoke {
                mandate_uuid: "m1".into(),
            })
    );
    let closed = bench.backend.wait_closed_n(2).await;
    assert!(
        closed
            .iter()
            .all(|(_, cause)| *cause == SftpCloseCause::MandateRevoked)
    );
    assert!(sftp1.metadata("/").await.is_err());
    assert!(sftp2.metadata("/").await.is_err());
    assert_eq!(bench.listener.connections(), 0);
    // And the address no longer reaches the sshd.
    assert!(!bench.listener.permits("127.0.0.1".parse().unwrap()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_pushed_by_the_web_ends_one_session_only() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_c1, sftp1) = bench.sftp(&secret).await;
    let (_c2, sftp2) = bench.sftp(&secret).await;
    let first = bench.backend.opened()[0].clone();

    assert!(
        bench
            .listener
            .handle_web_message(&Message::SftpSessionClose {
                session_id: first.clone(),
            })
    );
    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!((session_id, cause), (first, SftpCloseCause::Terminated));
    assert!(sftp1.metadata("/").await.is_err());
    assert!(
        sftp2.metadata("/").await.is_ok(),
        "the other connection lives"
    );
    // A message that is not for the listener is left alone.
    assert!(
        !bench
            .listener
            .handle_web_message(&Message::SshSessionClose {
                session_id: "x".into(),
            })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_withdrawn_closes_the_connection_at_the_next_recheck() {
    let bench = Bench::start_with(2, Duration::from_secs(1), true).await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_client, sftp) = bench.sftp(&secret).await;
    bench.backend.authorized.store(false, Ordering::SeqCst);
    assert_eq!(
        bench.backend.wait_closed().await.1,
        SftpCloseCause::AccessRevoked
    );
    assert!(sftp.metadata("/").await.is_err());
    assert!(bench.backend.count("still_authorized") >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_that_goes_away_closes_the_client() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (_client, sftp) = bench.sftp(&secret).await;
    assert!(sftp.metadata("/").await.is_ok());
    target.state.drop_connections().await;
    assert_eq!(
        bench.backend.wait_closed().await.1,
        SftpCloseCause::TargetClosed
    );
    assert!(sftp.metadata("/").await.is_err());
    assert_eq!(bench.listener.connections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_channel_does_not_end_the_connection() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let (client, sftp) = bench.sftp(&secret).await;
    sftp.close().await.ok();
    drop(sftp);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(bench.backend.closed().is_empty());
    // The same connection opens another sftp channel.
    let channel = client.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let again = russh_sftp::client::SftpSession::new(channel.into_stream())
        .await
        .unwrap();
    assert!(again.metadata("/").await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_unwritable_journal_stops_transfer() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    // Room for the header and little more: the disk is nearly full.
    *bench.backend.journal_fail_after.lock().unwrap() = Some(400);
    let (_client, sftp) = bench.sftp(&secret).await;

    // Requests go through while their lines fit in the buffer; the
    // first sync that cannot write closes the connection.
    let mut failed = false;
    for n in 0..200 {
        if sftp.metadata(format!("/missing-{n}")).await.is_err()
            && !bench.backend.closed().is_empty()
        {
            failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(failed, "the connection must be cut");
    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::JournalLost);
    // The loss is reported to vauban-web and to vauban-audit.
    assert!(bench.backend.reports().iter().any(|m| matches!(
        m,
        Message::RecordingLossObserved { session_id: s } if *s == session_id
    )));
    let recordings = bench.backend.recordings.lock().unwrap().clone();
    assert!(matches!(
        recordings.as_slice(),
        [Message::SftpRecordingEnd { partial: true, .. }]
    ));
    // Nothing more is relayed.
    assert!(sftp.metadata("/after").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_oversized_packet_closes_connection() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let client = bench.login(&secret).await;
    let channel = client.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    // A length field of 16 MiB, nothing behind it.
    channel
        .data_bytes(vec![0x01, 0x00, 0x00, 0x00])
        .await
        .unwrap();

    let (session_id, cause) = bench.backend.wait_closed().await;
    assert_eq!(cause, SftpCloseCause::BoundExceeded);
    let journal = bench.backend.journal(&session_id);
    let bound = &journal.of("VAUBAN_BOUND")[0];
    assert_eq!(bound["bound"], "packet_bytes");
    assert_eq!(bound["announced"], 16_777_216);
    assert_eq!(bound["limit"], 262_144);
    assert_eq!(bench.listener.connections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_sftp_channels_share_the_target_connection_and_the_journal() {
    let bench = Bench::start().await;
    let target = spawn_target().await;
    let secret = bench.backend.issue("m1", &target);
    let client = bench.login(&secret).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let channel = client.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        sessions.push(
            russh_sftp::client::SftpSession::new(channel.into_stream())
                .await
                .unwrap(),
        );
    }
    for (n, sftp) in sessions.iter().enumerate() {
        sftp.create_dir(format!("/dir-{n}")).await.unwrap();
    }
    assert_eq!(target.state.sftp_channels.load(Ordering::SeqCst), 3);
    assert_eq!(
        bench.backend.count("authenticate"),
        1,
        "one connection to the target"
    );
    client
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .ok();
    let (session_id, _) = bench.backend.wait_closed().await;
    let mkdirs = bench.backend.journal(&session_id).of("SSH_FXP_MKDIR");
    let mut channels: Vec<u64> = mkdirs.iter().map(|l| l["ch"].as_u64().unwrap()).collect();
    channels.sort_unstable();
    assert_eq!(channels, [0, 1, 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_parallel_mandates_each_reach_their_own_target() {
    let bench = Bench::start_with(2, Duration::from_secs(30), true).await;
    let mut tasks = Vec::new();
    let bench = std::sync::Arc::new(bench);
    let logins = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
    for n in 0..6usize {
        let target = spawn_target().await;
        let secret = bench.backend.issue(&format!("mandate-{n}"), &target);
        let bench = std::sync::Arc::clone(&bench);
        let logins = std::sync::Arc::clone(&logins);
        tasks.push(tokio::spawn(async move {
            // Two connections per mandate, both uploading.
            let mut handles = Vec::new();
            for c in 0..2usize {
                // All clients share the loopback address: at most three
                // are in the handshake at once, under the bound of four
                // unauthenticated connections per address.
                let permit = logins.acquire().await.unwrap();
                let (client, sftp) = bench.sftp(&secret).await;
                drop(permit);
                let payload = content(40_000 + n * 1000 + c);
                let path = format!("/from-{n}-{c}");
                let mut file = sftp.create(path.as_str()).await.unwrap();
                file.write_all(&payload).await.unwrap();
                file.shutdown().await.unwrap();
                handles.push((client, sftp, path, payload));
            }
            (target, handles)
        }));
    }
    let mut all = Vec::new();
    for task in tasks {
        all.push(task.await.unwrap());
    }
    assert_eq!(bench.listener.connections(), 12);
    for (n, (target, handles)) in all.iter().enumerate() {
        let files = target.state.files.lock().unwrap();
        assert_eq!(
            files.len(),
            2,
            "target {n} holds its two files and no other"
        );
        for (_, _, path, payload) in handles {
            assert_eq!(files.get(path), Some(payload));
        }
    }
    // A close pushed during the transfers ends everything cleanly.
    assert_eq!(bench.listener.shutdown(), 12);
    let closed = bench.backend.wait_closed_n(12).await;
    assert!(
        closed
            .iter()
            .all(|(_, c)| *c == SftpCloseCause::ProxyShutdown)
    );
    for _ in 0..200 {
        if bench.listener.admitted() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(bench.listener.connections(), 0);
    assert_eq!(bench.listener.admitted(), 0, "no counter leaked");
}
