//! Live observation, end to end: real router, real sockets, real
//! Casbin and session-access seam, with mocks for the audit journal and
//! the two proxies (see [`super::live_observation_rig`]).
//!
//! Each test states one thing the feature promises. The names follow
//! the project's convention: `gwt_*` for a nominal story, `attack_*`
//! and `forged_*` for what an adversary tries, `*_is_rejected` for
//! refusals, `limit_*` for bounds.

use serial_test::serial;
use shared::messages::{AuditEventType, Message};

use super::live_observation_rig::*;

fn ssh_data(scene: &Scene, data: &[u8]) -> Message {
    Message::SshData {
        session_id: scene.id(),
        data: data.to_vec(),
    }
}

fn ssh_inputs(rig: &Rig, scene: &Scene) -> Vec<Vec<u8>> {
    rig.ssh
        .log()
        .into_iter()
        .filter_map(|message| match message {
            Message::SshData { session_id, data } if session_id == scene.id() => Some(data),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// SSH: the nominal story
// ---------------------------------------------------------------------------

/// An operator asks to watch an SSH session. The owner's page is told,
/// acknowledges; the journal records the start; only then does the
/// screen reach the operator. The operator stops; the owner goes on.
#[tokio::test]
#[serial]
async fn gwt_operator_watches_an_ssh_session_after_notice_and_audit() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;

    // Given an owner at work, with something on the screen.
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    rig.ssh.send(&ssh_data(&scene, b"first-line\r\n"));
    assert_eq!(
        next(&mut owner).await,
        Got::Binary(b"first-line\r\n".to_vec())
    );

    // When an operator states a reason and opens the view.
    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let mut observer = rig
        .observe_ws(scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();

    // Then the owner's page is told how many watch.
    let (generation, count) = next_notice(&mut owner).await;
    assert_eq!(count, 1);

    // And nothing reaches the operator, nor the journal, before the
    // page said it showed the notice.
    assert_eq!(next_within(&mut observer, QUIET).await, None);
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStarted),
        0
    );

    // When the page acknowledges.
    ack(&mut owner, generation).await;

    // Then the operator gets the announcement of the stream, then the
    // screen as it is now.
    let sync = next_json(&mut observer, "sync").await;
    assert_eq!(sync["protocol"], "ssh");
    let snapshot = next_frame(&mut observer, 0x10).await;
    assert!(contains(payload(&snapshot), b"first-line"));
    let (_, stream, snapshot_seq) = header(&snapshot);
    assert_eq!(
        u64::from(stream),
        sync["stream_generation"].as_u64().unwrap()
    );

    // And the start is in the journal, with the stated reason, before
    // that first image.
    let started = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationStarted, 1)
        .await;
    assert_eq!(
        started[0].details["reason"],
        "Incident INC-4821: unusual activity"
    );
    assert_eq!(started[0].details["protocol"], "ssh");
    assert_eq!(
        started[0].user_id.as_deref(),
        Some(scene.operator.user.uuid.to_string().as_str())
    );

    // What the session prints next follows, in order.
    rig.ssh.send(&ssh_data(&scene, b"second-line\r\n"));
    let output = next_frame(&mut observer, 0x11).await;
    assert_eq!(payload(&output), b"second-line\r\n");
    assert_eq!(header(&output).2, snapshot_seq + 1);
    assert_eq!(
        next(&mut owner).await,
        Got::Binary(b"second-line\r\n".to_vec())
    );

    // When the operator stops watching.
    send_text(&mut observer, r#"{"type":"stop"}"#).await;
    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("operator_stopped", Some(1000)));

    // Then the notice goes back to nobody, the journal closes the cycle
    // once, with the same identifier.
    assert!(notice_reaching(&mut owner, 0).await > generation);
    let stopped = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
        .await;
    assert_eq!(stopped[0].details["cause"], "operator_stopped");
    assert_eq!(
        stopped[0].details["observation_id"],
        started[0].details["observation_id"]
    );
    assert_eq!(rig.audit.observation_events(scene.session).len(), 2);

    // And the owner's session is untouched: its keystrokes still reach
    // the proxy, its output still reaches its page.
    send_text(&mut owner, "ls\r").await;
    rig.ssh
        .wait_for("the owner's keystrokes", |message| {
            matches!(message, Message::SshData { session_id, data }
                if *session_id == scene.id() && data == b"ls\r")
        })
        .await;
    rig.ssh.send(&ssh_data(&scene, b"third-line\r\n"));
    assert_eq!(
        next(&mut owner).await,
        Got::Binary(b"third-line\r\n".to_vec())
    );
}

/// The lines of a journal about `session`: event type, acting user, body.
fn journal_lines(journal: &[u8], session: uuid::Uuid) -> Vec<(String, String, serde_json::Value)> {
    std::str::from_utf8(journal)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["session_id"] == session.to_string())
        .map(|line| {
            (
                line["event_type"].as_str().unwrap().to_owned(),
                line["user_id"].as_str().unwrap().to_owned(),
                serde_json::from_str(line["details"].as_str().unwrap()).unwrap(),
            )
        })
        .collect()
}

/// A view, from its start to its stop, watched and closed.
async fn one_view(rig: &Rig) -> Scene {
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;
    send_text(&mut observer, r#"{"type":"stop"}"#).await;
    ending(&mut observer).await;
    rig.audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
        .await;
    scene
}

/// What an auditor reads: the journal verifies against the pinned key,
/// and holds the view and the refused attempt, with who, whom and why.
#[tokio::test]
#[serial]
async fn gwt_the_journal_of_a_view_verifies_against_the_pinned_key() {
    let rig = rig().await;
    let scene = one_view(rig).await;
    let made_up = "5a".repeat(32);
    assert_eq!(
        rig.observe_ws(scene.session, &scene.operator.token, &made_up)
            .await
            .err(),
        Some(403)
    );
    rig.audit
        .wait_for(scene.session, AuditEventType::SessionObservationDenied, 1)
        .await;

    let journal = rig.audit.sealed_journal();
    let report = verify_journal(&journal).unwrap();
    assert!(report.seals >= 1 && report.events >= 3, "{report:?}");

    let lines = journal_lines(&journal, scene.session);
    let types: Vec<&str> = lines.iter().map(|(kind, ..)| kind.as_str()).collect();
    assert_eq!(
        types,
        [
            "SessionObservationStarted",
            "SessionObservationStopped",
            "SessionObservationDenied"
        ]
    );
    let operator = scene.operator.user.uuid.to_string();
    assert!(lines.iter().all(|(_, user, _)| *user == operator));
    let (started, stopped) = (&lines[0].2, &lines[1].2);
    assert_eq!(started["observation_id"], stopped["observation_id"]);
    assert_eq!(started["reason"], "Incident INC-4821: unusual activity");
    assert_eq!(started["owner"], scene.owner.user.uuid.to_string());
    assert_eq!(stopped["cause"], "operator_stopped");

    // Neither the ticket nor what was on the screen.
    assert!(!contains(&journal, made_up.as_bytes()));
}

/// Somebody who can write to the file rewrites the reason of a view, or
/// takes its end out: the journal no longer verifies.
#[tokio::test]
#[serial]
async fn forged_journal_of_a_view_is_rejected() {
    let rig = rig().await;
    let scene = one_view(rig).await;
    let journal = String::from_utf8(rig.audit.sealed_journal()).unwrap();
    verify_journal(journal.as_bytes()).unwrap();

    let id = scene.id();
    let of_view = |line: &str, kind: &str| line.contains(&id) && line.contains(kind);
    let rewritten: String = journal
        .lines()
        .map(|line| {
            if of_view(line, "SessionObservationStarted") {
                line.replace("unusual activity", "planned upgrade") + "\n"
            } else {
                line.to_owned() + "\n"
            }
        })
        .collect();
    assert_ne!(rewritten, journal);
    assert!(matches!(
        verify_journal(rewritten.as_bytes()),
        Err(vauban_audit::worm::VerifyError::HashMismatch { .. })
    ));

    let shortened: String = journal
        .lines()
        .filter(|line| !of_view(line, "SessionObservationStopped"))
        .map(|line| line.to_owned() + "\n")
        .collect();
    assert!(matches!(
        verify_journal(shortened.as_bytes()),
        Err(vauban_audit::worm::VerifyError::SequenceGap { .. })
    ));
}

/// The same on a recorded session: observing changes nothing to the
/// recording flag, and works the same.
#[tokio::test]
#[serial]
async fn gwt_recorded_session_is_observed_the_same_way() {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::proxy_sessions;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    {
        let mut conn = rig.app.get_conn().await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(scene.session)))
            .set(proxy_sessions::is_recorded.eq(true))
            .execute(&mut conn)
            .await
            .unwrap();
    }

    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;
    rig.ssh.send(&ssh_data(&scene, b"recorded\r\n"));
    assert_eq!(
        payload(&next_frame(&mut observer, 0x11).await),
        b"recorded\r\n"
    );

    let mut conn = rig.app.get_conn().await;
    let recorded: bool = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(scene.session))
        .select(proxy_sessions::is_recorded)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(recorded);
}

// ---------------------------------------------------------------------------
// Passivity
// ---------------------------------------------------------------------------

/// Whatever the operator's page sends, nothing reaches the session.
#[tokio::test]
#[serial]
async fn attack_observer_input_never_reaches_the_session() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;
    let before = ssh_inputs(rig, &scene);

    for text in [
        "rm -rf /\r",
        r#"{"type":"data","data":"id\r"}"#,
        r#"{"type":"resize","cols":10,"rows":5}"#,
        r#"{"type":"observation_ack","generation":1}"#,
        r#"{"type":"key","code":"Enter","key":"Enter","pressed":true,"shift":false,"ctrl":false,"alt":false,"meta":false}"#,
    ] {
        send_text(&mut observer, text).await;
    }
    observer
        .send(WsMessage::Binary(b"whoami\r".to_vec().into()))
        .await
        .unwrap();

    // The view goes on, and the proxy saw none of it: no data, no
    // resize.
    rig.ssh.send(&ssh_data(&scene, b"still-live\r\n"));
    assert_eq!(
        payload(&next_frame(&mut observer, 0x11).await),
        b"still-live\r\n"
    );
    assert_eq!(ssh_inputs(rig, &scene), before);
    assert!(!rig.ssh.log().iter().any(|message| matches!(
        message,
        Message::SshResize { session_id, .. } if *session_id == scene.id()
    )));
}

/// The acknowledgement is a message to vauban-web. It is not typed into
/// the terminal, and it does not count as activity of the owner.
#[tokio::test]
#[serial]
async fn attack_observation_ack_never_reaches_the_pty_nor_extends_the_login() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let before = last_activity(rig, scene.owner.user.id).await;

    // Acknowledgements, asked for or not, with any generation.
    for generation in [0_u64, 1, 7, u64::MAX] {
        ack(&mut owner, generation).await;
    }
    tokio::time::sleep(QUIET).await;
    assert!(
        ssh_inputs(rig, &scene).is_empty(),
        "an ack was typed into the PTY"
    );
    assert_eq!(last_activity(rig, scene.owner.user.id).await, before);

    // The probe does see real activity: a keystroke goes to the PTY and
    // refreshes the login session.
    send_text(&mut owner, "x").await;
    rig.ssh
        .wait_for("the keystroke", |message| {
            matches!(message, Message::SshData { session_id, data }
                if *session_id == scene.id() && data == b"x")
        })
        .await;
    let deadline = std::time::Instant::now() + WAIT;
    while last_activity(rig, scene.owner.user.id).await == before {
        assert!(
            std::time::Instant::now() < deadline,
            "input never refreshed the login"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// Refusals before the socket
// ---------------------------------------------------------------------------

/// A plain user holds neither admin:view nor sessions:observe.
#[tokio::test]
#[serial]
async fn attack_plain_user_observation_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let intruder = {
        let mut conn = rig.app.get_conn().await;
        crate::fixtures::create_test_user(
            &mut conn,
            &rig.app.auth_service,
            &crate::fixtures::unique_name("lv_usr"),
        )
        .await
    };

    let (status, body) = rig
        .start_raw(scene.session, &intruder.token, "I am just curious")
        .await;
    assert_ne!(status, 200);
    assert!(ticket_in(&body).is_none());

    let forged = "0".repeat(64);
    assert_eq!(
        rig.observe_ws(scene.session, &intruder.token, &forged)
            .await
            .err(),
        Some(403)
    );
    // The owner of the session is a plain user too: owning a session
    // does not make one an observer of it.
    assert_eq!(
        rig.observe_ws(scene.session, &scene.owner.token, &forged)
            .await
            .err(),
        Some(403)
    );
}

/// A site may keep `sessions:supervise` for a role and take
/// `sessions:observe` away. Supervising, writing and `admin:view` do not
/// add up to watching.
#[tokio::test]
#[serial]
async fn attack_supervisor_without_observe_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let state = rig.state_without(&[("role:staff", "sessions", "observe")]);
    for (resource, action, held) in [
        ("sessions", "supervise", true),
        ("sessions", "write", true),
        ("admin", "view", true),
        ("sessions", "observe", false),
    ] {
        assert_eq!(
            state
                .access_client
                .check_permission("role:staff", resource, action)
                .await
                .unwrap(),
            held,
            "{resource}:{action}"
        );
    }

    let http = axum_test::TestServer::new(crate::common::build_test_router(state.clone())).unwrap();
    let page = http
        .get(&format!("/sessions/{}/live", scene.session))
        .add_header(
            axum::http::header::COOKIE,
            format!("access_token={}", scene.operator.token),
        )
        .await;
    assert_ne!(page.status_code().as_u16(), 200);
    let reason = "Incident INC-4821: unusual activity";
    let (status, body) = rig
        .start_on(&http, scene.session, &scene.operator.token, reason)
        .await;
    assert_ne!(status, 200);
    assert!(ticket_in(&body).is_none());

    // Not even with a genuine ticket, obtained before the right went.
    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let addr = rig.serve_variant(|variant| *variant = state).await;
    assert_eq!(
        rig.observe_ws_at(addr, scene.session, &scene.operator.token, &ticket)
            .await
            .err(),
        Some(403)
    );
}

/// The ticket is the only way in: none, a made-up one, one already
/// used, one issued to somebody else or for another session.
#[tokio::test]
#[serial]
async fn attack_missing_replayed_or_stolen_ticket_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let other = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let reserved = rig.hub.stats().reserved;
    let _other_owner = rig
        .owner_ws("terminal", other.session, &other.owner.token)
        .await;
    let operator = &scene.operator.token;

    // No ticket at all.
    let path = format!("/ws/sessions/{}/live", scene.session);
    assert_eq!(rig.probe_ws(&path, operator).await.err(), Some(403));
    // A ticket that was never issued.
    assert_eq!(
        rig.observe_ws(scene.session, operator, &"ab".repeat(32))
            .await
            .err(),
        Some(403)
    );

    // A ticket issued to this operator, presented by another one: it
    // is refused, and burnt. A ticket that left its holder's page is
    // no longer good for anybody.
    let ticket = rig.ticket(scene.session, operator).await;
    let thief = Scene::another_operator(rig).await;
    assert_eq!(
        rig.observe_ws(scene.session, &thief.token, &ticket)
            .await
            .err(),
        Some(403)
    );
    assert_eq!(
        rig.observe_ws(scene.session, operator, &ticket).await.err(),
        Some(403)
    );
    // A ticket for one session, presented for another: the same.
    let ticket = rig.ticket(scene.session, operator).await;
    assert_eq!(
        rig.observe_ws(other.session, operator, &ticket).await.err(),
        Some(403)
    );
    assert_eq!(
        rig.observe_ws(scene.session, operator, &ticket).await.err(),
        Some(403)
    );
    // None of these attempts left a place reserved, nor told the owner.
    assert_eq!(rig.hub.stats().reserved, reserved);
    assert_eq!(next_within(&mut owner, QUIET).await, None);

    // Used once by its holder.
    let ticket = rig.ticket(scene.session, operator).await;
    let mut observer = rig
        .observe_ws(scene.session, operator, &ticket)
        .await
        .unwrap();
    let (generation, _) = next_notice(&mut owner).await;
    ack(&mut owner, generation).await;
    next_frame(&mut observer, 0x10).await;
    // Replayed.
    assert_eq!(
        rig.observe_ws(scene.session, operator, &ticket).await.err(),
        Some(403)
    );

    // The refusals are in the journal, with their cause.
    let denied = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationDenied, 1)
        .await;
    assert_eq!(denied[0].details["cause"], "ticket_invalid");
    // And the view that was legitimately opened is still there.
    rig.ssh.send(&ssh_data(&scene, b"untouched\r\n"));
    assert_eq!(
        payload(&next_frame(&mut observer, 0x11).await),
        b"untouched\r\n"
    );
}

/// Only SSH and RDP sessions have a live view.
#[tokio::test]
#[serial]
async fn attack_observing_other_protocols_is_rejected() {
    let rig = rig().await;
    for session_type in ["iacs_tunnel", "mcp", "sftp", "mysql", "postgres"] {
        let status = if session_type == "iacs_tunnel" {
            "tunnel_active"
        } else {
            "active"
        };
        let scene = {
            let mut conn = rig.app.get_conn().await;
            let owner = crate::fixtures::create_test_user(
                &mut conn,
                &rig.app.auth_service,
                &crate::fixtures::unique_name("lv_own"),
            )
            .await;
            let operator = Scene::another_operator(rig).await;
            let asset = crate::fixtures::create_simple_ssh_asset(
                &mut conn,
                &crate::fixtures::unique_name("lv-asset"),
                owner.user.id,
            )
            .await;
            let (_, session) = if session_type == "iacs_tunnel" {
                crate::fixtures::create_iacs_test_session_with_uuid(
                    &mut conn,
                    owner.user.id,
                    asset,
                    status,
                )
                .await
            } else {
                crate::fixtures::create_test_session_with_uuid(
                    &mut conn,
                    owner.user.id,
                    asset,
                    session_type,
                    status,
                )
                .await
            };
            (operator, session)
        };
        let (operator, session) = scene;

        let (status, body) = rig
            .start_raw(
                session,
                &operator.token,
                "Incident INC-4821: unusual activity",
            )
            .await;
        assert!(
            ticket_in(&body).is_none(),
            "{session_type}: a ticket was issued (status {status})"
        );
        let page = rig
            .http()
            .get(&format!("/sessions/{session}/live"))
            .add_header(
                axum::http::header::COOKIE,
                format!("access_token={}", operator.token),
            )
            .await;
        assert_ne!(
            page.status_code().as_u16(),
            200,
            "{session_type}: the page rendered"
        );
        assert_eq!(
            rig.observe_ws(session, &operator.token, &"0".repeat(64))
                .await
                .err(),
            Some(403),
            "{session_type}"
        );
    }
}

/// Holding sessions:observe opens the passive view and nothing else:
/// the owner's sockets stay the owner's.
#[tokio::test]
#[serial]
async fn attack_operator_on_the_owner_sockets_is_rejected() {
    let rig = rig().await;
    let ssh = Scene::new(rig, "ssh").await;
    let rdp = Scene::new(rig, "rdp").await;
    assert_eq!(
        rig.probe_ws(
            &format!("/ws/terminal/{}", ssh.session),
            &ssh.operator.token
        )
        .await
        .err(),
        Some(404)
    );
    assert_eq!(
        rig.probe_ws(&format!("/ws/rdp/{}", rdp.session), &rdp.operator.token)
            .await
            .err(),
        Some(404)
    );
}

/// The reason is required and bounded.
#[tokio::test]
#[serial]
async fn forged_reason_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let tickets = rig.hub.stats().tickets;
    for reason in [
        "",
        "    ",
        "abc",
        "bell\u{7}inside the reason",
        &"x".repeat(501),
    ] {
        let (_, body) = rig
            .start_raw(scene.session, &scene.operator.token, reason)
            .await;
        assert!(
            ticket_in(&body).is_none(),
            "a ticket was issued for {reason:?}"
        );
    }
    assert_eq!(rig.hub.stats().tickets, tickets);
}

// ---------------------------------------------------------------------------
// Refusals after the upgrade: nothing is shown
// ---------------------------------------------------------------------------

async fn refused_without_a_frame(observer: &mut Ws, cause: &str) {
    loop {
        match next(observer).await {
            Got::Json(json) if json["type"] == "ended" => {
                assert_eq!(json["cause"], cause);
                return;
            }
            Got::Json(json) if json["type"] == "sync" => panic!("a stream was announced: {json}"),
            Got::Binary(_) => panic!("a frame was sent before the refusal"),
            Got::Closed(code) => panic!("closed ({code:?}) without an ended message"),
            _ => {}
        }
    }
}

/// An owner's page that does not acknowledge the notice (an old page,
/// or a tampered one) means no observation.
#[tokio::test]
#[serial]
async fn observation_without_owner_ack_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    rig.ssh.send(&ssh_data(&scene, b"secret\r\n"));

    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let mut observer = rig
        .observe_ws(scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();
    let (generation, count) = next_notice(&mut owner).await;
    assert_eq!(count, 1);

    // The page stays silent; an acknowledgement of another notice does
    // not count.
    ack(&mut owner, generation + 40).await;
    refused_without_a_frame(&mut observer, "owner_client_unsupported").await;

    assert!(notice_reaching(&mut owner, 0).await > generation);
    let denied = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationDenied, 1)
        .await;
    assert_eq!(denied[0].details["cause"], "owner_client_unsupported");
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStarted),
        0
    );
}

/// The login disappears between the ticket and the owner's
/// acknowledgement, and nobody tells the hub: the rights are asked once
/// more before the first picture.
#[tokio::test]
#[serial]
async fn attack_login_revoked_before_the_first_picture_is_rejected() {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::auth_sessions;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    rig.ssh.send(&ssh_data(&scene, b"secret\r\n"));

    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let mut observer = rig
        .observe_ws(scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();
    let (generation, _) = next_notice(&mut owner).await;
    {
        let mut conn = rig.app.get_conn().await;
        diesel::delete(
            auth_sessions::table.filter(auth_sessions::user_id.eq(scene.operator.user.id)),
        )
        .execute(&mut conn)
        .await
        .unwrap();
    }
    ack(&mut owner, generation).await;

    refused_without_a_frame(&mut observer, "auth_expired").await;
    notice_reaching(&mut owner, 0).await;
    let denied = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationDenied, 1)
        .await;
    assert_eq!(denied[0].details["cause"], "auth_expired");
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStarted),
        0
    );
}

/// Nobody is on the owner's side to be told: no observation.
#[tokio::test]
#[serial]
async fn observation_without_an_owner_page_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let reserved = rig.hub.stats().reserved;
    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    assert_eq!(rig.hub.stats().reserved, reserved + 1);
    let mut observer = rig
        .observe_ws(scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();
    refused_without_a_frame(&mut observer, "owner_absent").await;
    let denied = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationDenied, 1)
        .await;
    assert_eq!(denied[0].details["cause"], "owner_absent");
    assert_eq!(rig.hub.stats().reserved, reserved);
}

/// The journal refuses the opening event: no observation.
#[tokio::test]
#[serial]
async fn observation_without_audit_ack_is_rejected() {
    let rig = rig().await;
    for (mode, cause) in [
        (AuditMode::Nack, "audit_refused"),
        (AuditMode::Silent, "audit_unavailable"),
    ] {
        let scene = Scene::new(rig, "ssh").await;
        let observers = rig.hub.stats().observers;
        let mut owner = rig
            .owner_ws("terminal", scene.session, &scene.owner.token)
            .await;
        rig.ssh.send(&ssh_data(&scene, b"secret\r\n"));
        rig.audit.set_mode(mode);

        let ticket = rig.ticket(scene.session, &scene.operator.token).await;
        let mut observer = rig
            .observe_ws(scene.session, &scene.operator.token, &ticket)
            .await
            .unwrap();
        let (generation, _) = next_notice(&mut owner).await;
        ack(&mut owner, generation).await;

        refused_without_a_frame(&mut observer, cause).await;
        notice_reaching(&mut owner, 0).await;
        if mode == AuditMode::Silent {
            // The journal may have written the opening event without
            // saying so: the cycle is closed, with the same identifier.
            let started = rig
                .audit
                .wait_for(scene.session, AuditEventType::SessionObservationStarted, 1)
                .await;
            let stopped = rig
                .audit
                .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
                .await;
            assert_eq!(
                stopped[0].details["observation_id"],
                started[0].details["observation_id"]
            );
            assert_eq!(stopped[0].details["cause"], "audit_unavailable");
        } else {
            // A refusal of the journal is an answer: nothing was written,
            // nothing is to close.
            tokio::time::sleep(QUIET).await;
            assert_eq!(
                rig.audit
                    .count(scene.session, AuditEventType::SessionObservationStopped),
                0
            );
        }
        rig.audit.set_mode(AuditMode::Ack);
        assert_eq!(rig.hub.stats().observers, observers, "{cause}");
    }
}

/// No audit client at all (a deployment without vauban-audit): refused
/// before the owner is even told.
#[tokio::test]
#[serial]
async fn observation_without_audit_client_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let addr = rig.serve_variant(|state| state.audit_client = None).await;

    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let mut observer = rig
        .observe_ws_at(addr, scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();
    refused_without_a_frame(&mut observer, "audit_unavailable").await;
    assert_eq!(
        next_within(&mut owner, QUIET).await,
        None,
        "the owner was told about an observation that could not be journaled"
    );
}

/// Switched off, the feature does not exist.
#[tokio::test]
#[serial]
async fn disabled_feature_is_rejected_as_not_found() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let addr = rig
        .serve_variant(|state| {
            state.config.live_observation.enabled = false;
            state.live_observation =
                vauban_web::services::live_observation::LiveObservationHub::new(
                    &state.config.live_observation,
                );
        })
        .await;
    assert_eq!(
        rig.observe_ws_at(addr, scene.session, &scene.operator.token, &"0".repeat(64))
            .await
            .err(),
        Some(404)
    );
}

// ---------------------------------------------------------------------------
// RDP
// ---------------------------------------------------------------------------

fn rdp_inputs(rig: &Rig, scene: &Scene) -> usize {
    rig.rdp
        .log()
        .iter()
        .filter(|message| {
            matches!(message,
                Message::RdpInput { session_id, .. } | Message::RdpResize { session_id, .. }
                    if *session_id == scene.id())
        })
        .count()
}

async fn sync_request(rig: &Rig, scene: &Scene, after: u64) -> u64 {
    let id = scene.id();
    let request = rig
        .rdp
        .wait_for("a display synchronisation request", |message| {
            matches!(message, Message::RdpRequestDisplaySync { session_id, sync_id }
                if *session_id == id && *sync_id > after)
        })
        .await;
    match request {
        Message::RdpRequestDisplaySync { sync_id, .. } => sync_id,
        _ => unreachable!(),
    }
}

fn tile(scene: &Scene, sync_id: u64, x: u16, last: bool) -> Message {
    Message::RdpSnapshotTile {
        session_id: scene.id(),
        sync_id,
        x,
        y: 0,
        width: 512,
        height: 768,
        png_data: format!("png-tile-{x}").into_bytes(),
        last,
    }
}

/// An operator watches an RDP session drawn as images: the proxy is
/// asked for a complete picture, which goes to the operator alone;
/// what changes afterwards goes to both.
#[tokio::test]
#[serial]
async fn gwt_operator_watches_an_rdp_session_from_a_complete_picture() {
    let rig = rig().await;
    let scene = Scene::new(rig, "rdp").await;

    let mut owner = rig.owner_ws("rdp", scene.session, &scene.owner.token).await;
    rig.rdp.send(&Message::RdpDesktopResize {
        session_id: scene.id(),
        width: 1024,
        height: 768,
    });
    assert_eq!(next_json(&mut owner, "desktop_resize").await["width"], 1024);

    let mut observer = rig.watch(&scene, &mut owner).await;

    // The stream is announced with the negotiated size and mode.
    let sync = next_json(&mut observer, "sync").await;
    assert_eq!(sync["protocol"], "rdp");
    assert_eq!(
        (sync["width"].as_u64(), sync["height"].as_u64()),
        (Some(1024), Some(768))
    );
    assert_eq!(sync["video"], false);

    // The proxy is asked for the whole screen, and answers in tiles.
    let sync_id = sync_request(rig, &scene, 0).await;
    rig.rdp.send(&tile(&scene, sync_id, 0, false));
    rig.rdp.send(&tile(&scene, sync_id, 512, true));
    let first = next_frame(&mut observer, 0x04).await;
    let second = next_frame(&mut observer, 0x04).await;
    assert_eq!(payload(&first)[0], 0, "not the last tile");
    assert_eq!(payload(&second)[0], 1, "the last tile");
    assert!(contains(payload(&first), b"png-tile-0"));
    assert!(contains(payload(&second), b"png-tile-512"));
    assert_eq!(header(&second).2, header(&first).2 + 1);

    // The owner's page already shows that content: it gets none of it.
    assert_eq!(next_within(&mut owner, QUIET).await, None);

    // A region that changes goes to both.
    rig.rdp.send(&Message::RdpDisplayUpdate {
        session_id: scene.id(),
        x: 10,
        y: 20,
        width: 30,
        height: 40,
        png_data: b"png-region".to_vec(),
    });
    let region = next_frame(&mut observer, 0x03).await;
    assert!(contains(payload(&region), b"png-region"));
    assert_eq!(&payload(&region)[..4], &[10, 0, 20, 0]);
    match next(&mut owner).await {
        Got::Binary(bytes) => assert!(contains(&bytes, b"png-region")),
        other => panic!("the owner did not get the region: {other:?}"),
    }

    // Nothing the operator's page sends becomes input of the session.
    let before = rdp_inputs(rig, &scene);
    for text in [
        r#"{"type":"mouse_move","x":5,"y":5}"#,
        r#"{"type":"mouse_button","button":0,"pressed":true,"x":5,"y":5}"#,
        r#"{"type":"key","code":"KeyA","key":"a","pressed":true,"shift":false,"ctrl":false,"alt":false,"meta":false}"#,
        r#"{"type":"resize","width":640,"height":480}"#,
    ] {
        send_text(&mut observer, text).await;
    }
    rig.rdp.send(&Message::RdpDisplayUpdate {
        session_id: scene.id(),
        x: 0,
        y: 0,
        width: 1,
        height: 1,
        png_data: b"png-after".to_vec(),
    });
    assert!(contains(
        payload(&next_frame(&mut observer, 0x03).await),
        b"png-after"
    ));
    assert_eq!(rdp_inputs(rig, &scene), before);
}

/// How many times vauban-web set the display mode of the session.
fn mode_changes(rig: &Rig, scene: &Scene) -> usize {
    rig.rdp
        .log()
        .iter()
        .filter(|message| {
            matches!(message,
                Message::RdpSetVideoMode { session_id, .. }
                    | Message::RdpSetVideoAux { session_id, .. }
                    if *session_id == scene.id())
        })
        .count()
}

/// The owner's page negotiates H.264 while an operator watches images:
/// the operator gets a new start, on a key frame, and never a frame it
/// cannot decode. The operator's own page negotiates nothing.
#[tokio::test]
#[serial]
async fn gwt_rdp_mode_change_restarts_the_view_on_a_key_frame() {
    let rig = rig().await;
    let scene = Scene::new(rig, "rdp").await;
    let mut owner = rig.owner_ws("rdp", scene.session, &scene.owner.token).await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    let before = next_json(&mut observer, "sync").await;
    assert_eq!(before["video"], false);
    let png_sync = sync_request(rig, &scene, 0).await;
    rig.rdp.send(&tile(&scene, png_sync, 0, true));
    next_frame(&mut observer, 0x04).await;

    // The operator's page claims a codec: the session does not change.
    let capabilities = r#"{"type":"capabilities","video_codecs":["avc1.42001f"]}"#;
    send_text(&mut observer, capabilities).await;
    assert_eq!(next_within(&mut owner, QUIET).await, None);
    assert_eq!(mode_changes(rig, &scene), 0);

    // The owner's page does: it is told, and the view starts again.
    send_text(&mut owner, capabilities).await;
    assert_eq!(next_json(&mut owner, "mode").await["video"], true);
    let after = next_json(&mut observer, "sync").await;
    assert_eq!(after["video"], true);
    assert_eq!(
        after["stream_generation"].as_u64().unwrap(),
        before["stream_generation"].as_u64().unwrap() + 1
    );
    assert!(mode_changes(rig, &scene) > 0);

    // The proxy is asked for a key frame. A late tile of the previous
    // picture and a delta frame come first: the operator gets neither.
    sync_request(rig, &scene, png_sync).await;
    let video = |is_keyframe: bool, data: &[u8]| Message::RdpVideoFrame {
        session_id: scene.id(),
        timestamp_us: 1,
        is_keyframe,
        width: 1024,
        height: 768,
        data: data.to_vec(),
    };
    rig.rdp.send(&tile(&scene, png_sync, 512, true));
    rig.rdp.send(&video(false, b"delta-before-key"));
    rig.rdp.send(&video(true, b"key-frame"));
    rig.rdp.send(&video(false, b"delta-after-key"));
    for expected in [&b"key-frame"[..], b"delta-after-key"] {
        match next(&mut observer).await {
            Got::Binary(frame) => {
                assert_eq!(header(&frame).0, 0x01);
                assert!(contains(payload(&frame), expected));
            }
            other => panic!("expected a video frame, got {other:?}"),
        }
    }
}

/// The RDP page's acknowledgement is neither input nor activity.
#[tokio::test]
#[serial]
async fn attack_rdp_observation_ack_never_reaches_the_proxy_nor_extends_the_login() {
    let rig = rig().await;
    let scene = Scene::new(rig, "rdp").await;
    let mut owner = rig.owner_ws("rdp", scene.session, &scene.owner.token).await;
    let before = last_activity(rig, scene.owner.user.id).await;
    let sent_before = rig.rdp.log().len();

    for generation in [0_u64, 1, 7, u64::MAX] {
        ack(&mut owner, generation).await;
    }
    tokio::time::sleep(QUIET).await;
    assert_eq!(rdp_inputs(rig, &scene), 0);
    assert_eq!(
        rig.rdp.log().len(),
        sent_before,
        "an ack made vauban-web talk to the proxy"
    );
    assert_eq!(last_activity(rig, scene.owner.user.id).await, before);

    // Real input is seen by the same probes.
    send_text(&mut owner, r#"{"type":"mouse_move","x":5,"y":5}"#).await;
    let id = scene.id();
    rig.rdp
        .wait_for(
            "the mouse move",
            |message| matches!(message, Message::RdpInput { session_id, .. } if *session_id == id),
        )
        .await;
    let deadline = std::time::Instant::now() + WAIT;
    while last_activity(rig, scene.owner.user.id).await == before {
        assert!(
            std::time::Instant::now() < deadline,
            "input never refreshed the login"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// The owner's socket goes away, comes back, or is doubled
// ---------------------------------------------------------------------------

/// A second tab on the same session takes the proxy stream from the
/// first, whose teardown then closes the session (behaviour of the
/// owner sockets, older than the live view). The view ends with the
/// session, and shows nothing in between: neither tab's word makes
/// output flow that the page in charge did not announce.
#[tokio::test]
#[serial]
async fn gwt_second_owner_tab_ends_the_view_and_shows_nothing_in_between() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut first_tab = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut first_tab).await;
    next_frame(&mut observer, 0x10).await;

    // When the owner opens the session in a second tab, and the first
    // one keeps acknowledging whatever it can.
    let _second_tab = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    for generation in 0..8 {
        let _ = futures_util::SinkExt::send(
            &mut first_tab,
            tokio_tungstenite::tungstenite::Message::Text(
                format!(r#"{{"type":"observation_ack","generation":{generation}}}"#).into(),
            ),
        )
        .await;
    }
    rig.ssh.send(&ssh_data(&scene, b"after-takeover\r\n"));

    // Then the operator sees the end of the session, and no output
    // from after the takeover.
    loop {
        match next(&mut observer).await {
            Got::Binary(frame) => assert!(
                !contains(&frame, b"after-takeover"),
                "output flowed to the operator without a notice shown by the page in charge"
            ),
            Got::Json(json) if json["type"] == "ended" => {
                assert_eq!(json["cause"], "session_ended");
                break;
            }
            Got::Closed(code) => panic!("closed ({code:?}) without an ended message"),
            _ => {}
        }
    }
    let stopped = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
        .await;
    assert_eq!(stopped[0].details["cause"], "session_ended");
}

/// The owner's socket is lost. Its teardown marks the session as
/// disconnected, so the re-check that the pause asks for finds the
/// session over: the view ends at once, as a stop and not a revocation.
#[tokio::test]
#[serial]
async fn gwt_view_ends_when_the_owner_socket_is_lost() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;
    let observers = rig.hub.stats().observers;

    // The socket is cut without a word, as a network loss would.
    drop(owner);
    assert_eq!(
        next_json(&mut observer, "paused").await["cause"],
        "owner_disconnected"
    );
    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("session_ended", Some(4410)));

    let stopped = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
        .await;
    assert_eq!(stopped[0].details["cause"], "session_ended");
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationRevoked),
        0
    );
    assert_eq!(rig.hub.stats().observers, observers - 1);
}

// ---------------------------------------------------------------------------
// Cuts while watching
// ---------------------------------------------------------------------------

/// The operator logs out: the view opened from that login ends at once.
#[tokio::test]
#[serial]
async fn gwt_logout_ends_the_view_at_once() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;

    let csrf = rig.app.generate_csrf_token();
    let response = rig
        .http()
        .post("/auth/logout")
        .add_header(
            axum::http::header::COOKIE,
            format!(
                "access_token={}; __vauban_csrf={csrf}",
                scene.operator.token
            ),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        response.status_code().as_u16() < 400,
        "logout: {}",
        response.status_code()
    );

    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("auth_expired", Some(4401)));
    let revoked = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationRevoked, 1)
        .await;
    assert_eq!(revoked[0].details["cause"], "auth_expired");
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStopped),
        0
    );
    notice_reaching(&mut owner, 0).await;

    // The owner's session is not the operator's business: it goes on.
    rig.ssh.send(&ssh_data(&scene, b"still-mine\r\n"));
    assert_eq!(
        next(&mut owner).await,
        Got::Binary(b"still-mine\r\n".to_vec())
    );
}

/// The operator logs in again from the same browser: the new login
/// replaces the old one, and the view opened from the old one ends.
#[tokio::test]
#[serial]
async fn gwt_new_login_from_the_same_browser_ends_the_replaced_view() {
    use crate::fixtures::{create_test_user_with_mfa, current_totp_for, unique_name};
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::users;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let username = unique_name("lv_relogin");
    let operator = {
        let mut conn = rig.app.get_conn().await;
        create_test_user_with_mfa(&mut conn, &rig.app.auth_service, &username).await
    };
    let login = || async {
        let mut conn = rig.app.get_conn().await;
        diesel::update(users::table.filter(users::id.eq(operator.user.id)))
            .set((
                users::is_staff.eq(true),
                users::last_totp_used_window.eq::<Option<i64>>(None),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let response = rig
            .http()
            .post("/api/v1/auth/login")
            .add_header(axum::http::header::USER_AGENT, "Mozilla/5.0 (Live Browser)")
            .json(&serde_json::json!({
                "username": username,
                "password": operator.password,
                "mfa_code": current_totp_for(&operator.mfa_secret),
            }))
            .await;
        assert_eq!(response.status_code().as_u16(), 200, "{}", response.text());
        response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let first = login().await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let ticket = rig.ticket(scene.session, &first).await;
    let mut observer = rig
        .observe_ws(scene.session, &first, &ticket)
        .await
        .unwrap();
    let (generation, _) = next_notice(&mut owner).await;
    ack(&mut owner, generation).await;
    next_frame(&mut observer, 0x10).await;

    login().await;
    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("auth_expired", Some(4401)));
    notice_reaching(&mut owner, 0).await;
}

/// Ask, from the login behind `token`, to revoke the login `target`
/// on the **My Login Sessions** page.
async fn revoke_own_login(rig: &Rig, token: &str, target: &str) {
    let csrf = rig.app.generate_csrf_token();
    let response = rig
        .http()
        .post(&format!("/accounts/login-sessions/{target}/revoke"))
        .add_header(
            axum::http::header::COOKIE,
            format!("access_token={token}; __vauban_csrf={csrf}"),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        response.status_code().as_u16() < 400,
        "revoke: {}",
        response.status_code()
    );
}

/// The identifier of the login session behind `token`.
fn login_of(rig: &Rig, token: &str) -> String {
    rig.app
        .auth_service
        .verify_token(token)
        .unwrap()
        .jti
        .unwrap()
}

/// The operator revokes one of their logins from another one: the view
/// opened from the revoked login ends at once, the other one goes on.
#[tokio::test]
#[serial]
async fn gwt_revoking_ones_own_login_ends_its_view_at_once() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let operator = &scene.operator.user;
    let other_login = rig
        .app
        .generate_test_token(&operator.uuid.to_string(), &operator.username, false, true)
        .await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;

    // Given a view opened from each of the two logins.
    let mut revoked_view = rig.watch(&scene, &mut owner).await;
    next_frame(&mut revoked_view, 0x10).await;
    let ticket = rig.ticket(scene.session, &other_login).await;
    let mut kept_view = rig
        .observe_ws(scene.session, &other_login, &ticket)
        .await
        .unwrap();
    let generation = notice_reaching(&mut owner, 2).await;
    ack(&mut owner, generation).await;
    next_frame(&mut kept_view, 0x10).await;

    // When the first login is revoked from the second.
    let first_login = login_of(rig, &scene.operator.token);
    revoke_own_login(rig, &other_login, &first_login).await;

    // Then its view ends, well before the next re-check.
    let (cause, code) = ending(&mut revoked_view).await;
    assert_eq!((cause.as_str(), code), ("auth_expired", Some(4401)));
    let revoked = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationRevoked, 1)
        .await;
    assert_eq!(revoked[0].details["cause"], "auth_expired");

    // And the other view still receives what the session prints.
    notice_reaching(&mut owner, 1).await;
    rig.ssh.send(&ssh_data(&scene, b"still-watched\r\n"));
    let frame = next_frame(&mut kept_view, 0x11).await;
    assert!(contains(payload(&frame), b"still-watched"));
}

/// Naming somebody else's login on that page revokes nothing, and must
/// not cut the views opened from it either.
#[tokio::test]
#[serial]
async fn attack_cutting_a_view_by_naming_anothers_login_is_rejected() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;

    let login = login_of(rig, &scene.operator.token);
    revoke_own_login(rig, &scene.owner.token, &login).await;

    rig.ssh.send(&ssh_data(&scene, b"still-watched\r\n"));
    let frame = next_frame(&mut observer, 0x11).await;
    assert!(contains(payload(&frame), b"still-watched"));
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationRevoked),
        0
    );
}

/// A database that hangs without an error: the re-check gives up, and
/// giving up ends the view.
#[tokio::test]
#[serial]
async fn gwt_silent_decision_service_fails_closed() {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    use secrecy::ExposeSecret;
    use vauban_web::middleware::auth::AuthUser;
    use vauban_web::services::live_observation::EndCause;
    use vauban_web::services::live_observation::revalidate::{REVALIDATE_TIMEOUT, revalidate};

    let rig = rig().await;
    let mut state = rig.state.clone();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
        state.config.database.url.expose_secret(),
    );
    state.db_pool = Pool::builder(manager).max_size(1).build().unwrap();
    // The only connection is taken and never given back.
    let _held = state.db_pool.get().await.unwrap();

    let operator = AuthUser {
        uuid: uuid::Uuid::new_v4().to_string(),
        username: "alice".to_owned(),
        mfa_verified: true,
        is_superuser: false,
        is_staff: true,
    };
    let answer = tokio::time::timeout(
        REVALIDATE_TIMEOUT + WAIT,
        revalidate(
            &state,
            uuid::Uuid::new_v4(),
            &operator,
            uuid::Uuid::new_v4(),
        ),
    )
    .await
    .expect("the re-check never gave up");
    assert_eq!(answer, Some(EndCause::RevalidationUnavailable));
}

/// The session is terminated: the view ends with it.
#[tokio::test]
#[serial]
async fn gwt_terminating_the_session_ends_the_view() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;

    let admin = Scene::another_operator(rig).await;
    let csrf = rig.app.generate_csrf_token();
    let response = rig
        .http()
        .post(&format!("/sessions/{}/terminate", scene.session))
        .add_header(
            axum::http::header::COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", admin.token),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        response.status_code().as_u16() < 400,
        "terminate: {}",
        response.status_code()
    );

    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("session_ended", Some(4410)));
    let stopped = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 1)
        .await;
    assert_eq!(stopped[0].details["cause"], "session_ended");
    // A view of a session that is over cannot be opened again.
    let (_, body) = rig
        .start_raw(
            scene.session,
            &scene.operator.token,
            "Incident INC-4821: again",
        )
        .await;
    assert!(ticket_in(&body).is_none());
}

/// **Disconnect Session** on the live page: the operator who watches ends
/// the session, and the view says so by itself.
#[tokio::test]
#[serial]
async fn gwt_operator_disconnects_the_session_from_the_live_page() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let (_, page) = rig
        .start_raw(
            scene.session,
            &scene.operator.token,
            "Incident INC-4821: unusual activity",
        )
        .await;
    assert!(page.contains(&format!(
        "hx-post=\"/sessions/{}/terminate\"",
        scene.session
    )));
    let mut observer = rig
        .observe_ws(
            scene.session,
            &scene.operator.token,
            &ticket_in(&page).unwrap(),
        )
        .await
        .unwrap();
    let (generation, _) = next_notice(&mut owner).await;
    ack(&mut owner, generation).await;
    next_frame(&mut observer, 0x10).await;

    let csrf = rig.app.generate_csrf_token();
    let response = rig
        .http()
        .post(&format!("/sessions/{}/terminate", scene.session))
        .add_header(
            axum::http::header::COOKIE,
            format!(
                "access_token={}; __vauban_csrf={csrf}",
                scene.operator.token
            ),
        )
        .add_header("HX-Request", "true")
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert_eq!(response.status_code().as_u16(), 200);
    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("session_ended", Some(4410)));
}

/// Without `sessions:write`, one may watch and not disconnect: the page
/// does not offer it, and the request made by hand is refused.
#[tokio::test]
#[serial]
async fn attack_disconnect_without_sessions_write_is_rejected() {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::proxy_sessions;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let state = rig.state_without(&[("role:staff", "sessions", "write")]);
    let http = axum_test::TestServer::new(crate::common::build_test_router(state)).unwrap();

    let (status, page) = rig
        .start_on(
            &http,
            scene.session,
            &scene.operator.token,
            "Incident INC-4821: unusual activity",
        )
        .await;
    assert_eq!(status, 200);
    assert!(ticket_in(&page).is_some());
    assert!(!page.contains("/terminate"));

    let csrf = rig.app.generate_csrf_token();
    let response = http
        .post(&format!("/sessions/{}/terminate", scene.session))
        .add_header(
            axum::http::header::COOKIE,
            format!(
                "access_token={}; __vauban_csrf={csrf}",
                scene.operator.token
            ),
        )
        .add_header("HX-Request", "true")
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        response.status_code().is_client_error(),
        "terminate: {}",
        response.status_code()
    );
    let mut conn = rig.app.get_conn().await;
    let status: String = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(scene.session))
        .select(proxy_sessions::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "active");
}

/// An operator who lost the right is cut at the next re-check, here
/// brought forward by the pause. The rights are those of the account
/// as it is now, not those written in the token the socket was opened
/// with, and the journal says it was a revocation.
#[tokio::test]
#[serial]
async fn gwt_demoted_operator_is_cut_at_the_next_recheck() {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::users;

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut observer = rig.watch(&scene, &mut owner).await;
    next_frame(&mut observer, 0x10).await;

    {
        let mut conn = rig.app.get_conn().await;
        diesel::update(users::table.filter(users::id.eq(scene.operator.user.id)))
            .set(users::is_staff.eq(false))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    drop(owner);

    let (cause, code) = ending(&mut observer).await;
    assert_eq!((cause.as_str(), code), ("permission_revoked", Some(4403)));
    let revoked = rig
        .audit
        .wait_for(scene.session, AuditEventType::SessionObservationRevoked, 1)
        .await;
    assert_eq!(revoked[0].details["cause"], "permission_revoked");
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStopped),
        0
    );
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// No more than `max_observers_per_session` operators on one session.
#[tokio::test]
#[serial]
async fn limit_observers_per_session_is_enforced() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let max = rig.state.config.live_observation.max_observers_per_session as usize;
    let observers = rig.hub.stats().observers;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;

    let mut views = Vec::new();
    for _ in 0..max {
        let operator = Scene::another_operator(rig).await;
        let ticket = rig.ticket(scene.session, &operator.token).await;
        let mut observer = rig
            .observe_ws(scene.session, &operator.token, &ticket)
            .await
            .unwrap();
        let (generation, _) = next_notice(&mut owner).await;
        ack(&mut owner, generation).await;
        next_frame(&mut observer, 0x10).await;
        views.push((operator, observer));
    }

    // One more is refused when asking, before any ticket.
    let late = Scene::another_operator(rig).await;
    let (_, body) = rig
        .start_raw(
            scene.session,
            &late.token,
            "Incident INC-4821: one too many",
        )
        .await;
    assert!(ticket_in(&body).is_none());
    assert_eq!(rig.hub.stats().observers, observers + max);

    // A place is free again as soon as somebody leaves.
    let (_, mut leaving) = views.pop().unwrap();
    send_text(&mut leaving, r#"{"type":"stop"}"#).await;
    ending(&mut leaving).await;
    notice_reaching(&mut owner, (max - 1) as u64).await;
    let ticket = rig.ticket(scene.session, &late.token).await;
    assert_eq!(ticket.len(), 64);
}

// ---------------------------------------------------------------------------
// The end of the owner's session
// ---------------------------------------------------------------------------

async fn terminate_as(rig: &Rig, scene: &Scene, token: &str) {
    let csrf = rig.app.generate_csrf_token();
    let response = rig
        .http()
        .post(&format!("/sessions/{}/terminate", scene.session))
        .add_header(
            axum::http::header::COOKIE,
            format!("access_token={token}; __vauban_csrf={csrf}"),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    let status = response.status_code().as_u16();
    assert!(status < 400, "terminate: {status}");
}

/// What the owner reads until the socket closes: the sentence, if any.
async fn farewell(owner: &mut Ws) -> Option<String> {
    let mut said = None;
    loop {
        match next(owner).await {
            Got::Json(json) if json.get("ended").is_some() => {
                said = json["ended"].as_str().map(str::to_string);
            }
            Got::Closed(code) => {
                assert_eq!(code, Some(1000), "never an automatic reconnection");
                return said;
            }
            _ => {}
        }
    }
}

/// BUG-21, BUG-22: an operator ends a session. Its user reads it, and the row
/// has what the session carried, as it has for one its user ended.
#[tokio::test]
#[serial]
async fn e2e_an_ended_session_is_counted_and_its_user_told() {
    use diesel::{ExpressionMethods as _, QueryDsl as _};
    use diesel_async::RunQueryDsl as _;
    use vauban_web::schema::proxy_sessions as ps;
    let rig = rig().await;
    for (protocol, kind) in [("ssh", "terminal"), ("rdp", "rdp")] {
        for by_operator in [true, false] {
            let scene = Scene::new(rig, protocol).await;
            let mut owner = rig.owner_ws(kind, scene.session, &scene.owner.token).await;
            let typed = match protocol {
                "ssh" => "ls -l\r",
                _ => r#"{"type":"mouse_move","x":1,"y":2}"#,
            };
            send_text(&mut owner, typed).await;
            if protocol == "ssh" {
                rig.ssh.send(&ssh_data(&scene, &[b'x'; 3_000]));
            } else {
                rig.rdp.send(&Message::RdpDisplayUpdate {
                    session_id: scene.id(),
                    x: 0,
                    y: 0,
                    width: 8,
                    height: 8,
                    png_data: vec![1; 3_000],
                });
            }
            while !matches!(next(&mut owner).await, Got::Binary(_)) {}

            let operator = Scene::another_operator(rig).await;
            let who = match by_operator {
                true => &operator.token,
                false => &scene.owner.token,
            };
            terminate_as(rig, &scene, who).await;
            let said = farewell(&mut owner).await;
            let expected = by_operator.then(|| "An operator ended this session.".to_string());
            assert_eq!(said, expected, "{protocol}");

            let mut row = (String::new(), 0i64, 0i64, None::<String>);
            for _ in 0..200 {
                row = ps::table
                    .filter(ps::uuid.eq(scene.session))
                    .select((
                        ps::status,
                        ps::bytes_sent,
                        ps::bytes_received,
                        ps::termination_reason,
                    ))
                    .first(&mut *rig.app.get_conn().await)
                    .await
                    .unwrap();
                if row.1 > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(row.0, "terminated");
            assert!((3_000..3_100).contains(&row.1), "{protocol}: {row:?}");
            assert_eq!(row.2, typed.len() as i64, "{protocol}");
            let reason = if by_operator {
                "user_terminated"
            } else {
                "owner_ended"
            };
            assert_eq!(row.3.as_deref(), Some(reason), "{protocol}");
        }
    }
}
