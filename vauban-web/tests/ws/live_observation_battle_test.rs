//! Live observation under pressure: several operators at once, an
//! operator who stops reading, a session that ends while a view opens,
//! a burst of arrivals on an RDP session, and many cycles in a row.
//!
//! Run with the rest of the integration tests under `ulimit -n 256`:
//! a descriptor that leaks per view shows up here.

use std::time::{Duration, Instant};

use futures_util::SinkExt;
use serial_test::serial;
use shared::messages::{AuditEventType, Message};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use super::live_observation_rig::*;

fn ssh_data(scene: &Scene, data: &[u8]) -> Message {
    Message::SshData {
        session_id: scene.id(),
        data: data.to_vec(),
    }
}

async fn stop(observer: &mut Ws) {
    send_text(observer, r#"{"type":"stop"}"#).await;
    let (cause, _) = ending(observer).await;
    assert_eq!(cause, "operator_stopped");
}

/// Wait until `probe` holds.
async fn eventually(what: &str, mut probe: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !probe() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Several operators arrive together on one session. Each gets the
/// same stream; the owner's notice counts them and returns to nobody
/// when the last one leaves; the journal has one cycle per operator.
#[tokio::test]
#[serial]
async fn battle_simultaneous_observers_share_one_stream() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let max = rig.state.config.live_observation.max_observers_per_session as usize;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    rig.ssh.send(&ssh_data(&scene, b"before\r\n"));
    next(&mut owner).await;

    // They all ask and connect at the same time.
    let mut operators = Vec::new();
    for _ in 0..max {
        operators.push(Scene::another_operator(rig).await);
    }
    let connecting = operators.iter().map(|operator| async {
        let ticket = rig.ticket(scene.session, &operator.token).await;
        rig.observe_ws(scene.session, &operator.token, &ticket)
            .await
            .unwrap()
    });
    let mut observers = futures_util::future::join_all(connecting).await;

    // The owner's page acknowledges each notice as it comes.
    loop {
        let (generation, count) = next_notice(&mut owner).await;
        ack(&mut owner, generation).await;
        if count == max as u64 {
            break;
        }
    }
    for observer in &mut observers {
        let snapshot = next_frame(observer, 0x10).await;
        assert!(contains(payload(&snapshot), b"before"));
    }

    // One output, the same frame for everybody.
    rig.ssh.send(&ssh_data(&scene, b"shared\r\n"));
    let mut frames = Vec::new();
    for observer in &mut observers {
        frames.push(next_frame(observer, 0x11).await);
    }
    assert!(frames.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(payload(&frames[0]), b"shared\r\n");

    // They leave one after the other; the count follows, down to zero.
    let mut left = max as u64;
    for mut observer in observers {
        stop(&mut observer).await;
        left -= 1;
        notice_reaching(&mut owner, left).await;
    }

    let started = rig
        .audit
        .wait_for(
            scene.session,
            AuditEventType::SessionObservationStarted,
            max,
        )
        .await;
    let stopped = rig
        .audit
        .wait_for(
            scene.session,
            AuditEventType::SessionObservationStopped,
            max,
        )
        .await;
    let mut opened: Vec<String> = started
        .iter()
        .map(|record| record.details["observation_id"].to_string())
        .collect();
    let mut closed: Vec<String> = stopped
        .iter()
        .map(|record| record.details["observation_id"].to_string())
        .collect();
    opened.sort();
    closed.sort();
    opened.dedup();
    assert_eq!(opened.len(), max, "one identifier per observation");
    assert_eq!(opened, closed, "each cycle opened is closed once");
}

/// An operator whose page stops reading is dropped. Meanwhile the owner
/// loses nothing and waits for nobody.
#[tokio::test]
#[serial]
async fn battle_stalled_observer_never_slows_the_owner() {
    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    let mut stalled = rig.watch(&scene, &mut owner).await;
    next_frame(&mut stalled, 0x10).await;
    let observers = rig.hub.stats().observers;

    // From here the operator's page reads nothing. The session prints
    // far more than that operator's queue can hold.
    let chunk = vec![b'x'; 32 * 1024];
    let mut slowest = Duration::ZERO;
    let mut dropped_after = None;
    for round in 0..900_u32 {
        let sent = Instant::now();
        rig.ssh.send(&ssh_data(&scene, &chunk));
        loop {
            match next(&mut owner).await {
                Got::Binary(bytes) => {
                    assert_eq!(bytes.len(), chunk.len(), "the owner lost output");
                    break;
                }
                // The notice going back to nobody, when the operator
                // is dropped.
                Got::Json(json) if json["type"] == "observation_notice" => {}
                other => panic!("unexpected frame for the owner: {other:?}"),
            }
        }
        slowest = slowest.max(sent.elapsed());
        if dropped_after.is_none() && rig.hub.stats().observers < observers {
            dropped_after = Some(round);
        }
    }

    assert!(
        slowest < Duration::from_secs(2),
        "the owner waited {slowest:?} for one chunk behind a stalled operator"
    );
    assert!(
        dropped_after.is_some(),
        "an operator that reads nothing was kept through 28 MiB of output"
    );
    // The journal closes the cycle without waiting for that page: at
    // most the time one write to it may take.
    let stopped = rig
        .audit
        .wait_for_within(
            scene.session,
            AuditEventType::SessionObservationStopped,
            1,
            Duration::from_secs(13),
        )
        .await;
    assert_eq!(stopped[0].details["cause"], "slow_observer");
    drop(stalled);
}

/// The owner closes the session while an operator is opening a view.
/// Whatever the order, nothing hangs, nothing stays reserved, and a
/// cycle that was opened in the journal is closed in it.
#[tokio::test]
#[serial]
async fn battle_view_opening_races_with_the_session_end() {
    let rig = rig().await;
    let baseline = rig.hub.stats();
    let mut sessions = Vec::new();

    for round in 0..8_u64 {
        let scene = Scene::new(rig, "ssh").await;
        let mut owner = rig
            .owner_ws("terminal", scene.session, &scene.owner.token)
            .await;
        let ticket = rig.ticket(scene.session, &scene.operator.token).await;

        let closing = async {
            tokio::time::sleep(Duration::from_millis(round * 3)).await;
            // Acknowledge whatever notice is there, then leave.
            if let Some(Got::Json(notice)) =
                next_within(&mut owner, Duration::from_millis(30)).await
                && let Some(generation) = notice["generation"].as_u64()
            {
                ack(&mut owner, generation).await;
            }
            let _ = owner.send(WsMessage::Close(None)).await;
        };
        let opening = rig.observe_ws(scene.session, &scene.operator.token, &ticket);
        let (_, opened) = tokio::join!(closing, opening);

        if let Ok(mut observer) = opened {
            // Admitted or not, the socket must say how it ends.
            let (cause, _) = ending(&mut observer).await;
            assert!(
                [
                    "session_ended",
                    "owner_absent",
                    "owner_detached",
                    "owner_client_unsupported",
                    "access_revoked"
                ]
                .contains(&cause.as_str()),
                "round {round}: unexpected end {cause}"
            );
        }
        sessions.push(scene.session);
    }

    eventually("the hub is back to where it was", || {
        let now = rig.hub.stats();
        now.observers == baseline.observers && now.reserved == baseline.reserved
    })
    .await;
    for session in sessions {
        let started = rig
            .audit
            .count(session, AuditEventType::SessionObservationStarted);
        if started > 0 {
            rig.audit
                .wait_for(session, AuditEventType::SessionObservationStopped, started)
                .await;
        }
        assert_eq!(
            rig.audit
                .count(session, AuditEventType::SessionObservationRevoked),
            0
        );
    }
}

/// Operators come and go in a burst on an RDP session drawn as images.
/// Each arrival needs a complete picture; the proxy is asked for far
/// fewer than there are arrivals.
#[tokio::test]
#[serial]
async fn battle_arrival_burst_respects_the_picture_cooldown() {
    let rig = rig().await;
    let scene = Scene::new(rig, "rdp").await;
    let cooldown = rig.state.config.live_observation.keyframe_cooldown_ms;
    let mut owner = rig.owner_ws("rdp", scene.session, &scene.owner.token).await;
    rig.rdp.send(&Message::RdpDesktopResize {
        session_id: scene.id(),
        width: 800,
        height: 600,
    });
    next_json(&mut owner, "desktop_resize").await;

    let requests = |rig: &Rig| {
        rig.rdp
            .log()
            .iter()
            .filter(|message| {
                matches!(message, Message::RdpRequestDisplaySync { session_id, .. }
                    if *session_id == scene.id())
            })
            .count()
    };

    let operators = [
        Scene::another_operator(rig).await,
        Scene::another_operator(rig).await,
        Scene::another_operator(rig).await,
    ];
    let began = Instant::now();
    let mut arrivals = 0_u32;
    for _ in 0..3 {
        for operator in &operators {
            let ticket = rig.ticket(scene.session, &operator.token).await;
            let mut observer = rig
                .observe_ws(scene.session, &operator.token, &ticket)
                .await
                .unwrap();
            let generation = loop {
                let (generation, count) = next_notice(&mut owner).await;
                if count == 1 {
                    break generation;
                }
            };
            ack(&mut owner, generation).await;
            next_json(&mut observer, "sync").await;
            arrivals += 1;
            stop(&mut observer).await;
        }
    }
    let elapsed = began.elapsed();
    tokio::time::sleep(Duration::from_millis(cooldown + 200)).await;

    let asked = requests(rig) as u128;
    let allowed = elapsed.as_millis() / u128::from(cooldown) + 2;
    assert!(asked >= 1, "no picture was ever asked for");
    assert!(
        asked <= allowed,
        "{asked} pictures asked in {elapsed:?} for {arrivals} arrivals; \
         the cooldown of {cooldown} ms allows {allowed}"
    );
}

/// One view, from the ticket to the stop.
async fn view_cycle(rig: &Rig, scene: &Scene, owner: &mut Ws) {
    let ticket = rig.ticket(scene.session, &scene.operator.token).await;
    let mut observer = rig
        .observe_ws(scene.session, &scene.operator.token, &ticket)
        .await
        .unwrap();
    let generation = loop {
        let (generation, count) = next_notice(owner).await;
        if count == 1 {
            break generation;
        }
    };
    ack(owner, generation).await;
    next_frame(&mut observer, 0x10).await;
    stop(&mut observer).await;
}

/// Many views in a row leave nothing behind: no descriptor, no place,
/// no memory.
#[tokio::test]
#[serial]
async fn battle_repeated_views_leak_nothing() {
    fn descriptors() -> usize {
        std::fs::read_dir("/dev/fd")
            .map(Iterator::count)
            .unwrap_or(0)
    }

    let rig = rig().await;
    let scene = Scene::new(rig, "ssh").await;
    let mut owner = rig
        .owner_ws("terminal", scene.session, &scene.owner.token)
        .await;
    rig.ssh.send(&ssh_data(&scene, b"content\r\n"));
    next(&mut owner).await;

    // A few cycles to warm up what is allocated once (pool connections).
    for _ in 0..3 {
        view_cycle(rig, &scene, &mut owner).await;
    }
    eventually("the first views are gone", || {
        rig.hub.stats().observers == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (fds, stats) = (descriptors(), rig.hub.stats());

    for _ in 0..40 {
        view_cycle(rig, &scene, &mut owner).await;
    }
    eventually("the views are gone", || {
        rig.hub.stats().observers == stats.observers
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let after = rig.hub.stats();
    assert_eq!(after.reserved, stats.reserved);
    assert_eq!(after.tickets, stats.tickets);
    assert_eq!(after.sessions, stats.sessions);
    assert_eq!(
        after.memory_bytes, stats.memory_bytes,
        "memory charged and not given back"
    );
    let now = descriptors();
    assert!(
        now <= fds + 3,
        "descriptors grew from {fds} to {now} over 40 views"
    );
    rig.audit
        .wait_for(scene.session, AuditEventType::SessionObservationStopped, 43)
        .await;
    assert_eq!(
        rig.audit
            .count(scene.session, AuditEventType::SessionObservationStarted),
        43
    );
}
