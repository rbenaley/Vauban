//! Vauban stops while visits are open, and visits whose recording is
//! being created while another one is compared: every recording has its
//! end, its seal and all its lines.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_recording::{McpRecording, compute_jsonl_relative_path, compute_meta_relative_path};
use proptest::prelude::*;
use shared::ipc::{IpcChannel, send_fd, socketpair_for_fd_passing};
use shared::messages::AuditEventType;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const OPENED: u64 = 1_767_139_200;

/// A file of the recording store as the supervisor leases it.
fn lease(base: &Path, relative: &str) -> std::fs::File {
    let path = base.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap()
}

fn store(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mcp-stop-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The proxy with its recordings leased by a supervisor and its audit.
struct Rig {
    dir: PathBuf,
    state: GatewayState,
    lease_rx: mpsc::Receiver<RecordingLeaseReq>,
    worm: mpsc::UnboundedReceiver<Message>,
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = store(name);
        let (lease_tx, lease_rx) = mpsc::channel(8);
        let recording = McpRecording::with_storage_base_and_lease(dir.clone(), lease_tx);
        let audit = McpAudit::with_recording(recording);
        // vauban-audit: writes an event, slowly, then answers it.
        let (pipe, audit_side) = IpcChannel::pair().unwrap();
        let audit_tx = crate::audit::spawn_audit_writer(pipe, &audit);
        let audit = audit.with_audit_tx(audit_tx);
        let (written, worm) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            while let Ok(msg) = audit_side.recv() {
                let Message::AuditEvent { timestamp, .. } = msg else {
                    continue;
                };
                std::thread::sleep(Duration::from_millis(2));
                let _ = written.send(msg);
                if audit_side.send(&Message::AuditAck { timestamp }).is_err() {
                    return;
                }
            }
        });
        Self {
            dir,
            state: GatewayState::new(audit, None),
            lease_rx,
            worm,
        }
    }

    fn know(&self, sid: &str) {
        let sess = crate::mcp_fix_e2e_tests::e2e_session(sid, &format!("vbw_{sid}"));
        assert!(self.state.insert_opening_session(sess));
    }
}

fn lines(dir: &Path, sid: &str) -> Vec<Value> {
    std::fs::read_to_string(dir.join(compute_jsonl_relative_path(sid, OPENED)))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn meta(dir: &Path, sid: &str) -> Option<Value> {
    let raw = std::fs::read(dir.join(compute_meta_relative_path(sid, OPENED))).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn seals(worm: &mut mpsc::UnboundedReceiver<Message>) -> Vec<Value> {
    std::iter::from_fn(|| worm.try_recv().ok())
        .filter_map(|m| match m {
            Message::AuditEvent {
                event_type: AuditEventType::McpRecordingFinalized,
                details,
                ..
            } => serde_json::from_str(&details).ok(),
            _ => None,
        })
        .collect()
}

/// The supervisor's side of the control pipe: it leases what the proxy
/// asks unless `silent`.
struct Supervisor {
    pipe: Arc<IpcChannel>,
    control: tokio::task::JoinHandle<ExitCode>,
    stopped: Arc<AtomicBool>,
    _leaf_socket: std::os::fd::OwnedFd,
}

fn supervise(
    rig: Rig,
    silent: bool,
) -> (
    Supervisor,
    PathBuf,
    GatewayState,
    mpsc::UnboundedReceiver<Message>,
) {
    let (leaf, sup) = IpcChannel::pair().unwrap();
    let (ours, theirs) = socketpair_for_fd_passing().unwrap();
    let (shutdown_tx, _) = broadcast::channel(1);
    let (_tcp_tx, tcp_rx) = mpsc::unbounded_channel();
    let Rig {
        dir,
        state,
        lease_rx,
        worm,
    } = rig;
    let passing = Arc::new(FdPassingState {
        socket_fd: theirs.as_raw_fd(),
        pending: Arc::default(),
    });
    let control = tokio::spawn(supervisor_control_loop(
        leaf,
        shutdown_tx,
        Some(passing),
        lease_rx,
        tcp_rx,
        end_visits_on_stop(state.clone()),
    ));
    let pipe = Arc::new(sup);
    let stopped = Arc::new(AtomicBool::new(false));
    let (sup, base, done) = (Arc::clone(&pipe), dir.clone(), Arc::clone(&stopped));
    std::thread::spawn(move || {
        while !done.load(Ordering::SeqCst) {
            match sup.try_recv() {
                Ok(Message::RecordingFileRequest {
                    request_id,
                    session_id,
                    relative_path,
                    ..
                }) if !silent => {
                    let file = lease(&base, &relative_path);
                    send_fd(ours.as_raw_fd(), file.as_raw_fd(), request_id).unwrap();
                    let _ = sup.send(&Message::RecordingFileResponse {
                        request_id,
                        session_id,
                        success: true,
                        error: None,
                    });
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    let supervisor = Supervisor {
        pipe,
        control,
        stopped,
        _leaf_socket: theirs,
    };
    (supervisor, dir, state, worm)
}

impl Supervisor {
    async fn stop(self) -> Duration {
        let asked = Instant::now();
        self.pipe
            .send(&Message::Control(ControlMessage::Shutdown))
            .unwrap();
        let code = tokio::time::timeout(Duration::from_secs(10), self.control)
            .await
            .expect("the loop stops")
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        self.stopped.store(true, Ordering::SeqCst);
        asked.elapsed()
    }
}

/// Vauban stops with visits open: each recording has its end line, its
/// `meta.json` and its line of the audit before the proxy leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn battle_every_open_visit_is_sealed_when_vauban_stops() {
    const VISITS: usize = 30;
    let rig = Rig::new("many");
    let ids: Vec<String> = (0..VISITS).map(|n| format!("s-stop-{n}")).collect();
    for sid in &ids {
        rig.know(sid);
    }
    let (sup, dir, state, mut worm) = supervise(rig, false);
    for sid in &ids {
        let audit = &state.audit;
        audit
            .record_session_opened(sid, Some("user-1"), json!({}), OPENED)
            .await
            .unwrap();
        audit.record_method(sid, "ping", json!({})).unwrap();
    }
    // One ended just before: its seal is waited for too, and stays its own.
    state
        .lock_inner()
        .sessions
        .get_mut(&ids[0])
        .unwrap()
        .mark_terminated();
    state
        .audit
        .finalize_recording(&ids[0], None, "owner_ended", false);

    let took = sup.stop().await;
    assert!(took < STOP_WORK_LIMIT, "{took:?}");
    let seals = seals(&mut worm);
    assert_eq!(seals.len(), VISITS);
    for sid in &ids {
        let reason = if sid == &ids[0] {
            "owner_ended"
        } else {
            PROXY_RESTART
        };
        let last = lines(&dir, sid).pop().unwrap();
        assert_eq!(last["event"], "session_end", "{sid}: {last}");
        assert_eq!(last["reason"], reason);
        let raw = std::fs::read(dir.join(compute_jsonl_relative_path(sid, OPENED))).unwrap();
        let digest = blake3::hash(&raw).to_hex().to_string();
        let meta = meta(&dir, sid).expect("sealed");
        assert_eq!(meta["blake3_hex"], digest);
        assert_eq!(meta["partial"], false, "{meta}");
        assert_eq!(meta["equivalence_verified"], true, "{meta}");
        let seal = seals.iter().find(|s| s["session_id"] == *sid).unwrap();
        assert_eq!(seal["blake3"], digest);
        assert_eq!(seal["reason"], reason);
        assert!(state.lock_inner().sessions[sid].terminated);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Attack: a supervisor that no longer leases anything does not hold the
/// proxy: it leaves in time, and web seals what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_a_silent_supervisor_does_not_hold_the_stop() {
    let mut rig = Rig::new("silent");
    rig.know("s-silent");
    let opener = {
        let state = rig.state.clone();
        tokio::spawn(async move {
            state
                .audit
                .record_session_opened("s-silent", None, json!({}), OPENED)
                .await
        })
    };
    for _ in 0..2 {
        let req = rig.lease_rx.recv().await.unwrap();
        let file = lease(&rig.dir, &req.relative_path);
        req.reply.send(Ok(file)).unwrap();
    }
    opener.await.unwrap().unwrap();
    let (sup, dir, _state, _worm) = supervise(rig, true);
    let took = sup.stop().await;
    // The seal gives its file up after 3 s.
    assert!(took < STOP_WORK_LIMIT, "{took:?}");
    assert_eq!(
        lines(&dir, "s-silent").pop().unwrap()["event"],
        "session_end"
    );
    assert!(meta(&dir, "s-silent").is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

/// A stop with no visit open is immediate.
#[tokio::test]
async fn a_stop_without_visits_waits_for_nothing() {
    let (sup, dir, _state, mut worm) = supervise(Rig::new("none"), false);
    let took = sup.stop().await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(seals(&mut worm).is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Two visits of one server open at the same instant: what the first one's
/// comparison found is in the second's recording, after its opening.
#[tokio::test]
async fn e2e_a_comparison_during_an_open_is_in_that_visits_recording() {
    let mut rig = Rig::new("early");
    rig.know("s-early");
    let sessions = [crate::mcp_fix_e2e_tests::e2e_session(
        "s-early",
        "vbw_early",
    )];
    let opener = {
        let state = rig.state.clone();
        tokio::spawn(async move {
            state
                .audit
                .record_session_opened("s-early", None, json!({}), OPENED)
                .await
        })
    };
    let compared = |n: u32| {
        server_compare::record_on_visits(
            &rig.state,
            &sessions,
            "mcp_server_compared",
            &json!({"tools": n}),
        );
    };
    let first = rig.lease_rx.recv().await.unwrap();
    compared(1);
    first
        .reply
        .send(Ok(lease(&rig.dir, &first.relative_path)))
        .unwrap();
    let second = rig.lease_rx.recv().await.unwrap();
    compared(2);
    second
        .reply
        .send(Ok(lease(&rig.dir, &second.relative_path)))
        .unwrap();
    opener.await.unwrap().unwrap();
    compared(3);
    let seen: Vec<_> = lines(&rig.dir, "s-early")
        .iter()
        .map(|l| {
            (
                l["event"].as_str().unwrap().to_string(),
                l["tools"].as_u64(),
            )
        })
        .collect();
    let line = |n| ("mcp_server_compared".to_string(), Some(n));
    assert_eq!(
        seen,
        [
            ("session_open".to_string(), None),
            line(1),
            line(2),
            line(3)
        ]
    );
    std::fs::remove_dir_all(rig.dir).unwrap();
}

/// Attack: the lines kept for a recording that never comes are bounded and
/// go with the visit; an id already in use changes nothing of its visit.
#[tokio::test]
async fn attack_early_lines_are_bounded_and_go_with_a_failed_open() {
    let mut rig = Rig::new("bounded");
    rig.know("s-flood");
    let audit = rig.state.audit.clone();
    let line = || audit.record_method("s-flood", "mcp_server_signal", json!({}));
    for _ in 0..mcp_recording::MAX_EARLY_LINES {
        line().unwrap();
    }
    let full = line().unwrap_err().to_string();
    assert!(full.contains("too many lines"), "{full}");
    let opener = {
        let audit = audit.clone();
        tokio::spawn(async move {
            audit
                .record_session_opened("s-flood", None, json!({}), OPENED)
                .await
        })
    };
    let req = rig.lease_rx.recv().await.unwrap();
    req.reply.send(Err("refused".into())).unwrap();
    opener.await.unwrap().unwrap_err();
    // What the open path does then.
    audit.finalize_recording("s-flood", None, "recording_open_failed", true);
    audit.sealed().await;
    let gone = line().unwrap_err().to_string();
    assert!(gone.contains("no active MCP recording"), "{gone}");

    // A second open of a visit that has ended does not expect a recording.
    let again = crate::mcp_fix_e2e_tests::e2e_session("s-flood", "vbw_again");
    assert!(!rig.state.insert_opening_session(again));
    line().unwrap_err();
    std::fs::remove_dir_all(rig.dir).unwrap();
}

/// The recording that comes after more early lines than are kept says it
/// misses some.
#[tokio::test]
async fn limit_a_recording_that_missed_early_lines_is_incomplete() {
    let mut rig = Rig::new("missed");
    rig.know("s-missed");
    let audit = rig.state.audit.clone();
    let line = || audit.record_method("s-missed", "mcp_server_signal", json!({}));
    for _ in 0..mcp_recording::MAX_EARLY_LINES {
        line().unwrap();
    }
    line().unwrap_err();
    line().unwrap_err();
    let opener = {
        let audit = audit.clone();
        tokio::spawn(async move {
            audit
                .record_session_opened("s-missed", None, json!({}), OPENED)
                .await
        })
    };
    for _ in 0..2 {
        let req = rig.lease_rx.recv().await.unwrap();
        let file = lease(&rig.dir, &req.relative_path);
        req.reply.send(Ok(file)).unwrap();
    }
    opener.await.unwrap().unwrap();
    audit.finalize_recording("s-missed", None, "user_terminated", false);
    let req = rig.lease_rx.recv().await.unwrap();
    let file = lease(&rig.dir, &req.relative_path);
    req.reply.send(Ok(file)).unwrap();
    audit.sealed().await;
    let end = lines(&rig.dir, "s-missed").pop().unwrap();
    assert_eq!(end["event"], "session_end");
    assert_eq!(end["partial"], true, "{end}");
    assert_eq!(end["refused_events"], 2, "{end}");
    std::fs::remove_dir_all(rig.dir).unwrap();
}

/// An opening racing the comparisons of its neighbours: none of their
/// lines is lost, none is before `session_open`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_comparisons_racing_an_open_lose_no_line() {
    const LINES: u64 = 40;
    let mut rig = Rig::new("race");
    let dir = rig.dir.clone();
    let mut lease_rx = std::mem::replace(&mut rig.lease_rx, mpsc::channel(1).1);
    let base = dir.clone();
    tokio::spawn(async move {
        while let Some(req) = lease_rx.recv().await {
            let _ = req.reply.send(Ok(lease(&base, &req.relative_path)));
        }
    });
    for round in 0..20 {
        let sid = format!("s-race-{round}");
        rig.know(&sid);
        let audit = rig.state.audit.clone();
        let (writer, id) = (audit.clone(), sid.clone());
        let writer = tokio::task::spawn_blocking(move || {
            for n in 0..LINES {
                writer
                    .record_method(&id, "mcp_server_compared", json!({"tools": n}))
                    .unwrap();
            }
        });
        audit
            .record_session_opened(&sid, None, json!({}), OPENED)
            .await
            .unwrap();
        writer.await.unwrap();
        let got = lines(&dir, &sid);
        assert_eq!(got[0]["event"], "session_open");
        let order: Vec<u64> = got[1..]
            .iter()
            .map(|l| l["tools"].as_u64().unwrap())
            .collect();
        assert_eq!(order, (0..LINES).collect::<Vec<_>>(), "round {round}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Know,
    Line,
    Open,
    End,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever the order of a visit's announcement, lines, opening and
    /// end: an accepted line is in the recording once it has opened,
    /// `session_open` is first and nothing follows `session_end`.
    #[test]
    fn prop_a_recording_keeps_every_accepted_line(
        steps in proptest::collection::vec(
            prop_oneof![
                Just(Step::Know), Just(Step::Line), Just(Step::Line), Just(Step::Open), Just(Step::End)
            ],
            1..24,
        ),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut rig = Rig::new("prop");
            let mut lease_rx = std::mem::replace(&mut rig.lease_rx, mpsc::channel(1).1);
            let base = rig.dir.clone();
            tokio::spawn(async move {
                while let Some(req) = lease_rx.recv().await {
                    let _ = req.reply.send(Ok(lease(&base, &req.relative_path)));
                }
            });
            let audit = &rig.state.audit;
            let (mut expected, mut opened, mut ended) = (Vec::new(), false, false);
            for (n, step) in steps.into_iter().enumerate() {
                match step {
                    Step::Know if !opened => audit.expect_recording("s-p"),
                    Step::Line => {
                        if audit.record_method("s-p", "ping", json!({"n": n})).is_ok() {
                            expected.push(n as u64);
                        }
                    }
                    Step::Open if !opened => {
                        audit.record_session_opened("s-p", None, json!({}), OPENED).await.unwrap();
                        opened = true;
                    }
                    Step::End if opened => {
                        audit.finalize_recording("s-p", None, "owner_ended", false);
                        audit.sealed().await;
                        ended = true;
                    }
                    _ => {}
                }
            }
            if opened {
                let got = lines(&rig.dir, "s-p");
                assert_eq!(got[0]["event"], "session_open");
                let kept: Vec<u64> = got.iter().filter_map(|l| l["n"].as_u64()).collect();
                assert_eq!(kept, expected);
                assert_eq!(got.last().unwrap()["event"] == "session_end", ended);
                assert_eq!(meta(&rig.dir, "s-p").is_some(), ended);
            }
            std::fs::remove_dir_all(&rig.dir).unwrap();
        });
    }
}

/// Invariants of the source: the production open announces its recording,
/// the binary seals on stop, and the proxy waits less than its supervisor.
#[test]
fn the_stop_and_the_open_keep_their_seams() {
    let src = include_str!("main.rs");
    let prod = src.split("mod gwt_tests").next().unwrap();
    assert_eq!(prod.matches("state.insert_opening_session(").count(), 1);
    assert!(!prod.contains("state.insert_new_session("));
    assert_eq!(
        prod.matches("= end_visits_on_stop(state.clone())").count(),
        1
    );
    let supervisor = include_str!("../../vauban-supervisor/src/main.rs");
    assert!(supervisor.contains("const MCP_SEAL_WAIT: Duration = Duration::from_secs(10);"));
    assert!(STOP_WORK_LIMIT < Duration::from_secs(10));
}

/// Wire: the end line of a visit Vauban's stop ended, web's own reason for
/// the same visit.
#[tokio::test]
async fn wire_the_end_of_a_visit_vauban_stopped_is_frozen() {
    let mut rig = Rig::new("wire");
    rig.know("s-wire");
    let base = rig.dir.clone();
    let mut lease_rx = std::mem::replace(&mut rig.lease_rx, mpsc::channel(1).1);
    tokio::spawn(async move {
        while let Some(req) = lease_rx.recv().await {
            let _ = req.reply.send(Ok(lease(&base, &req.relative_path)));
        }
    });
    rig.state
        .audit
        .record_session_opened("s-wire", None, json!({}), OPENED)
        .await
        .unwrap();
    end_visits_on_stop(rig.state.clone()).await;
    let mut end = lines(&rig.dir, "s-wire").pop().unwrap();
    end.as_object_mut().unwrap().remove("ts").unwrap();
    assert_eq!(
        end,
        json!({"session_id": "s-wire", "event": "session_end",
               "reason": "mcp_proxy_restart", "partial": false})
    );
    let seal = seals(&mut rig.worm)
        .pop()
        .expect("written before the stop ends");
    assert_eq!(seal["reason"], "mcp_proxy_restart");
    assert_eq!(seal.get("sealed_by"), None, "only web's seal says who");
    std::fs::remove_dir_all(rig.dir).unwrap();
}

/// Attack: vauban-audit refuses the seal, or never answers it: the stop
/// does not wait for it past its time.
#[tokio::test(start_paused = true)]
async fn attack_an_audit_that_never_answers_does_not_hold_a_seal() {
    let dir = store("mute");
    let (lease_tx, mut lease_rx) = mpsc::channel(8);
    let (audit_tx, _kept) = mpsc::channel(64);
    let recording = McpRecording::with_storage_base_and_lease(dir.clone(), lease_tx);
    let audit = McpAudit::with_recording(recording).with_audit_tx(audit_tx);
    let base = dir.clone();
    tokio::spawn(async move {
        while let Some(req) = lease_rx.recv().await {
            let _ = req.reply.send(Ok(lease(&base, &req.relative_path)));
        }
    });
    audit
        .record_session_opened("s-mute", None, json!({}), OPENED)
        .await
        .unwrap();
    let asked = tokio::time::Instant::now();
    audit.finalize_recording("s-mute", None, "owner_ended", false);
    audit.sealed().await;
    assert!(asked.elapsed() < Duration::from_millis(2100));
    assert!(asked.elapsed() >= Duration::from_secs(2));
    assert!(meta(&dir, "s-mute").is_some());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Attack: seals still waiting for their file when the time is over do not
/// keep the process from ending.
#[test]
fn attack_a_seal_still_waiting_does_not_hold_the_end_of_the_process() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (rig, dir) = runtime.block_on(async {
        let mut rig = Rig::new("held");
        rig.know("s-held");
        let opener = {
            let audit = rig.state.audit.clone();
            tokio::spawn(async move {
                audit
                    .record_session_opened("s-held", None, json!({}), OPENED)
                    .await
            })
        };
        for _ in 0..2 {
            let req = rig.lease_rx.recv().await.unwrap();
            req.reply
                .send(Ok(lease(&rig.dir, &req.relative_path)))
                .unwrap();
        }
        opener.await.unwrap().unwrap();
        tokio::spawn(end_visits_on_stop(rig.state.clone()));
        // The seal asks for its file and gets no answer.
        let held = rig.lease_rx.recv().await.unwrap();
        assert!(held.relative_path.ends_with("meta.json"));
        let dir = rig.dir.clone();
        ((rig, held), dir)
    });
    let (ended, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(runtime);
        let _ = ended.send(());
    });
    end.recv_timeout(Duration::from_secs(2))
        .expect("the runtime ends at once");
    drop(rig);
    let _ = std::fs::remove_dir_all(dir);
}

/// Attack: work that never ends is left at its time, under the
/// supervisor's own wait.
#[tokio::test]
async fn attack_work_that_never_ends_is_left_at_its_time() {
    let (leaf, sup) = IpcChannel::pair().unwrap();
    let (shutdown_tx, mut stopped) = broadcast::channel(1);
    let (_lease_tx, lease_rx) = mpsc::channel(1);
    let (_tcp_tx, tcp_rx) = mpsc::unbounded_channel();
    sup.send(&Message::Control(ControlMessage::Shutdown))
        .unwrap();
    let asked = Instant::now();
    let code = supervisor_control_loop(
        leaf,
        shutdown_tx,
        None,
        lease_rx,
        tcp_rx,
        std::future::pending(),
    )
    .await;
    assert_eq!(code, ExitCode::SUCCESS);
    stopped.recv().await.unwrap();
    assert!(asked.elapsed() >= STOP_WORK_LIMIT);
    assert!(asked.elapsed() < Duration::from_secs(10));
}

/// A system without a thread to give says so; web seals then.
#[test]
fn no_thread_to_seal_is_said() {
    let (_guard, logs) = crate::test_support::capture_logs();
    assert_eq!(threads_to_seal(Ok(1)), Some(1));
    assert!(!logs.text().contains("no thread to seal"));
    let none = threads_to_seal::<()>(Err(std::io::Error::other("no thread left")));
    assert_eq!(none, None);
    assert!(logs.text().contains("no thread to seal the recordings"));
}
