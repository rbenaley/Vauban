//! MCP HITL decisions are web-only: a logged-in human with
//! `sessions:supervise`, a valid CSRF token, and not the requester.
//! A fake proxy on an IPC pair announces the pending and records what
//! web forwards (`McpHitlDecision`).
use crate::common::{TestApp, assertions::*, build_test_router};
use crate::fixtures::{TestUser, create_admin_user, create_test_user, unique_name};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum_test::TestServer;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::Message;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use vauban_web::ipc::ProxyMcpClient;

type AuditDecide = fn(&shared::messages::AuditEventType, &str) -> bool;

struct Harness {
    server: TestServer,
    router: axum::Router,
    client: Arc<ProxyMcpClient>,
    peer: crate::common::FakeMcpProxy,
    session_id: String,
    audit: Option<crate::common::AuditLog>,
}

impl Harness {
    async fn new(app: &TestApp) -> Self {
        Self::build(app, false, None).await
    }

    /// Mailer on and the client bound to the state, as in production.
    async fn with_mailer(app: &TestApp) -> Self {
        Self::build(app, true, None).await
    }

    /// An audit service that confirms the lines `decide` accepts.
    async fn with_audit(app: &TestApp, decide: AuditDecide) -> Self {
        Self::build(app, false, Some(decide)).await
    }

    async fn build(app: &TestApp, mailer: bool, audit: Option<AuditDecide>) -> Self {
        let (web_side, peer) = IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let pump = Arc::clone(&client);
        tokio::spawn(async move { pump.process_incoming().await });
        let mut state = app.app_state.clone();
        state.proxy_mcp = Some(Arc::clone(&client));
        let audit = audit.map(|decide| crate::common::fake_audit_deciding(&mut state, decide));
        if mailer {
            state.mailer = vauban_web::services::mailer::Mailer::new(
                Arc::new(tokio::sync::Notify::new()),
                true,
                5,
            );
        }
        client.set_runtime(state.clone());
        let router = build_test_router(state);
        Self {
            server: TestServer::new(router.clone()).unwrap(),
            router,
            client,
            peer: crate::common::FakeMcpProxy::new(peer),
            session_id: Uuid::new_v4().to_string(),
            audit,
        }
    }

    /// The HITL decision lines web asked the audit for, as JSON.
    fn decision_lines(&self) -> Vec<serde_json::Value> {
        self.audit
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| *t == shared::messages::AuditEventType::McpHitlDecided)
            .map(|(_, d)| serde_json::from_str(d).unwrap())
            .collect()
    }

    /// The proxy announces a pending opened by `requester`.
    async fn pending(&self, requester: &TestUser) -> String {
        let pending_id = Uuid::new_v4().to_string();
        self.peer
            .send(&Message::McpHitlPendingNotify {
                session_id: self.session_id.clone(),
                pending_id: pending_id.clone(),
                tool: "delete_task".into(),
                args_blake3: "00".into(),
                expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
                requester_user_id: requester.user.uuid.to_string(),
                requester_api_key_id: String::new(),
                plan_contract_json: String::new(),
                plan_story_json: String::new(),
                mandate_id: String::new(),
                sealed_digest: String::new(),
                arguments_view: String::new(),
            })
            .unwrap();
        for _ in 0..50 {
            if self.client.get_hitl_pending(&pending_id).is_some() {
                return pending_id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("pending never reached web");
    }

    fn url(&self, pending_id: &str, decision: &str) -> String {
        format!("/sessions/mcp/{}/{pending_id}/{decision}", self.session_id)
    }

    async fn decide(
        &self,
        pending_id: &str,
        decision: &str,
        token: &str,
        csrf_cookie: &str,
        csrf_form: &str,
    ) -> axum_test::TestResponse {
        self.server
            .post(&self.url(pending_id, decision))
            .add_header(
                COOKIE,
                format!("access_token={token}; __vauban_csrf={csrf_cookie}"),
            )
            .form(&[("csrf_token", csrf_form)])
            .await
    }

    /// Decisions the proxy received, waiting a little for the IPC write.
    async fn forwarded(&self) -> Vec<(String, String, String)> {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut out = Vec::new();
        for m in self.peer.take_received() {
            if let Message::McpHitlDecision {
                pending_id,
                decision,
                actor_user_id,
                ..
            } = m
            {
                out.push((pending_id, decision, actor_user_id));
            }
        }
        out
    }
}

fn extract_flash_cookie(response: &axum_test::TestResponse) -> Option<String> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .find(|c| c.contains("__vauban_flash"))
        .and_then(|c| c.split(';').next())
        .map(|s| s.to_string())
}

async fn users(app: &TestApp) -> (TestUser, TestUser) {
    let mut conn = app.get_conn().await;
    let approver =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("test_hitl_ok")).await;
    let requester =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("test_hitl_req")).await;
    (approver, requester)
}

#[tokio::test]
#[serial]
async fn mcp_hitl_decide_staff_approve_and_deny_reach_the_proxy() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();

    let pid = h.pending(&requester).await;
    let resp = h
        .decide(&pid, "approve", &approver.token, &csrf, &csrf)
        .await;
    assert_status(&resp, 303);
    let flash = extract_flash_cookie(&resp).expect("approval must set a flash");
    let page = h
        .server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}; {flash}", approver.token))
        .await;
    assert!(
        page.text().contains("HITL approve recorded"),
        "the approver sees the outcome"
    );
    let uuid = approver.user.uuid.to_string();
    assert_eq!(
        h.forwarded().await,
        vec![(pid.clone(), "approve".into(), uuid.clone())]
    );
    assert!(
        h.client.get_hitl_pending(&pid).is_none(),
        "decided pending leaves the queue"
    );

    let pid = h.pending(&requester).await;
    h.decide(&pid, "deny", &approver.token, &csrf, &csrf).await;
    assert_eq!(h.forwarded().await, vec![(pid, "deny".into(), uuid)]);
}

/// The page a supervisor lands on after deciding `pid`.
async fn decided_page(h: &Harness, who: &TestUser, csrf: &str, pid: &str, what: &str) -> String {
    let resp = h.decide(pid, what, &who.token, csrf, csrf).await;
    assert_status(&resp, 303);
    let flash = extract_flash_cookie(&resp).expect("a decision sets a flash");
    h.server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}; {flash}", who.token))
        .await
        .text()
}

/// The supervisor, the audit and the requester's mail say what the proxy
/// did: an approval it turned into a denial, did not apply, or gave back.
#[tokio::test]
#[serial]
async fn gwt_the_supervisor_the_audit_and_the_mail_say_what_the_proxy_did() {
    use shared::mcp_hitl_outcome as said;
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let cases: [(crate::common::HitlAnswer, &str, bool, i64); 6] = [
        (
            |_| Some((said::DENIED, said::MISSION_ACTIVE, false)),
            "The call was denied, not approved",
            false,
            1,
        ),
        (
            |_| Some((said::NOT_APPLIED, said::EXPIRED, false)),
            "this request had expired",
            false,
            0,
        ),
        (
            |_| Some((said::NOT_APPLIED, said::NOT_WAITING, false)),
            "this call no longer waits for one",
            false,
            0,
        ),
        (
            |_| Some((said::NOT_APPLIED, said::VISIT_ENDED, false)),
            "the session is over",
            false,
            0,
        ),
        (
            |_| Some((said::NOT_APPLIED, said::AUDIT_REFUSED, true)),
            "The call still waits.",
            true,
            0,
        ),
        (
            |_| Some((said::NOT_APPLIED, said::MISSION_NOT_INSTALLED, true)),
            "the mission could not be installed",
            true,
            0,
        ),
    ];
    for (answer, sentence, listed, mailed) in cases {
        let h = Harness::build(app, true, Some(|_, _| true)).await;
        h.peer.answer_with(answer);
        let before = mails(app, "mcp.hitl_decided", &requester.user.email).await;
        let pid = h.pending(&requester).await;
        let page = decided_page(&h, &approver, &csrf, &pid, "approve").await;
        assert!(page.contains(sentence), "{sentence}");
        assert!(!page.contains("HITL approve recorded"), "{sentence}");
        assert_eq!(
            page.contains("session is over"),
            sentence.contains("session is over"),
            "only the end of the visit is told as one"
        );
        assert_eq!(h.client.get_hitl_pending(&pid).is_some(), listed);
        let lines = eventually(|| {
            let lines = h.decision_lines();
            (lines.len() == 2).then_some(lines)
        })
        .await;
        assert_eq!(lines[1]["event"], "mcp_hitl_decision_requested_not_applied");
        let (_, reason, _) = answer("approve").unwrap();
        assert_eq!(lines[1]["reason"], reason);
        assert_eq!(lines[1]["decision"], "approve");
        let until = before + mailed;
        for _ in 0..50 {
            if mails(app, "mcp.hitl_decided", &requester.user.email).await == until && mailed > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(if mailed > 0 { 20 } else { 2 })).await;
        }
        assert_eq!(
            mails(app, "mcp.hitl_decided", &requester.user.email).await,
            until,
            "{sentence}"
        );
    }
}

/// The proxy says nothing in time: the page never says that the decision
/// was recorded, and the answer that comes later still counts. A correction
/// the audit refuses changes neither.
#[tokio::test]
#[serial]
async fn attack_a_decision_not_confirmed_is_never_said_recorded() {
    use shared::mcp_hitl_outcome as said;
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let h = Harness::with_audit(app, |_, details| !details.contains("not_applied")).await;
    h.peer.answer_with(|_| None);
    let pid = h.pending(&requester).await;
    let page = decided_page(&h, &approver, &csrf, &pid, "approve").await;
    assert!(page.contains("has not confirmed it yet"));
    assert!(!page.contains("HITL approve recorded"));
    assert!(
        h.client.get_hitl_pending(&pid).is_none(),
        "not decided twice"
    );
    let request_id = h
        .peer
        .take_received()
        .into_iter()
        .find_map(|m| match m {
            Message::McpHitlDecision { request_id, .. } => Some(request_id),
            _ => None,
        })
        .unwrap();
    h.peer
        .send(&Message::McpHitlOutcome {
            request_id,
            session_id: h.session_id.clone(),
            pending_id: pid.clone(),
            outcome: said::NOT_APPLIED.into(),
            reason: said::AUDIT_REFUSED.into(),
            still_pending: true,
        })
        .unwrap();
    eventually(|| h.client.get_hitl_pending(&pid)).await;
    eventually(|| (h.decision_lines().len() == 2).then_some(())).await;
}

async fn eventually<T>(mut ready: impl FnMut() -> Option<T>) -> T {
    for _ in 0..250 {
        if let Some(t) = ready() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened");
}

/// A request that closes in the proxy leaves the list, and one closed while
/// its decision is audited does not come back when that audit refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_closed_request_never_comes_back_to_the_list() {
    use shared::mcp_hitl_outcome as said;
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    // The audit takes its time, then refuses.
    let h = Harness::with_audit(app, |_, _| {
        std::thread::sleep(Duration::from_millis(400));
        false
    })
    .await;
    let close = |pid: &str, reason: &str| {
        h.peer
            .send(&Message::McpHitlOutcome {
                request_id: 0,
                session_id: h.session_id.clone(),
                pending_id: pid.to_string(),
                outcome: said::CLOSED.into(),
                reason: reason.into(),
                still_pending: false,
            })
            .unwrap();
    };
    let gone = h.pending(&requester).await;
    close(&gone, said::EXPIRED);
    eventually(|| h.client.get_hitl_pending(&gone).is_none().then_some(())).await;

    let pid = h.pending(&requester).await;
    let deciding = tokio::spawn(raw_decide(
        h.router.clone(),
        h.url(&pid, "approve"),
        approver.token.clone(),
        csrf.clone(),
    ));
    eventually(|| h.client.get_hitl_pending(&pid).is_none().then_some(())).await;
    close(&pid, said::VISIT_ENDED);
    deciding.await.unwrap();
    assert!(h.client.get_hitl_pending(&pid).is_none());
    assert!(h.forwarded().await.is_empty());
}

/// The supervisor closes the page while the decision is on its way: it is
/// sent and followed all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_page_closed_during_a_decision_loses_nothing() {
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let h = Harness::with_audit(app, |_, _| {
        std::thread::sleep(Duration::from_millis(300));
        true
    })
    .await;
    let pid = h.pending(&requester).await;
    let deciding = tokio::spawn(raw_decide(
        h.router.clone(),
        h.url(&pid, "deny"),
        approver.token.clone(),
        csrf,
    ));
    eventually(|| h.client.get_hitl_pending(&pid).is_none().then_some(())).await;
    deciding.abort();
    let sent = eventually(|| {
        let all = h.peer.take_received();
        all.into_iter()
            .find(|m| matches!(m, Message::McpHitlDecision { .. }))
    })
    .await;
    assert!(matches!(sent, Message::McpHitlDecision { pending_id, .. } if pending_id == pid));
}

/// The proxy is gone when staff decide: the decision fails visibly and the
/// pending goes back to the queue, so another try is possible.
#[tokio::test]
#[serial]
async fn mcp_hitl_decide_with_the_proxy_gone_keeps_the_pending() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let pid = h.pending(&requester).await;
    let url = h.url(&pid, "approve");
    let Harness {
        server,
        client,
        peer,
        ..
    } = h;
    drop(peer);

    let resp = server
        .post(&url)
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", approver.token),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert_status(&resp, 303);
    let flash = extract_flash_cookie(&resp).expect("the failure must set a flash");
    let page = server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}; {flash}", approver.token))
        .await;
    let page = page.text();
    assert!(
        page.contains("The decision could not be sent to vauban-proxy-mcp. It is still pending."),
        "the approver sees the failure"
    );
    assert!(
        !page.contains("HITL decision failed"),
        "the sentence is constant: the cause goes to the log"
    );
    assert!(
        client.get_hitl_pending(&pid).is_some(),
        "an undelivered decision must not drop the pending"
    );
}

#[tokio::test]
#[serial]
async fn mcp_hitl_decide_requester_cannot_decide_own_pending() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (_, requester) = users(app).await;
    let csrf = app.generate_csrf_token();

    let pid = h.pending(&requester).await;
    let resp = h
        .decide(&pid, "approve", &requester.token, &csrf, &csrf)
        .await;
    assert_status(&resp, 303);
    assert!(h.forwarded().await.is_empty());
    assert!(h.client.get_hitl_pending(&pid).is_some());

    let flash = extract_flash_cookie(&resp).expect("refusal must set a flash");
    let page = h
        .server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}; {flash}", requester.token))
        .await;
    assert!(
        page.text().contains("Separation of duties"),
        "the refusal reason must be shown"
    );
}

#[tokio::test]
#[serial]
async fn mcp_hitl_decide_refuses_bad_csrf_missing_permission_and_api_key() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (approver, requester) = users(app).await;
    let mut conn = app.get_conn().await;
    let plain = create_test_user(
        &mut conn,
        &app.auth_service,
        &unique_name("test_hitl_plain"),
    )
    .await;
    let csrf = app.generate_csrf_token();
    let pid = h.pending(&requester).await;

    h.decide(&pid, "approve", &approver.token, &csrf, "forged")
        .await;
    h.decide(&pid, "approve", &approver.token, "", "").await;
    let no_perm = h.decide(&pid, "approve", &plain.token, &csrf, &csrf).await;
    assert_ne!(no_perm.status_code().as_u16(), 200);
    let by_key = h
        .server
        .post(&h.url(&pid, "approve"))
        .add_header(AUTHORIZATION, format!("Bearer {}", approver.api_key))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    assert!(
        !by_key.status_code().is_success(),
        "an API key is not a logged-in human"
    );

    assert!(h.forwarded().await.is_empty());
    assert!(h.client.get_hitl_pending(&pid).is_some());
}

/// One raw POST on the router, so concurrent decisions can run on
/// different worker threads (the `TestServer` drives one task).
async fn raw_decide(
    router: axum::Router,
    url: String,
    token: String,
    csrf: String,
) -> Option<String> {
    use tower::ServiceExt;
    let req = axum::http::Request::post(url)
        .header(
            COOKIE,
            format!("access_token={token}; __vauban_csrf={csrf}"),
        )
        .header(
            axum::http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(axum::body::Body::from(format!("csrf_token={csrf}")))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    resp.headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .find(|c| c.contains("__vauban_flash"))
        .and_then(|c| c.split(';').next())
        .map(str::to_string)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_two_staff_decide_the_same_pending_under_contention() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (first, requester) = users(app).await;
    let mut conn = app.get_conn().await;
    let second =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("test_hitl_ok2")).await;
    let csrf = app.generate_csrf_token();

    for _ in 0..20 {
        let pid = h.pending(&requester).await;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let tasks: Vec<_> = [("approve", &first), ("deny", &second)]
            .into_iter()
            .map(|(decision, who)| {
                let (router, barrier) = (h.router.clone(), Arc::clone(&barrier));
                let (url, token, csrf) = (h.url(&pid, decision), who.token.clone(), csrf.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    raw_decide(router, url, token, csrf).await
                })
            })
            .collect();
        let mut recorded = 0;
        for t in tasks {
            let flash = t
                .await
                .unwrap()
                .expect("every decision attempt sets a flash");
            let page = h
                .server
                .get("/sessions/mcp")
                .add_header(COOKIE, format!("access_token={}; {flash}", first.token))
                .await;
            if page.text().contains("recorded") {
                recorded += 1;
            }
        }
        let forwarded = h.forwarded().await;
        assert_eq!(
            forwarded.len(),
            1,
            "exactly one decision reaches the proxy: {forwarded:?}"
        );
        assert_eq!(
            recorded, 1,
            "exactly one staff member is told the decision was recorded"
        );
        assert!(h.client.get_hitl_pending(&pid).is_none());
    }
}

#[tokio::test]
#[serial]
async fn attack_cross_session_hitl_decision_is_rejected() {
    let app = TestApp::spawn().await;
    let h = Harness::new(app).await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let pid = h.pending(&requester).await;

    let other_session = format!("/sessions/mcp/{}/{pid}/approve", Uuid::new_v4());
    h.server
        .post(&other_session)
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", approver.token),
        )
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    h.decide(
        &Uuid::new_v4().to_string(),
        "approve",
        &approver.token,
        &csrf,
        &csrf,
    )
    .await;

    assert!(h.forwarded().await.is_empty(), "nothing reaches the proxy");
    assert!(
        h.client.get_hitl_pending(&pid).is_some(),
        "the real pending stays decidable"
    );
}

async fn mails(app: &TestApp, kind: &str, to: &str) -> i64 {
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::email_outbox;
    let mut conn = app.get_conn().await;
    email_outbox::table
        .filter(email_outbox::event_kind.eq(kind))
        .filter(email_outbox::recipient.eq(to))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap()
}

async fn mails_eventually(app: &TestApp, kind: &str, to: &str) -> i64 {
    for _ in 0..50 {
        let n = mails(app, kind, to).await;
        if n > 0 {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    0
}

#[tokio::test]
#[serial]
async fn mcp_hitl_mails_go_to_approvers_then_to_the_requester_once() {
    let app = TestApp::spawn().await;
    let h = Harness::with_mailer(app).await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();

    let pid = h.pending(&requester).await;
    assert_eq!(
        mails_eventually(app, "mcp.hitl_pending", &approver.user.email).await,
        1
    );
    assert_eq!(
        mails(app, "mcp.hitl_pending", &requester.user.email).await,
        0,
        "the requester is not asked to review their own call"
    );

    h.decide(&pid, "approve", &approver.token, &csrf, &csrf)
        .await;
    h.decide(&pid, "deny", &approver.token, &csrf, &csrf).await;
    assert_eq!(
        mails_eventually(app, "mcp.hitl_decided", &requester.user.email).await,
        1
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        mails(app, "mcp.hitl_decided", &requester.user.email).await,
        1,
        "one decision, one mail"
    );
    assert_eq!(
        mails(app, "mcp.hitl_decided", &approver.user.email).await,
        0
    );
}

/// Attack: a supervisor's decision the audit refuses is never sent to the
/// proxy; the pending stays in the queue and the supervisor reads that
/// nothing was saved. Confirmed, it is sent and its line names the
/// decision, the pending and the supervisor.
#[tokio::test]
#[serial]
async fn attack_a_hitl_decision_the_audit_refuses_is_not_sent() {
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();

    let h = Harness::with_audit(app, |_, _| false).await;
    let pid = h.pending(&requester).await;
    let resp = h
        .decide(&pid, "approve", &approver.token, &csrf, &csrf)
        .await;
    assert_status(&resp, 303);
    let flash = extract_flash_cookie(&resp).expect("a refusal sets a flash");
    let page = h
        .server
        .get("/sessions/mcp")
        .add_header(COOKIE, format!("access_token={}; {flash}", approver.token))
        .await;
    assert!(
        page.text()
            .contains(vauban_web::handlers::web::AUDIT_REFUSED_MESSAGE),
        "the supervisor is told nothing was saved"
    );
    assert!(h.forwarded().await.is_empty(), "nothing sent to the proxy");
    assert!(h.client.get_hitl_pending(&pid).is_some(), "still pending");
    assert_eq!(h.decision_lines().len(), 1, "the audit was asked");

    let h = Harness::with_audit(app, |_, _| true).await;
    let pid = h.pending(&requester).await;
    h.decide(&pid, "deny", &approver.token, &csrf, &csrf).await;
    let uuid = approver.user.uuid.to_string();
    assert_eq!(
        h.forwarded().await,
        vec![(pid.clone(), "deny".into(), uuid.clone())]
    );
    let lines = h.decision_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        lines[0],
        serde_json::json!({
            "event": "mcp_hitl_decision_requested",
            "session_id": h.session_id,
            "pending_id": pid,
            "tool": "delete_task",
            "decision": "deny",
            "actor_user_id": uuid,
        })
    );
}

/// A decision audited but never delivered (the proxy is gone): the
/// pending goes back to the queue and the line is corrected
/// (`mcp_hitl_decision_requested_not_applied`, `proxy_unreachable`); a
/// correction the audit refuses is logged.
#[tokio::test]
#[serial]
async fn a_hitl_decision_audited_but_not_sent_is_corrected() {
    let app = TestApp::spawn().await;
    let (approver, requester) = users(app).await;
    let csrf = app.generate_csrf_token();
    let h = Harness::with_audit(app, |_, d| !d.contains("_not_applied")).await;
    let pid = h.pending(&requester).await;
    let url = h.url(&pid, "approve");
    let lines = {
        let Harness {
            server,
            client,
            peer,
            audit,
            ..
        } = h;
        drop(peer);
        let resp = server
            .post(&url)
            .add_header(
                COOKIE,
                format!("access_token={}; __vauban_csrf={csrf}", approver.token),
            )
            .form(&[("csrf_token", csrf.as_str())])
            .await;
        assert_status(&resp, 303);
        assert!(client.get_hitl_pending(&pid).is_some());
        audit.unwrap().lock().unwrap().clone()
    };
    let lines: Vec<serde_json::Value> = lines
        .iter()
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["event"], "mcp_hitl_decision_requested");
    assert_eq!(lines[1]["event"], "mcp_hitl_decision_requested_not_applied");
    assert_eq!(lines[1]["reason"], "proxy_unreachable");
    assert_eq!(lines[1]["pending_id"], pid);
}
