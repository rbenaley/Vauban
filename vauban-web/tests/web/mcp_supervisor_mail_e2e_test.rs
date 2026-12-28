//! HITL and contestation review mails go to the accounts whose role holds
//! `sessions:supervise` in the access policy: the people who can decide.
//! Not to every staff or superuser flag. A policy service that does not
//! answer is an error the caller logs, never an empty list that silently
//! mails nobody.
use diesel::{ExpressionMethods, QueryDsl, TextExpressionMethods};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::messages::{AccessResponse, Message, RbacResult};
use std::sync::Arc;
use vauban_web::models::access_contestation::AccessContestation;
use vauban_web::schema::email_outbox;

use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, create_staff_only_user, create_test_user, unique_name};

/// An access service whose policy grants `sessions:supervise` to `roles`
/// only (and every other check, so nothing else gets in the way).
fn access_granting_supervise_to(
    roles: &'static [&'static str],
) -> Arc<vauban_web::ipc::AccessIpcClient> {
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        loop {
            let reply = match peer.recv() {
                Ok(Message::RbacCheck {
                    request_id,
                    subject,
                    object,
                    action,
                }) => Message::RbacResponse {
                    request_id,
                    result: RbacResult {
                        allowed: object != "sessions"
                            || action != "supervise"
                            || roles.contains(&subject.as_str()),
                        reason: None,
                    },
                },
                Ok(Message::AccessRequest { request_id, .. }) => Message::AccessResponse {
                    request_id,
                    response: AccessResponse::Error("not served".into()),
                },
                Ok(_) => continue,
                Err(_) => return,
            };
            if peer.send(&reply).is_err() {
                return;
            }
        }
    });
    client
}

/// An access service that is gone: its end of the pipe is closed.
fn access_gone() -> Arc<vauban_web::ipc::AccessIpcClient> {
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let access =
        vauban_web::ipc::AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    drop(peer);
    access
}

/// A state whose mailer queues, asking `access` for the policy.
fn mailing_state(
    app: &TestApp,
    access: Arc<vauban_web::ipc::AccessIpcClient>,
) -> vauban_web::AppState {
    let mut state = app.app_state.clone();
    state.mailer =
        vauban_web::services::mailer::Mailer::new(Arc::new(tokio::sync::Notify::new()), true, 5);
    state.access_client = access;
    state
}

async fn recipients(
    conn: &mut vauban_web::db::DbConnection,
    kind: &str,
    body_mark: &str,
) -> Vec<String> {
    email_outbox::table
        .filter(email_outbox::event_kind.eq(kind))
        .filter(email_outbox::body_text.like(format!("%{body_mark}%")))
        .select(email_outbox::recipient)
        .load(conn)
        .await
        .unwrap()
}

async fn queue_hitl(
    state: &vauban_web::AppState,
    pending: &str,
    requester: &str,
) -> Result<(), String> {
    vauban_web::services::mcp_mail::queue_hitl_pending(
        state,
        &uuid::Uuid::new_v4().to_string(),
        pending,
        "delete_task",
        requester,
        false,
    )
    .await
}

/// A contestation opened by `opener` (not stored: the mail reads only
/// the row it is given and the opener's mailbox).
fn contestation(opener_id: i32, subject_id: i32) -> AccessContestation {
    AccessContestation {
        id: 0,
        uuid: uuid::Uuid::new_v4(),
        decision_id: format!("D-{}", uuid::Uuid::new_v4().simple()),
        session_uuid: uuid::Uuid::new_v4(),
        subject_user_id: subject_id,
        status: "open".into(),
        opened_by_id: opener_id,
        opened_at: chrono::Utc::now(),
        open_reason: "supervisor mail test".into(),
        claimed_by_id: None,
        claimed_at: None,
        resolved_by_id: None,
        resolved_at: None,
        resolution_note: None,
        restore_group_id: None,
        restore_applied_at: None,
    }
}

/// Given a policy granting `sessions:supervise` to `role:staff` only, when
/// a HITL call waits, then a staff account is mailed, a superuser (whose
/// role lacks the permission) and the requester are not; and when no role
/// holds it, nobody is.
#[tokio::test]
#[serial]
async fn hitl_review_mail_follows_the_supervise_permission() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let staff =
        create_staff_only_user(&mut conn, &app.auth_service, &unique_name("sup_staff")).await;
    let superuser = create_admin_user(&mut conn, &app.auth_service, &unique_name("sup_root")).await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("sup_req")).await;
    let req_uuid = requester.user.uuid.to_string();

    let state = mailing_state(app, access_granting_supervise_to(&["role:staff"]));
    queue_hitl(&state, &uuid::Uuid::new_v4().to_string(), &req_uuid)
        .await
        .unwrap();
    let to = recipients(&mut conn, "mcp.hitl_pending", &requester.user.username).await;
    assert!(
        to.contains(&staff.user.email),
        "a supervisor is asked: {to:?}"
    );
    assert!(
        !to.contains(&superuser.user.email),
        "a role without supervise is not asked: {to:?}"
    );
    assert!(!to.contains(&requester.user.email), "never the requester");

    // Nobody holds the permission: nobody is mailed, and that is no error.
    let state = mailing_state(app, access_granting_supervise_to(&[]));
    let before: i64 = email_outbox::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    queue_hitl(&state, &uuid::Uuid::new_v4().to_string(), &req_uuid)
        .await
        .unwrap();
    let after: i64 = email_outbox::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(before, after);
    test_db::cleanup(&mut conn).await;
}

/// Given the same policy, when a contestation is opened, then the review
/// mail reaches the staff account only, never the superuser whose role
/// lacks `sessions:supervise`, nor the opener.
#[tokio::test]
#[serial]
async fn contestation_review_mail_follows_the_supervise_permission() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let staff =
        create_staff_only_user(&mut conn, &app.auth_service, &unique_name("sup_cstaff")).await;
    let superuser =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("sup_croot")).await;
    let opener = create_test_user(&mut conn, &app.auth_service, &unique_name("sup_cop")).await;

    let state = mailing_state(app, access_granting_supervise_to(&["role:staff"]));
    let row = contestation(opener.user.id, opener.user.id);
    vauban_web::services::mcp_mail::queue_contestation_opened(&state, &row, &opener.user.username)
        .await
        .unwrap();
    let to = recipients(&mut conn, "mcp.contestation_opened", &row.decision_id).await;
    assert!(
        to.contains(&staff.user.email),
        "a supervisor is asked: {to:?}"
    );
    assert!(
        !to.contains(&superuser.user.email),
        "a role without supervise is not asked: {to:?}"
    );
    assert!(!to.contains(&opener.user.email), "never the opener");
    test_db::cleanup(&mut conn).await;
}

/// Given an access service that does not answer, when a HITL call waits or
/// a contestation is opened, then the reviewers cannot be read: that is an
/// error the caller logs loudly ("supervisor lookup"), never an empty list
/// that silently mails nobody; and nothing is queued.
#[tokio::test]
#[serial]
async fn an_unanswered_policy_is_an_error_not_an_empty_reviewer_list() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    create_staff_only_user(&mut conn, &app.auth_service, &unique_name("sup_down")).await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("sup_dreq")).await;

    let state = mailing_state(app, access_gone());
    let pending = uuid::Uuid::new_v4().to_string();
    let err = queue_hitl(&state, &pending, &requester.user.uuid.to_string())
        .await
        .expect_err("the caller is told the reviewers were not mailed");
    assert!(err.starts_with("supervisor lookup: "), "{err}");

    let row = contestation(requester.user.id, requester.user.id);
    let err = vauban_web::services::mcp_mail::queue_contestation_opened(
        &state,
        &row,
        &requester.user.username,
    )
    .await
    .expect_err("the caller is told the reviewers were not mailed");
    assert!(err.starts_with("supervisor lookup: "), "{err}");

    for mark in [requester.user.username.as_str(), row.decision_id.as_str()] {
        let queued: i64 = email_outbox::table
            .filter(email_outbox::body_text.like(format!("%{mark}%")))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(queued, 0, "nothing queued for {mark}");
    }
    test_db::cleanup(&mut conn).await;
}

/// A `tracing` writer that keeps what it is given.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
    }
}

/// Given an access service that does not answer, when the proxy reports a
/// HITL pending, then the supervisors' list still reloads but no mail is
/// queued, and `vauban-web` logs at error level that the reviewers were
/// NOT mailed, with the cause.
#[tokio::test]
#[serial]
async fn a_hitl_pending_whose_reviewers_cannot_be_read_is_logged_as_an_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("sup_log")).await;

    let log = Captured::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let mut state = mailing_state(app, access_gone());
    state.proxy_mcp = Some(Arc::clone(&client));
    client.set_runtime(state);

    let pending = uuid::Uuid::new_v4().to_string();
    peer.send(&Message::McpHitlPendingNotify {
        session_id: uuid::Uuid::new_v4().to_string(),
        pending_id: pending.clone(),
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

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let line = loop {
        if let Some(l) = log
            .text()
            .lines()
            .find(|l| l.contains("HITL reviewers NOT mailed"))
        {
            break l.to_string();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no error line: {}",
            log.text()
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert!(line.contains("ERROR"), "{line}");
    assert!(
        line.contains("HITL reviewers NOT mailed: failed to queue mcp.hitl_pending emails"),
        "{line}"
    );
    assert!(line.contains("supervisor lookup: "), "{line}");
    assert!(line.contains(&pending), "{line}");

    let queued: i64 = email_outbox::table
        .filter(email_outbox::body_text.like(format!("%{}%", requester.user.username)))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    test_db::cleanup(&mut conn).await;
}

// ------------------------------------------------ every mail on every path

/// Mails queued so far for `email`, of kind `kind`.
async fn mails_to(conn: &mut vauban_web::db::DbConnection, kind: &str, email: &str) -> i64 {
    email_outbox::table
        .filter(email_outbox::event_kind.eq(kind))
        .filter(email_outbox::recipient.eq(email))
        .count()
        .get_result(conn)
        .await
        .unwrap()
}

async fn set_email(conn: &mut vauban_web::db::DbConnection, user_id: i32, email: &str) {
    diesel::update(
        vauban_web::schema::users::table.filter(vauban_web::schema::users::id.eq(user_id)),
    )
    .set(vauban_web::schema::users::email.eq(email))
    .execute(conn)
    .await
    .unwrap();
}

async fn disable(conn: &mut vauban_web::db::DbConnection, user_id: i32) {
    diesel::update(
        vauban_web::schema::users::table.filter(vauban_web::schema::users::id.eq(user_id)),
    )
    .set(vauban_web::schema::users::is_active.eq(false))
    .execute(conn)
    .await
    .unwrap();
}

/// The requester of a HITL call learns of a denial, and of any other
/// decision under its own name; an unknown or disabled requester is not
/// mailed, and a session that is not a UUID is named "MCP session".
#[tokio::test]
#[serial]
async fn the_requester_learns_every_hitl_decision_it_can_receive() {
    use vauban_web::services::mcp_mail::queue_hitl_decided;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = mailing_state(app, access_granting_supervise_to(&[]));
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("ml_req")).await;
    let req_uuid = requester.user.uuid.to_string();
    let email = requester.user.email.clone();
    for (pending, decision) in [("p-deny", "deny"), ("p-exp", "expired")] {
        queue_hitl_decided(
            &state,
            "not-a-uuid",
            pending,
            "delete_task",
            &req_uuid,
            decision,
            "boss",
        )
        .await
        .unwrap();
    }
    assert_eq!(mails_to(&mut conn, "mcp.hitl_decided", &email).await, 2);
    let bodies: Vec<String> = email_outbox::table
        .filter(email_outbox::recipient.eq(&email))
        .select(email_outbox::body_text)
        .load(&mut conn)
        .await
        .unwrap();
    assert!(bodies.iter().any(|b| b.contains("denied")), "{bodies:?}");
    assert!(
        bodies.iter().all(|b| b.contains("MCP session")),
        "{bodies:?}"
    );
    // The page of the visit: the MCP zone refuses a plain requester.
    let link = |b: &String| b.contains("/sessions/not-a-uuid\n") && !b.contains("/sessions/mcp");
    assert!(bodies.iter().all(link), "{bodies:?}");

    queue_hitl_decided(
        &state,
        "s",
        "p-x",
        "t",
        &uuid::Uuid::new_v4().to_string(),
        "approve",
        "boss",
    )
    .await
    .unwrap();
    disable(&mut conn, requester.user.id).await;
    queue_hitl_decided(&state, "s", "p-y", "t", &req_uuid, "approve", "boss")
        .await
        .unwrap();
    assert_eq!(mails_to(&mut conn, "mcp.hitl_decided", &email).await, 2);
    test_db::cleanup(&mut conn).await;
}

/// A contestation nobody may review mails nobody; the same contestation
/// queued twice is mailed once.
#[tokio::test]
#[serial]
async fn a_contestation_is_mailed_once_and_only_to_reviewers() {
    use vauban_web::services::mcp_mail::queue_contestation_opened;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let opener = create_test_user(&mut conn, &app.auth_service, &unique_name("ml_op")).await;
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("ml_st")).await;
    let row = contestation(opener.user.id, opener.user.id);

    let nobody = mailing_state(app, access_granting_supervise_to(&[]));
    queue_contestation_opened(&nobody, &row, &opener.user.username)
        .await
        .unwrap();
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_opened", &staff.user.email).await,
        0
    );
    let staff_reviews = mailing_state(app, access_granting_supervise_to(&["role:staff"]));
    for _ in 0..2 {
        queue_contestation_opened(&staff_reviews, &row, &opener.user.username)
            .await
            .unwrap();
    }
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_opened", &staff.user.email).await,
        1
    );
    test_db::cleanup(&mut conn).await;
}

/// A resolved contestation reaches its opener and, when someone else was
/// contested, that person too, once each; nobody usable means no mail,
/// and an address the mailer refuses is an error naming it.
#[tokio::test]
#[serial]
async fn a_resolved_contestation_reaches_opener_and_subject() {
    use vauban_web::services::mcp_mail::queue_contestation_resolved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = mailing_state(app, access_granting_supervise_to(&[]));
    let opener = create_test_user(&mut conn, &app.auth_service, &unique_name("ml_ro")).await;
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("ml_rs")).await;
    let row = contestation(opener.user.id, subject.user.id);
    for _ in 0..2 {
        queue_contestation_resolved(&state, &row, "boss", "upheld")
            .await
            .unwrap();
    }
    for email in [&opener.user.email, &subject.user.email] {
        assert_eq!(
            mails_to(&mut conn, "mcp.contestation_resolved", email).await,
            1
        );
    }

    let lone = contestation(opener.user.id, opener.user.id);
    disable(&mut conn, opener.user.id).await;
    queue_contestation_resolved(&state, &lone, "boss", "upheld")
        .await
        .unwrap();
    assert_eq!(
        mails_to(&mut conn, "mcp.contestation_resolved", &opener.user.email).await,
        1
    );

    set_email(
        &mut conn,
        subject.user.id,
        "s@example.test\r\nBcc: x@example.test",
    )
    .await;
    let err = queue_contestation_resolved(&state, &row, "boss", "overturned")
        .await
        .unwrap_err();
    assert!(err.contains("s@example.test"), "{err}");
    test_db::cleanup(&mut conn).await;
}

/// A drift mail for a requester web no longer knows still reaches the
/// approvers, keyed on the session when no mandate is named; with nobody
/// to mail, nothing is queued.
#[tokio::test]
#[serial]
async fn a_drift_mail_for_an_unknown_requester_reaches_the_approvers() {
    use shared::mcp_drift_iam::McpDriftIam;
    use vauban_web::services::mcp_drift_mail::DriftChange;
    use vauban_web::services::mcp_mail::{queue_mandate_drift, queue_tool_definition_drift};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let state = mailing_state(app, access_granting_supervise_to(&[]));
    let ghost = uuid::Uuid::new_v4().to_string();
    let changes = [DriftChange {
        tool: "echo".into(),
        fields: "description".into(),
    }];
    // No change, no mail.
    queue_tool_definition_drift(&state, uuid::Uuid::new_v4(), "a", &[], "w0", None)
        .await
        .unwrap();

    queue_mandate_drift(
        &state,
        "sess-1",
        "echo",
        "drift",
        "  ",
        &ghost,
        None,
        McpDriftIam::Terminate,
    )
    .await
    .unwrap();
    queue_tool_definition_drift(
        &state,
        uuid::Uuid::new_v4(),
        "a",
        &changes,
        "w1",
        Some(&ghost),
    )
    .await
    .unwrap();
    let total: i64 = email_outbox::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(total, 0, "nobody to mail");

    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ml_ad")).await;
    queue_mandate_drift(
        &state,
        "sess-1",
        "echo",
        "drift",
        "",
        &ghost,
        None,
        McpDriftIam::Terminate,
    )
    .await
    .unwrap();
    queue_tool_definition_drift(
        &state,
        uuid::Uuid::new_v4(),
        "a",
        &changes,
        "w1",
        Some(&ghost),
    )
    .await
    .unwrap();
    assert_eq!(
        mails_to(&mut conn, "mcp.mandate_drift", &admin.user.email).await,
        1
    );
    assert_eq!(
        mails_to(&mut conn, "mcp.tool_definition_drift", &admin.user.email).await,
        1
    );
    let body: String = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.mandate_drift"))
        .select(email_outbox::body_text)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(body.contains("sess-1"), "{body}");
    test_db::cleanup(&mut conn).await;
}

/// An access service that answers each `sessions:supervise` check only
/// once `release` is set, telling `asked` when the first one arrives.
fn slow_access(
    asked: std::sync::mpsc::Sender<()>,
    release: Arc<std::sync::atomic::AtomicBool>,
) -> Arc<vauban_web::ipc::AccessIpcClient> {
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            let Message::RbacCheck { request_id, .. } = msg else {
                continue;
            };
            let _ = asked.send(());
            while !std::sync::atomic::AtomicBool::load(
                &release,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let reply = Message::RbacResponse {
                request_id,
                result: RbacResult {
                    allowed: true,
                    reason: None,
                },
            };
            if peer.send(&reply).is_err() {
                return;
            }
        }
    });
    client
}

/// Given a pool of one connection and an access service slow to answer
/// who may supervise, when a HITL call waits (and when a contestation is
/// opened), then the reviewer lookup holds no database connection while
/// it asks access: the pool stays usable, and the mails still go out
/// once access answers.
#[tokio::test]
#[serial]
async fn a_slow_access_never_holds_a_database_connection_for_review_mails() {
    use diesel_async::AsyncPgConnection;
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    use secrecy::ExposeSecret;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let staff =
        create_staff_only_user(&mut conn, &app.auth_service, &unique_name("slow_staff")).await;
    let requester = create_test_user(&mut conn, &app.auth_service, &unique_name("slow_req")).await;
    let url = app
        .app_state
        .config
        .database
        .url
        .expose_secret()
        .to_string();
    for case in ["hitl", "contestation"] {
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut state = mailing_state(app, slow_access(asked_tx, Arc::clone(&release)));
        state.db_pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            url.clone(),
        ))
        .max_size(1)
        .build()
        .unwrap();
        let pool = state.db_pool.clone();
        let req_uuid = requester.user.uuid.to_string();
        let (opener_id, opener_name) = (requester.user.id, requester.user.username.clone());
        let task = tokio::spawn(async move {
            if case == "hitl" {
                queue_hitl(&state, &uuid::Uuid::new_v4().to_string(), &req_uuid).await
            } else {
                let row = contestation(opener_id, opener_id);
                vauban_web::services::mcp_mail::queue_contestation_opened(
                    &state,
                    &row,
                    &opener_name,
                )
                .await
            }
        });
        tokio::task::spawn_blocking(move || {
            asked_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("access is asked")
        })
        .await
        .unwrap();
        let free = tokio::time::timeout(std::time::Duration::from_secs(2), pool.get()).await;
        assert!(
            matches!(free, Ok(Ok(_))),
            "{case}: the only connection is free while access is slow"
        );
        drop(free);
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        task.await.unwrap().unwrap();
    }
    let to = recipients(&mut conn, "mcp.hitl_pending", &requester.user.username).await;
    assert!(to.contains(&staff.user.email), "{to:?}");
    test_db::cleanup(&mut conn).await;
}
