//! A recording is shown as evidence only while its files are what the MCP
//! proxy sealed: the digests web kept decide, never the folder's own
//! `meta.json`.

use axum::http::header::COOKIE;
use axum_test::{TestResponse, TestServer};
use diesel::QueryDsl;
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::messages::Message;
use vauban_web::schema::mcp_recording_seals as seals;
use vauban_web::services::mcp_evidence::{
    ALTERED_MESSAGE, Integrity, Part, body, check, keep_from_proxy, note_alteration, read,
};

use super::mcp_failure_paths_e2e_test::dead_pool;
use super::mcp_recheck_paths_e2e_test::{capture, logged, proxy_link};
use super::mcp_unsealed_recording_e2e_test::Rig;
use crate::common::{TestApp, build_test_router, fake_audit, test_db};
use crate::fixtures::{create_admin_user, create_test_user, unique_name};

const JOURNAL: &str =
    "{\"ts\":\"2026-12-24T10:00:00Z\",\"event\":\"tools/call\",\"tool\":\"drop\"}\n";
const FORGED: &str =
    "{\"ts\":\"2026-12-24T10:00:00Z\",\"event\":\"tools/call\",\"tool\":\"ping\"}\n";
const REPLAY: &str = "{\"version\":2}\n[0.1,\"o\",\"drop\"]\n";

fn hex(content: &str) -> String {
    blake3::hash(content.as_bytes()).to_hex().to_string()
}

fn meta(journal: &str, replay: &str) -> String {
    serde_json::json!({"format": "mcp-jsonl-v1", "blake3_hex": hex(journal),
        "cast_blake3_hex": hex(replay), "total_bytes": journal.len(), "total_events": 1,
        "duration_ms": 1, "partial": false, "equivalence_verified": true})
    .to_string()
}

struct Reader {
    server: TestServer,
    cookie: String,
    uuid: String,
}

impl Reader {
    async fn new(app: &TestApp, rig: &Rig, admin: bool) -> Self {
        let mut conn = app.get_conn().await;
        let name = unique_name("evidence");
        let user = if admin {
            create_admin_user(&mut conn, &app.auth_service, &name).await
        } else {
            create_test_user(&mut conn, &app.auth_service, &name).await
        };
        let token = app
            .generate_test_token(&user.user.uuid.to_string(), &name, admin, admin)
            .await;
        Self {
            server: TestServer::new(build_test_router(rig.state.clone())).unwrap(),
            cookie: format!("access_token={token}"),
            uuid: rig.uuid.to_string(),
        }
    }

    async fn get(&self, path: &str) -> TestResponse {
        self.server
            .get(path)
            .add_header(COOKIE, self.cookie.as_str())
            .await
    }

    async fn page(&self) -> TestResponse {
        self.get(&format!("/sessions/recordings/{}", self.uuid))
            .await
    }

    async fn journal(&self) -> TestResponse {
        self.get(&format!("/sessions/recordings/{}/download", self.uuid))
            .await
    }

    async fn replay(&self) -> TestResponse {
        self.get(&format!("/recordings/{}/session.cast", self.uuid))
            .await
    }

    /// Neither file leaves, and the page says why.
    async fn sees_an_alteration(&self) {
        for answer in [self.journal().await, self.replay().await] {
            assert_eq!(answer.status_code(), 409, "{}", answer.text());
            assert!(!answer.text().contains("ping"));
        }
        let page = self.page().await;
        assert_eq!(page.status_code(), 200);
        assert!(page.text().contains(ALTERED_MESSAGE));
        assert!(!page.text().contains("Verified: the files"));
    }
}

async fn proxy_seals(rig: &Rig) {
    keep_from_proxy(
        &rig.state,
        &rig.uuid.to_string(),
        &hex(JOURNAL),
        &hex(REPLAY),
    )
    .await
    .unwrap();
}

/// A pool of one connection to the test database.
fn one_connection(app: &TestApp) -> vauban_web::db::DbPool {
    use diesel_async::pooled_connection::AsyncDieselConnectionManager;
    use diesel_async::pooled_connection::deadpool::Pool;
    let url = secrecy::ExposeSecret::expose_secret(&app.app_state.config.database.url);
    let manager = AsyncDieselConnectionManager::<diesel_async::AsyncPgConnection>::new(url);
    Pool::builder(manager).max_size(1).build().unwrap()
}

/// A visit ended an hour ago, its files as the proxy left them.
async fn sealed(app: &TestApp) -> Rig {
    let rig = Rig::new(app, true, 3_600).await;
    write(&rig, JOURNAL, REPLAY);
    rig
}

fn write(rig: &Rig, journal: &str, replay: &str) {
    rig.write("session.mcp.jsonl", journal);
    rig.write("session.cast", replay);
    rig.write("meta.json", &meta(journal, replay));
}

fn alterations(rig: &Rig) -> usize {
    rig.seals()
        .iter()
        .filter(|line| line["event"] == "mcp_recording_altered")
        .count()
}

async fn marked(app: &TestApp, rig: &Rig) -> bool {
    let mut conn = app.get_conn().await;
    seals::table
        .find(rig.uuid)
        .select(seals::altered_at)
        .first::<Option<chrono::DateTime<chrono::Utc>>>(&mut conn)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
#[serial]
async fn gwt_a_sealed_recording_when_an_admin_reads_it_then_it_is_verified_and_whole() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    proxy_seals(&rig).await;
    let reader = Reader::new(app, &rig, true).await;
    assert!(reader.page().await.text().contains("every 5s"), "it waits");
    let row = rig.hydrate(app).await;
    assert_eq!(row.recording_blake3, Some(hex(JOURNAL)));
    let page = reader.page().await.text();
    assert!(page.contains("Verified: the files"));
    // Each look reads the files whole: the page stops asking.
    assert!(!page.contains("every 5s"));
    let journal = reader.journal().await;
    assert_eq!(journal.text(), JOURNAL);
    assert_eq!(journal.header("cache-control"), "no-store");
    let replay = reader.replay().await;
    assert_eq!(replay.text(), REPLAY);
    assert_eq!(replay.header("cache-control"), "no-store");
    assert_eq!(alterations(&rig), 0);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: the journal, the replay and `meta.json` are rewritten together,
/// before web first looks at the folder, then after.
#[tokio::test]
#[serial]
async fn attack_a_recording_rewritten_with_its_meta_is_not_evidence() {
    let app = TestApp::spawn().await;
    for before_web_looks in [true, false] {
        let rig = sealed(app).await;
        proxy_seals(&rig).await;
        if !before_web_looks {
            rig.hydrate(app).await;
        }
        write(&rig, FORGED, &REPLAY.replace("drop", "ping"));
        let row = rig.hydrate(app).await;
        assert_eq!(
            row.recording_blake3,
            Some(hex(JOURNAL)),
            "the page keeps the digest the proxy gave"
        );
        assert_eq!(
            marked(app, &rig).await,
            before_web_looks,
            "web's first look compares the folder with the proxy's word"
        );
        Reader::new(app, &rig, true)
            .await
            .sees_an_alteration()
            .await;
        assert!(marked(app, &rig).await);
        assert_eq!(alterations(&rig), 1, "said once");
        // The original put back does not wash the mark away.
        write(&rig, JOURNAL, REPLAY);
        Reader::new(app, &rig, true)
            .await
            .sees_an_alteration()
            .await;
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: only the replay, the file a reviewer watches, is rewritten.
#[tokio::test]
#[serial]
async fn attack_a_rewritten_replay_is_seen_from_the_page() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    rig.hydrate(app).await;
    rig.write("session.cast", &REPLAY.replace("drop", "ping"));
    let reader = Reader::new(app, &rig, true).await;
    assert!(reader.page().await.text().contains(ALTERED_MESSAGE));
    reader.sees_an_alteration().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: the folder changed before web's first look, while the proxy's
/// own word was late. It wins over what the folder said.
#[tokio::test]
#[serial]
async fn attack_the_word_of_the_proxy_wins_over_the_folder() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    write(&rig, FORGED, REPLAY);
    rig.hydrate(app).await;
    assert!(!marked(app, &rig).await);
    proxy_seals(&rig).await;
    assert!(marked(app, &rig).await, "known before anyone reads it");
    Reader::new(app, &rig, true)
        .await
        .sees_an_alteration()
        .await;
    // Said twice the same, or by a proxy for no MCP visit: nothing moves.
    proxy_seals(&rig).await;
    let nobody = uuid::Uuid::new_v4().to_string();
    keep_from_proxy(&rig.state, &nobody, &hex("a"), "")
        .await
        .unwrap();
    assert!(
        keep_from_proxy(&rig.state, "no-uuid", &hex("a"), "")
            .await
            .is_err()
    );
    assert_eq!(alterations(&rig), 1);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The audit log is down: the changed recording is still not shown, and it
/// is marked once the audit log takes the line.
#[tokio::test]
#[serial]
async fn attack_an_alteration_the_audit_refuses_is_still_not_shown() {
    let app = TestApp::spawn().await;
    let mut rig = sealed(app).await;
    proxy_seals(&rig).await;
    rig.hydrate(app).await;
    write(&rig, FORGED, REPLAY);
    rig.audit = fake_audit(&mut rig.state, false);
    let reader = Reader::new(app, &rig, true).await;
    assert_eq!(reader.journal().await.status_code(), 409);
    assert!(!marked(app, &rig).await);
    rig.audit = fake_audit(&mut rig.state, true);
    let reader = Reader::new(app, &rig, true).await;
    assert_eq!(reader.journal().await.status_code(), 409);
    assert!(marked(app, &rig).await);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// No seal yet, a file that is gone, a user without the right.
#[tokio::test]
#[serial]
async fn attack_an_unsealed_or_missing_recording_is_never_said_verified() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    let reader = Reader::new(app, &rig, true).await;
    assert_eq!(reader.journal().await.status_code(), 404);
    assert!(!reader.page().await.text().contains("Verified: the files"));
    rig.hydrate(app).await;
    std::fs::remove_file(
        rig.dir
            .path()
            .join(format!("2026/12/{}/session.cast", rig.uuid)),
    )
    .unwrap();
    assert_eq!(reader.replay().await.status_code(), 404);
    let page = reader.page().await.text();
    assert!(page.contains("could not be read"));
    let user = Reader::new(app, &rig, false).await;
    for answer in [user.page().await, user.journal().await, user.replay().await] {
        assert!(
            [403, 404].contains(&answer.status_code().as_u16()),
            "{}",
            answer.status_code()
        );
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A recording indexed before digests were kept for the replay: its journal
/// is served, its replay is not, and the page says which is verified.
#[tokio::test]
#[serial]
async fn attack_a_replay_without_a_digest_is_not_said_verified() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    keep_from_proxy(&rig.state, &rig.uuid.to_string(), &hex(JOURNAL), "")
        .await
        .unwrap();
    rig.write(
        "meta.json",
        &meta(JOURNAL, REPLAY).replace(&hex(REPLAY), ""),
    );
    rig.hydrate(app).await;
    let reader = Reader::new(app, &rig, true).await;
    assert_eq!(reader.journal().await.text(), JOURNAL);
    assert_eq!(reader.replay().await.status_code(), 404);
    let page = reader.page().await.text();
    assert!(page.contains("Verified: the journal."));
    assert!(!page.contains("Verified: the files"));
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The proxy's word travels over its real link: lost while web starts, kept
/// once web is ready, refused and logged when it names no visit.
#[tokio::test]
#[serial]
async fn e2e_the_word_of_the_proxy_is_kept_from_its_link() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    let (logs, _guard) = capture();
    let (client, proxy) = proxy_link();
    let word = |session_id: &str| Message::McpRecordingSealed {
        session_id: session_id.into(),
        journal_blake3: hex(JOURNAL),
        replay_blake3: hex(REPLAY),
    };
    let uuid = rig.uuid.to_string();
    proxy.send(&word(&uuid)).unwrap();
    logged(&logs, "MCP recording digests dropped").await;
    client.set_runtime(rig.state.clone());
    proxy.send(&word("no-uuid")).unwrap();
    logged(&logs, "MCP recording digests not kept").await;
    proxy.send(&word(&uuid)).unwrap();
    let mut conn = app.get_conn().await;
    let mut kept = None;
    for _ in 0..500 {
        kept = read(&mut conn, rig.uuid).await.unwrap();
        if kept.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let kept = kept.expect("the proxy's word is kept");
    assert_eq!(kept.journal_blake3, hex(JOURNAL));
    assert_eq!(kept.replay_blake3, Some(hex(REPLAY)));
    write(&rig, FORGED, REPLAY);
    rig.hydrate(app).await;
    Reader::new(app, &rig, true)
        .await
        .sees_an_alteration()
        .await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: the file is rewritten after its check, while it is sent. The
/// reader never gets a complete answer, and the recording is marked.
#[tokio::test]
#[serial]
async fn attack_a_recording_rewritten_while_it_is_sent_is_cut_and_marked() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    proxy_seals(&rig).await;
    let dir = format!("2026/12/{}/", rig.uuid);
    let sending = body(&rig.state, rig.uuid, &dir, Part::Journal)
        .await
        .unwrap();
    // In place: the file already open is the one that changes.
    rig.write("session.mcp.jsonl", FORGED);
    assert!(axum::body::to_bytes(sending, usize::MAX).await.is_err());
    for _ in 0..500 {
        if marked(app, &rig).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(marked(app, &rig).await);
    assert_eq!(alterations(&rig), 1);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The database, the supervisor or the disk does not answer: nothing is
/// served, and nothing is said verified.
#[tokio::test]
#[serial]
async fn attack_a_recording_that_cannot_be_checked_is_not_shown() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    proxy_seals(&rig).await;
    let dir = format!("2026/12/{}/", rig.uuid);

    let mut down = rig.state.clone();
    down.db_pool = dead_pool(app).db_pool;
    assert!(body(&down, rig.uuid, &dir, Part::Journal).await.is_err());
    assert_eq!(check(&down, rig.uuid, &dir).await, Integrity::Unreadable);
    let (uuid, digest) = (rig.uuid.to_string(), hex(JOURNAL));
    assert!(keep_from_proxy(&down, &uuid, &digest, "").await.is_err());
    // Its alteration is said in the audit log, and not marked.
    note_alteration(
        &down.db_pool,
        down.audit_client.clone(),
        rig.uuid,
        "session.cast",
    )
    .await;
    assert_eq!(alterations(&rig), 1);
    assert!(!marked(app, &rig).await);

    let mut alone = rig.state.clone();
    alone.supervisor = None;
    assert!(body(&alone, rig.uuid, &dir, Part::Journal).await.is_err());

    // A folder in place of the file: opened, never read.
    let journal = rig.dir.path().join(&dir).join("session.mcp.jsonl");
    std::fs::remove_file(&journal).unwrap();
    std::fs::create_dir(&journal).unwrap();
    assert!(
        body(&rig.state, rig.uuid, &dir, Part::Journal)
            .await
            .is_err()
    );
    assert!(!marked(app, &rig).await, "unreadable is not altered");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Sixteen readers of a changed recording at once: none gets it.
#[tokio::test]
#[serial]
async fn attack_a_silent_database_or_a_closed_page_does_not_hold_the_audit_line() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    proxy_seals(&rig).await;
    // One connection, taken: the database neither answers nor refuses.
    let mut state = rig.state.clone();
    state.db_pool = one_connection(app);
    let held = state.db_pool.get().await.unwrap();
    let audit = state.audit_client.clone();
    let noting = note_alteration(&state.db_pool, audit, rig.uuid, "session.cast");
    // The reader closes the page at once.
    let left = tokio::time::timeout(std::time::Duration::from_millis(50), noting).await;
    assert!(left.is_err());
    for _ in 0..1_000 {
        if alterations(&rig) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(alterations(&rig), 1);
    // Marked as soon as the database answers again.
    drop(held);
    for _ in 0..500 {
        if marked(app, &rig).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(marked(app, &rig).await);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn battle_no_reader_of_a_changed_recording_gets_it() {
    let app = TestApp::spawn().await;
    let rig = sealed(app).await;
    proxy_seals(&rig).await;
    rig.hydrate(app).await;
    let reader = Reader::new(app, &rig, true).await;
    write(&rig, FORGED, REPLAY);
    let answers = futures_util::future::join_all((0..16).map(|_| reader.journal())).await;
    assert!(answers.iter().all(|a| a.status_code() == 409));
    assert!(marked(app, &rig).await);
    assert_eq!(alterations(&rig), 1, "one line, however many read it");
    // A reader that looked before the mark comes last.
    let audit = rig.state.audit_client.clone();
    note_alteration(&rig.state.db_pool, audit, rig.uuid, "seal").await;
    assert_eq!(alterations(&rig), 1);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}
