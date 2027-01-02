//! A recording of any protocol is shown as evidence only while its files are
//! what was sealed: the digests the audit service gave web decide, never the
//! `meta.json` that lies next to them.

use axum::http::header::{COOKIE, RANGE};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AuditEventType, SealedFile};
use vauban_web::models::session::{ProxySession, SessionType};
use vauban_web::schema::{proxy_sessions, recording_seals as seals};
use vauban_web::services::mcp_evidence::ALTERED_MESSAGE;
use vauban_web::services::recording_evidence::{Integrity, Place, check, keep_from_audit, read};
use vauban_web::services::recording_hydrator::{aggregate_blake3, build_recording_hydrator};

use super::mcp_unsealed_recording_e2e_test::Rig;
use crate::common::{TestApp, build_test_router, fake_audit, test_db};
use crate::fixtures::{create_admin_user, unique_name};

fn hex(content: &[u8]) -> String {
    blake3::hash(content).to_hex().to_string()
}

fn gzip(content: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(content).unwrap();
    gz.finish().unwrap()
}

/// A capture of one packet.
fn pcap(said: &str) -> Vec<u8> {
    let length = said.len() as u32;
    let mut all = Vec::new();
    for word in [
        0xa1b2_c3d4_u32,
        0x0004_0002,
        0,
        0,
        65_535,
        1,
        1,
        0,
        length,
        length,
    ] {
        all.extend_from_slice(&word.to_le_bytes());
    }
    all.extend_from_slice(said.as_bytes());
    all
}

/// The files of a recording of this type, `said` in each of them, and its
/// `meta.json` as vauban-audit writes it.
fn files_of(kind: SessionType, said: &str) -> Vec<(String, Vec<u8>)> {
    let lines = |format: &str| {
        format!(
            "{}\n{}\n",
            json!({"format": format, "started": "2026-12-24T10:00:00.000000Z"}),
            json!({"ts": "2026-12-24T10:00:01.000000Z", "kind": "query", "packet": "SSH_FXP_OPEN",
                "path": said, "sql": said, "status": "ok"})
        )
        .into_bytes()
    };
    let one = |name: &str, content: Vec<u8>, mut meta: serde_json::Value| {
        meta["blake3_hex"] = json!(hex(&content));
        vec![
            (name.to_string(), content),
            ("meta.json".to_string(), meta.to_string().into_bytes()),
        ]
    };
    let journal = |format: &str| {
        json!({"format": format, "total_bytes": 9, "total_events": 1, "duration_ms": 1,
            "partial": false})
    };
    match kind {
        SessionType::Ssh => one(
            "session.cast",
            format!("{{\"version\":2}}\n[0.1,\"o\",\"{said}\"]\n").into_bytes(),
            json!({"total_bytes": 9, "total_events": 1, "duration_secs": 1.0, "width": 80,
                "height": 24}),
        ),
        SessionType::Sftp => one(
            "session.sftp.jsonl",
            lines("sftp-jsonl-v1"),
            journal("sftp-jsonl-v1"),
        ),
        SessionType::Mysql => one(
            "session.mysql.jsonl",
            lines("mysql-jsonl-v1"),
            journal("mysql-jsonl-v1"),
        ),
        SessionType::Postgres => one(
            "session.postgres.jsonl",
            lines("postgres-jsonl-v1"),
            journal("postgres-jsonl-v1"),
        ),
        SessionType::Rdp => {
            let videos: Vec<(String, Vec<u8>)> = (1..=2)
                .map(|n| {
                    (
                        format!("{n:03}.mp4"),
                        format!("video {n} {said}").into_bytes(),
                    )
                })
                .collect();
            let segments: Vec<_> = videos
                .iter()
                .zip(1..)
                .map(|((_, video), index)| {
                    json!({"index": index, "width": 800, "height": 600, "duration_ticks": 90_000,
                        "init_size": 3, "file_size": video.len(), "blake3_hex": hex(video),
                        "codec_string": "avc1.42E01E"})
                })
                .collect();
            let meta = json!({"digest_of": "file", "segments": segments})
                .to_string()
                .into_bytes();
            videos
                .into_iter()
                .chain([("meta.json".to_string(), meta)])
                .collect()
        }
        SessionType::IacsTunnel => {
            let captures: Vec<(String, Vec<u8>)> = (1..=2)
                .map(|n| {
                    let name = format!("channels/{n:03}.pcap.gz");
                    (name, gzip(&pcap(&format!("capture {n} {said}"))))
                })
                .collect();
            let channels: Vec<_> = captures
                .iter()
                .zip(1..)
                .map(|((name, capture), index)| {
                    json!({"index": index, "target_host": "192.0.2.5", "target_port": 502,
                        "file": name, "blake3_hex": hex(capture), "file_size": capture.len(),
                        "packet_count": 1})
                })
                .collect();
            let digests: Vec<String> = captures.iter().map(|(_, c)| hex(c)).collect();
            let meta = json!({"format": "pcap-bundle", "channels": channels,
                "blake3_hex": aggregate_blake3(digests.iter().map(String::as_str)),
                "total_bytes": 2, "total_packets": 2, "duration_ms": 1});
            captures
                .into_iter()
                .chain([("meta.json".to_string(), meta.to_string().into_bytes())])
                .collect()
        }
        SessionType::Mcp => unreachable!("an MCP visit has its own seal"),
    }
}

const KINDS: [SessionType; 6] = [
    SessionType::Ssh,
    SessionType::Rdp,
    SessionType::Sftp,
    SessionType::Mysql,
    SessionType::Postgres,
    SessionType::IacsTunnel,
];

struct Case {
    rig: Rig,
    kind: SessionType,
    server: TestServer,
    cookie: String,
}

impl Case {
    /// A session of this type ended an hour ago, its files as its proxy left
    /// them.
    async fn new(app: &TestApp, kind: SessionType) -> Self {
        let rig = Rig::new(app, true, 3_600).await;
        let mut conn = app.get_conn().await;
        let name = unique_name("evidence");
        let user = create_admin_user(&mut conn, &app.auth_service, &name).await;
        let tunnel = kind == SessionType::IacsTunnel;
        let ews = match tunnel {
            true => Some(super::iacs_boot_resync_e2e_test::seed_ews(&mut conn, user.user.id).await),
            false => None,
        };
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(rig.uuid)))
            .set((
                proxy_sessions::session_type.eq(kind),
                proxy_sessions::ews_uuid.eq(ews),
                proxy_sessions::industrial_protocol.eq(tunnel.then_some("modbus")),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let token = app
            .generate_test_token(&user.user.uuid.to_string(), &name, true, true)
            .await;
        let case = Self {
            server: TestServer::new(build_test_router(rig.state.clone())).unwrap(),
            cookie: format!("access_token={token}"),
            rig,
            kind,
        };
        case.write("drop table");
        case
    }

    fn write(&self, said: &str) {
        let dir = self
            .rig
            .dir
            .path()
            .join(format!("2026/12/{}", self.rig.uuid));
        std::fs::create_dir_all(dir.join("channels")).unwrap();
        for (name, content) in files_of(self.kind, said) {
            std::fs::write(dir.join(name), content).unwrap();
        }
    }

    /// What vauban-audit says when it has written `meta.json`.
    async fn audit_seals(&self) {
        let files: Vec<SealedFile> = files_of(self.kind, "drop table")
            .into_iter()
            .map(|(name, content)| SealedFile {
                name,
                blake3: hex(&content),
            })
            .collect();
        let id = self.rig.uuid.to_string();
        keep_from_audit(&self.rig.state, &id, self.kind.as_str(), &files)
            .await
            .unwrap();
    }

    async fn get(&self, path: &str) -> TestResponse {
        self.server
            .get(path)
            .add_header(COOKIE, self.cookie.as_str())
            .await
    }

    async fn page(&self) -> String {
        let page = self
            .get(&format!("/sessions/recordings/{}", self.rig.uuid))
            .await;
        assert_eq!(page.status_code(), 200);
        page.text()
    }

    /// Every address that gives a part of the recording.
    fn readings(&self) -> Vec<String> {
        let id = self.rig.uuid;
        let mut all = vec![format!("/sessions/recordings/{id}/download")];
        match self.kind {
            SessionType::Ssh => all.push(format!("/recordings/{id}/session.cast")),
            SessionType::Rdp => {
                all.push(format!("/recordings/{id}/manifest.mpd"));
                all.push(format!("/recordings/{id}/001.mp4"));
                all.push(format!("/recordings/{id}/002.mp4"));
            }
            SessionType::Sftp => all.push(format!("/sessions/recordings/{id}/journal")),
            SessionType::Mysql | SessionType::Postgres => {
                all.push(format!("/sessions/recordings/{id}/sql-journal"));
            }
            SessionType::IacsTunnel => {
                all.push(format!("/sessions/recordings/{id}/inspect"));
            }
            SessionType::Mcp => {}
        }
        all
    }

    fn alterations(&self) -> usize {
        let log = self.rig.audit.lock().unwrap();
        log.iter()
            .filter(|(kind, _)| *kind == AuditEventType::RecordingAltered)
            .count()
    }

    /// Nothing of the recording leaves, its page says why, and the audit log
    /// says it once.
    async fn is_refused(&self) {
        for reading in self.readings() {
            let answer = self.get(&reading).await;
            assert_eq!(answer.status_code(), 409, "{reading}: {}", answer.text());
            assert!(!answer.text().contains("harmless"), "{reading}");
        }
        let page = self.page().await;
        assert!(page.contains(ALTERED_MESSAGE), "{:?}", self.kind);
        assert!(!page.contains("Verified: the files"));
        assert_eq!(self.alterations(), 1, "{:?}", self.kind);
    }

    fn place(&self) -> Place {
        Place {
            session: self.rig.uuid,
            of_type: self.kind,
            dir: format!("2026/12/{}/", self.rig.uuid),
        }
    }
}

#[tokio::test]
#[serial]
async fn gwt_a_sealed_recording_of_each_protocol_is_verified_and_whole() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        let case = Case::new(app, kind).await;
        case.audit_seals().await;
        let row: ProxySession = case.rig.hydrate(app).await;
        assert!(row.recording_blake3.is_some(), "{kind:?}");
        let page = case.page().await;
        assert!(page.contains("Verified: the files"), "{kind:?}: {page}");
        assert!(page.contains("Append-only audit log entry"), "{kind:?}");
        for reading in case.readings() {
            let answer = case.get(&reading).await;
            assert_eq!(answer.status_code(), 200, "{reading}: {}", answer.text());
            if !reading.contains("journal") && !reading.contains("inspect") {
                assert_eq!(answer.header("cache-control"), "no-store", "{reading}");
            }
        }
        // What is downloaded is what was written.
        let (name, content) = files_of(kind, "drop table").remove(0);
        let got = case.get(&case.readings()[0]).await.into_bytes().to_vec();
        if matches!(kind, SessionType::Rdp | SessionType::IacsTunnel) {
            let found = got.windows(content.len()).any(|w| w == content);
            assert!(found, "{name} is in the archive, as it was");
        } else {
            assert_eq!(got, content, "{kind:?}");
        }
        assert_eq!(case.alterations(), 0);
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY (H5): who can write in the folder changes the files and the
/// `meta.json` that describes them, before web has read either.
#[tokio::test]
#[serial]
async fn attack_files_and_their_digests_changed_together_are_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        for before_it_is_indexed in [true, false] {
            let case = Case::new(app, kind).await;
            case.audit_seals().await;
            if !before_it_is_indexed {
                case.rig.hydrate(app).await;
                assert!(case.page().await.contains("Verified: the files"));
            }
            case.write("harmless");
            if before_it_is_indexed {
                case.rig.hydrate(app).await;
            }
            case.is_refused().await;
            // Put back, they stay refused: what happened meanwhile is not
            // known.
            case.write("drop table");
            case.is_refused().await;
        }
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: the word of the audit never came. What web indexed still tells a
/// change; what it says of an unchanged recording is no more than it knows.
#[tokio::test]
#[serial]
async fn attack_a_recording_without_a_seal_changed_after_its_indexing_is_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        let case = Case::new(app, kind).await;
        case.rig.hydrate(app).await;
        case.write("harmless");
        case.is_refused().await;

        let case = Case::new(app, kind).await;
        case.rig.hydrate(app).await;
        let page = case.page().await;
        assert!(
            page.contains("Unchanged since Vauban first read"),
            "{kind:?}"
        );
        assert!(!page.contains("Append-only audit log entry"), "{kind:?}");
        let kept = read(&mut *app.get_conn().await, case.rig.uuid)
            .await
            .unwrap();
        assert!(!kept.is_empty() && kept.iter().all(|s| s.sealed_by == "file"));
        // The word comes late, and agrees: it is on record now.
        case.audit_seals().await;
        assert!(
            case.page().await.contains("Verified: the files"),
            "{kind:?}"
        );
        case.write("harmless");
        case.is_refused().await;
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// A video of before says the digest of its pictures, not of its file: it is
/// not taken for an altered one, and one changed since web read it is.
#[tokio::test]
#[serial]
async fn attack_an_old_video_changed_since_it_was_read_is_rejected() {
    let app = TestApp::spawn().await;
    for said in ["video 1 drop table", "video 1 harmless"] {
        let case = Case::new(app, SessionType::Rdp).await;
        let segment = |index: u32| {
            json!({"index": index, "width": 800, "height": 600, "duration_ticks": 90_000,
                "init_size": 3, "file_size": 9, "blake3_hex": hex(b"the pictures"),
                "codec_string": "avc1.42E01E"})
        };
        let meta = |last: u32| json!({"segments": [segment(1), segment(last)]}).to_string();
        case.rig.write("meta.json", &meta(2));
        case.rig.hydrate(app).await;
        let page = case.page().await;
        assert!(page.contains("Unchanged since Vauban first read"), "{page}");
        let id = case.rig.uuid;
        let video = case.get(&format!("/recordings/{id}/001.mp4")).await;
        assert_eq!(video.text(), "video 1 drop table");
        case.rig.write("001.mp4", said);
        let again = case.get(&format!("/recordings/{id}/001.mp4")).await;
        if said.contains("drop") {
            assert_eq!(again.status_code(), 200, "written again, and the same");
            // Its description is sealed too.
            case.rig.write("meta.json", &meta(1));
        }
        case.is_refused().await;
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: a video is asked for by pieces. Each answer is given only once the
/// whole segment was compared, and a segment nobody sealed is none.
#[tokio::test]
#[serial]
async fn attack_a_piece_of_an_altered_video_is_rejected() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Rdp).await;
    case.audit_seals().await;
    case.rig.hydrate(app).await;
    let piece = |segment: &str, range: &str| {
        case.server
            .get(&format!("/recordings/{}/{segment}", case.rig.uuid))
            .add_header(COOKIE, case.cookie.as_str())
            .add_header(RANGE, range)
    };
    let good = piece("001.mp4", "bytes=6-6").await;
    assert_eq!(good.status_code(), 206);
    assert_eq!(good.text(), "1");
    assert_eq!(
        good.header("content-range")
            .to_str()
            .unwrap()
            .split('/')
            .next(),
        Some("bytes 6-6")
    );
    // A file put next to the others.
    case.rig.write("003.mp4", "harmless");
    assert_eq!(piece("003.mp4", "bytes=0-1").await.status_code(), 404);
    // The last byte changed, the first asked for.
    case.rig.write("001.mp4", "video 1 drop tablE");
    assert_eq!(piece("001.mp4", "bytes=0-1").await.status_code(), 409);
    case.is_refused().await;
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: `meta.json` removed, or one of the files: nothing is taken for
/// verified, and a proxy that speaks of the session of another changes nothing.
#[tokio::test]
#[serial]
async fn attack_a_missing_file_or_the_word_of_another_proxy_is_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        let case = Case::new(app, kind).await;
        let files = [SealedFile {
            name: "session.cast".into(),
            blake3: hex(b"mine"),
        }];
        let id = case.rig.uuid.to_string();
        let other = if kind == SessionType::Rdp {
            "ssh"
        } else {
            "rdp"
        };
        keep_from_audit(&case.rig.state, &id, other, &files)
            .await
            .unwrap();
        let kept = || async {
            read(&mut *app.get_conn().await, case.rig.uuid)
                .await
                .unwrap()
        };
        assert!(kept().await.is_empty(), "{kind:?}");
        for (protocol, name) in [("mcp", "session.cast"), ("x", "a"), (kind.as_str(), "../a")] {
            let bad = [SealedFile {
                name: name.into(),
                blake3: hex(b"mine"),
            }];
            let said = keep_from_audit(&case.rig.state, &id, protocol, &bad).await;
            assert!(said.is_err(), "{protocol} {name}");
        }

        case.audit_seals().await;
        case.rig.hydrate(app).await;
        let dir = case.rig.dir.path().join(&case.place().dir);
        let (name, _) = files_of(kind, "").remove(0);
        for gone in [name.as_str(), "meta.json"] {
            std::fs::remove_file(dir.join(gone)).unwrap();
            let (said, _) = check(&case.rig.state, &case.place()).await;
            assert!(
                matches!(said, Integrity::Unreadable | Integrity::NotSealed),
                "{kind:?} without {gone}: {said:?}"
            );
            assert!(!case.page().await.contains("Verified: the files"));
        }
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: the audit log refuses the line. Nothing is marked, the recording is
/// refused all the same, and the next reading says it again.
#[tokio::test]
#[serial]
async fn attack_an_alteration_the_audit_does_not_hold_is_rejected_and_said_again() {
    let app = TestApp::spawn().await;
    let mut case = Case::new(app, SessionType::Ssh).await;
    case.audit_seals().await;
    case.rig.hydrate(app).await;
    case.rig.write("session.cast", "harmless");
    case.rig.audit = fake_audit(&mut case.rig.state, false);
    case.server = TestServer::new(build_test_router(case.rig.state.clone())).unwrap();
    let marked = || async {
        seals::table
            .filter(seals::session_uuid.eq(case.rig.uuid))
            .filter(seals::altered_at.is_not_null())
            .count()
            .get_result::<i64>(&mut *app.get_conn().await)
            .await
            .unwrap()
    };
    for said in 1..=2 {
        let answer = case.get(&case.readings()[1]).await;
        assert_eq!(answer.status_code(), 409);
        assert_eq!(case.alterations(), said);
        assert_eq!(marked().await, 0);
    }
    // Put back before the log answers: what was seen is not forgotten.
    case.write("drop table");
    case.rig.audit = fake_audit(&mut case.rig.state, true);
    case.server = TestServer::new(build_test_router(case.rig.state.clone())).unwrap();
    case.is_refused().await;
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// As an installation of before: web indexed the recording, and nobody kept the
/// digest of each file.
async fn forget_seals(app: &TestApp, case: &Case) {
    diesel::delete(seals::table.filter(seals::session_uuid.eq(case.rig.uuid)))
        .execute(&mut *app.get_conn().await)
        .await
        .unwrap();
}

/// SECURITY: without a seal, `meta.json` is what ties a file to the digest web
/// indexed. Removed, or made unreadable, the file is not shown for all that.
#[tokio::test]
#[serial]
async fn attack_a_recording_without_its_description_is_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        for (meta, status) in [(None, 404), (Some("{not json"), 409)] {
            let case = Case::new(app, kind).await;
            case.rig.hydrate(app).await;
            forget_seals(app, &case).await;
            case.write("harmless");
            let path = case
                .rig
                .dir
                .path()
                .join(&case.place().dir)
                .join("meta.json");
            match meta {
                Some(text) => std::fs::write(path, text).unwrap(),
                None => std::fs::remove_file(path).unwrap(),
            }
            for reading in case.readings() {
                let answer = case.get(&reading).await;
                assert_eq!(answer.status_code(), status, "{reading} {meta:?}");
                assert!(!answer.text().contains("harmless"), "{reading}");
            }
            let page = case.page().await;
            assert!(!page.contains("no digest was kept"), "{kind:?} {meta:?}");
            assert_eq!(page.contains(ALTERED_MESSAGE), meta.is_some(), "{kind:?}");
            if meta.is_some() {
                // Said once, and put back it stays refused.
                case.write("drop table");
                case.is_refused().await;
            }
        }
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: the first reading finds a folder that is not the one web indexed,
/// and the audit log refuses the line. The digests it kept then are those of
/// the forger: no later reading takes them for good.
#[tokio::test]
#[serial]
async fn attack_a_forged_folder_read_while_the_audit_refuses_is_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        let mut case = Case::new(app, kind).await;
        case.rig.hydrate(app).await;
        forget_seals(app, &case).await;
        case.write("harmless");
        let good = case.rig.audit.clone();
        let state = case.rig.state.clone();
        fake_audit(&mut case.rig.state, false);
        case.server = TestServer::new(build_test_router(case.rig.state.clone())).unwrap();
        for _ in 0..2 {
            for reading in case.readings() {
                let answer = case.get(&reading).await;
                assert_eq!(answer.status_code(), 409, "{reading}");
            }
        }
        // The log answers again: it has its line.
        case.rig.state = state;
        case.rig.audit = good;
        case.server = TestServer::new(build_test_router(case.rig.state.clone())).unwrap();
        case.is_refused().await;
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: a new video said old, for web to take the digest of the file it
/// finds. The digests were kept as the session ended.
#[tokio::test]
#[serial]
async fn attack_a_new_video_said_old_is_rejected() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Rdp).await;
    case.rig.hydrate(app).await;
    let path = case
        .rig
        .dir
        .path()
        .join(&case.place().dir)
        .join("meta.json");
    let meta = std::fs::read_to_string(&path).unwrap();
    let old = meta.replace("\"digest_of\":\"file\",", "");
    assert_ne!(meta, old);
    std::fs::write(&path, old).unwrap();
    case.rig.write("001.mp4", "video 1 harmless");
    case.is_refused().await;
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// The word of the audit on a long recording comes in several messages. Read in
/// between, the recording is not taken for an altered one.
#[tokio::test]
#[serial]
async fn a_recording_read_while_its_seal_arrives_is_not_altered() {
    let app = TestApp::spawn().await;
    for first in [0, 1, 2] {
        let case = Case::new(app, SessionType::Rdp).await;
        let mut files: Vec<SealedFile> = files_of(SessionType::Rdp, "drop table")
            .into_iter()
            .map(|(name, content)| SealedFile {
                name,
                blake3: hex(&content),
            })
            .collect();
        files.rotate_left(first);
        let id = case.rig.uuid.to_string();
        for file in files {
            keep_from_audit(&case.rig.state, &id, "rdp", &[file])
                .await
                .unwrap();
            for reading in case.readings() {
                let answer = case.get(&reading).await.status_code();
                assert!(answer == 200 || answer == 404, "{reading}: {answer}");
            }
        }
        case.rig.hydrate(app).await;
        assert!(case.page().await.contains("Verified: the files"));
        assert_eq!(case.alterations(), 0);
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: a proxy says its recording is huge, for the quota to delete those
/// of the others. What the files take is what counts.
#[tokio::test]
#[serial]
async fn attack_a_forged_size_is_rejected() {
    let app = TestApp::spawn().await;
    for kind in KINDS {
        let case = Case::new(app, kind).await;
        let path = case
            .rig
            .dir
            .path()
            .join(&case.place().dir)
            .join("meta.json");
        let mut meta: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for key in ["total_bytes", "duration_ms"] {
            if meta.get(key).is_some() {
                meta[key] = json!(u64::MAX);
            }
        }
        if let Some(segments) = meta.get_mut("segments").and_then(|s| s.as_array_mut()) {
            for segment in segments {
                segment["file_size"] = json!(u64::MAX);
                segment["duration_ticks"] = json!(u64::MAX);
            }
        }
        std::fs::write(&path, meta.to_string()).unwrap();
        let row: ProxySession = case.rig.hydrate(app).await;
        let real: usize = files_of(kind, "drop table")
            .iter()
            .filter(|(name, _)| name != "meta.json")
            .map(|(_, content)| content.len())
            .sum();
        assert_eq!(row.recording_size_bytes, Some(real as i64), "{kind:?}");
        assert!(
            row.recording_duration_ms.is_some_and(|ms| ms >= 0),
            "{kind:?}"
        );
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: a proxy describes one file twice, or makes it huge without writing
/// it. The recording leaves the list of those that wait, and weighs what it
/// holds.
#[tokio::test]
#[serial]
async fn attack_a_file_described_twice_or_hollow_is_rejected() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Rdp).await;
    let dir = case.rig.dir.path().join(&case.place().dir);
    let path = dir.join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    meta["segments"][1]["index"] = json!(1);
    std::fs::write(&path, meta.to_string()).unwrap();
    let row: ProxySession = case.rig.hydrate(app).await;
    assert!(row.recording_finalized_at.is_some() && row.recording_blake3.is_none());

    let case = Case::new(app, SessionType::Ssh).await;
    let cast = case
        .rig
        .dir
        .path()
        .join(&case.place().dir)
        .join("session.cast");
    let huge = std::fs::OpenOptions::new().write(true).open(cast).unwrap();
    huge.set_len(1 << 42).unwrap();
    let row: ProxySession = case.rig.hydrate(app).await;
    assert!(
        row.recording_size_bytes
            .is_some_and(|size| size < 2_000_000)
    );
    // Nobody reads it whole to find out that it is not what was sealed.
    for reading in case.readings() {
        let begun = std::time::Instant::now();
        assert_eq!(case.get(&reading).await.status_code(), 409, "{reading}");
        assert!(begun.elapsed() < std::time::Duration::from_secs(2));
    }
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// A capture that could not be compressed has no file: the others are given, and
/// the recording is said incomplete.
#[tokio::test]
#[serial]
async fn a_capture_without_a_file_does_not_hide_the_others() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::IacsTunnel).await;
    let path = case
        .rig
        .dir
        .path()
        .join(&case.place().dir)
        .join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut lost = meta["channels"][0].clone();
    lost["index"] = json!(3);
    lost["file"] = json!("channels/003.pcap.gz");
    lost["blake3_hex"] = json!("");
    let channels = meta["channels"].as_array_mut().unwrap();
    channels.push(lost);
    let digests: Vec<String> = channels
        .iter()
        .map(|c| c["blake3_hex"].as_str().unwrap().to_string())
        .collect();
    meta["blake3_hex"] = json!(aggregate_blake3(digests.iter().map(String::as_str)));
    std::fs::write(&path, meta.to_string()).unwrap();
    let row: ProxySession = case.rig.hydrate(app).await;
    assert!(row.recording_lossy);
    let archive = case.get(&case.readings()[0]).await;
    assert_eq!(archive.status_code(), 200);
    let (_, content) = files_of(SessionType::IacsTunnel, "drop table").remove(1);
    let got = archive.into_bytes();
    assert!(got.windows(content.len()).any(|w| w == content));
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// SECURITY: a word that can never be kept holds back no other.
#[tokio::test]
#[serial]
async fn attack_a_malformed_seal_does_not_hold_the_others() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Ssh).await;
    let (tx, seals) = tokio::sync::mpsc::unbounded_channel();
    let good: Vec<SealedFile> = files_of(SessionType::Ssh, "drop table")
        .into_iter()
        .map(|(name, content)| SealedFile {
            name,
            blake3: hex(&content),
        })
        .collect();
    let twice = vec![
        good[0].clone(),
        SealedFile {
            name: good[0].name.clone(),
            blake3: hex(b"other"),
        },
    ];
    for files in [twice, good] {
        tx.send(vauban_web::ipc::SealedRecording {
            session_id: case.rig.uuid.to_string(),
            protocol: "ssh".into(),
            files,
        })
        .unwrap();
    }
    drop(tx);
    let state = case.rig.state.clone();
    let followed = vauban_web::services::recording_evidence::follow(state, seals);
    tokio::time::timeout(std::time::Duration::from_secs(4), followed)
        .await
        .expect("nothing waits for the bad one");
    let kept = read(&mut *app.get_conn().await, case.rig.uuid)
        .await
        .unwrap();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|s| s.sealed_by == "audit" && !s.disputed));
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// Battle: thirty readers meet the same alteration at once. None gets the
/// file whole, and the audit log has one line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_many_readers_of_an_altered_recording_write_one_line() {
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Ssh).await;
    case.audit_seals().await;
    case.rig.hydrate(app).await;
    case.write("harmless");
    let reading = &case.readings()[1];
    let answers = futures_util::future::join_all((0..30).map(|_| case.get(reading))).await;
    assert!(answers.iter().all(|a| a.status_code() == 409));
    case.is_refused().await;
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// The word of the audit service, from its pipe to the row, one that came while
/// web was starting included.
#[tokio::test]
#[serial]
async fn e2e_a_seal_told_while_web_starts_is_kept() {
    use shared::messages::Message;
    let app = TestApp::spawn().await;
    let case = Case::new(app, SessionType::Ssh).await;
    let (web, audit) = shared::ipc::IpcChannel::pair().unwrap();
    let client = vauban_web::ipc::AuditClient::new(web.read_fd(), web.write_fd()).unwrap();
    std::mem::forget(web);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let files = files_of(SessionType::Ssh, "drop table")
        .into_iter()
        .map(|(name, content)| SealedFile {
            name,
            blake3: hex(&content),
        })
        .collect();
    audit
        .send(&Message::RecordingSealed {
            session_id: case.rig.uuid.to_string(),
            protocol: "ssh".into(),
            files,
        })
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let seals = client.take_seals().expect("given once");
    assert!(client.take_seals().is_none());
    tokio::spawn(vauban_web::services::recording_evidence::follow(
        case.rig.state.clone(),
        seals,
    ));
    let mut kept = Vec::new();
    for _ in 0..200 {
        kept = read(&mut *app.get_conn().await, case.rig.uuid)
            .await
            .unwrap();
        if !kept.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|s| s.sealed_by == "audit"));
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// BUG-2 and its neighbours: a session closed by the periodic cleanup gets the
/// place of its recording, one still open is not given up, and one whose files
/// are gone is said lost, not on its way.
#[tokio::test]
#[serial]
async fn e2e_no_recording_waits_for_ever() {
    use vauban_web::services::recording_hydrator::place::place_recordings_of_ended_sessions;
    let app = TestApp::spawn().await;
    let base = |case: &Case| case.rig.dir.path().to_str().unwrap().to_string();
    let set_path = |uuid, path: Option<String>| async move {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
            .set((
                proxy_sessions::recording_path.eq(path),
                // Begun in one month, ended in the next.
                proxy_sessions::connected_at.eq("2026-12-31T23:50:00Z"
                    .parse::<chrono::DateTime<chrono::Utc>>()
                    .unwrap()),
            ))
            .execute(&mut *app.get_conn().await)
            .await
            .unwrap();
    };
    let case = Case::new(app, SessionType::Rdp).await;
    case.audit_seals().await;
    set_path(case.rig.uuid, None).await;
    assert!(case.rig.hydrate(app).await.recording_finalized_at.is_none());
    place_recordings_of_ended_sessions(&case.rig.state.db_pool, &base(&case), None)
        .await
        .unwrap();
    let row = case.rig.hydrate(app).await;
    assert!(row.recording_path.unwrap().contains("/2026/12/"));
    assert!(row.recording_blake3.is_some());

    // A tunnel open for hours has its folder and no seal yet.
    let open = Case::new(app, SessionType::IacsTunnel).await;
    std::fs::remove_file(
        open.rig
            .dir
            .path()
            .join(format!("{}meta.json", open.place().dir)),
    )
    .unwrap();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(open.rig.uuid)))
        .set((
            proxy_sessions::disconnected_at.eq(None::<chrono::DateTime<chrono::Utc>>),
            proxy_sessions::created_at.eq(chrono::Utc::now() - chrono::Duration::hours(9)),
        ))
        .execute(&mut *app.get_conn().await)
        .await
        .unwrap();
    let all = build_recording_hydrator(
        open.rig.state.db_pool.clone(),
        open.rig.state.supervisor.clone().unwrap(),
        50,
        base(&open),
        std::time::Duration::from_secs(300),
        None,
        open.rig.state.audit_client.clone(),
    );
    all.tick().await.unwrap();
    assert!(open.rig.hydrate(app).await.recording_finalized_at.is_none());

    let lost = Case::new(app, SessionType::Ssh).await;
    std::fs::remove_dir_all(lost.rig.dir.path().join(&lost.place().dir)).unwrap();
    std::fs::create_dir_all(lost.rig.dir.path().join("2026/12")).unwrap();
    let row = lost.rig.hydrate(app).await;
    assert!(row.recording_finalized_at.is_some() && row.recording_format.is_none());
    test_db::cleanup(&mut *app.get_conn().await).await;
}

/// The quota deletes the oldest recordings until the total is under the limit,
/// not one more; each deletion leaves a line.
#[tokio::test]
#[serial]
async fn e2e_the_quota_stops_as_soon_as_it_is_met() {
    use vauban_web::services::recording_reaper::RecordingReaper;
    let app = TestApp::spawn().await;
    test_db::cleanup(&mut *app.get_conn().await).await;
    let case = Case::new(app, SessionType::Ssh).await;
    let mut conn = app.get_conn().await;
    let first = case.rig.hydrate(app).await;
    let gib = 1_i64 << 30;
    let mut ids = Vec::new();
    for age in [9, 8, 7, 6] {
        let (id, uuid) = crate::fixtures::create_test_session_with_uuid(
            &mut conn,
            first.user_id,
            first.asset_id,
            "ssh",
            "terminated",
        )
        .await;
        let dir = case.rig.dir.path().join(format!("2026/12/{uuid}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("session.cast"), "x").unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::is_recorded.eq(true),
                proxy_sessions::recording_path.eq(format!("{}/", dir.display())),
                proxy_sessions::recording_size_bytes.eq(gib / 2),
                proxy_sessions::recording_finalized_at.eq(chrono::Utc::now()),
                proxy_sessions::disconnected_at
                    .eq(chrono::Utc::now() - chrono::Duration::days(age)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        ids.push(id);
    }
    // 2 GiB and a few bytes for a limit of 1: two go, and a third for the few
    // bytes of the first recording.
    let reaper = RecordingReaper::new(
        case.rig.state.db_pool.clone(),
        case.rig.state.supervisor.clone().unwrap(),
        365,
        1,
        100,
        case.rig.dir.path().to_str().unwrap().to_string(),
        case.rig.state.audit_client.clone(),
    );
    let report = reaper.tick().await.unwrap();
    assert_eq!(
        (report.quota_reaped, report.age_reaped, report.errors),
        (3, 0, 0)
    );
    let kept: Vec<i32> = proxy_sessions::table
        .filter(proxy_sessions::id.eq_any(&ids))
        .filter(proxy_sessions::is_recorded.eq(true))
        .select(proxy_sessions::id)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, [ids[3]], "the youngest stays");
    let deleted = || {
        let log = case.rig.audit.lock().unwrap();
        let of = |(kind, _): &&(AuditEventType, String)| *kind == AuditEventType::RecordingDeleted;
        log.iter()
            .filter(of)
            .map(|(_, d)| d.clone())
            .collect::<Vec<_>>()
    };
    for _ in 0..200 {
        if deleted().len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let lines = deleted();
    assert_eq!(lines.len(), 3);
    assert!(
        lines.iter().all(|l| l.contains("\"reason\":\"quota\"")),
        "{lines:?}"
    );
    test_db::cleanup(&mut conn).await;
}
