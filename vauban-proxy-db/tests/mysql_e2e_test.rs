//! The MySQL adapter between the native clients and real MySQL and
//! MariaDB servers, over each of the three routes.
//!
//! Each test starts servers of its own in temporary directories. On a
//! host without an engine, the tests of that engine return without
//! running.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod my;
mod pg;

use std::sync::Arc;

use my::{Asset, Cluster, DATABASE, Flavor, Proxy, ROLE, client};
use pg::Gateway;
use shared::messages::{DbRouteMode, DbSessionEnd};
use vauban_proxy_db::postgres::tracker::{Kind, Status};

const SCRIPT: &str = "\
CREATE TABLE t (id int PRIMARY KEY, label varchar(20));
BEGIN;
INSERT INTO t VALUES (1, 'one'), (2, 'two');
SELECT count(*) FROM t;
ROLLBACK;
SELECT count(*) FROM t;
SELECT * FROM no_such_table;
SELECT 'after-error';
INSERT INTO t VALUES (3, 'three');
PREPARE s FROM 'SELECT label FROM t WHERE id = ?';
SET @a = 3;
EXECUTE s USING @a;
SELECT LENGTH(REPEAT('x', 17000000));
";

/// What a client sees of [`SCRIPT`], on any route and either engine.
fn assert_script(out: &str, err: &str) {
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec!["2", "0", "after-error", "three", "17000000"],
        "stdout: {out}\nstderr: {err}"
    );
    assert!(err.contains("no_such_table"), "{err}");
}

/// Run the script over `mode` against every engine the host has.
async fn script_over(mode: DbRouteMode) {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let gateway = match mode {
            DbRouteMode::DirectTls => None,
            _ => Some(Gateway::start().await),
        };
        let proxy = Proxy::new(Asset::of(&cluster, mode, gateway.as_ref()));
        let door = proxy.door("u-alice").await;

        // Twice: the first sign-in of an account is not the second
        // (MySQL keeps what it verified).
        for round in 0..2 {
            let script = if round == 0 {
                SCRIPT.to_string()
            } else {
                "SELECT CURRENT_USER() LIKE 'app@%', DATABASE();\n".to_string()
            };
            let (ok, out, err) = client(&cluster, door, ROLE, &[DATABASE], &script).await;
            assert!(ok, "{flavor:?} {mode:?} round {round}: {err}");
            if round == 0 {
                assert_script(&out, &err);
            } else {
                assert_eq!(out.trim(), format!("1\t{DATABASE}"), "{flavor:?}: {err}");
            }
        }
        let outcomes = proxy.wait_outcomes(2).await;
        assert!(
            outcomes.iter().all(|o| o.end == DbSessionEnd::ClientClosed),
            "{flavor:?} {mode:?}: {outcomes:?}"
        );
        assert!(outcomes[0].bytes_to_engine > 300 && outcomes[0].bytes_to_client > 100);
        assert_eq!(proxy.live_connections(), 0);

        // The route: one socket per connection, to the asset or to
        // its gateway; and the gateway was asked for the destination
        // of the route.
        let asked = proxy.dial.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2);
        match (&gateway, mode) {
            (None, _) => assert!(asked.iter().all(|(_, port)| *port == cluster.port)),
            (Some(gateway), mode) => {
                assert!(asked.iter().all(|(_, port)| *port == gateway.port));
                let host = if mode == DbRouteMode::SshLoopback {
                    "127.0.0.1"
                } else {
                    my::SERVER_NAME
                };
                assert!(
                    gateway
                        .seen
                        .destinations
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|(h, p)| h == host && *p == u32::from(cluster.port))
                );
            }
        }

        // What the adapter reported: every statement once, the failed
        // one with its code, and no text that was not masked.
        let events = proxy.take_events();
        assert!(
            events.iter().all(|e| e.status != Status::Unknown),
            "{events:#?}"
        );
        // (The MySQL client probes the server with a statement that
        // fails, at each start: it is recorded like any other.)
        let missing: Vec<_> = events
            .iter()
            .filter(|e| e.status == Status::Error && e.code == Some(*b"42S02"))
            .collect();
        assert_eq!(missing.len(), 1, "{flavor:?}: {events:#?}");
        assert_eq!(
            missing[0].sql,
            Some(Ok("SELECT * FROM no_such_table".to_string()))
        );
        let journal = proxy.journals.lock().unwrap()[0].text();
        for data in ["'one'", "'three'", "17000000", my::ROLE_PASSWORD] {
            assert!(
                !journal.contains(data),
                "{flavor:?}: `{data}` in\n{journal}"
            );
        }
        assert!(
            journal.contains("INSERT INTO t VALUES (?, '?'), (?, '?')"),
            "{journal}"
        );
        let lines = proxy.journals.lock().unwrap()[0].lines();
        let tx: Vec<&str> = lines
            .iter()
            .filter(|l| l["kind"] == "tx")
            .filter_map(|l| l["event"].as_str())
            .collect();
        assert_eq!(tx, vec!["begin", "rollback"], "{flavor:?}: {journal}");
        assert!(events.iter().any(|e| e.kind == Kind::Query));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_direct_tls_on_mysql_and_mariadb() {
    script_over(DbRouteMode::DirectTls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ssh_tls_on_mysql_and_mariadb() {
    script_over(DbRouteMode::SshTls).await;
}

/// Without SQL TLS the password of the role never travels in clear:
/// MySQL gets it encrypted with its own key, MariaDB a scramble.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ssh_loopback_on_mysql_and_mariadb() {
    script_over(DbRouteMode::SshLoopback).await;
}

// ---------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------

/// The tunnel gives the role of the asset and its database, with an
/// empty password: anything else is refused in the proxy's words,
/// before the role signs in to the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_other_user_password_and_database_are_refused() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let cases: [(&str, &[&'static str], &str); 3] = [
            ("root", &[DATABASE], "role of the asset"),
            (
                ROLE,
                &["--password=not-empty", DATABASE],
                "leave the SQL password empty",
            ),
            (ROLE, &["mysql"], "database of the asset"),
        ];
        for (user, extra, expected) in cases {
            let (ok, out, err) = client(&cluster, door, user, extra, "SELECT 1;\n").await;
            assert!(!ok && out.is_empty(), "{flavor:?} {user}: {out}");
            assert!(
                err.contains("Vauban:") && err.contains(expected),
                "{flavor:?} {user}: {err}"
            );
        }
        let outcomes = proxy.wait_outcomes(3).await;
        assert!(
            outcomes
                .iter()
                .all(|o| o.end == DbSessionEnd::EngineRefused)
        );
        // The password of the role was never decrypted: the engine
        // was not signed in to.
        assert!(proxy.vault.asked.lock().unwrap().is_empty(), "{flavor:?}");
        assert_eq!(proxy.live_connections(), 0);
    }
}

/// The engine proves another name, or another issuer: the client is
/// refused with the proxy's code, the password of the role is never
/// decrypted, and nothing is tried in clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_name_mismatch_is_rejected() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let mut wrong_name = Asset::of(&cluster, DbRouteMode::DirectTls, None);
        wrong_name.tls_server_name = "db02.contoso.com".into();
        let mut wrong_pin = Asset::of(&cluster, DbRouteMode::DirectTls, None);
        wrong_pin.tls_cert_pin = Some("00".repeat(32));
        let mut wrong_issuer = Asset::of(&cluster, DbRouteMode::DirectTls, None);
        wrong_issuer.tls_ca_pem = None;
        for (asset, code) in [
            (wrong_name, "tls_name_mismatch"),
            (wrong_pin, "tls_pin_mismatch"),
            (wrong_issuer, "tls_unknown_issuer"),
        ] {
            let proxy = Proxy::new(asset);
            let door = proxy.door("u-alice").await;
            let (ok, out, err) = client(&cluster, door, ROLE, &[DATABASE], "SELECT 1;\n").await;
            assert!(!ok && out.is_empty(), "{flavor:?} {code}");
            assert!(err.contains(code), "{flavor:?}: {err}");
            let outcomes = proxy.wait_outcomes(1).await;
            assert_eq!(
                outcomes[0].end,
                DbSessionEnd::EngineIdentityRefused,
                "{flavor:?} {code}"
            );
            assert_eq!(
                proxy.dial.asked.lock().unwrap().len(),
                1,
                "no second attempt"
            );
            assert!(
                proxy.vault.asked.lock().unwrap().is_empty(),
                "the password is not decrypted when the engine is not verified"
            );
        }
    }
}

/// An asset whose stored password is wrong, and one without any: the
/// client reads the proxy's code, never the engine's text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_asset_password_is_told_in_the_proxy_words() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        for password in [Some("not-the-password".to_string()), None] {
            let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
            asset.password = password;
            let proxy = Proxy::new(asset);
            let door = proxy.door("u-alice").await;
            let (ok, _, err) = client(&cluster, door, ROLE, &[DATABASE], "SELECT 1;\n").await;
            assert!(!ok);
            assert!(err.contains("my_engine_refused"), "{flavor:?}: {err}");
            assert!(!err.contains("Access denied"), "{flavor:?}: {err}");
            let outcomes = proxy.wait_outcomes(1).await;
            assert_eq!(outcomes[0].end, DbSessionEnd::EngineRefused);
        }
    }
}

// ---------------------------------------------------------------------
// A raw client: the binary protocol, large packets, the stop button
// ---------------------------------------------------------------------

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vauban_proxy_db::mysql::handshake::{caps, parse_greeting};

/// A minimal client of the protocol, for what the native clients do
/// not let a test drive.
struct Raw {
    stream: tokio::net::TcpStream,
    connection_id: u32,
}

/// What an answer was.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Ok,
    Err(u16),
    /// Rows, each as its raw bytes.
    Rows(Vec<Vec<u8>>),
}

impl Raw {
    async fn connect(door: std::net::SocketAddr) -> Self {
        let stream = tokio::net::TcpStream::connect(door).await.unwrap();
        let mut raw = Self {
            stream,
            connection_id: 0,
        };
        let greeting = parse_greeting(&raw.packet().await).expect("greeting");
        raw.connection_id = greeting.connection_id;
        let mut answer = Vec::new();
        let capabilities = caps::REQUIRED
            | caps::LONG_PASSWORD
            | caps::CONNECT_WITH_DB
            | caps::TRANSACTIONS
            | caps::MULTI_RESULTS;
        answer.extend_from_slice(&capabilities.to_le_bytes());
        answer.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        answer.push(greeting.charset);
        answer.extend_from_slice(&[0u8; 23]);
        answer.extend_from_slice(ROLE.as_bytes());
        answer.push(0);
        answer.push(0);
        answer.extend_from_slice(DATABASE.as_bytes());
        answer.push(0);
        answer.extend_from_slice(b"mysql_native_password\0");
        raw.send(1, &answer).await;
        let ok = raw.packet().await;
        assert_eq!(ok[0], 0x00, "signed in: {ok:?}");
        raw
    }

    /// Send a message, split in full packets when it is long.
    async fn send(&mut self, mut seq: u8, payload: &[u8]) {
        let mut rest = payload;
        loop {
            let take = rest.len().min(0xFF_FFFF);
            let len = (take as u32).to_le_bytes();
            self.stream
                .write_all(&[len[0], len[1], len[2], seq])
                .await
                .unwrap();
            self.stream.write_all(&rest[..take]).await.unwrap();
            rest = &rest[take..];
            seq = seq.wrapping_add(1);
            if take < 0xFF_FFFF {
                break;
            }
        }
    }

    /// Read a whole message, joined across its packets.
    async fn packet(&mut self) -> Vec<u8> {
        let mut whole = Vec::new();
        loop {
            let mut head = [0u8; 4];
            self.stream.read_exact(&mut head).await.unwrap();
            let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
            let at = whole.len();
            whole.resize(at + len, 0);
            self.stream.read_exact(&mut whole[at..]).await.unwrap();
            if len < 0xFF_FFFF {
                return whole;
            }
        }
    }

    fn is_eof(packet: &[u8]) -> bool {
        packet.first() == Some(&0xFE) && packet.len() < 9
    }

    /// The answer to a query or an execution.
    async fn answer(&mut self) -> Answer {
        let first = self.packet().await;
        match first[0] {
            0x00 => Answer::Ok,
            0xFF => Answer::Err(u16::from_le_bytes([first[1], first[2]])),
            _ => {
                // Column definitions, an end marker, then the rows.
                while !Self::is_eof(&self.packet().await) {}
                let mut rows = Vec::new();
                loop {
                    let packet = self.packet().await;
                    if Self::is_eof(&packet) {
                        return Answer::Rows(rows);
                    }
                    if packet[0] == 0xFF {
                        return Answer::Err(u16::from_le_bytes([packet[1], packet[2]]));
                    }
                    rows.push(packet);
                }
            }
        }
    }

    async fn query(&mut self, sql: &str) -> Answer {
        let mut payload = vec![0x03];
        payload.extend_from_slice(sql.as_bytes());
        self.send(0, &payload).await;
        self.answer().await
    }

    /// Prepare a statement: its identifier.
    async fn prepare(&mut self, sql: &str) -> u32 {
        let mut payload = vec![0x16];
        payload.extend_from_slice(sql.as_bytes());
        self.send(0, &payload).await;
        let head = self.packet().await;
        assert_eq!(head[0], 0x00, "prepared: {head:?}");
        let id = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
        let columns = u16::from_le_bytes([head[5], head[6]]);
        let parameters = u16::from_le_bytes([head[7], head[8]]);
        for present in [parameters, columns] {
            if present > 0 {
                while !Self::is_eof(&self.packet().await) {}
            }
        }
        id
    }

    /// Execute a prepared statement with one integer parameter.
    async fn execute(&mut self, statement: u32, parameter: i64) -> Answer {
        let mut payload = vec![0x17];
        payload.extend_from_slice(&statement.to_le_bytes());
        payload.push(0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0); // No parameter is NULL.
        payload.push(1); // The types follow.
        payload.extend_from_slice(&[0x08, 0x00]);
        payload.extend_from_slice(&parameter.to_le_bytes());
        self.send(0, &payload).await;
        self.answer().await
    }
}

/// The binary protocol of prepared statements: prepare, execute with
/// a bound value, close. The journal names the statement at each step
/// and holds its text masked; the bound value is never read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_binary_prepared_statements_on_mysql_and_mariadb() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let mut raw = Raw::connect(door).await;
        assert_eq!(
            raw.query("CREATE TABLE p (id bigint PRIMARY KEY, label varchar(40))")
                .await,
            Answer::Ok
        );
        assert_eq!(
            raw.query("INSERT INTO p VALUES (424242, 'grace@contoso.com')")
                .await,
            Answer::Ok
        );
        let statement = raw.prepare("SELECT label FROM p WHERE id = ?").await;
        let Answer::Rows(rows) = raw.execute(statement, 424_242).await else {
            panic!("{flavor:?}: rows expected");
        };
        assert_eq!(rows.len(), 1, "{flavor:?}");
        // A value that matches nothing: an empty result, not an error.
        assert_eq!(raw.execute(statement, 7).await, Answer::Rows(Vec::new()));
        // Close: no answer; the connection goes on.
        let mut close = vec![0x19];
        close.extend_from_slice(&statement.to_le_bytes());
        raw.send(0, &close).await;
        assert!(matches!(raw.query("SELECT 1").await, Answer::Rows(r) if r.len() == 1));
        raw.send(0, &[0x01]).await;
        proxy.wait_outcomes(1).await;

        let lines = proxy.journals.lock().unwrap()[0].lines();
        let id = statement.to_string();
        let prepared = lines
            .iter()
            .find(|l| l["kind"] == "prepare")
            .expect("prepare");
        assert_eq!(prepared["sql"], "SELECT label FROM p WHERE id = ?");
        assert_eq!(prepared["statement"], id.as_str());
        let executed: Vec<_> = lines.iter().filter(|l| l["kind"] == "execute").collect();
        assert_eq!(executed.len(), 2, "{flavor:?}");
        assert!(executed.iter().all(|l| l["statement"] == id.as_str()));
        assert_eq!(executed[0]["rows"], 1);
        assert_eq!(executed[1]["rows"], 0);
        assert!(
            lines
                .iter()
                .any(|l| l["kind"] == "close" && l["statement"] == id.as_str())
        );
        let text = proxy.journals.lock().unwrap()[0].text();
        for data in ["424242", "grace@contoso.com"] {
            assert!(!text.contains(data), "{flavor:?}: `{data}` in\n{text}");
        }
    }
}

/// Messages longer than one packet, each way: a row of 17 MB comes
/// back whole, and a statement of 17 MB reaches the engine whole. The
/// journal says the long statement was too long to be written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_messages_longer_than_a_packet_on_mysql_and_mariadb() {
    const BIG: usize = 17_000_000;
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let mut raw = Raw::connect(door).await;

        let Answer::Rows(rows) = raw.query(&format!("SELECT REPEAT('x', {BIG})")).await else {
            panic!("{flavor:?}: a row expected");
        };
        assert_eq!(rows.len(), 1);
        // Its length prefix, then the text.
        assert!(
            rows[0].len() > BIG && rows[0].len() < BIG + 16,
            "{}",
            rows[0].len()
        );
        assert!(rows[0][rows[0].len() - BIG..].iter().all(|b| *b == b'x'));

        let statement = format!("SELECT LENGTH('{}')", "y".repeat(BIG));
        let Answer::Rows(rows) = raw.query(&statement).await else {
            panic!("{flavor:?}: a row expected");
        };
        assert_eq!(&rows[0][1..], BIG.to_string().as_bytes(), "{flavor:?}");
        // And the connection still follows what comes after.
        assert!(matches!(raw.query("SELECT 1").await, Answer::Rows(r) if r.len() == 1));
        raw.send(0, &[0x01]).await;
        proxy.wait_outcomes(1).await;

        let lines = proxy.journals.lock().unwrap()[0].lines();
        assert!(
            lines.iter().any(|l| l["sql_omitted"] == "too_long"),
            "{flavor:?}: {lines:#?}"
        );
        assert!(
            !proxy.journals.lock().unwrap()[0]
                .text()
                .contains("yyyyyyyy")
        );
    }
}

/// A command the proxy does not serve is answered by the proxy and
/// does not reach the engine; the connection goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_change_of_user_and_replication_commands_are_not_forwarded() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let mut raw = Raw::connect(door).await;
        // COM_CHANGE_USER to root, COM_BINLOG_DUMP, COM_PROCESS_KILL,
        // COM_SHUTDOWN, the bulk execution of MariaDB.
        for command in [
            b"\x11root\0\0mysql\0".to_vec(),
            vec![0x12, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            vec![0x0C, 1, 0, 0, 0],
            vec![0x08, 0],
            vec![0xFA, 1, 0, 0, 0, 0, 0],
        ] {
            raw.send(0, &command).await;
            let answer = raw.packet().await;
            assert_eq!(answer[0], 0xFF, "{flavor:?} {:#x}", command[0]);
            assert_eq!(u16::from_le_bytes([answer[1], answer[2]]), 1047);
            assert!(String::from_utf8_lossy(&answer).contains("Vauban:"));
        }
        // Still the role of the asset, and still served.
        let Answer::Rows(rows) = raw.query("SELECT CURRENT_USER()").await else {
            panic!("rows expected");
        };
        assert!(
            String::from_utf8_lossy(&rows[0]).contains("app@"),
            "{flavor:?}"
        );
    }
}

// ---------------------------------------------------------------------
// The stop button
// ---------------------------------------------------------------------

/// `KILL QUERY` with the identifier the client was given stops its own
/// statement; the identifier is the proxy's, never the engine's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_kill_query_stops_the_statement_of_its_own_session() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let mut running = Raw::connect(door).await;
        let mut other = Raw::connect(door).await;
        assert_ne!(
            running.connection_id & 0x8000_0000,
            0,
            "an identifier of the proxy"
        );
        let Answer::Rows(rows) = running.query("SELECT CONNECTION_ID()").await else {
            panic!("rows expected");
        };
        let engine_id: u32 = String::from_utf8_lossy(&rows[0][1..]).parse().unwrap();
        assert_ne!(engine_id, running.connection_id);

        let target = running.connection_id;
        let started = std::time::Instant::now();
        let sleeping = tokio::spawn(async move { running.query("SELECT SLEEP(30)").await });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(
            other.query(&format!("KILL QUERY {target}")).await,
            Answer::Ok
        );
        let outcome = sleeping.await.unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{flavor:?}"
        );
        // MySQL returns the row of an interrupted sleep; MariaDB an
        // error. Either way the statement was stopped.
        assert!(
            matches!(outcome, Answer::Rows(_) | Answer::Err(1317)),
            "{flavor:?}: {outcome:?}"
        );
        // The console that asked still serves.
        assert!(matches!(other.query("SELECT 1").await, Answer::Rows(_)));
        // The statement is in the journal of who sent it, without the
        // identifier.
        other.send(0, &[0x01]).await;
        // Both consoles have ended: their journals are whole.
        proxy.wait_outcomes(2).await;
        let journals = proxy.journals.lock().unwrap().clone();
        assert!(
            journals
                .iter()
                .any(|j| j.text().contains("\"sql\":\"KILL QUERY ?\"")),
            "{flavor:?}"
        );
    }
}

/// Another user with the right identifier, an identifier that is not
/// the proxy's (the engine's own), and one that is stale: answered
/// "unknown thread" by the proxy, and the statement goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_kill_from_another_user_or_with_a_foreign_identifier_reaches_nothing() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let alice = proxy.door("u-alice").await;
        let bob = proxy.door("u-bob").await;
        let mut victim = Raw::connect(alice).await;
        let mut same_user = Raw::connect(alice).await;
        let mut other_user = Raw::connect(bob).await;
        let ended = Raw::connect(alice).await;
        let stale = ended.connection_id;
        drop(ended);
        for _ in 0..200 {
            if proxy.live_connections() == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let Answer::Rows(rows) = victim.query("SELECT CONNECTION_ID()").await else {
            panic!("rows expected");
        };
        let engine_id = String::from_utf8_lossy(&rows[0][1..]).to_string();
        let target = victim.connection_id;

        let started = std::time::Instant::now();
        let sleeping = tokio::spawn(async move { victim.query("SELECT SLEEP(3)").await });
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        // Bob, with Alice's exact identifier, in both forms.
        for statement in [format!("KILL QUERY {target}"), format!("KILL {target}")] {
            assert_eq!(
                other_user.query(&statement).await,
                Answer::Err(1094),
                "{flavor:?}"
            );
        }
        // Alice herself, with the engine's identifier and a stale one.
        for id in [engine_id, stale.to_string(), "1".to_string()] {
            assert_eq!(
                same_user.query(&format!("KILL QUERY {id}")).await,
                Answer::Err(1094),
                "{flavor:?} {id}"
            );
        }
        let outcome = sleeping.await.unwrap();
        assert!(
            matches!(outcome, Answer::Rows(_)),
            "{flavor:?}: {outcome:?}"
        );
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(2800),
            "{flavor:?}: the sleep ran to its end"
        );
    }
}

/// The limit the decision record states, measured: users of one asset
/// share its SQL role, and the engine lets connections of one account
/// see and stop each other. A `KILL` built by a statement is run by
/// the engine with the rights of the role; the proxy does not claim
/// to refuse it. What it guarantees is that the statements are in the
/// journal of who sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limit_kill_built_by_a_statement_is_the_engine_rule_and_is_journaled() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let alice = proxy.door("u-alice").await;
        let bob = proxy.door("u-bob").await;
        let mut victim = Raw::connect(alice).await;
        let mut other = Raw::connect(bob).await;

        let started = std::time::Instant::now();
        let sleeping = tokio::spawn(async move { victim.query("SELECT SLEEP(30)").await });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // The other user reads the statement of the first: visible.
        let Answer::Rows(rows) = other
            .query("SELECT ID FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT SLEEP%'")
            .await
        else {
            panic!("{flavor:?}: rows expected");
        };
        assert_eq!(
            rows.len(),
            1,
            "{flavor:?}: the statement of the other user is visible"
        );
        let engine_id = String::from_utf8_lossy(&rows[0][1..]).to_string();
        // The identifier as a literal is refused by the proxy...
        assert_eq!(
            other.query(&format!("KILL QUERY {engine_id}")).await,
            Answer::Err(1094)
        );
        // ... and the same built by a statement is the engine's to run.
        assert_eq!(
            other
                .query(&format!("SET @k = CONCAT('KILL QUERY ', {engine_id} + 0)"))
                .await,
            Answer::Ok
        );
        assert_eq!(other.query("PREPARE k FROM @k").await, Answer::Ok);
        assert_eq!(other.query("EXECUTE k").await, Answer::Ok);
        let outcome = sleeping.await.unwrap();
        assert!(
            matches!(outcome, Answer::Rows(_) | Answer::Err(1317)),
            "{flavor:?}: {outcome:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{flavor:?}: the engine stopped the statement"
        );

        other.send(0, &[0x01]).await;
        proxy.wait_outcomes(2).await;
        let journals = proxy.journals.lock().unwrap().clone();
        let texts: Vec<String> = journals.iter().map(|j| j.text()).collect();
        let by_bob = texts
            .iter()
            .find(|t| t.contains("PREPARE k FROM @k"))
            .expect("the journal of who stopped it");
        assert!(
            by_bob.contains("\"user_id\":\"u-bob\""),
            "{flavor:?}: {by_bob}"
        );
        assert!(by_bob.contains("EXECUTE k"), "{flavor:?}");
        assert!(
            by_bob.contains("CONCAT('?', ? + ?)"),
            "{flavor:?}: {by_bob}"
        );
    }
}

/// A parameter sent ahead of its execution in pieces, then a reset of
/// the statement: the two commands of the binary protocol that have
/// no answer or an answer of their own. The data sent ahead is never
/// in the journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_long_data_and_statement_reset_on_mysql_and_mariadb() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let door = proxy.door("u-alice").await;
        let mut raw = Raw::connect(door).await;
        let statement = raw.prepare("SELECT LENGTH(?)").await;
        // Two pieces for parameter 0: no answer to either.
        for piece in ["S3CR3T-first-", "S3CR3T-second"] {
            let mut long = vec![0x18];
            long.extend_from_slice(&statement.to_le_bytes());
            long.extend_from_slice(&0u16.to_le_bytes());
            long.extend_from_slice(piece.as_bytes());
            raw.send(0, &long).await;
        }
        // The execution declares the type and carries no value.
        let mut execute = vec![0x17];
        execute.extend_from_slice(&statement.to_le_bytes());
        execute.push(0);
        execute.extend_from_slice(&1u32.to_le_bytes());
        execute.extend_from_slice(&[0, 1, 0xFB, 0x00]);
        raw.send(0, &execute).await;
        let Answer::Rows(rows) = raw.answer().await else {
            panic!("{flavor:?}: a row expected");
        };
        // A binary row: header, null bitmap, then the integer 26.
        assert_eq!(rows.len(), 1, "{flavor:?}");
        assert_eq!(rows[0][2], 26, "{flavor:?}: {:?}", rows[0]);

        // Reset: an OK of its own, and the statement is still there.
        let mut reset = vec![0x1A];
        reset.extend_from_slice(&statement.to_le_bytes());
        raw.send(0, &reset).await;
        assert_eq!(raw.packet().await[0], 0x00, "{flavor:?}");
        assert!(matches!(raw.query("SELECT 1").await, Answer::Rows(r) if r.len() == 1));
        raw.send(0, &[0x01]).await;
        proxy.wait_outcomes(1).await;
        let text = proxy.journals.lock().unwrap()[0].text();
        assert!(!text.contains("S3CR3T"), "{flavor:?}: {text}");
        assert!(text.contains("SELECT LENGTH(?)"), "{flavor:?}: {text}");
    }
}

// ---------------------------------------------------------------------
// The test of a route, asked from the page of an asset
// ---------------------------------------------------------------------

/// The test opens the route and signs in as the role, on the three
/// routes, and leaves nothing behind: no journal, no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_route_test_signs_in_on_the_three_routes() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        for mode in DbRouteMode::ALL {
            let gateway = match mode {
                DbRouteMode::DirectTls => None,
                _ => Some(Gateway::start().await),
            };
            let proxy = Proxy::new(Asset::of(&cluster, mode, gateway.as_ref()));
            // Twice: the first sign-in of an account is not the second.
            for _ in 0..2 {
                assert_eq!(proxy.probe().await, Ok(()), "{flavor:?} {mode:?}");
            }
            assert!(proxy.journals.lock().unwrap().is_empty());
            assert!(proxy.outcomes.lock().unwrap().is_empty());
        }
    }
}

/// What a connection would be refused for, the test says with the
/// same code, and the password is not decrypted for an engine that
/// was not verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_test_names_what_refuses() {
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let asset = || Asset::of(&cluster, DbRouteMode::DirectTls, None);
        let mut wrong_name = asset();
        wrong_name.tls_server_name = "db02.contoso.com".into();
        let mut wrong_pin = asset();
        wrong_pin.tls_cert_pin = Some("00".repeat(32));
        let mut no_ca = asset();
        no_ca.tls_ca_pem = None;
        for (asset, code) in [
            (wrong_name, "tls_name_mismatch"),
            (wrong_pin, "tls_pin_mismatch"),
            (no_ca, "tls_unknown_issuer"),
        ] {
            let proxy = Proxy::new(asset);
            assert_eq!(proxy.probe().await, Err(code), "{flavor:?}");
            assert!(
                proxy.vault.asked.lock().unwrap().is_empty(),
                "{flavor:?} {code}"
            );
        }
        let mut wrong_password = asset();
        wrong_password.password = Some("not-the-password".into());
        assert_eq!(
            Proxy::new(wrong_password).probe().await,
            Err("my_engine_refused"),
            "{flavor:?}"
        );
    }
}

/// Many consoles at once, each with a statement of its own: every
/// one is served, and each journal holds the statements of its own
/// connection and of no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn battle_parallel_sessions_each_get_their_own_journal() {
    const SESSIONS: usize = 12;
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
        let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
        let mut running = Vec::new();
        for n in 0..SESSIONS {
            let (proxy, cluster) = (Arc::clone(&proxy), Arc::clone(&cluster));
            running.push(tokio::spawn(async move {
                let door = proxy.door(&format!("u-{n}")).await;
                let script = format!("SELECT {n} AS battle_marker_{n}, SLEEP(0.2);\n");
                client(&cluster, door, ROLE, &[DATABASE], &script).await
            }));
        }
        for (n, session) in running.into_iter().enumerate() {
            let (ok, out, err) = session.await.unwrap();
            assert!(ok, "{flavor:?} session {n}: {err}");
            assert!(
                out.contains(&n.to_string()),
                "{flavor:?} session {n}: {out}"
            );
        }
        let outcomes = proxy.wait_outcomes(SESSIONS).await;
        assert!(outcomes.iter().all(|o| o.end == DbSessionEnd::ClientClosed));
        let journals = proxy.journals.lock().unwrap().clone();
        assert_eq!(journals.len(), SESSIONS, "{flavor:?}");
        for n in 0..SESSIONS {
            let marker = format!("battle_marker_{n},");
            let holders: Vec<_> = journals
                .iter()
                .filter(|j| j.text().contains(&marker))
                .collect();
            assert_eq!(
                holders.len(),
                1,
                "{flavor:?}: marker {n} is in one journal exactly"
            );
            let text = holders[0].text();
            assert!(text.contains(&format!("\"user_id\":\"u-{n}\"")), "{text}");
            assert_eq!(text.matches("battle_marker_").count(), 1, "{text}");
        }
        assert_eq!(proxy.live_connections(), 0, "{flavor:?}");
    }
}
