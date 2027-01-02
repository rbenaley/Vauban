//! The PostgreSQL adapter between a real `psql` and a real PostgreSQL
//! server, over each of the three routes.
//!
//! Each test starts a server of its own in a temporary directory. On
//! a host without PostgreSQL the tests return without running.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg;

use std::sync::Arc;

use pg::{
    Asset, Cluster, DATABASE, Gateway, MD5_PASSWORD, MD5_ROLE, Proxy, ROLE, SERVER_NAME, psql,
};
use shared::messages::{DbRouteMode, DbSessionEnd};
use vauban_proxy_db::postgres::tracker::{CopyDirection, Kind, Status};

/// The connection string of a SQL tab: the role of the asset, no
/// password, no TLS of its own.
fn tab() -> String {
    format!("user={ROLE} dbname={DATABASE} sslmode=disable")
}

const SCRIPT: &str = "\
CREATE TABLE t (id int PRIMARY KEY, label text);
BEGIN;
INSERT INTO t VALUES (1, 'one'), (2, 'two');
SELECT count(*) FROM t;
ROLLBACK;
SELECT count(*) FROM t;
SELECT 1/0;
SELECT 'after-error';
INSERT INTO t VALUES (3, 'three');
SELECT $1::int + 1 AS n \\bind 41 \\g
SELECT label FROM t WHERE id = $1 \\bind 3 \\g
SELECT count(*) FROM generate_series(1, 200000) g;
";

/// What a client sees of [`SCRIPT`], on any route.
fn assert_script(out: &str, err: &str) {
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            "CREATE TABLE",
            "BEGIN",
            "INSERT 0 2",
            "2",
            "ROLLBACK",
            "0",
            "after-error",
            "INSERT 0 1",
            "42",
            "three",
            "200000"
        ],
        "stdout: {out}\nstderr: {err}"
    );
    assert!(err.contains("division by zero"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_direct_tls_queries_transactions_errors_and_prepared_statements() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;

    // `sslmode=prefer`: the client asks for TLS first and is told no.
    let conninfo = format!("user={ROLE} dbname={DATABASE} sslmode=prefer");
    let (ok, out, err) = psql(&cluster, door, &conninfo, SCRIPT).await;
    assert!(ok, "{err}");
    assert_script(&out, &err);

    let outcomes = proxy.wait_outcomes(1).await;
    assert_eq!(outcomes[0].end, DbSessionEnd::ClientClosed);
    assert!(outcomes[0].bytes_to_engine > 300 && outcomes[0].bytes_to_client > 300);
    assert_eq!(proxy.live_connections(), 0);

    // One socket, to the asset, and the engine saw a TLS connection of
    // the role of the asset.
    assert_eq!(
        *proxy.dial.asked.lock().unwrap(),
        vec![(SERVER_NAME.to_string(), cluster.port)]
    );
    let log = cluster.log();
    assert!(
        log.contains(&format!("user={ROLE} database={DATABASE}")),
        "{log}"
    );
    assert!(log.contains("SSL enabled"), "{log}");
    assert_eq!(
        *proxy.vault.asked.lock().unwrap(),
        vec![format!("v1:{}", pg::ROLE_PASSWORD)]
    );

    // What the tracker reported: every statement once, the failed one
    // with its code, the prepared ones step by step, and no text.
    let events = proxy.take_events();
    let queries: Vec<_> = events.iter().filter(|e| e.kind == Kind::Query).collect();
    assert_eq!(queries.len(), 10, "{events:#?}");
    assert!(
        events.iter().all(|e| e.status != Status::Unknown),
        "{events:#?}"
    );
    let failed: Vec<_> = events
        .iter()
        .filter(|e| e.status == Status::Error)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].code, Some(*b"22012"));
    assert_eq!(
        events.iter().filter(|e| e.kind == Kind::Execute).count(),
        2,
        "two prepared executions"
    );
    assert_eq!(events.last().unwrap().rows, Some(1));
    let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    assert_eq!(seqs, sorted, "events are in the order of the statements");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ssh_loopback_reaches_the_engine_without_sql_tls() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let gateway = Gateway::start().await;
    let proxy = Proxy::new(Asset::of(
        &cluster,
        DbRouteMode::SshLoopback,
        Some(&gateway),
    ));
    let door = proxy.door("u-alice").await;

    let (ok, out, err) = psql(&cluster, door, &tab(), SCRIPT).await;
    assert!(ok, "{err}");
    assert_script(&out, &err);
    proxy.wait_outcomes(1).await;

    // The only socket asked for is the gateway's; the gateway was
    // asked for the loopback of its own host.
    assert_eq!(
        *proxy.dial.asked.lock().unwrap(),
        vec![("gw.contoso.com".to_string(), gateway.port)]
    );
    assert_eq!(
        *gateway.seen.destinations.lock().unwrap(),
        vec![("127.0.0.1".to_string(), u32::from(cluster.port))]
    );
    // And the engine saw a connection without TLS, as this route is.
    let log = cluster.log();
    assert!(
        log.contains(&format!("user={ROLE} database={DATABASE}")),
        "{log}"
    );
    assert!(!log.contains("SSL enabled"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ssh_tls_reaches_the_engine_under_tls_through_the_gateway() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let gateway = Gateway::start().await;
    let mut asset = Asset::of(&cluster, DbRouteMode::SshTls, Some(&gateway));
    asset.tls_cert_pin = Some(cluster.cert_pin.clone());
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;

    let (ok, out, err) = psql(&cluster, door, &tab(), SCRIPT).await;
    assert!(ok, "{err}");
    assert_script(&out, &err);
    proxy.wait_outcomes(1).await;

    assert_eq!(
        *gateway.seen.destinations.lock().unwrap(),
        vec![(SERVER_NAME.to_string(), u32::from(cluster.port))]
    );
    assert!(cluster.log().contains("SSL enabled"));
}

/// COPY in both directions: the client gets and sends its rows, and
/// the tracker reports direction, volume and hash, never the rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_copy_in_and_out_with_volume_and_hash() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;

    let script = "\
CREATE TABLE c (id int, label text);
COPY c FROM STDIN;
1\tone
2\ttwo
3\tthree
\\.
COPY c TO STDOUT;
SELECT count(*) FROM c;
";
    let (ok, out, err) = psql(&cluster, door, &tab(), script).await;
    assert!(ok, "{err}");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        vec![
            "CREATE TABLE",
            "COPY 3",
            "1\tone",
            "2\ttwo",
            "3\tthree",
            "3"
        ],
        "{out}\n{err}"
    );
    proxy.wait_outcomes(1).await;

    let events = proxy.take_events();
    let copies: Vec<_> = events.iter().filter_map(|e| e.copy).collect();
    assert_eq!(copies.len(), 2, "{events:#?}");
    let data = b"1\tone\n2\ttwo\n3\tthree\n";
    for (copy, direction) in copies.iter().zip([CopyDirection::In, CopyDirection::Out]) {
        assert_eq!(copy.direction, direction);
        let sent = pg::as_copied(data);
        let sent = match direction {
            CopyDirection::In => &sent[..],
            CopyDirection::Out => &sent[..1],
        };
        let said = (copy.bytes, copy.blake3);
        assert!(
            sent.iter()
                .any(|s| said == (s.len() as u64, *blake3::hash(s).as_bytes())),
            "{copy:?}"
        );
    }
    assert!(events.iter().all(|e| e.status == Status::Ok), "{events:#?}");
}

/// The engine proves another name than the asset's, or another
/// certificate than the pinned one: the client is refused with the
/// proxy's code, the role never authenticates, and nothing is tried
/// in clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_name_mismatch_is_rejected() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.tls_server_name = "db02.contoso.com".into();
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;

    let (ok, out, err) = psql(&cluster, door, &tab(), "SELECT 1;").await;
    assert!(!ok && out.is_empty());
    assert!(err.contains("tls_name_mismatch"), "{err}");
    let outcomes = proxy.wait_outcomes(1).await;
    assert_eq!(outcomes[0].end, DbSessionEnd::EngineIdentityRefused);
    assert_no_login_and_no_clear_attempt(&cluster, &proxy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_pin_mismatch_is_rejected() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.tls_cert_pin = Some("00".repeat(32));
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;

    let (ok, _, err) = psql(&cluster, door, &tab(), "SELECT 1;").await;
    assert!(!ok);
    assert!(err.contains("tls_pin_mismatch"), "{err}");
    proxy.wait_outcomes(1).await;
    assert_no_login_and_no_clear_attempt(&cluster, &proxy);

    // An unknown issuer: the CA of another estate.
    let other = Cluster::start().map(Arc::new).unwrap();
    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.tls_ca_pem = Some(other.ca_pem.clone());
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;
    let (ok, _, err) = psql(&cluster, door, &tab(), "SELECT 1;").await;
    assert!(!ok);
    assert!(err.contains("tls_unknown_issuer"), "{err}");
    proxy.wait_outcomes(1).await;
    assert_no_login_and_no_clear_attempt(&cluster, &proxy);
}

/// After a TLS refusal: the role of the asset never logged in, the
/// proxy asked for exactly one socket, and the password of the role
/// was never decrypted.
fn assert_no_login_and_no_clear_attempt(cluster: &Cluster, proxy: &Proxy) {
    let log = cluster.log();
    assert!(
        !log.contains(&format!("user={ROLE}")),
        "the role must not reach authentication: {log}"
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

/// The tunnel gives the role of the asset and its database, nothing
/// else: another role, another database, a replication connection and
/// a startup option are refused before the engine is told anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_other_role_database_and_startup_options_are_refused() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;

    let cases = [
        (
            format!("user=postgres dbname={DATABASE} sslmode=disable"),
            "role of the asset",
        ),
        (
            format!("user={ROLE} dbname=postgres sslmode=disable"),
            "database of the asset",
        ),
        (
            format!("user={ROLE} dbname={DATABASE} sslmode=disable replication=database"),
            "replication",
        ),
        (
            format!("user={ROLE} dbname={DATABASE} sslmode=disable options='-c role=postgres'"),
            "\"options\" is not served",
        ),
    ];
    for (conninfo, expected) in &cases {
        let (ok, out, err) = psql(&cluster, door, conninfo, "SELECT current_user;").await;
        assert!(!ok && out.is_empty(), "{conninfo}: {out}");
        assert!(
            err.contains("Vauban:") && err.contains(expected),
            "{conninfo}: {err}"
        );
    }
    let outcomes = proxy.wait_outcomes(cases.len()).await;
    assert!(
        outcomes
            .iter()
            .all(|o| o.end == DbSessionEnd::EngineRefused)
    );
    // Nobody authenticated on the engine over the network, as any
    // role: the only logins are the test's own, on the local socket.
    let log = cluster.log();
    assert!(
        log.lines()
            .filter(|l| l.contains("connection authenticated"))
            .all(|l| l.contains("method=trust")),
        "{log}"
    );
    assert!(proxy.vault.asked.lock().unwrap().is_empty());
}

/// A role whose engine asks for MD5, and an asset whose stored
/// password is wrong: the first works, the second is refused with the
/// proxy's words and code, never the engine's text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_md5_role_and_a_wrong_asset_password() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.role = MD5_ROLE.into();
    asset.password = Some(MD5_PASSWORD.into());
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;
    let conninfo = format!("user={MD5_ROLE} dbname={DATABASE} sslmode=disable");
    let (ok, out, err) = psql(&cluster, door, &conninfo, "SELECT current_user;").await;
    assert!(ok, "{err}");
    assert_eq!(out.trim(), MD5_ROLE);

    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.password = Some("not-the-password".into());
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;
    let (ok, _, err) = psql(&cluster, door, &tab(), "SELECT 1;").await;
    assert!(!ok);
    assert!(
        err.contains("Vauban:") && err.contains("pg_engine_refused"),
        "{err}"
    );
    assert!(
        !err.contains("password authentication failed"),
        "the engine's own text is not relayed: {err}"
    );
    let outcomes = proxy.wait_outcomes(1).await;
    assert_eq!(outcomes[0].end, DbSessionEnd::EngineRefused);

    // An asset without a stored password.
    let mut asset = Asset::of(&cluster, DbRouteMode::DirectTls, None);
    asset.password = None;
    let proxy = Proxy::new(asset);
    let door = proxy.door("u-alice").await;
    let (ok, _, err) = psql(&cluster, door, &tab(), "SELECT 1;").await;
    assert!(!ok);
    assert!(err.contains("pg_engine_no_password"), "{err}");
}

// ---------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------

/// A minimal client of the protocol, to hold the cancel pair a real
/// client keeps to itself.
struct RawClient {
    stream: tokio::net::TcpStream,
    process_id: i32,
    secret_key: i32,
}

impl RawClient {
    async fn connect(door: std::net::SocketAddr) -> Self {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect(door).await.unwrap();
        let mut body = Vec::new();
        for text in ["user", ROLE, "database", DATABASE] {
            body.extend_from_slice(text.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut packet = (body.len() as u32 + 8).to_be_bytes().to_vec();
        packet.extend_from_slice(&196_608u32.to_be_bytes());
        packet.extend_from_slice(&body);
        stream.write_all(&packet).await.unwrap();
        let mut client = Self {
            stream,
            process_id: 0,
            secret_key: 0,
        };
        loop {
            let (tag, body) = client.message().await;
            match tag {
                b'K' => {
                    client.process_id = i32::from_be_bytes(body[..4].try_into().unwrap());
                    client.secret_key = i32::from_be_bytes(body[4..8].try_into().unwrap());
                }
                b'Z' => return client,
                b'E' => panic!("startup refused: {}", String::from_utf8_lossy(&body)),
                _ => {}
            }
        }
    }

    async fn message(&mut self) -> (u8, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head).await.unwrap();
        let len = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize - 4;
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).await.unwrap();
        (head[0], body)
    }

    async fn query(&mut self, sql: &str) {
        use tokio::io::AsyncWriteExt;
        let mut message = vec![b'Q'];
        message.extend_from_slice(&(sql.len() as u32 + 5).to_be_bytes());
        message.extend_from_slice(sql.as_bytes());
        message.push(0);
        self.stream.write_all(&message).await.unwrap();
    }

    /// Read up to `ReadyForQuery`: the SQLSTATE of an error, if any.
    async fn outcome(&mut self) -> Option<String> {
        let mut code = None;
        loop {
            let (tag, body) = self.message().await;
            match tag {
                b'E' => {
                    code = body
                        .split(|b| *b == 0)
                        .find(|f| f.first() == Some(&b'C'))
                        .map(|f| String::from_utf8_lossy(&f[1..]).to_string());
                }
                b'Z' => return code,
                _ => {}
            }
        }
    }
}

/// Send a cancel request through a door, as a client's stop button.
async fn send_cancel(door: std::net::SocketAddr, process_id: i32, secret_key: i32) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(door).await.unwrap();
    let mut packet = 16u32.to_be_bytes().to_vec();
    packet.extend_from_slice(&80_877_102u32.to_be_bytes());
    packet.extend_from_slice(&process_id.to_be_bytes());
    packet.extend_from_slice(&secret_key.to_be_bytes());
    stream.write_all(&packet).await.unwrap();
    // The server answers nothing and closes.
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        stream.read_to_end(&mut rest),
    )
    .await;
    assert!(rest.is_empty(), "a cancel request gets no answer");
}

/// The stop button of a client: its own statement is cancelled, its
/// other console goes on, and the pair it holds is the proxy's, not
/// the engine's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_cancel_stops_the_statement_of_its_own_session() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;

    let mut running = RawClient::connect(door).await;
    let mut other = RawClient::connect(door).await;
    assert_eq!(proxy.live_connections(), 2);

    // The pair shown to the client is not a backend of the engine.
    let engine_pids = cluster.admin(&format!(
        "SELECT string_agg(pid::text, ',') FROM pg_stat_activity WHERE usename = '{ROLE}'"
    ));
    assert!(
        !engine_pids
            .split(',')
            .any(|pid| pid == running.process_id.to_string()),
        "the engine's process identifier must not reach the client"
    );

    running.query("SELECT pg_sleep(30)").await;
    other.query("SELECT pg_sleep(2)").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    send_cancel(door, running.process_id, running.secret_key).await;

    let started = std::time::Instant::now();
    assert_eq!(running.outcome().await.as_deref(), Some("57014"));
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    // The other console of the same user was not touched.
    assert_eq!(other.outcome().await, None);
    // And the cancelled one still serves.
    running.query("SELECT 1").await;
    assert_eq!(running.outcome().await, None);
}

/// Another user who learned the pair, a pair that is wrong, and a
/// pair of a session that ended: the statement goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_cancel_from_another_user_or_with_a_stale_pair_reaches_nothing() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let alice = proxy.door("u-alice").await;
    let bob = proxy.door("u-bob").await;

    let mut victim = RawClient::connect(alice).await;
    let ended = RawClient::connect(alice).await;
    let stale = (ended.process_id, ended.secret_key);
    drop(ended);
    for _ in 0..200 {
        if proxy.live_connections() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(proxy.live_connections(), 1);

    victim.query("SELECT pg_sleep(3)").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let sockets_before = proxy.dial.asked.lock().unwrap().len();

    // Bob, with Alice's exact pair, through his own tunnel.
    send_cancel(bob, victim.process_id, victim.secret_key).await;
    // Alice's door, wrong key; then the pair of the ended session.
    send_cancel(alice, victim.process_id, victim.secret_key.wrapping_add(1)).await;
    send_cancel(alice, stale.0, stale.1).await;

    // The statement ran to its end.
    assert_eq!(victim.outcome().await, None);
    // None of those requests was authorized anything: no socket was
    // asked for, no session was created, and the engine was sent
    // nothing.
    assert_eq!(proxy.dial.asked.lock().unwrap().len(), sockets_before);
    assert_eq!(proxy.technical.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        proxy
            .refused_first
            .load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    assert!(
        !cluster.log().contains("canceling statement"),
        "{}",
        cluster.log()
    );
}

// ---------------------------------------------------------------------
// The journal
// ---------------------------------------------------------------------

/// What a real session leaves in its journal: every statement, masked;
/// the transaction and how it ended; the copies with their volume and
/// hash; and nothing of the data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_journal_holds_the_shape_of_the_session_and_none_of_its_data() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;
    let script = "\
CREATE TABLE people (id int PRIMARY KEY, email text, salary numeric);
BEGIN;
INSERT INTO people VALUES (1, 'ada@contoso.com', 98765.43);
UPDATE people SET salary = 123456.78 WHERE email = 'ada@contoso.com'; -- raise for ada
COMMIT;
BEGIN;
DELETE FROM people WHERE id = 1;
ROLLBACK;
SELECT email FROM people WHERE id = $1 \\bind 1 \\g
SELECT 1/0;
COPY people FROM STDIN;
2\tgrace@contoso.com\t55555.55
\\.
COPY people TO STDOUT;
DO $body$ BEGIN PERFORM 'hidden-in-dollar-quotes'; END $body$;
";
    let (ok, out, err) = psql(&cluster, door, &tab(), script).await;
    assert!(ok, "{err}");
    assert!(
        out.contains("ada@contoso.com"),
        "the client got its data: {out}"
    );
    proxy.wait_outcomes(1).await;

    let sink = proxy.journals.lock().unwrap()[0].clone();
    let text = sink.text();
    // None of the data, in any form: constants, comments, rows, copy.
    for data in [
        "ada@contoso.com",
        "grace@contoso.com",
        "98765",
        "123456",
        "55555",
        "raise for ada",
        "hidden-in-dollar-quotes",
        pg::ROLE_PASSWORD,
    ] {
        assert!(!text.contains(data), "`{data}` is in the journal:\n{text}");
    }

    let lines = sink.lines();
    assert_eq!(lines[0]["format"], "postgres-jsonl-v1");
    assert_eq!(lines[0]["route"], "direct_tls");
    assert_eq!(lines[0]["role"], pg::ROLE);
    assert_eq!(lines[0]["database"], pg::DATABASE);
    let sql: Vec<&str> = lines.iter().filter_map(|l| l["sql"].as_str()).collect();
    for expected in [
        "CREATE TABLE people (id int PRIMARY KEY, email text, salary numeric);",
        "INSERT INTO people VALUES (?, '?', ?);",
        "UPDATE people SET salary = ? WHERE email = '?';",
        "DELETE FROM people WHERE id = ?;",
        "SELECT email FROM people WHERE id = $1",
        "SELECT ?/?;",
        "COPY people FROM STDIN;",
        "COPY people TO STDOUT;",
        "DO '?';",
    ] {
        assert!(
            sql.iter().any(|s| s.trim() == expected),
            "missing `{expected}` in {sql:#?}"
        );
    }
    // The transactions: a commit and a rollback, each after a begin,
    // told by the engine and not by the statements.
    let tx: Vec<&str> = lines
        .iter()
        .filter(|l| l["kind"] == "tx")
        .filter_map(|l| l["event"].as_str())
        .collect();
    assert_eq!(tx, vec!["begin", "commit", "begin", "rollback"]);
    // The failed statement, with its code.
    let failed: Vec<_> = lines.iter().filter(|l| l["status"] == "error").collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["code"], "22012");
    // The copies: direction, volume, hash; never the rows.
    let copies: Vec<_> = lines.iter().filter(|l| l["kind"] == "copy").collect();
    assert_eq!(copies.len(), 2, "{lines:#?}");
    assert_eq!(copies[0]["direction"], "in");
    assert_eq!(copies[1]["direction"], "out");
    let row = b"2\tgrace@contoso.com\t55555.55\n";
    let sent = pg::as_copied(row);
    assert!(
        sent.iter().any(|s| copies[0]["bytes"] == s.len() as u64
            && copies[0]["blake3"] == blake3::hash(s).to_hex().to_string()),
        "{:?}",
        copies[0]
    );
    // Sequence numbers never go back, and the last line is the end.
    let seqs: Vec<u64> = lines.iter().filter_map(|l| l["seq"].as_u64()).collect();
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    assert_eq!(seqs, sorted);
    let last = lines.last().unwrap();
    assert_eq!(last["kind"], "end");
    assert_eq!(last["cause"], "client_closed");
}

/// A session cut while a transaction is open: the journal does not
/// invent how it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_journal_of_a_cut_session_says_the_transaction_outcome_is_unknown() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let door = proxy.door("u-alice").await;
    let mut client = RawClient::connect(door).await;
    client.query("BEGIN").await;
    assert_eq!(client.outcome().await, None);
    client.query("CREATE TABLE cut (id int)").await;
    assert_eq!(client.outcome().await, None);
    client.query("SELECT pg_sleep(30)").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // The client vanishes in the middle of a statement.
    drop(client);
    proxy.wait_outcomes(1).await;

    let lines = proxy.journals.lock().unwrap()[0].lines();
    let tx: Vec<&str> = lines
        .iter()
        .filter(|l| l["kind"] == "tx")
        .filter_map(|l| l["event"].as_str())
        .collect();
    assert_eq!(tx, vec!["begin", "unknown"]);
    // The statement that got no answer is there, as unknown.
    let pending: Vec<_> = lines.iter().filter(|l| l["status"] == "unknown").collect();
    assert_eq!(pending.len(), 1, "{lines:#?}");
    assert_eq!(pending[0]["sql"], "SELECT pg_sleep(?)");
}

// ---------------------------------------------------------------------
// The test of a route, asked from the page of an asset
// ---------------------------------------------------------------------

/// The test opens the route and signs in as the role, on the three
/// routes, and leaves nothing behind: no journal, no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_route_test_signs_in_on_the_three_routes() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    for mode in DbRouteMode::ALL {
        let gateway = match mode {
            DbRouteMode::DirectTls => None,
            _ => Some(Gateway::start().await),
        };
        let proxy = Proxy::new(Asset::of(&cluster, mode, gateway.as_ref()));
        assert_eq!(proxy.probe().await, Ok(()), "{mode:?}");
        assert!(proxy.journals.lock().unwrap().is_empty());
        assert!(proxy.outcomes.lock().unwrap().is_empty());
    }
}

/// What a connection would be refused for, the test says with the
/// same code, and the password is not decrypted for an engine that
/// was not verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_test_names_what_refuses() {
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let asset = || Asset::of(&cluster, DbRouteMode::DirectTls, None);
    let mut wrong_name = asset();
    wrong_name.tls_server_name = "db02.contoso.com".into();
    let mut wrong_pin = asset();
    wrong_pin.tls_cert_pin = Some("00".repeat(32));
    for (asset, code) in [
        (wrong_name, "tls_name_mismatch"),
        (wrong_pin, "tls_pin_mismatch"),
    ] {
        let proxy = Proxy::new(asset);
        assert_eq!(proxy.probe().await, Err(code));
        assert!(proxy.vault.asked.lock().unwrap().is_empty(), "{code}");
    }
    let mut wrong_password = asset();
    wrong_password.password = Some("not-the-password".into());
    assert_eq!(
        Proxy::new(wrong_password).probe().await,
        Err("pg_engine_refused")
    );
}

/// Many consoles at once, each with a statement of its own: every
/// one is served, and each journal holds the statements of its own
/// connection and of no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn battle_parallel_sessions_each_get_their_own_journal() {
    const SESSIONS: usize = 12;
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };
    let proxy = Proxy::new(Asset::of(&cluster, DbRouteMode::DirectTls, None));
    let conninfo = format!("user={ROLE} dbname={DATABASE} sslmode=disable");
    let mut running = Vec::new();
    for n in 0..SESSIONS {
        let (proxy, cluster, conninfo) =
            (Arc::clone(&proxy), Arc::clone(&cluster), conninfo.clone());
        running.push(tokio::spawn(async move {
            let door = proxy.door(&format!("u-{n}")).await;
            let script = format!("SELECT {n} AS battle_marker_{n}, pg_sleep(0.2);\n");
            psql(&cluster, door, &conninfo, &script).await
        }));
    }
    for (n, session) in running.into_iter().enumerate() {
        let (ok, out, err) = session.await.unwrap();
        assert!(ok, "session {n}: {err}");
        assert!(out.contains(&n.to_string()), "session {n}: {out}");
    }
    let outcomes = proxy.wait_outcomes(SESSIONS).await;
    assert!(outcomes.iter().all(|o| o.end == DbSessionEnd::ClientClosed));
    let journals = proxy.journals.lock().unwrap().clone();
    assert_eq!(journals.len(), SESSIONS);
    for n in 0..SESSIONS {
        let marker = format!("battle_marker_{n},");
        let holders: Vec<_> = journals
            .iter()
            .filter(|j| j.text().contains(&marker))
            .collect();
        assert_eq!(holders.len(), 1, "marker {n} is in one journal exactly");
        let text = holders[0].text();
        assert!(text.contains(&format!("\"user_id\":\"u-{n}\"")), "{text}");
        assert_eq!(text.matches("battle_marker_").count(), 1, "{text}");
    }
    assert_eq!(proxy.live_connections(), 0);
}
