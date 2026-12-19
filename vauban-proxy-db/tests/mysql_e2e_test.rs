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
