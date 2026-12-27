//! `vauban-supervisor migrate-mcp-secrets`, the command an operator runs once
//! after the upgrade, started as they start it: a configuration folder, a
//! master key file, a database. The command walks every MCP asset, so it gets
//! a database of its own (`VAUBAN_TEST_MAINTENANCE_URL`, default
//! `postgresql://localhost/postgres`, a role that may create one).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use diesel::prelude::*;
use std::process::{Command, Output};
use vauban_db::schema::assets;
use vauban_vault::keyring::Keyring;

const MASTER: [u8; 32] = [7; 32];

fn maintenance_url() -> String {
    std::env::var("VAUBAN_TEST_MAINTENANCE_URL")
        .unwrap_or_else(|_| "postgresql://localhost/postgres".to_string())
}

/// A database dropped at the end, panic included.
struct Scratch(String);

impl Scratch {
    fn create() -> Self {
        let name = format!("vauban_mcp_cmd_{}", std::process::id());
        let mut conn = PgConnection::establish(&maintenance_url())
            .expect("maintenance database (VAUBAN_TEST_MAINTENANCE_URL)");
        diesel::sql_query(format!(r#"CREATE DATABASE "{name}""#))
            .execute(&mut conn)
            .expect("CREATE DATABASE");
        Self(name)
    }

    fn url(&self) -> String {
        let base = maintenance_url();
        let (server, _) = base.rsplit_once('/').expect("a database in the URL");
        format!("{server}/{}", self.0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(mut conn) = PgConnection::establish(&maintenance_url()) {
            let drop = format!(r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#, self.0);
            let _ = diesel::sql_query(drop).execute(&mut conn);
        }
    }
}

fn config_of(conn: &mut PgConnection, id: i32) -> serde_json::Value {
    assets::table
        .find(id)
        .select(assets::connection_config)
        .first(conn)
        .expect("asset")
}

/// The dry run says what it would do and writes nothing; the real run seals
/// the secret for its asset; a secret whose owner is not sure is left and the
/// command fails, until the operator names the asset.
#[test]
fn e2e_the_command_dry_runs_and_writes_only_when_asked() {
    let db = Scratch::create();
    let mut conn = PgConnection::establish(&db.url()).expect("scratch database");
    vauban_db::migrations::run(&mut conn).expect("schema");

    let dir = tempfile::tempdir().unwrap();
    let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config");
    for file in ["default.toml", "development.toml"] {
        std::fs::copy(shipped.join(file), dir.path().join(file)).unwrap();
    }
    let local = format!("[database]\nurl = \"{}\"\n", db.url());
    std::fs::write(dir.path().join("local.toml"), local).unwrap();
    let key = dir.path().join("master.key");
    std::fs::write(&key, MASTER).unwrap();
    let run = |args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_vauban-supervisor"))
            .arg("migrate-mcp-secrets")
            .args(args)
            .env("VAUBAN_CONFIG_DIR", dir.path())
            .env("VAUBAN_ENVIRONMENT", "development")
            .env("VAUBAN_VAULT_MASTER_KEY_PATH", &key)
            .env("VAUBAN_VAULT_KEY_VERSION", "1")
            .output()
            .expect("the command starts")
    };
    let said = |out: &Output| {
        let text = [out.stdout.as_slice(), &out.stderr].concat();
        String::from_utf8_lossy(&text).into_owned()
    };

    let seed = |conn: &mut PgConnection, name: &str, password: &str| -> (i32, uuid::Uuid) {
        let uuid = uuid::Uuid::new_v4();
        let id = diesel::insert_into(assets::table)
            .values((
                assets::uuid.eq(uuid),
                assets::name.eq(name),
                assets::hostname.eq(format!("{name}.example")),
                assets::asset_type.eq("mcp"),
                assets::connection_username.eq("agent"),
                assets::connection_config.eq(serde_json::json!({ "password": password })),
            ))
            .returning(assets::id)
            .get_result(conn)
            .expect("seed");
        (id, uuid)
    };
    let (clear, _) = seed(&mut conn, "mcp-clear", "bearer-in-clear");

    let dry = run(&["--dry-run"]);
    assert!(dry.status.success(), "{}", said(&dry));
    assert!(said(&dry).contains("[DRY RUN]"), "{}", said(&dry));
    assert!(
        !said(&dry).contains("bearer-in-clear"),
        "no secret is shown"
    );
    assert_eq!(config_of(&mut conn, clear)["password"], "bearer-in-clear");

    let real = run(&[]);
    assert!(real.status.success(), "{}", said(&real));
    let sealed = config_of(&mut conn, clear)["password"].clone();
    assert!(!sealed.to_string().contains("bearer-in-clear"), "{sealed}");
    let again = run(&[]);
    assert!(again.status.success(), "{}", said(&again));
    assert_eq!(config_of(&mut conn, clear)["password"], sealed, "once");

    // A secret of the shared domain: perhaps another asset's.
    let shared = Keyring::new(&MASTER, "credentials", 1);
    let old = shared.encrypt(b"old-bearer").unwrap();
    let (doubtful, uuid) = seed(&mut conn, "mcp-shared", &old);
    let left = run(&[]);
    assert!(!left.status.success(), "{}", said(&left));
    assert_eq!(config_of(&mut conn, doubtful)["password"], old);
    let named = run(&["--accept-shared", &uuid.to_string()]);
    assert!(named.status.success(), "{}", said(&named));
    assert_ne!(config_of(&mut conn, doubtful)["password"], old);
}
