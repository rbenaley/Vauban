//! Battle tests for the embedded, baseline-aware migration runner
//! (`vauban_db::migrations`).
//!
//! Every DB test provisions a throwaway PostgreSQL database through the
//! maintenance URL (`VAUBAN_TEST_MAINTENANCE_URL`, default
//! `postgresql://localhost/postgres`; the role needs CREATEDB, same
//! prerequisite as `vauban-web/scripts/setup_test_db.sh`), so nothing
//! here touches the shared `vauban_test` catalog.
//!
//! Invariants pinned:
//!
//! - INV-FRESH: an empty database gets the FULL embedded chain and a
//!   complete tracking table; a second run is a strict no-op.
//! - INV-BASELINE: a pre-runner database (schema applied by the
//!   consolidated `vauban_schema.sql`, no tracking table) is adopted by
//!   stamping -- never re-executing -- the baseline versions.
//! - INV-EQUIV: the fresh path and the adopted-baseline path converge
//!   to byte-identical schemas (catalog snapshot).
//! - INV-DELTA: after adoption, only post-baseline migrations run.
//! - INV-REFUSE: a partial/unknown schema (the 2026-07-02 incident
//!   shape) is refused loudly with ZERO writes.
//! - INV-INTEROP: stamped rows are indistinguishable from rows written
//!   by Diesel's own harness (same table, same semantics).
//! - INV-FROZEN: the committed fixture is exactly the concatenation of
//!   the baseline migrations -- editing a historical `up.sql` fails CI.

// The whole suite requires the `migrations` feature (enabled by
// feature unification whenever vauban-supervisor is part of the build,
// i.e. any workspace-wide cargo invocation).
#![cfg(feature = "migrations")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::sql_types::Text;
use diesel_migrations::{FileBasedMigrations, MigrationHarness};
use vauban_db::migrations::{
    BASELINE_VERSION, MIGRATIONS, MigrateError, SchemaState, baseline_versions, check,
    check_with_source, run, run_with_source,
};

/// Consolidated baseline schema exactly as applied on client machines.
const BASELINE_FIXTURE: &str = include_str!("fixtures/vauban_schema.sql");

/// The frozen baseline history. Duplicated here ON PURPOSE (and only
/// here): the runner derives its list from the embedded migrations, so
/// this literal list pins renames/insertions/deletions of any
/// pre-baseline migration.
const EXPECTED_BASELINE_VERSIONS: [&str; 24] = [
    "20260102000000",
    "20260110000000",
    "20260311000000",
    "20260312000000",
    "20260326000000",
    "20260328000000",
    "20260329000000",
    "20260330000000",
    "20260412000000",
    "20260418000000",
    "20260419000000",
    "20260420000000",
    "20260424000000",
    "20260425000000",
    "20260430000000",
    "20260501000000",
    "20260506000000",
    "20260508000000",
    "20260509000000",
    "20260510000000",
    "20260513000000",
    "20260614000000",
    "20260625000000",
    "20260628000000",
];

// ==================== scratch database plumbing ====================

static SCRATCH_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn maintenance_url() -> String {
    std::env::var("VAUBAN_TEST_MAINTENANCE_URL")
        .unwrap_or_else(|_| "postgresql://localhost/postgres".to_string())
}

/// Replace the database path segment of the maintenance URL.
fn url_for_db(name: &str) -> String {
    let base = maintenance_url();
    let (before_query, query) = match base.split_once('?') {
        Some((b, q)) => (b.to_string(), Some(q.to_string())),
        None => (base, None),
    };
    let scheme_end = before_query
        .find("://")
        .expect("maintenance URL must carry a scheme")
        + 3;
    let (scheme, rest) = before_query.split_at(scheme_end);
    let authority = match rest.rfind('/') {
        Some(i) => &rest[..i],
        None => rest,
    };
    let mut url = format!("{scheme}{authority}/{name}");
    if let Some(q) = query {
        url.push('?');
        url.push_str(&q);
    }
    url
}

/// Throwaway database dropped (WITH FORCE) on scope exit, panic included.
struct ScratchDb {
    name: String,
}

impl ScratchDb {
    fn create(hint: &str) -> Self {
        let name = format!(
            "vauban_migr_{hint}_{}_{}",
            std::process::id(),
            SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let mut conn = PgConnection::establish(&maintenance_url()).unwrap_or_else(|e| {
            panic!(
                "cannot connect to maintenance database ({}): {e}; \
                 set VAUBAN_TEST_MAINTENANCE_URL",
                maintenance_url()
            )
        });
        diesel::sql_query(format!(r#"CREATE DATABASE "{name}""#))
            .execute(&mut conn)
            .expect("CREATE DATABASE failed");
        Self { name }
    }

    fn connect(&self) -> PgConnection {
        PgConnection::establish(&url_for_db(&self.name)).expect("connect to scratch DB")
    }
}

impl Drop for ScratchDb {
    fn drop(&mut self) {
        if let Ok(mut conn) = PgConnection::establish(&maintenance_url()) {
            let _ = diesel::sql_query(format!(
                r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
                self.name
            ))
            .execute(&mut conn);
        }
    }
}

// ==================== helpers ====================

#[derive(QueryableByName)]
struct TextRow {
    #[diesel(sql_type = Text)]
    item: String,
}

fn text_rows(conn: &mut PgConnection, query: &str) -> Vec<String> {
    diesel::sql_query(query)
        .load::<TextRow>(conn)
        .expect("catalog query failed")
        .into_iter()
        .map(|r| r.item)
        .collect()
}

fn tracking_table_exists(conn: &mut PgConnection) -> bool {
    text_rows(
        conn,
        "SELECT coalesce(to_regclass('public.__diesel_schema_migrations')::text, '') AS item",
    )
    .first()
    .map(|s| !s.is_empty())
    .unwrap_or(false)
}

fn tracked_versions(conn: &mut PgConnection) -> Vec<String> {
    text_rows(
        conn,
        "SELECT version AS item FROM __diesel_schema_migrations ORDER BY version",
    )
}

fn embedded_versions() -> Vec<String> {
    use diesel::migration::{Migration, MigrationSource};
    let migrations: Vec<Box<dyn Migration<diesel::pg::Pg>>> =
        MigrationSource::<diesel::pg::Pg>::migrations(&MIGRATIONS).expect("embedded migrations");
    let mut versions: Vec<String> = migrations
        .iter()
        .map(|m| m.name().version().to_string())
        .collect();
    versions.sort();
    versions
}

/// Deterministic, order-independent snapshot of everything the
/// migrations can shape: tables/columns, indexes, constraints,
/// triggers, functions, sequences, extensions, plus the seeded virtual
/// asset groups. Two databases with equal snapshots are equivalent for
/// the application.
fn schema_snapshot(conn: &mut PgConnection) -> Vec<String> {
    let mut snapshot = Vec::new();
    snapshot.extend(text_rows(
        conn,
        "SELECT 'column:' || table_name || ':' || column_name || ':' || data_type \
         || ':' || coalesce(column_default, '<none>') || ':' || is_nullable \
         || ':' || coalesce(character_maximum_length::text, '-') AS item \
         FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'index:' || tablename || ':' || indexname || ':' || indexdef AS item \
         FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'constraint:' || conrelid::regclass::text || ':' || conname || ':' \
         || pg_get_constraintdef(oid) AS item \
         FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'trigger:' || tgrelid::regclass::text || ':' || tgname || ':' \
         || pg_get_triggerdef(oid) AS item \
         FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'function:' || p.proname || ':' || pg_get_functiondef(p.oid) AS item \
         FROM pg_proc p JOIN pg_namespace n ON p.pronamespace = n.oid \
         WHERE n.nspname = 'public' AND p.prokind = 'f' ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'sequence:' || sequence_name AS item \
         FROM information_schema.sequences WHERE sequence_schema = 'public' ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'extension:' || extname AS item FROM pg_extension ORDER BY 1",
    ));
    snapshot.extend(text_rows(
        conn,
        "SELECT 'seed:' || slug AS item FROM asset_groups ORDER BY 1",
    ));
    snapshot
}

fn apply_baseline_fixture(conn: &mut PgConnection) {
    conn.batch_execute(BASELINE_FIXTURE)
        .expect("baseline fixture must apply cleanly on an empty database");
}

fn migrations_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations")
}

// ==================== INV-FRESH ====================

#[test]
fn fresh_database_gets_the_full_chain_and_reruns_are_noops() {
    let db = ScratchDb::create("fresh");
    let mut conn = db.connect();

    let report = run(&mut conn).expect("fresh run must succeed");
    assert_eq!(report.state, SchemaState::Fresh);
    assert!(report.stamped.is_empty(), "fresh install never stamps");
    assert_eq!(
        report.applied,
        embedded_versions(),
        "fresh install must apply every embedded migration in order"
    );

    assert_eq!(
        tracked_versions(&mut conn),
        embedded_versions(),
        "tracking table must record the full chain"
    );

    let rerun = run(&mut conn).expect("rerun must succeed");
    assert_eq!(rerun.state, SchemaState::Nominal);
    assert!(rerun.stamped.is_empty());
    assert!(rerun.applied.is_empty(), "second run must be a no-op");

    assert!(
        check(&mut conn).expect("check").is_empty(),
        "check must report nothing pending after a full apply"
    );
}

// ==================== INV-BASELINE ====================

#[test]
fn baseline_database_is_adopted_by_stamping_not_reexecuting() {
    let db = ScratchDb::create("baseline");
    let mut conn = db.connect();
    apply_baseline_fixture(&mut conn);
    assert!(
        !tracking_table_exists(&mut conn),
        "fixture must not carry a tracking table (pre-runner install)"
    );

    let report = run(&mut conn).expect("baseline adoption must succeed");
    assert_eq!(report.state, SchemaState::Baseline);
    assert_eq!(
        report.stamped,
        EXPECTED_BASELINE_VERSIONS
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "adoption must stamp exactly the frozen baseline versions"
    );
    for version in &report.applied {
        assert!(
            version.as_str() > BASELINE_VERSION,
            "adoption must never re-execute a baseline migration (got {version})"
        );
    }

    assert!(check(&mut conn).expect("check").is_empty());

    let rerun = run(&mut conn).expect("rerun");
    assert_eq!(rerun.state, SchemaState::Nominal);
    assert!(rerun.applied.is_empty());
}

// ==================== INV-EQUIV ====================

#[test]
fn fresh_path_and_baseline_path_converge_to_identical_schemas() {
    let fresh_db = ScratchDb::create("equiv_fresh");
    let mut fresh_conn = fresh_db.connect();
    run(&mut fresh_conn).expect("fresh run");

    let legacy_db = ScratchDb::create("equiv_legacy");
    let mut legacy_conn = legacy_db.connect();
    apply_baseline_fixture(&mut legacy_conn);
    run(&mut legacy_conn).expect("baseline adoption run");

    let fresh_snapshot = schema_snapshot(&mut fresh_conn);
    let legacy_snapshot = schema_snapshot(&mut legacy_conn);
    assert!(
        !fresh_snapshot.is_empty(),
        "snapshot must not be trivially empty"
    );
    assert_eq!(
        fresh_snapshot, legacy_snapshot,
        "fresh-install and adopted-baseline databases must be schema-identical"
    );
}

// ==================== INV-DELTA ====================

#[test]
fn post_baseline_delta_applies_only_new_migrations_on_adopted_databases() {
    // Clone the real migration tree and append a synthetic future
    // migration, proving the upgrade path (version N+1) end to end.
    let tmp = tempfile::tempdir().expect("tempdir");
    let synthetic_version = "20991231000000";
    copy_migrations_tree(&migrations_dir(), tmp.path());
    let synthetic = tmp
        .path()
        .join(format!("{synthetic_version}_synthetic_delta"));
    std::fs::create_dir(&synthetic).expect("mkdir synthetic migration");
    std::fs::write(
        synthetic.join("up.sql"),
        "CREATE TABLE synthetic_delta_probe (id INTEGER PRIMARY KEY);\n",
    )
    .expect("write up.sql");
    std::fs::write(
        synthetic.join("down.sql"),
        "DROP TABLE synthetic_delta_probe;\n",
    )
    .expect("write down.sql");
    let source = FileBasedMigrations::from_path(tmp.path()).expect("file-based source");

    // Every REAL post-baseline migration in the tree is pending on an
    // adopted-baseline database too, in version order, with the
    // synthetic future migration last.
    let mut expected_deltas: Vec<String> = std::fs::read_dir(migrations_dir())
        .expect("read migrations dir")
        .filter_map(|entry| {
            let name = entry.expect("dir entry").file_name();
            let name = name.to_string_lossy();
            let version = name.split('_').next().unwrap_or("").to_string();
            (version.as_str() > BASELINE_VERSION).then_some(version)
        })
        .collect();
    expected_deltas.sort();
    expected_deltas.push(synthetic_version.to_string());

    let db = ScratchDb::create("delta");
    let mut conn = db.connect();
    apply_baseline_fixture(&mut conn);

    // Read-only check must see exactly the post-baseline deltas as pending.
    let pending = check_with_source(&mut conn, source.clone()).expect("check");
    assert_eq!(pending, expected_deltas);
    assert!(
        !tracking_table_exists(&mut conn),
        "check must not create the tracking table"
    );

    let report = run_with_source(&mut conn, source).expect("delta run");
    assert_eq!(report.state, SchemaState::Baseline);
    assert_eq!(report.stamped.len(), EXPECTED_BASELINE_VERSIONS.len());
    assert_eq!(
        report.applied, expected_deltas,
        "only the post-baseline migrations must be executed"
    );

    let probe = text_rows(
        &mut conn,
        "SELECT coalesce(to_regclass('public.synthetic_delta_probe')::text, '') AS item",
    );
    assert_eq!(probe, vec!["synthetic_delta_probe".to_string()]);
}

fn copy_migrations_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).expect("read migrations dir") {
        let entry = entry.expect("dir entry");
        if !entry.path().is_dir() {
            continue;
        }
        let dest = to.join(entry.file_name());
        std::fs::create_dir(&dest).expect("mkdir migration copy");
        for file in std::fs::read_dir(entry.path()).expect("read migration dir") {
            let file = file.expect("file entry");
            if file.path().is_file() {
                std::fs::copy(file.path(), dest.join(file.file_name())).expect("copy sql");
            }
        }
    }
}

// ==================== INV-REFUSE ====================

/// Fixture truncated right before the last baseline migration: the
/// sentinel index is missing, exactly like a partial apply.
fn truncated_fixture() -> String {
    let last_banner = format!("-- Migration: {BASELINE_VERSION}");
    let idx = BASELINE_FIXTURE
        .find(&last_banner)
        .expect("fixture must contain the last baseline migration banner");
    let cut = BASELINE_FIXTURE[..idx]
        .rfind("-- ====")
        .expect("banner separator before the last migration");
    BASELINE_FIXTURE[..cut].to_string()
}

#[test]
fn partial_schema_is_refused_without_any_write() {
    let db = ScratchDb::create("partial");
    let mut conn = db.connect();
    conn.batch_execute(&truncated_fixture())
        .expect("truncated fixture applies (it is a valid prefix)");

    let err = run(&mut conn).expect_err("partial schema must be refused");
    match &err {
        MigrateError::UnknownSchema { missing } => {
            assert!(
                missing.contains("idx_users_username_lower"),
                "diagnostic must name the failed sentinel, got: {missing}"
            );
        }
        other => panic!("expected UnknownSchema, got: {other}"),
    }
    assert!(
        !tracking_table_exists(&mut conn),
        "a refused adoption must not create the tracking table (zero writes)"
    );
}

#[test]
fn missing_virtual_group_seed_is_refused_without_any_write() {
    let db = ScratchDb::create("noseed");
    let mut conn = db.connect();
    apply_baseline_fixture(&mut conn);
    // The baseline schema itself fences virtual-group deletion with a
    // trigger; bypass it to forge the corrupted legacy state under test.
    conn.batch_execute(
        "ALTER TABLE asset_groups DISABLE TRIGGER USER;\
         DELETE FROM asset_groups WHERE slug = '__all-assets__';\
         ALTER TABLE asset_groups ENABLE TRIGGER USER;",
    )
    .expect("forge a legacy database with a missing seed");

    let err = run(&mut conn).expect_err("missing seed must be refused");
    match &err {
        MigrateError::UnknownSchema { missing } => {
            assert!(
                missing.contains("__all-assets__"),
                "diagnostic must name the missing seed, got: {missing}"
            );
        }
        other => panic!("expected UnknownSchema, got: {other}"),
    }
    assert!(!tracking_table_exists(&mut conn));
}

// ==================== INV-INTEROP ====================

#[test]
fn stamped_rows_are_recognized_by_diesel_harness() {
    let db = ScratchDb::create("interop");
    let mut conn = db.connect();
    apply_baseline_fixture(&mut conn);
    run(&mut conn).expect("adoption");

    let applied = MigrationHarness::<diesel::pg::Pg>::applied_migrations(&mut conn)
        .expect("harness applied_migrations");
    let applied: Vec<String> = applied.iter().map(ToString::to_string).collect();
    for version in EXPECTED_BASELINE_VERSIONS {
        assert!(
            applied.iter().any(|v| v == version),
            "diesel harness must consider stamped version {version} applied"
        );
    }
}

// ==================== INV-FROZEN / pins ====================

#[test]
fn baseline_versions_match_the_frozen_history() {
    let versions = baseline_versions().expect("baseline_versions");
    assert_eq!(
        versions,
        EXPECTED_BASELINE_VERSIONS
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "the baseline history is frozen: renaming, inserting or deleting a \
         pre-baseline migration breaks every deployed installation"
    );
}

#[test]
fn fixture_matches_frozen_migration_history() {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(migrations_dir())
        .expect("read migrations dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    let mut regenerated = String::new();
    for dir in dirs {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("migration dir name")
            .to_string();
        let version = name.split('_').next().unwrap_or_default();
        if version > BASELINE_VERSION {
            continue;
        }
        let up = std::fs::read_to_string(dir.join("up.sql")).expect("read up.sql");
        regenerated.push_str("-- =============================================================\n");
        regenerated.push_str(&format!("-- Migration: {name}\n"));
        regenerated.push_str("-- =============================================================\n");
        regenerated.push_str(&up);
        regenerated.push('\n');
    }

    assert_eq!(
        BASELINE_FIXTURE, regenerated,
        "tests/fixtures/vauban_schema.sql must be the exact concatenation of \
         the frozen baseline migrations; historical up.sql files are append-only"
    );
}

#[test]
fn migrations_are_transaction_safe() {
    for entry in std::fs::read_dir(migrations_dir()).expect("read migrations dir") {
        let entry = entry.expect("dir entry");
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let up = std::fs::read_to_string(entry.path().join("up.sql")).expect("read up.sql");
        assert!(
            !up.to_uppercase().contains("CONCURRENTLY"),
            "{name}/up.sql uses CONCURRENTLY, which cannot run inside the \
             per-migration transaction the runner relies on"
        );
        let metadata = entry.path().join("metadata.toml");
        if metadata.exists() {
            let content = std::fs::read_to_string(&metadata).expect("read metadata.toml");
            assert!(
                !content.contains("run_in_transaction"),
                "{name}/metadata.toml overrides run_in_transaction; the runner \
                 requires per-migration transactions"
            );
        }
    }
}

/// MCP migrations apply on a fresh database and the eight `down.sql`
/// files reverse their own columns when reverted in order.
#[test]
fn mcp_migrations_up_then_down_round_trip() {
    let db = ScratchDb::create("mcp");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");

    let cols = text_rows(
        &mut conn,
        "SELECT table_name || '.' || column_name AS item \
         FROM information_schema.columns \
         WHERE table_schema = 'public' \
           AND (column_name LIKE 'mcp_%' OR column_name IN \
                ('decision_id','termination_reason','decision_actor','decision_at')) \
         ORDER BY 1",
    );
    for needle in [
        "access_rules.mcp_allowed_tools",
        "access_rules.mcp_hitl_tools",
        "access_rules.mcp_require_plan_tools",
        "access_rules.mcp_drift_iam",
        "proxy_sessions.decision_id",
    ] {
        assert!(cols.iter().any(|c| c == needle), "missing {needle}");
    }
    let tables = text_rows(
        &mut conn,
        "SELECT table_name AS item FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = 'access_contestations'",
    );
    assert_eq!(tables, vec!["access_contestations".to_string()]);

    let chk = text_rows(
        &mut conn,
        "SELECT pg_get_constraintdef(oid) AS item FROM pg_constraint \
         WHERE conname = 'assets_asset_type_chk'",
    );
    assert!(
        chk.iter().any(|c| c.contains("'mcp'")),
        "asset type check must admit mcp: {chk:?}"
    );

    use diesel::migration::MigrationSource;
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    let names = MigrationSource::<diesel::pg::Pg>::migrations(&source).expect("list");
    let mcp_versions: Vec<String> = names
        .iter()
        .map(|m| m.name().version().to_string())
        .filter(|v| {
            matches!(
                v.as_str(),
                "20260726000000"
                    | "20260726120000"
                    | "20260727180000"
                    | "20260728210000"
                    | "20260822160000"
                    | "20260822180000"
                    | "20260904180000"
                    | "20260913190000"
            )
        })
        .collect();
    assert_eq!(mcp_versions.len(), 8, "{mcp_versions:?}");

    let mut guard = 0;
    while tracked_versions(&mut conn)
        .iter()
        .any(|v| mcp_versions.contains(v))
    {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(guard < 40, "revert loop did not clear MCP versions");
    }

    let gone = text_rows(
        &mut conn,
        "SELECT column_name AS item FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'access_rules' \
           AND column_name = 'mcp_drift_iam'",
    );
    assert!(gone.is_empty(), "mcp_drift_iam must be reverted");
}

// ==================== SFTP mandates (20261129000000) ====================

const SFTP_VERSION: &str = "20261129000000";
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Minimal owner and target for a mandate row. Returns `(user_id, asset_id)`.
fn seed_user_and_asset(conn: &mut PgConnection, tag: &str) -> (i32, i32) {
    use diesel::sql_types::Integer;
    #[derive(diesel::QueryableByName)]
    struct Id {
        #[diesel(sql_type = Integer)]
        id: i32,
    }
    let user: Id = diesel::sql_query(format!(
        "INSERT INTO users (username, email, password_hash) \
         VALUES ('sftp-{tag}', 'sftp-{tag}@example.com', 'x') RETURNING id"
    ))
    .get_result(conn)
    .expect("insert user");
    let asset: Id = diesel::sql_query(format!(
        "INSERT INTO assets (name, hostname) \
         VALUES ('sftp-{tag}', 'srv01.contoso.com') RETURNING id"
    ))
    .get_result(conn)
    .expect("insert asset");
    (user.id, asset.id)
}

fn insert_mandate_sql(user_id: i32, asset_id: i32, hash: &str, extra: &str) -> String {
    format!(
        "INSERT INTO sftp_mandates \
         (user_id, asset_id, secret_hash, secret_prefix, allowed_ip, window_ends_at, issued_from{extra_cols}) \
         VALUES ({user_id}, {asset_id}, '{hash}', 'vbs_aaaa', '192.0.2.10', NOW() + interval '15 minutes', \
                 'terminal'{extra_vals})",
        extra_cols = if extra.is_empty() { "" } else { ", revoked_at" },
        extra_vals = if extra.is_empty() {
            String::new()
        } else {
            format!(", {extra}")
        },
    )
}

/// The migration applies on a fresh database, and its `down.sql` puts
/// the two widened constraints back exactly as they were.
#[test]
fn sftp_migration_up_then_down_round_trip() {
    let db = ScratchDb::create("sftp_rt");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");

    let table = text_rows(
        &mut conn,
        "SELECT table_name AS item FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = 'sftp_mandates'",
    );
    assert_eq!(table, vec!["sftp_mandates".to_string()]);
    let column = text_rows(
        &mut conn,
        "SELECT column_name AS item FROM information_schema.columns \
         WHERE table_name = 'proxy_sessions' AND column_name = 'sftp_mandate_id'",
    );
    assert_eq!(column, vec!["sftp_mandate_id".to_string()]);

    let constraint = |conn: &mut PgConnection, name: &str| -> String {
        text_rows(
            conn,
            &format!(
                "SELECT pg_get_constraintdef(oid) AS item FROM pg_constraint WHERE conname = '{name}'"
            ),
        )
        .join("\n")
    };
    let consistency_up = constraint(&mut conn, "proxy_sessions_iacs_consistency");
    let format_up = constraint(&mut conn, "recording_format_enum");
    assert!(consistency_up.contains("'sftp'"), "{consistency_up}");
    assert!(format_up.contains("'sftp-jsonl-v1'"), "{format_up}");

    use diesel::migration::MigrationSource;
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    let _ = MigrationSource::<diesel::pg::Pg>::migrations(&source).expect("list");
    let applied = tracked_versions(&mut conn).len();
    let mut guard = 0;
    while tracked_versions(&mut conn)
        .iter()
        .any(|v| v == SFTP_VERSION)
    {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(
            guard <= applied,
            "revert loop did not reach the SFTP migration"
        );
    }

    let table = text_rows(
        &mut conn,
        "SELECT table_name AS item FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = 'sftp_mandates'",
    );
    assert!(table.is_empty(), "sftp_mandates must be dropped");
    let column = text_rows(
        &mut conn,
        "SELECT column_name AS item FROM information_schema.columns \
         WHERE table_name = 'proxy_sessions' AND column_name = 'sftp_mandate_id'",
    );
    assert!(column.is_empty(), "sftp_mandate_id must be dropped");
    let consistency_down = constraint(&mut conn, "proxy_sessions_iacs_consistency");
    let format_down = constraint(&mut conn, "recording_format_enum");
    assert!(!consistency_down.contains("'sftp'"), "{consistency_down}");
    assert!(consistency_down.contains("'mcp'"), "{consistency_down}");
    assert!(!format_down.contains("sftp-jsonl-v1"), "{format_down}");
    assert!(format_down.contains("mcp-jsonl-v1"), "{format_down}");

    // Re-applying converges again.
    run(&mut conn).expect("re-apply");
    assert_eq!(
        constraint(&mut conn, "proxy_sessions_iacs_consistency"),
        consistency_up
    );
}

/// The table refuses what the code must never write: a hash that is not
/// 64 lowercase hex digits, an unknown origin, a window that ends before
/// it starts, a revocation without a reason.
#[test]
fn sftp_mandate_constraints_refuse_malformed_rows() {
    let db = ScratchDb::create("sftp_chk");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user_id, asset_id) = seed_user_and_asset(&mut conn, "chk");

    conn.batch_execute(&insert_mandate_sql(user_id, asset_id, HASH_A, ""))
        .expect("a well-formed mandate is accepted");

    let refused = |conn: &mut PgConnection, sql: String, constraint: &str| {
        let err = conn.batch_execute(&sql).expect_err("must be refused");
        assert!(
            err.to_string().contains(constraint),
            "expected {constraint}, got {err}"
        );
    };

    for bad in [
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
    ] {
        refused(
            &mut conn,
            insert_mandate_sql(user_id, asset_id, bad, ""),
            "sftp_mandates_secret_hash_chk",
        );
    }
    refused(
        &mut conn,
        insert_mandate_sql(
            user_id,
            asset_id,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "",
        )
        .replace("'terminal'", "'elsewhere'"),
        "sftp_mandates_issued_from_chk",
    );
    refused(
        &mut conn,
        insert_mandate_sql(
            user_id,
            asset_id,
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "",
        )
        .replace(
            "NOW() + interval '15 minutes'",
            "NOW() - interval '1 minute'",
        ),
        "sftp_mandates_window_chk",
    );
    refused(
        &mut conn,
        insert_mandate_sql(
            user_id,
            asset_id,
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "NOW()",
        ),
        "sftp_mandates_revocation_chk",
    );
    refused(
        &mut conn,
        insert_mandate_sql(user_id, asset_id, HASH_A, ""),
        "sftp_mandates_secret_hash_key",
    );
}

/// A session row names a mandate only when its type is `sftp`, and an
/// `sftp` row passes the consistency check without IACS columns.
#[test]
fn sftp_session_rows_obey_the_session_constraints() {
    let db = ScratchDb::create("sftp_sess");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user_id, asset_id) = seed_user_and_asset(&mut conn, "sess");
    conn.batch_execute(&insert_mandate_sql(user_id, asset_id, HASH_A, ""))
        .expect("mandate");

    let session = |session_type: &str, mandate: &str, format: &str| {
        format!(
            "INSERT INTO proxy_sessions \
             (user_id, asset_id, credential_id, credential_username, session_type, status, \
              client_ip, sftp_mandate_id, recording_format) \
             VALUES ({user_id}, {asset_id}, 'pending', 'jdoe', '{session_type}', 'connecting', \
                     '192.0.2.10', {mandate}, {format})"
        )
    };
    let mandate = "(SELECT id FROM sftp_mandates LIMIT 1)";

    conn.batch_execute(&session("sftp", mandate, "'sftp-jsonl-v1'"))
        .expect("an sftp session with its mandate and format is accepted");
    conn.batch_execute(&session("sftp", "NULL", "NULL"))
        .expect("an sftp session whose mandate was deleted keeps its row");

    let err = conn
        .batch_execute(&session("ssh", mandate, "NULL"))
        .expect_err("a shell session must not name a mandate");
    assert!(
        err.to_string().contains("proxy_sessions_sftp_mandate_chk"),
        "{err}"
    );
    let err = conn
        .batch_execute(&session("sftp", mandate, "'sftp-jsonl-v2'"))
        .expect_err("an unknown journal format is refused");
    assert!(err.to_string().contains("recording_format_enum"), "{err}");
}

/// Two writers present the same secret hash at once: exactly one row
/// exists afterwards. The unique index, not the application, decides.
#[test]
fn battle_concurrent_inserts_of_one_secret_hash() {
    let db = ScratchDb::create("sftp_battle");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user_id, asset_id) = seed_user_and_asset(&mut conn, "battle");

    const WRITERS: usize = 8;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
    let sql = insert_mandate_sql(user_id, asset_id, HASH_A, "");
    let handles: Vec<_> = (0..WRITERS)
        .map(|_| {
            let mut writer = db.connect();
            let barrier = std::sync::Arc::clone(&barrier);
            let sql = sql.clone();
            std::thread::spawn(move || {
                barrier.wait();
                writer.batch_execute(&sql).is_ok()
            })
        })
        .collect();
    let accepted = handles
        .into_iter()
        .map(|h| h.join().expect("writer thread"))
        .filter(|ok| *ok)
        .count();
    assert_eq!(accepted, 1, "exactly one insert may win");

    let rows = text_rows(
        &mut conn,
        "SELECT count(*)::text AS item FROM sftp_mandates",
    );
    assert_eq!(rows, vec!["1".to_string()]);
}

// ==================== decision authors (20261217090000, 20261217090100) ====================

const REMOVAL_AUTHOR_BACKFILL: &str = "20261217090000";
const DECISION_AUTHORS_KEPT: &str = "20261217090100";

/// The migrations up to (not including) `version`, in a temporary tree.
fn migrations_before(version: &str) -> (tempfile::TempDir, FileBasedMigrations) {
    let tmp = tempfile::tempdir().expect("tempdir");
    copy_migrations_tree(&migrations_dir(), tmp.path());
    for entry in std::fs::read_dir(tmp.path()).expect("read copy") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.as_str() >= version {
            std::fs::remove_dir_all(&path).expect("drop later migration");
        }
    }
    let source = FileBasedMigrations::from_path(tmp.path()).expect("file-based source");
    (tmp, source)
}

fn id_of(conn: &mut PgConnection, query: &str) -> i32 {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type = diesel::sql_types::Integer)]
        id: i32,
    }
    diesel::sql_query(query)
        .get_result::<Id>(conn)
        .expect(query)
        .id
}

fn visit(
    conn: &mut PgConnection,
    (user, asset): (i32, i32),
    kind: &str,
    status: &str,
    authors: &str,
) -> i32 {
    id_of(
        conn,
        &format!(
            "INSERT INTO proxy_sessions (user_id, asset_id, credential_id, credential_username, \
             session_type, status, client_ip, decision_id, decision_by_id, decision_removal_by_id) \
             VALUES ({user}, {asset}, 'c', 'u', '{kind}', '{status}', '192.0.2.10', {authors}) \
             RETURNING id"
        ),
    )
}

fn authors_of(conn: &mut PgConnection, visit: i32) -> String {
    text_rows(
        conn,
        &format!(
            "SELECT coalesce(decision_by_id::text, '-') || '/' || \
             coalesce(decision_removal_by_id::text, '-') AS item \
             FROM proxy_sessions WHERE id = {visit}"
        ),
    )
    .join("")
}

/// A removal stamped before the upgrade wrote its author in
/// `decision_by_id` of the live, undecided MCP visits. The backfill moves
/// exactly those authors to `decision_removal_by_id`; a decided visit, a
/// visit of another kind, an ended one and one already carrying a removal
/// author keep theirs.
#[test]
fn the_removal_authors_stamped_before_the_upgrade_are_moved() {
    let db = ScratchDb::create("rm_author");
    let mut conn = db.connect();
    let (_tmp, before) = migrations_before(REMOVAL_AUTHOR_BACKFILL);
    run_with_source(&mut conn, before).expect("migrate to the version before");
    let (subject, asset) = seed_user_and_asset(&mut conn, "rm_s");
    let (remover, _) = seed_user_and_asset(&mut conn, "rm_a");
    let (other, _) = seed_user_and_asset(&mut conn, "rm_o");
    let on = (subject, asset);
    let stamped: Vec<i32> = ["connecting", "active", "suspended", "approved"]
        .iter()
        .map(|s| visit(&mut conn, on, "mcp", s, &format!("NULL, {remover}, NULL")))
        .collect();
    let kept = [
        // Decided (cut, or restricted while live): its author is the decision's.
        visit(
            &mut conn,
            on,
            "mcp",
            "terminated",
            &format!("'D-1', {remover}, NULL"),
        ),
        visit(
            &mut conn,
            on,
            "mcp",
            "active",
            &format!("'D-2', {remover}, NULL"),
        ),
        // Not an MCP visit, or no longer live.
        visit(
            &mut conn,
            on,
            "ssh",
            "active",
            &format!("NULL, {remover}, NULL"),
        ),
        visit(
            &mut conn,
            on,
            "mcp",
            "disconnected",
            &format!("NULL, {remover}, NULL"),
        ),
        // A removal author already written by the new code.
        visit(
            &mut conn,
            on,
            "mcp",
            "active",
            &format!("NULL, {remover}, {other}"),
        ),
    ];
    let kept_before: Vec<String> = kept.iter().map(|v| authors_of(&mut conn, *v)).collect();

    let report = run(&mut conn).expect("upgrade");
    assert!(
        report
            .applied
            .contains(&REMOVAL_AUTHOR_BACKFILL.to_string())
    );
    for v in stamped {
        assert_eq!(
            authors_of(&mut conn, v),
            format!("-/{remover}"),
            "visit {v}"
        );
    }
    let kept_after: Vec<String> = kept.iter().map(|v| authors_of(&mut conn, *v)).collect();
    assert_eq!(kept_after, kept_before);
}

/// A decision's author cannot be hard-deleted while the decision is on
/// record (the exclusion from reviewing it would vanish with the row);
/// once the visit is gone, the user can be. The down migration puts
/// `ON DELETE SET NULL` back.
#[test]
fn a_decisions_author_is_not_hard_deleted_from_under_it() {
    let db = ScratchDb::create("authors_kept");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (subject, asset) = seed_user_and_asset(&mut conn, "ak_s");
    for column in ["decision_by_id", "decision_removal_by_id"] {
        let (author, _) = seed_user_and_asset(&mut conn, &format!("ak_{column}"));
        let authors = if column == "decision_by_id" {
            format!("'D-1', {author}, NULL")
        } else {
            format!("NULL, NULL, {author}")
        };
        let v = visit(&mut conn, (subject, asset), "mcp", "terminated", &authors);
        let refused = conn.batch_execute(&format!("DELETE FROM users WHERE id = {author}"));
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("foreign key")),
            "{column}: {refused:?}"
        );
        assert!(
            authors_of(&mut conn, v).contains(&author.to_string()),
            "{column}: the author stays on the decision"
        );
        conn.batch_execute(&format!("DELETE FROM proxy_sessions WHERE id = {v}"))
            .unwrap();
        conn.batch_execute(&format!("DELETE FROM users WHERE id = {author}"))
            .expect("no decision left: the user can go");
    }
    // One statement deleting every user (the test cleanup) takes the
    // visits with their subject, authored ones included.
    let (author, _) = seed_user_and_asset(&mut conn, "ak_all");
    visit(
        &mut conn,
        (subject, asset),
        "mcp",
        "terminated",
        &format!("'D-2', {author}, {author}"),
    );
    conn.batch_execute("DELETE FROM users")
        .expect("delete every user");

    let fk = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT pg_get_constraintdef(oid) AS item FROM pg_constraint \
             WHERE conname IN ('proxy_sessions_decision_by_id_fkey', \
                               'proxy_sessions_decision_removal_by_id_fkey') ORDER BY conname",
        )
    };
    assert!(
        fk(&mut conn).iter().all(|d| !d.contains("ON DELETE")),
        "{:?}",
        fk(&mut conn)
    );
    use diesel::migration::MigrationSource;
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    let _ = MigrationSource::<diesel::pg::Pg>::migrations(&source).expect("list");
    let mut guard = 0;
    while tracked_versions(&mut conn)
        .iter()
        .any(|v| v == DECISION_AUTHORS_KEPT)
    {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(guard < 40, "revert loop did not reach the migration");
    }
    let down = fk(&mut conn);
    assert_eq!(down.len(), 2);
    assert!(
        down.iter().all(|d| d.contains("ON DELETE SET NULL")),
        "{down:?}"
    );
}

// ==================== rollback keeps the removal authors (20261216190000) ====================

const REMOVAL_BY: &str = "20261216190000";
const DECISION_AUTHORS_VALIDATED: &str = "20261217090200";

/// Revert until `version` is the last one applied (not reverting it).
fn revert_down_to(conn: &mut PgConnection, source: &FileBasedMigrations, version: &str) {
    let mut guard = 0;
    while tracked_versions(conn).iter().any(|v| v.as_str() > version) {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(guard < 40, "revert loop did not reach {version}");
    }
}

/// Rolling back the column that keeps a removal's author is refused while
/// a decision carries one, with a sentence that says why; nothing is
/// dropped. Once no row carries one, the rollback goes through.
#[test]
fn a_rollback_never_drops_a_kept_removal_author() {
    let db = ScratchDb::create("rm_by_down");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (subject, asset) = seed_user_and_asset(&mut conn, "rbd_s");
    let (remover, _) = seed_user_and_asset(&mut conn, "rbd_r");
    let v = visit(
        &mut conn,
        (subject, asset),
        "mcp",
        "terminated",
        &format!("'D-1', NULL, {remover}"),
    );
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    revert_down_to(&mut conn, &source, REMOVAL_BY);

    let refused = conn.revert_last_migration(source.clone());
    let err = refused.expect_err("a kept removal author refuses the rollback");
    assert!(
        err.to_string().contains(
            "proxy_sessions holds decisions whose group removal author is kept in \
             decision_removal_by_id; this rollback would lose it and the separation of \
             duties it enforces. Refused."
        ),
        "{err}"
    );
    assert!(tracked_versions(&mut conn).contains(&REMOVAL_BY.to_string()));
    assert_eq!(authors_of(&mut conn, v), format!("-/{remover}"));

    conn.batch_execute(&format!(
        "UPDATE proxy_sessions SET decision_removal_by_id = NULL WHERE id = {v}"
    ))
    .unwrap();
    conn.revert_last_migration(source.clone())
        .expect("no author left: the rollback goes through");
    assert!(!tracked_versions(&mut conn).contains(&REMOVAL_BY.to_string()));
    let column = text_rows(
        &mut conn,
        "SELECT column_name::text AS item FROM information_schema.columns \
         WHERE table_name = 'proxy_sessions' AND column_name = 'decision_removal_by_id'",
    );
    assert!(column.is_empty(), "{column:?}");
}

/// Migrations dated before the last one of the version already released
/// (20261226120000), and that it did not have.
const OLDER_DATED: [&str; 7] = [
    "20261216090000",
    "20261216170000",
    "20261216190000",
    "20261216190100",
    "20261217090000",
    "20261217090100",
    "20261217090200",
];
const RELEASED: &str = "20261226120000";

/// A database of the released version gets the migrations it misses, those
/// dated before its last one included, and ends like a new database.
#[test]
fn a_database_of_the_released_version_gets_the_older_dated_migrations() {
    let db = ScratchDb::create("released");
    let mut conn = db.connect();
    let (tmp, _) = migrations_before("20261226120001");
    for entry in std::fs::read_dir(tmp.path()).expect("read copy") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if OLDER_DATED.iter().any(|v| name.starts_with(v)) {
            std::fs::remove_dir_all(&path).expect("not in the released version");
        }
    }
    let released = FileBasedMigrations::from_path(tmp.path()).expect("file-based source");
    run_with_source(&mut conn, released).expect("the released version");
    let had = tracked_versions(&mut conn);
    assert_eq!(had.iter().max().map(String::as_str), Some(RELEASED));
    let missing: Vec<String> = embedded_versions()
        .into_iter()
        .filter(|v| !had.contains(v))
        .collect();
    assert!(OLDER_DATED.iter().all(|v| missing.contains(&v.to_string())));

    let report = run(&mut conn).expect("upgrade");
    assert_eq!(report.applied, missing);
    assert_eq!(tracked_versions(&mut conn), embedded_versions());
    let fresh = ScratchDb::create("released_fresh");
    let mut new = fresh.connect();
    run(&mut new).expect("fresh migrate");
    assert_eq!(schema_snapshot(&mut conn), schema_snapshot(&mut new));
}

/// A visit cut by a group removal and an overturned contestation name a
/// group deleted since, and another overturn gave no group back. The
/// rollback of the migrations that allowed it keeps these rows as they are.
#[test]
fn a_rollback_keeps_the_overturns_and_visits_whose_group_is_gone() {
    let db = ScratchDb::create("gone_group_down");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (subject, asset) = seed_user_and_asset(&mut conn, "ggd_s");
    let group = id_of(
        &mut conn,
        "INSERT INTO vauban_groups (uuid, name) VALUES (gen_random_uuid(), 'ggd') RETURNING id",
    );
    for (n, given) in [("1", group.to_string()), ("2", "NULL".to_string())] {
        let cut = visit(
            &mut conn,
            (subject, asset),
            "mcp",
            "terminated",
            &format!("'D-{n}', NULL, NULL"),
        );
        conn.batch_execute(&format!(
            "UPDATE proxy_sessions SET decision_source_group_id = {given} WHERE id = {cut}; \
             INSERT INTO access_contestations (uuid, decision_id, session_uuid, subject_user_id, \
             status, opened_by_id, open_reason, restore_group_id) \
             SELECT gen_random_uuid(), 'D-{n}', uuid, {subject}, 'overturned', {subject}, \
             'needed for the close', {given} FROM proxy_sessions WHERE id = {cut}"
        ))
        .unwrap();
    }
    conn.batch_execute(&format!("DELETE FROM vauban_groups WHERE id = {group}"))
        .expect("a group that cut a visit can be deleted");
    let records = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT s.decision_id || ' ' || coalesce(s.decision_source_group_id::text, '-') \
             || ' ' || c.status || ' ' || coalesce(c.restore_group_id::text, '-') AS item \
             FROM proxy_sessions s JOIN access_contestations c ON c.session_uuid = s.uuid \
             ORDER BY s.decision_id",
        )
    };
    let before = records(&mut conn);
    let gone = format!("D-1 {group} overturned {group}");
    assert_eq!(before, [gone, "D-2 - overturned -".to_string()]);

    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    revert_down_to(&mut conn, &source, REMOVAL_BY);
    assert_eq!(records(&mut conn), before);
    // New rows obey the old rules again.
    let bad = conn.batch_execute(&format!(
        "INSERT INTO access_contestations (uuid, decision_id, session_uuid, subject_user_id, \
         status, opened_by_id, open_reason) SELECT gen_random_uuid(), 'D-3', uuid, {subject}, \
         'overturned', {subject}, 'needed for the close' FROM proxy_sessions LIMIT 1"
    ));
    assert!(
        bad.unwrap_err()
            .to_string()
            .contains("contestation_overturn_has_group")
    );

    run(&mut conn).expect("and forward again");
    assert_eq!(records(&mut conn), before);
}

// ==================== digests of MCP recordings (20261226150000) ====================

/// The upgrade keeps the journal digest of the MCP recordings already
/// indexed, says nothing of their replay, and leaves the others alone.
#[test]
fn the_recordings_indexed_before_the_upgrade_keep_their_digest() {
    const SEALS: &str = "20261226150000";
    let db = ScratchDb::create("mcp_seals");
    let mut conn = db.connect();
    let (_older, before) = migrations_before(SEALS);
    conn.run_pending_migrations(before).expect("older schema");
    let (subject, asset) = seed_user_and_asset(&mut conn, "seals");
    let digest = "ab".repeat(32);
    for (kind, kept) in [
        ("mcp", Some(digest.as_str())),
        ("mcp", None),
        ("ssh", Some(&digest)),
    ] {
        let ids = (subject, asset);
        let id = visit(&mut conn, ids, kind, "terminated", "'D-1', NULL, NULL");
        conn.batch_execute(&format!(
            "UPDATE proxy_sessions SET recording_blake3 = {} WHERE id = {id}",
            sql_literal(kept)
        ))
        .unwrap();
    }
    run(&mut conn).expect("upgrade");
    let kept = text_rows(
        &mut conn,
        "SELECT concat_ws('/', p.session_type, s.journal_blake3, \
                coalesce(s.replay_blake3, '-'), s.sealed_by) AS item \
           FROM mcp_recording_seals s JOIN proxy_sessions p ON p.uuid = s.session_uuid",
    );
    assert_eq!(kept, vec![format!("mcp/{digest}/-/file")]);
}

// ==================== seals that disagreed (20261228090000) ====================

/// The upgrade says of no recording that its seals disagreed, and the rollback
/// keeps their digests.
#[test]
fn the_dispute_of_a_recording_comes_and_goes_without_its_seal() {
    const DISPUTE: &str = "20261228090000";
    let db = ScratchDb::create("mcp_dispute");
    let mut conn = db.connect();
    let (_older, before) = migrations_before(DISPUTE);
    conn.run_pending_migrations(before).expect("older schema");
    let ids = seed_user_and_asset(&mut conn, "dispute");
    let id = visit(&mut conn, ids, "mcp", "terminated", "'D-1', NULL, NULL");
    conn.batch_execute(&format!(
        "INSERT INTO mcp_recording_seals (session_uuid, journal_blake3, sealed_by) \
         SELECT uuid, repeat('ab', 32), 'proxy' FROM proxy_sessions WHERE id = {id}"
    ))
    .unwrap();
    run(&mut conn).expect("upgrade");
    let disputed = "SELECT disputed::text AS item FROM mcp_recording_seals";
    assert_eq!(text_rows(&mut conn, disputed), ["false"]);
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    revert_down_to(&mut conn, &source, DISPUTE);
    conn.revert_last_migration(source).expect("rollback");
    let kept = "SELECT sealed_by AS item FROM mcp_recording_seals";
    assert_eq!(text_rows(&mut conn, kept), ["proxy"]);
}

// ==================== what a rule without tools grants (20261227090000) ====================

/// Whoever reads the schema learns what the code does: a rule that names no
/// tool grants none. The rollback puts the earlier text back.
#[test]
fn the_schema_says_that_a_rule_without_tools_grants_none() {
    const COMMENT: &str = "20261227090000";
    let db = ScratchDb::create("mcp_tools_comment");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let said = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT col_description('access_rules'::regclass, attnum)::text AS item \
             FROM pg_attribute WHERE attrelid = 'access_rules'::regclass \
             AND attname = 'mcp_allowed_tools'",
        )
        .concat()
    };
    let now = said(&mut conn);
    assert!(now.contains("NULL = none named here"), "{now}");
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    revert_down_to(&mut conn, &source, COMMENT);
    conn.revert_last_migration(source).expect("rollback");
    assert!(said(&mut conn).contains("NULL = unrestricted"));
}

// ==================== rollback keeps the decision authors (20261216090000) ====================

const DECISION_BY: &str = "20261216090000";

/// Rolling back the column that keeps who cut a visit is refused while a
/// visit carries one, with a sentence that says why; nothing is dropped.
/// Once no row carries one, the rollback goes through.
#[test]
fn a_rollback_never_drops_a_kept_decision_author() {
    let db = ScratchDb::create("dec_by_down");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (subject, asset) = seed_user_and_asset(&mut conn, "dbd_s");
    let (cutter, _) = seed_user_and_asset(&mut conn, "dbd_c");
    let v = visit(
        &mut conn,
        (subject, asset),
        "mcp",
        "terminated",
        &format!("'D-1', {cutter}, NULL"),
    );
    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    revert_down_to(&mut conn, &source, DECISION_BY);

    let refused = conn.revert_last_migration(source.clone());
    let err = refused.expect_err("a kept decision author refuses the rollback");
    assert!(
        err.to_string().contains(
            "proxy_sessions holds decisions whose author is kept in decision_by_id; \
             this rollback would lose it and the separation of duties it enforces. Refused."
        ),
        "{err}"
    );
    assert!(tracked_versions(&mut conn).contains(&DECISION_BY.to_string()));
    let kept = text_rows(
        &mut conn,
        &format!(
            "SELECT coalesce(decision_by_id::text, '-') AS item FROM proxy_sessions WHERE id = {v}"
        ),
    );
    assert_eq!(kept, vec![cutter.to_string()]);

    conn.batch_execute(&format!(
        "UPDATE proxy_sessions SET decision_by_id = NULL WHERE id = {v}"
    ))
    .unwrap();
    conn.revert_last_migration(source.clone())
        .expect("no author left: the rollback goes through");
    assert!(!tracked_versions(&mut conn).contains(&DECISION_BY.to_string()));
    let column = text_rows(
        &mut conn,
        "SELECT column_name::text AS item FROM information_schema.columns \
         WHERE table_name = 'proxy_sessions' AND column_name = 'decision_by_id'",
    );
    assert!(column.is_empty(), "{column:?}");
}

/// The decision author keys are swapped without a scan under the table
/// lock and validated in a migration of their own, which runs while
/// another transaction is writing visits (it would wait for that writer,
/// past the lock timeout, under an ACCESS EXCLUSIVE lock). Both keys end
/// up validated.
#[test]
fn battle_the_author_keys_are_validated_while_visits_are_written() {
    let db = ScratchDb::create("authors_valid");
    let mut conn = db.connect();
    let (_tmp, before) = migrations_before(DECISION_AUTHORS_VALIDATED);
    run_with_source(&mut conn, before).expect("migrate to the version before");
    let (subject, asset) = seed_user_and_asset(&mut conn, "av_s");
    let not_valid = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT conname::text AS item FROM pg_constraint \
             WHERE conname IN ('proxy_sessions_decision_by_id_fkey', \
                               'proxy_sessions_decision_removal_by_id_fkey') \
               AND NOT convalidated ORDER BY conname",
        )
    };
    assert_eq!(not_valid(&mut conn).len(), 2, "added NOT VALID");

    // A writer holds ROW EXCLUSIVE on proxy_sessions for the whole run.
    let mut writer = db.connect();
    writer.batch_execute("BEGIN").unwrap();
    visit(
        &mut writer,
        (subject, asset),
        "mcp",
        "active",
        "NULL, NULL, NULL",
    );
    conn.batch_execute("SET lock_timeout = '3s'").unwrap();
    // Only up to the validation: the later migrations (the SQL listener's
    // columns) take their own table locks and are not under test here.
    let (_through_tmp, through) = migrations_before(DB_VERSION);
    let report = run_with_source(&mut conn, through).expect("validated alongside the writer");
    assert_eq!(report.applied, vec![DECISION_AUTHORS_VALIDATED.to_string()]);
    writer.batch_execute("COMMIT").unwrap();
    assert!(
        not_valid(&mut conn).is_empty(),
        "{:?}",
        not_valid(&mut conn)
    );

    // The swap itself does not scan: a row already breaking the key is
    // only caught by the validation.
    let up = std::fs::read_to_string(
        migrations_dir()
            .join("20261217090100_proxy_session_decision_authors_kept")
            .join("up.sql"),
    )
    .unwrap();
    assert_eq!(up.matches("ON DELETE NO ACTION NOT VALID").count(), 2);
    assert!(!up.contains("VALIDATE"));
}

/// The runner knows a migration by the number before `_`: of two with one
/// number it runs a single one, and says nothing of the other.
#[test]
fn no_two_migrations_share_a_version() {
    let mut names: Vec<String> = std::fs::read_dir(migrations_dir())
        .expect("migrations dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .collect();
    names.sort();
    let version = |name: &str| name.split('_').next().unwrap_or_default().to_string();
    let twins: Vec<&[String]> = names
        .windows(2)
        .filter(|w| version(&w[0]) == version(&w[1]))
        .collect();
    assert!(names.len() > 10, "{names:?}");
    assert!(twins.is_empty(), "{twins:?}");
}

// ==================== SQL listener (routes, mandates, transports) ====================

const DB_VERSION: &str = "20261218120000";
/// `assets.created_by_api_key_uuid`.
const PROVENANCE_VERSION: &str = "20261226120000";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn scalar_i32(conn: &mut PgConnection, sql: &str) -> i32 {
    use diesel::sql_types::Integer;
    #[derive(diesel::QueryableByName)]
    struct Id {
        #[diesel(sql_type = Integer)]
        id: i32,
    }
    diesel::sql_query(sql)
        .get_result::<Id>(conn)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .id
}

fn constraint_def(conn: &mut PgConnection, name: &str) -> String {
    text_rows(
        conn,
        &format!(
            "SELECT pg_get_constraintdef(oid) AS item FROM pg_constraint WHERE conname = '{name}'"
        ),
    )
    .join("\n")
}

/// An owner, an SSH gateway and a SQL asset on a direct route.
/// Returns `(user_id, gateway_id, sql_asset_id)`.
fn seed_sql_fixture(conn: &mut PgConnection, tag: &str) -> (i32, i32, i32) {
    let user = scalar_i32(
        conn,
        &format!(
            "INSERT INTO users (username, email, password_hash) \
             VALUES ('db-{tag}', 'db-{tag}@example.com', 'x') RETURNING id"
        ),
    );
    let gateway = scalar_i32(
        conn,
        &format!(
            "INSERT INTO assets (name, hostname) VALUES ('gw-{tag}', 'gw01.contoso.com') RETURNING id"
        ),
    );
    let asset = scalar_i32(
        conn,
        &format!(
            "INSERT INTO assets (name, hostname, port, asset_type, db_route_mode, \
             db_tls_server_name, db_route_revision) \
             VALUES ('pg-{tag}', 'db01.contoso.com', 5432, 'postgres', 'direct_tls', \
             'db01.contoso.com', 1) RETURNING id"
        ),
    );
    (user, gateway, asset)
}

fn sql_literal(value: Option<&str>) -> String {
    value.map_or_else(|| "NULL".to_string(), |v| format!("'{v}'"))
}

fn insert_db_mandate_sql(user_id: i32, asset_id: i32, hash: &str) -> String {
    format!(
        "INSERT INTO db_mandates \
         (user_id, asset_id, protocol, route_revision, secret_hash, secret_prefix, allowed_ip, \
          window_ends_at) \
         VALUES ({user_id}, {asset_id}, 'postgres', 1, '{hash}', 'vbd_aaaa', '192.0.2.10', \
                 NOW() + interval '15 minutes')"
    )
}

/// The migration applies on a fresh database, and its `down.sql` puts
/// every widened constraint back exactly as the SFTP migration left it.
#[test]
fn db_migration_up_then_down_round_trip() {
    let db = ScratchDb::create("db_rt");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let snapshot_up = schema_snapshot(&mut conn);

    let tables = text_rows(
        &mut conn,
        "SELECT table_name AS item FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name IN ('db_mandates', 'db_transports') \
         ORDER BY table_name",
    );
    assert_eq!(tables, vec!["db_mandates", "db_transports"]);
    let columns = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT table_name || '.' || column_name AS item FROM information_schema.columns \
             WHERE (table_name = 'assets' AND column_name IN ('db_route_mode', \
                    'ssh_gateway_asset_id', 'db_tls_server_name', 'db_route_revision')) \
                OR (table_name = 'proxy_sessions' AND column_name IN ('db_mandate_id', \
                    'db_transport_id')) ORDER BY 1",
        )
    };
    assert_eq!(columns(&mut conn).len(), 6);

    let types_up = constraint_def(&mut conn, "assets_asset_type_chk");
    let consistency_up = constraint_def(&mut conn, "proxy_sessions_iacs_consistency");
    let format_up = constraint_def(&mut conn, "recording_format_enum");
    for (def, needle) in [
        (&types_up, "'mysql'"),
        (&types_up, "'postgres'"),
        (&consistency_up, "'mysql'"),
        (&consistency_up, "'postgres'"),
        (&format_up, "'mysql-jsonl-v1'"),
        (&format_up, "'postgres-jsonl-v1'"),
    ] {
        assert!(def.contains(needle), "{needle} missing in {def}");
    }

    // Rows of the new types go with the migration: seed some first.
    let (user, _gateway, asset) = seed_sql_fixture(&mut conn, "rt");
    conn.batch_execute(&insert_db_mandate_sql(user, asset, HASH_A))
        .expect("mandate");

    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    let mut guard = 0;
    while tracked_versions(&mut conn).iter().any(|v| v == DB_VERSION) {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(guard < 40, "revert loop did not reach the SQL migration");
    }

    let tables = text_rows(
        &mut conn,
        "SELECT table_name AS item FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name IN ('db_mandates', 'db_transports')",
    );
    assert!(tables.is_empty(), "both tables must be dropped: {tables:?}");
    assert!(
        columns(&mut conn).is_empty(),
        "every column must be dropped"
    );
    for name in [
        "assets_db_route_mode_chk",
        "assets_db_route_presence_chk",
        "assets_db_route_shape_chk",
        "assets_db_gateway_not_self_chk",
        "proxy_sessions_db_links_type_chk",
        "proxy_sessions_db_request_has_no_link_chk",
        "proxy_sessions_db_recording_format_chk",
    ] {
        assert_eq!(constraint_def(&mut conn, name), "", "{name} must be gone");
    }
    let types_down = constraint_def(&mut conn, "assets_asset_type_chk");
    let consistency_down = constraint_def(&mut conn, "proxy_sessions_iacs_consistency");
    let format_down = constraint_def(&mut conn, "recording_format_enum");
    assert!(
        !types_down.contains("mysql") && types_down.contains("'mcp'"),
        "{types_down}"
    );
    assert!(
        !consistency_down.contains("mysql") && consistency_down.contains("'sftp'"),
        "{consistency_down}"
    );
    assert!(
        !format_down.contains("mysql") && format_down.contains("sftp-jsonl-v1"),
        "{format_down}"
    );
    // The SQL asset went with its type; the gateway, an SSH asset, stays.
    let left = text_rows(&mut conn, "SELECT name AS item FROM assets ORDER BY name");
    assert_eq!(left, vec!["gw-rt"]);

    // Re-applying converges to the same schema.
    run(&mut conn).expect("re-apply");
    assert_eq!(schema_snapshot(&mut conn), snapshot_up);
}

/// What a route must look like, stated again here on purpose: the
/// database must agree with it for every combination of present and
/// absent column, not only for the handful a form can produce.
fn route_is_valid(
    asset_type: &str,
    mode: Option<&str>,
    gateway: bool,
    tls_name: Option<&str>,
    revision: Option<i32>,
    hostname: &str,
) -> bool {
    let sql = matches!(asset_type, "mysql" | "postgres");
    let Some(mode) = mode else {
        return !sql && !gateway && tls_name.is_none() && revision.is_none();
    };
    if !sql || !matches!(revision, Some(r) if r >= 1) {
        return false;
    }
    let named = tls_name.is_some_and(|n| !n.is_empty());
    match mode {
        "direct_tls" => !gateway && named,
        "ssh_tls" => gateway && named,
        "ssh_loopback" => gateway && tls_name.is_none() && matches!(hostname, "127.0.0.1" | "::1"),
        _ => false,
    }
}

/// Every combination of mode, gateway, TLS name, revision and host,
/// for a SQL asset and for an SSH asset: the database accepts exactly
/// the three routes, and a route on nothing but a SQL asset.
#[test]
fn db_route_constraints_accept_the_three_routes_and_nothing_else() {
    let db = ScratchDb::create("db_route");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let gateway_id = scalar_i32(
        &mut conn,
        "INSERT INTO assets (name, hostname) VALUES ('gw', 'gw01.contoso.com') RETURNING id",
    );

    let modes = [
        None,
        Some("direct_tls"),
        Some("ssh_tls"),
        Some("ssh_loopback"),
        Some("tcp"),
        Some("DIRECT_TLS"),
    ];
    let names = [None, Some(""), Some("db01.contoso.com")];
    let revisions = [None, Some(0), Some(1), Some(7)];
    let hosts = [
        "127.0.0.1",
        "::1",
        "localhost",
        "127.0.0.2",
        "db01.contoso.com",
    ];
    let (mut accepted, mut refused, mut n) = (0, 0, 0);
    for asset_type in ["mysql", "postgres", "ssh"] {
        for mode in modes {
            for gateway in [false, true] {
                for name in names {
                    for revision in revisions {
                        for host in hosts {
                            n += 1;
                            let sql = format!(
                                "INSERT INTO assets (name, hostname, port, asset_type, \
                                 db_route_mode, ssh_gateway_asset_id, db_tls_server_name, \
                                 db_route_revision) VALUES ('a{n}', '{host}', 5432, \
                                 '{asset_type}', {mode}, {gw}, {name}, {rev})",
                                mode = sql_literal(mode),
                                gw = if gateway {
                                    gateway_id.to_string()
                                } else {
                                    "NULL".into()
                                },
                                name = sql_literal(name),
                                rev = revision.map_or("NULL".to_string(), |r| r.to_string()),
                            );
                            let expected =
                                route_is_valid(asset_type, mode, gateway, name, revision, host);
                            let got = conn.batch_execute(&sql);
                            assert_eq!(
                                got.is_ok(),
                                expected,
                                "{asset_type} mode={mode:?} gateway={gateway} name={name:?} \
                                 revision={revision:?} host={host}: {got:?}"
                            );
                            if expected {
                                accepted += 1
                            } else {
                                refused += 1
                            }
                        }
                    }
                }
            }
        }
    }
    // Per SQL type: direct 2 revisions x 5 hosts, ssh_tls the same,
    // loopback 2 revisions x 2 hosts. For `ssh`: no route, 5 hosts.
    assert_eq!(accepted, 2 * (10 + 10 + 4) + 5);
    assert_eq!(accepted + refused, n);
}

/// Each refusal comes from the constraint that names its rule.
#[test]
fn db_route_refusals_name_their_constraint() {
    let db = ScratchDb::create("db_route_names");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (_user, gateway, asset) = seed_sql_fixture(&mut conn, "names");
    let refused = |conn: &mut PgConnection, sql: &str, constraint: &str| {
        let err = conn.batch_execute(sql).expect_err(sql);
        assert!(
            err.to_string().contains(constraint),
            "expected {constraint}: {err}"
        );
    };
    let insert = |cols: &str, vals: &str| {
        format!(
            "INSERT INTO assets (name, hostname, port, {cols}) VALUES ('x', 'db02.contoso.com', 3306, {vals})"
        )
    };
    // No plain TCP route, under any name.
    for mode in ["tcp", "plain", "direct", "ssh"] {
        refused(
            &mut conn,
            &insert(
                "asset_type, db_route_mode, db_tls_server_name, db_route_revision",
                &format!("'mysql', '{mode}', 'db02.contoso.com', 1"),
            ),
            "assets_db_route_mode_chk",
        );
    }
    // A SQL asset without a route, and a route on an SSH asset.
    refused(
        &mut conn,
        &insert("asset_type", "'mysql'"),
        "assets_db_route_presence_chk",
    );
    refused(
        &mut conn,
        &insert(
            "asset_type, db_route_mode, db_tls_server_name, db_route_revision",
            "'ssh', 'direct_tls', 'db02.contoso.com', 1",
        ),
        "assets_db_route_presence_chk",
    );
    // A direct route without TLS name; a loopback route to a name.
    refused(
        &mut conn,
        &insert(
            "asset_type, db_route_mode, db_route_revision",
            "'mysql', 'direct_tls', 1",
        ),
        "assets_db_route_shape_chk",
    );
    refused(
        &mut conn,
        &format!(
            "INSERT INTO assets (name, hostname, port, asset_type, db_route_mode, \
             ssh_gateway_asset_id, db_route_revision) \
             VALUES ('x', 'localhost', 3306, 'mysql', 'ssh_loopback', {gateway}, 1)"
        ),
        "assets_db_route_shape_chk",
    );
    // An asset is not its own gateway.
    refused(
        &mut conn,
        &format!(
            "UPDATE assets SET db_route_mode = 'ssh_tls', ssh_gateway_asset_id = id WHERE id = {asset}"
        ),
        "assets_db_gateway_not_self_chk",
    );
    // A gateway that does not exist.
    refused(
        &mut conn,
        &format!(
            "UPDATE assets SET db_route_mode = 'ssh_tls', ssh_gateway_asset_id = 2000000 WHERE id = {asset}"
        ),
        "assets_ssh_gateway_asset_id_fkey",
    );
}

/// A gateway a SQL asset still names cannot be removed alone. A
/// statement that removes both succeeds, so emptying the table works.
#[test]
fn db_gateway_cannot_be_deleted_under_a_sql_asset() {
    let db = ScratchDb::create("db_gw");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (_user, gateway, asset) = seed_sql_fixture(&mut conn, "gw");
    conn.batch_execute(&format!(
        "UPDATE assets SET db_route_mode = 'ssh_tls', ssh_gateway_asset_id = {gateway} WHERE id = {asset}"
    ))
    .expect("route through the gateway");

    let err = conn
        .batch_execute(&format!("DELETE FROM assets WHERE id = {gateway}"))
        .expect_err("the gateway is still named");
    assert!(
        err.to_string().contains("assets_ssh_gateway_asset_id_fkey"),
        "{err}"
    );
    // Soft deletion is a matter for the application: the row stays.
    conn.batch_execute(&format!(
        "UPDATE assets SET is_deleted = true, deleted_at = NOW(), connection_config = '{{}}' WHERE id = {gateway}"
    ))
    .expect("soft deletion is not stopped by the schema");

    conn.batch_execute("DELETE FROM assets")
        .expect("one statement removes the SQL asset and its gateway");
    assert_eq!(
        text_rows(&mut conn, "SELECT count(*)::text AS item FROM assets"),
        vec!["0"]
    );
}

/// The table refuses what the code must never write.
#[test]
fn db_mandate_constraints_refuse_malformed_rows() {
    let db = ScratchDb::create("db_chk");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user, _gateway, asset) = seed_sql_fixture(&mut conn, "chk");
    let good = insert_db_mandate_sql(user, asset, HASH_A);
    conn.batch_execute(&good)
        .expect("a well-formed mandate is accepted");

    let refused = |conn: &mut PgConnection, sql: String, constraint: &str| {
        let err = conn.batch_execute(&sql).expect_err("must be refused");
        assert!(
            err.to_string().contains(constraint),
            "expected {constraint}, got {err}"
        );
    };
    let fresh = insert_db_mandate_sql(user, asset, HASH_B);
    for engine in ["ssh", "sftp", "mariadb", "MySQL", ""] {
        refused(
            &mut conn,
            fresh.replace("'postgres'", &format!("'{engine}'")),
            "db_mandates_protocol_chk",
        );
    }
    // A secret of the SFTP family, or free text, is not a SQL prefix.
    for prefix in ["vbs_aaaa", "vbd_AAAA", "vbd_aaa", "vbn_aaaa", "password"] {
        refused(
            &mut conn,
            fresh.replace("'vbd_aaaa'", &format!("'{prefix}'")),
            if prefix.len() > 8 {
                "value too long"
            } else {
                "db_mandates_secret_prefix_chk"
            },
        );
    }
    refused(
        &mut conn,
        fresh.replace(HASH_B, &HASH_B.to_uppercase()),
        "db_mandates_secret_hash_chk",
    );
    refused(
        &mut conn,
        fresh.replace("'postgres', 1,", "'postgres', 0,"),
        "db_mandates_route_revision_chk",
    );
    refused(
        &mut conn,
        fresh.replace(
            "NOW() + interval '15 minutes'",
            "NOW() - interval '1 minute'",
        ),
        "db_mandates_window_chk",
    );
    // No issuance from a terminal.
    refused(
        &mut conn,
        fresh
            .replace("window_ends_at)", "window_ends_at, issued_from)")
            .replace("'15 minutes')", "'15 minutes', 'terminal')"),
        "db_mandates_issued_from_chk",
    );
    // A revocation without a reason.
    refused(
        &mut conn,
        fresh
            .replace("window_ends_at)", "window_ends_at, revoked_at)")
            .replace("'15 minutes')", "'15 minutes', NOW())"),
        "db_mandates_revocation_chk",
    );
    refused(&mut conn, good, "db_mandates_secret_hash_key");
    // The same secret hash may exist in the SFTP table: the two
    // families do not share a namespace, their prefixes keep them apart.
    conn.batch_execute(&format!(
        "INSERT INTO sftp_mandates (user_id, asset_id, secret_hash, secret_prefix, allowed_ip, \
         window_ends_at, issued_from) VALUES ({user}, {asset}, '{HASH_A}', 'vbs_aaaa', \
         '192.0.2.10', NOW() + interval '15 minutes', 'asset_list')"
    ))
    .expect("another table, another family");
}

/// A transport closes with a date and a cause, keeps its deadline
/// after its opening, and outlives its mandate.
#[test]
fn db_transport_rows_obey_their_constraints() {
    let db = ScratchDb::create("db_tr");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user, _gateway, asset) = seed_sql_fixture(&mut conn, "tr");
    conn.batch_execute(&insert_db_mandate_sql(user, asset, HASH_A))
        .expect("mandate");
    let transport = |extra_cols: &str, extra_vals: &str| {
        format!(
            "INSERT INTO db_transports (mandate_id, user_id, asset_id, protocol, route_revision, \
             peer_ip{extra_cols}) VALUES ((SELECT id FROM db_mandates LIMIT 1), {user}, {asset}, \
             'postgres', 1, '192.0.2.10'{extra_vals})"
        )
    };
    conn.batch_execute(&transport("", ""))
        .expect("an open transport");
    conn.batch_execute(&transport(
        ", deadline_at, closed_at, close_cause",
        ", NOW() + interval '1 hour', NOW() + interval '1 minute', 'client_closed'",
    ))
    .expect("a closed transport");

    let refused = |conn: &mut PgConnection, sql: String, constraint: &str| {
        let err = conn.batch_execute(&sql).expect_err("must be refused");
        assert!(
            err.to_string().contains(constraint),
            "expected {constraint}, got {err}"
        );
    };
    refused(
        &mut conn,
        transport(", closed_at", ", NOW() + interval '1 minute'"),
        "db_transports_closure_chk",
    );
    refused(
        &mut conn,
        transport(", close_cause", ", 'client_closed'"),
        "db_transports_closure_chk",
    );
    refused(
        &mut conn,
        transport(
            ", closed_at, close_cause",
            ", NOW() - interval '1 hour', 'client_closed'",
        ),
        "db_transports_closure_chk",
    );
    refused(
        &mut conn,
        transport(", deadline_at", ", NOW() - interval '1 minute'"),
        "db_transports_deadline_chk",
    );
    refused(
        &mut conn,
        transport("", "").replace("'postgres'", "'ssh'"),
        "db_transports_protocol_chk",
    );
    refused(
        &mut conn,
        transport("", "").replace("'postgres', 1,", "'postgres', 0,"),
        "db_transports_route_revision_chk",
    );

    // The mandate goes; the transports stay as history, unlinked.
    conn.batch_execute("DELETE FROM db_mandates")
        .expect("delete mandate");
    assert_eq!(
        text_rows(
            &mut conn,
            "SELECT count(*)::text AS item FROM db_transports WHERE mandate_id IS NULL"
        ),
        vec!["2"]
    );
}

/// A session names a mandate and a transport only when it is a SQL
/// connection, never when it is a request waiting for approval, and
/// its journal format is the one of its engine.
#[test]
fn db_session_rows_obey_the_session_constraints() {
    let db = ScratchDb::create("db_sess");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user, _gateway, asset) = seed_sql_fixture(&mut conn, "sess");
    conn.batch_execute(&insert_db_mandate_sql(user, asset, HASH_A))
        .expect("mandate");
    conn.batch_execute(&format!(
        "INSERT INTO db_transports (mandate_id, user_id, asset_id, protocol, route_revision, peer_ip) \
         VALUES ((SELECT id FROM db_mandates LIMIT 1), {user}, {asset}, 'postgres', 1, '192.0.2.10')"
    ))
    .expect("transport");
    const MANDATE: &str = "(SELECT id FROM db_mandates LIMIT 1)";
    const TRANSPORT: &str = "(SELECT id FROM db_transports LIMIT 1)";
    let session =
        |session_type: &str, credential: &str, mandate: &str, transport: &str, format: &str| {
            format!(
                "INSERT INTO proxy_sessions \
             (user_id, asset_id, credential_id, credential_username, session_type, status, \
              client_ip, db_mandate_id, db_transport_id, recording_format) \
             VALUES ({user}, {asset}, '{credential}', 'app', '{session_type}', 'connecting', \
                     '192.0.2.10', {mandate}, {transport}, {format})"
            )
        };
    let refused = |conn: &mut PgConnection, sql: String, constraint: &str| {
        let err = conn.batch_execute(&sql).expect_err("must be refused");
        assert!(
            err.to_string().contains(constraint),
            "expected {constraint}, got {err}"
        );
    };

    conn.batch_execute(&session(
        "postgres",
        "vault",
        MANDATE,
        TRANSPORT,
        "'postgres-jsonl-v1'",
    ))
    .expect("a SQL connection with its links and its format");
    conn.batch_execute(&session(
        "mysql",
        "vault",
        MANDATE,
        TRANSPORT,
        "'mysql-jsonl-v1'",
    ))
    .expect("the other engine");
    conn.batch_execute(&session("postgres", "pending", "NULL", "NULL", "NULL"))
        .expect("an access request waiting for approval names neither");
    conn.batch_execute(&session("ssh", "vault", "NULL", "NULL", "NULL"))
        .expect("another protocol names neither");

    for other in ["ssh", "rdp", "sftp", "mcp"] {
        refused(
            &mut conn,
            session(other, "vault", MANDATE, TRANSPORT, "NULL"),
            "proxy_sessions_db_links_type_chk",
        );
        refused(
            &mut conn,
            session(other, "vault", "NULL", TRANSPORT, "NULL"),
            "proxy_sessions_db_links_type_chk",
        );
    }
    refused(
        &mut conn,
        session("postgres", "pending", MANDATE, TRANSPORT, "NULL"),
        "proxy_sessions_db_request_has_no_link_chk",
    );
    // The journal of one engine on a session of the other, or on a
    // session that is not SQL.
    refused(
        &mut conn,
        session("postgres", "vault", MANDATE, TRANSPORT, "'mysql-jsonl-v1'"),
        "proxy_sessions_db_recording_format_chk",
    );
    refused(
        &mut conn,
        session("ssh", "vault", "NULL", "NULL", "'postgres-jsonl-v1'"),
        "proxy_sessions_db_recording_format_chk",
    );
    refused(
        &mut conn,
        session(
            "postgres",
            "vault",
            MANDATE,
            TRANSPORT,
            "'postgres-jsonl-v2'",
        ),
        "recording_format_enum",
    );
    // An unknown session type still fails the type list.
    refused(
        &mut conn,
        session("mariadb", "vault", "NULL", "NULL", "NULL"),
        "proxy_sessions_iacs_consistency",
    );

    // History: the mandate and the transport go, the sessions stay.
    conn.batch_execute("DELETE FROM db_transports; DELETE FROM db_mandates;")
        .expect("delete");
    assert_eq!(
        text_rows(
            &mut conn,
            "SELECT count(*)::text AS item FROM proxy_sessions \
             WHERE session_type IN ('mysql', 'postgres') AND credential_id <> 'pending' \
               AND db_mandate_id IS NULL AND db_transport_id IS NULL"
        ),
        vec!["2"]
    );
}

/// Two writers present the same secret hash at once: exactly one row
/// exists afterwards. The unique index, not the application, decides.
#[test]
fn battle_concurrent_inserts_of_one_db_secret_hash() {
    let db = ScratchDb::create("db_battle");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let (user, _gateway, asset) = seed_sql_fixture(&mut conn, "battle");

    const WRITERS: usize = 8;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
    let sql = insert_db_mandate_sql(user, asset, HASH_A);
    let handles: Vec<_> = (0..WRITERS)
        .map(|_| {
            let mut writer = db.connect();
            let barrier = std::sync::Arc::clone(&barrier);
            let sql = sql.clone();
            std::thread::spawn(move || {
                barrier.wait();
                writer.batch_execute(&sql).is_ok()
            })
        })
        .collect();
    let accepted = handles
        .into_iter()
        .map(|h| h.join().expect("writer thread"))
        .filter(|ok| *ok)
        .count();
    assert_eq!(accepted, 1, "exactly one insert may win");
    assert_eq!(
        text_rows(&mut conn, "SELECT count(*)::text AS item FROM db_mandates"),
        vec!["1"]
    );
}

/// A gateway changes while routes are written through it: every
/// writer either sees the gateway or is refused by the foreign key,
/// and no SQL asset is left pointing at a row that is gone.
#[test]
fn battle_gateway_deletion_against_route_writes() {
    let db = ScratchDb::create("db_gw_battle");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    const ROUNDS: usize = 12;
    for round in 0..ROUNDS {
        let gateway = scalar_i32(
            &mut conn,
            &format!(
                "INSERT INTO assets (name, hostname) VALUES ('gw-{round}', 'gw01.contoso.com') RETURNING id"
            ),
        );
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut writer = db.connect();
        let b = std::sync::Arc::clone(&barrier);
        let write = std::thread::spawn(move || {
            b.wait();
            writer
                .batch_execute(&format!(
                    "INSERT INTO assets (name, hostname, port, asset_type, db_route_mode, \
                     ssh_gateway_asset_id, db_tls_server_name, db_route_revision) \
                     VALUES ('pg-{round}', 'db01.contoso.com', 5432, 'postgres', 'ssh_tls', \
                     {gateway}, 'db01.contoso.com', 1)"
                ))
                .is_ok()
        });
        let mut deleter = db.connect();
        let b = std::sync::Arc::clone(&barrier);
        let delete = std::thread::spawn(move || {
            b.wait();
            deleter
                .batch_execute(&format!("DELETE FROM assets WHERE id = {gateway}"))
                .is_ok()
        });
        let (wrote, deleted) = (
            write.join().expect("writer"),
            delete.join().expect("deleter"),
        );
        assert!(
            wrote != deleted,
            "round {round}: wrote={wrote} deleted={deleted}"
        );
    }
    assert_eq!(
        text_rows(
            &mut conn,
            "SELECT count(*)::text AS item FROM assets a WHERE a.ssh_gateway_asset_id IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM assets g WHERE g.id = a.ssh_gateway_asset_id)"
        ),
        vec!["0"]
    );
}

/// The provenance of an asset is a plain, nullable, indexed column with
/// no reference to `api_keys`: the cleanup of revoked keys must neither
/// be blocked by it nor erase it. Existing assets stay NULL, and the
/// migration comes back after a revert.
#[test]
fn asset_provenance_migration_round_trip_and_no_foreign_key() {
    let db = ScratchDb::create("provenance_rt");
    let mut conn = db.connect();
    run(&mut conn).expect("fresh migrate");
    let snapshot_up = schema_snapshot(&mut conn);
    let column = |conn: &mut PgConnection| {
        text_rows(
            conn,
            "SELECT data_type || ' ' || is_nullable AS item FROM information_schema.columns \
             WHERE table_name = 'assets' AND column_name = 'created_by_api_key_uuid'",
        )
    };
    assert_eq!(column(&mut conn), vec!["uuid YES"]);
    let references = text_rows(
        &mut conn,
        "SELECT conname AS item FROM pg_constraint \
         WHERE contype = 'f' AND confrelid = 'api_keys'::regclass",
    );
    assert!(references.is_empty(), "{references:?}");

    let (_, _, asset) = seed_sql_fixture(&mut conn, "prov");
    let provenance = text_rows(
        &mut conn,
        &format!(
            "SELECT COALESCE(created_by_api_key_uuid::text, 'null') AS item \
             FROM assets WHERE id = {asset}"
        ),
    );
    assert_eq!(provenance, vec!["null"]);

    let source = FileBasedMigrations::from_path(migrations_dir()).expect("migrations dir");
    let mut guard = 0;
    while tracked_versions(&mut conn)
        .iter()
        .any(|v| v == PROVENANCE_VERSION)
    {
        conn.revert_last_migration(source.clone()).expect("revert");
        guard += 1;
        assert!(guard < 10, "revert loop did not reach the migration");
    }
    assert!(column(&mut conn).is_empty());
    run(&mut conn).expect("re-apply");
    assert_eq!(schema_snapshot(&mut conn), snapshot_up);
}
