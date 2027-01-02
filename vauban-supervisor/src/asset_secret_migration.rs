//! Seal the secrets of every asset as ADR 016 wants them
//! (`migrate-asset-secrets`).
//!
//! Before, the SSH, RDP, SQL and MCP secrets shared one domain of the vault
//! (`credentials`), and only the MCP ones said whose they were. Now each
//! protocol has its domain and every secret names its asset
//! (`shared::asset_secret`); the vault does not know the former domain any
//! more and the proxies refuse a secret without its label. This offline
//! operator step, run once at the upgrade with the vault master key, rewrites
//! what is stored. MCP assets are done first, by `mcp_secret_migration`, whose
//! rules are stricter.
//!
//! Nothing in an old ciphertext says whose it is. One that is stored once is
//! taken for the secret of the asset that holds it. One that is found on two
//! assets was copied, by an administrator or by someone who wants the secret
//! of one sent to the other: it is refused on both until the operator names
//! the asset it belongs to (`--accept-shared <asset uuid>`). Once an asset was
//! migrated, an old ciphertext found on it came later: it is refused the same
//! way, so that running the step again does not accept what it just refused.
//!
//! A refused secret is left as it was, its proxy keeps refusing it, and the
//! asset counts as migrated: the bastion starts, and an administrator enters
//! the secret again in the web pages.
//!
//! Plaintext exists in this process alone, which holds the master key, and is
//! wiped after each field. Each write lands only over the document that was
//! read.

// An operator CLI step: its lines on stdout / stderr are the trail.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashSet;

use diesel::pg::PgConnection;
use diesel::prelude::*;
use shared::asset_secret::{
    DOMAIN_GATEWAY, DOMAIN_RDP, DOMAIN_SQL, DOMAIN_SSH, FORMAT, FORMAT_KEY, FORMER_DOMAIN,
    SSH_FIELDS, SecretUse, label, unlabel,
};
use shared::mcp_secret::LabelError;
use shared::vault_envelope::is_vault_envelope;
use vauban_db::schema::assets;
use vauban_vault::keyring::Keyring;
use zeroize::Zeroizing;

use crate::mcp_secret_migration::{self as mcp, FieldOutcome, MigrationKeys, is_copied};

/// Why an old ciphertext found on two assets is not sealed.
pub const COPIED_SECRET: &str = "the same ciphertext is stored on another asset: check whose \
     secret it is, then run again with --accept-shared <asset uuid>, or enter this secret again";
/// Why an old ciphertext found on an asset already migrated is not sealed.
pub const CAME_LATER: &str = "an old ciphertext on an asset already migrated, maybe another \
     asset's secret: run again with --accept-shared <asset uuid>, or enter this secret again";
/// Why a labelled secret of another asset or use is not touched.
pub const NOT_OF_THIS_ASSET: &str =
    "it names another asset or another use: enter this secret again";
/// Why a ciphertext that opens in no domain is not touched.
pub const UNREADABLE: &str = "no key opens it: enter this secret again";
/// Why a secret field holding anything but a string is not touched.
pub const NOT_A_STRING: &str = "not a string: enter this secret again";
/// Why the step fails when something was left.
pub const NOT_ALL_SEALED: &str =
    "some secrets were not sealed: their assets stay refused until the secret is entered again";
/// What the supervisor says when it refuses to start.
pub const NOT_MIGRATED: &str = "asset secrets are not sealed per protocol yet: stop the service, \
     run `vauban-supervisor migrate-asset-secrets --dry-run`, then without --dry-run";

/// Every field of `connection_config` that may hold a secret of its asset.
const SECRET_FIELDS: [&str; 7] = [
    "password",
    "private_key",
    "passphrase",
    "identity_signing_key",
    "gateway_password",
    "gateway_private_key",
    "gateway_passphrase",
];

/// The keys of the migration: it reads the domain every protocol shared and
/// writes the one of each.
pub struct AssetKeys {
    former: Keyring,
    ssh: Keyring,
    gateway: Keyring,
    rdp: Keyring,
    sql: Keyring,
}

impl AssetKeys {
    pub fn new(master: &[u8; 32], version: u32) -> Self {
        let ring = |domain| Keyring::new(master, domain, version);
        Self {
            former: ring(FORMER_DOMAIN),
            ssh: ring(DOMAIN_SSH),
            gateway: ring(DOMAIN_GATEWAY),
            rdp: ring(DOMAIN_RDP),
            sql: ring(DOMAIN_SQL),
        }
    }

    /// The secrets an asset of this type uses: the field, what it is for, its
    /// domain, and the field of its copy for the SQL proxy.
    fn fields(
        &self,
        asset_type: &str,
    ) -> Vec<(&'static str, SecretUse, &Keyring, Option<&'static str>)> {
        match asset_type {
            "ssh" => SSH_FIELDS
                .iter()
                .map(|(field, copy, used_for)| (*field, *used_for, &self.ssh, Some(*copy)))
                .collect(),
            "rdp" => vec![("password", SecretUse::RdpPassword, &self.rdp, None)],
            "mysql" | "postgres" => vec![("password", SecretUse::SqlPassword, &self.sql, None)],
            _ => Vec::new(),
        }
    }
}

/// The secret of one field, and how it was stored. `Err`: the field stays.
fn own_secret(
    former: &Keyring,
    own: &Keyring,
    used_for: SecretUse,
    value: &str,
    asset_uuid: &str,
    refusal_of_an_old_one: Option<&'static str>,
) -> Result<(Zeroizing<String>, FieldOutcome), &'static str> {
    if !is_vault_envelope(value) {
        // Typed for this asset, before secrets were encrypted.
        return Ok((
            Zeroizing::new(value.to_string()),
            FieldOutcome::SealedPlaintext,
        ));
    }
    let text = |ring: &Keyring| -> Option<Zeroizing<String>> {
        let opened = Zeroizing::new(ring.decrypt(value).ok()?);
        std::str::from_utf8(&opened)
            .ok()
            .map(|t| Zeroizing::new(t.to_string()))
    };
    if let Some(opened) = text(own) {
        return match unlabel(&opened, used_for, asset_uuid) {
            Ok(secret) => Ok((
                Zeroizing::new(secret.to_string()),
                FieldOutcome::AlreadySealed,
            )),
            Err(_) => Err(NOT_OF_THIS_ASSET),
        };
    }
    let opened = text(former).ok_or(UNREADABLE)?;
    // A label in the former domain is the one of an MCP secret, or of an
    // asset this one is not.
    if opened.starts_with(shared::mcp_secret::LABEL_MAGIC)
        || unlabel(&opened, used_for, asset_uuid) != Err(LabelError::Unlabelled)
    {
        return Err(NOT_OF_THIS_ASSET);
    }
    match refusal_of_an_old_one {
        Some(why) => Err(why),
        None => Ok((opened, FieldOutcome::Resealed)),
    }
}

fn sealed(ring: &Keyring, used_for: SecretUse, asset_uuid: &str, secret: &str) -> Option<String> {
    let text = label(used_for, asset_uuid, secret)?;
    ring.encrypt(text.as_bytes()).ok()
}

/// Whether the copy of a secret for the SQL proxy is the one of `secret`.
fn is_its_copy(
    ring: &Keyring,
    used_for: SecretUse,
    asset_uuid: &str,
    copy: Option<&str>,
    secret: &str,
) -> bool {
    copy.and_then(|ct| ring.decrypt(ct).ok())
        .map(Zeroizing::new)
        .is_some_and(|opened| {
            std::str::from_utf8(&opened)
                .is_ok_and(|text| unlabel(text, used_for, asset_uuid) == Ok(secret))
        })
}

/// The new document of one asset and what happened to each of its secrets.
/// `elsewhere` are the secret strings of the other assets.
pub fn seal_config(
    keys: &AssetKeys,
    (asset_type, asset_uuid): (&str, &str),
    config: &serde_json::Value,
    elsewhere: &HashSet<String>,
    accept_shared: bool,
) -> (serde_json::Value, Vec<(&'static str, FieldOutcome)>) {
    let mut next = config.clone();
    let mut outcomes = Vec::new();
    let Some(obj) = next.as_object_mut() else {
        return (next, outcomes);
    };
    let migrated = is_migrated(config);
    for (field, used_for, ring, copy) in keys.fields(asset_type) {
        let value = match config.get(field) {
            None | Some(serde_json::Value::Null) => continue,
            Some(serde_json::Value::String(v)) if v.is_empty() => continue,
            Some(serde_json::Value::String(v)) => v,
            Some(_) => {
                outcomes.push((field, FieldOutcome::Refused(NOT_A_STRING)));
                continue;
            }
        };
        // Another field of the same asset counts as elsewhere.
        let twice = SECRET_FIELDS
            .iter()
            .filter(|f| **f != field)
            .filter_map(|f| config.get(*f).and_then(|v| v.as_str()))
            .map(str::to_string)
            .collect();
        let refusal = if accept_shared {
            None
        } else if is_copied(value, elsewhere) || is_copied(value, &twice) {
            Some(COPIED_SECRET)
        } else if migrated {
            Some(CAME_LATER)
        } else {
            None
        };
        let (secret, outcome) =
            match own_secret(&keys.former, ring, used_for, value, asset_uuid, refusal) {
                Ok(own) => own,
                Err(why) => {
                    outcomes.push((field, FieldOutcome::Refused(why)));
                    continue;
                }
            };
        let mut writes = Vec::new();
        if outcome != FieldOutcome::AlreadySealed {
            writes.push((field, sealed(ring, used_for, asset_uuid, &secret)));
        }
        if let Some(copy) = copy {
            let stored = config.get(copy).and_then(|v| v.as_str());
            if !is_its_copy(&keys.gateway, used_for, asset_uuid, stored, &secret) {
                writes.push((copy, sealed(&keys.gateway, used_for, asset_uuid, &secret)));
            }
        }
        if writes.iter().any(|(_, ciphertext)| ciphertext.is_none()) {
            outcomes.push((field, FieldOutcome::Refused(UNREADABLE)));
            continue;
        }
        for (name, ciphertext) in writes {
            obj.insert(name.to_string(), serde_json::json!(ciphertext));
        }
        outcomes.push((field, outcome));
    }
    with_format(&mut next);
    (next, outcomes)
}

/// Whether the secrets of this document follow ADR 016, or were refused by
/// this step.
pub fn is_migrated(config: &serde_json::Value) -> bool {
    config.get(FORMAT_KEY).and_then(|v| v.as_i64()) == Some(FORMAT)
}

/// Whether the document holds a secret, readable or not.
fn has_a_secret(config: &serde_json::Value) -> bool {
    SECRET_FIELDS.iter().any(|field| {
        config
            .get(*field)
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    })
}

/// Mark a document that holds secrets as migrated.
pub fn with_format(config: &mut serde_json::Value) {
    if has_a_secret(config)
        && let Some(obj) = config.as_object_mut()
    {
        obj.insert(FORMAT_KEY.to_string(), serde_json::json!(FORMAT));
    }
}

/// Counts of one run over the SSH, RDP and SQL assets.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AssetReport {
    pub assets_written: usize,
    pub sealed: usize,
    pub already_sealed: usize,
    pub refused: usize,
    pub changed_meanwhile: usize,
}

type Row = (i32, uuid::Uuid, String, String, serde_json::Value);

/// Seal the secrets of every asset that is not an MCP one. `accepted` are the
/// assets the operator vouched for.
pub fn migrate_assets(
    conn: &mut PgConnection,
    keys: &AssetKeys,
    dry_run: bool,
    name_prefix: &str,
    accepted: &HashSet<uuid::Uuid>,
) -> anyhow::Result<AssetReport> {
    let rows: Vec<Row> = assets::table
        .filter(assets::is_deleted.eq(false))
        .select((
            assets::id,
            assets::uuid,
            assets::name,
            assets::asset_type,
            assets::connection_config,
        ))
        .order(assets::id)
        .load(conn)?;
    let mut report = AssetReport::default();
    for (id, uuid, name, asset_type, config) in rows
        .iter()
        .filter(|r| r.3 != "mcp" && r.2.starts_with(name_prefix) && has_a_secret(&r.4))
    {
        let elsewhere: HashSet<String> = rows
            .iter()
            .filter(|other| other.0 != *id)
            .flat_map(|other| {
                SECRET_FIELDS
                    .iter()
                    .filter_map(|f| other.4.get(*f).and_then(|v| v.as_str()))
            })
            .map(str::to_string)
            .collect();
        let (next, outcomes) = seal_config(
            keys,
            (asset_type, &uuid.to_string()),
            config,
            &elsewhere,
            accepted.contains(uuid),
        );
        for (field, outcome) in &outcomes {
            match outcome {
                FieldOutcome::AlreadySealed => report.already_sealed += 1,
                FieldOutcome::SealedPlaintext | FieldOutcome::Resealed => {
                    report.sealed += 1;
                    let dry = if dry_run { " [DRY RUN]" } else { "" };
                    println!("  '{name}' ({uuid}, {asset_type}): {field} sealed{dry}");
                }
                FieldOutcome::Refused(why) => {
                    report.refused += 1;
                    eprintln!("  WARNING: '{name}' ({uuid}, {asset_type}): {field} left: {why}");
                }
            }
        }
        if dry_run || next == *config {
            continue;
        }
        if write_if_unchanged(conn, *id, config, &next)? {
            report.assets_written += 1;
        } else {
            report.changed_meanwhile += 1;
            eprintln!(
                "  WARNING: '{name}' ({uuid}) changed during the migration; not written. \
                 Run the command again."
            );
        }
    }
    Ok(report)
}

/// Replace the document of an asset, only if it is still `read`.
/// `updated_at` is stamped: a save started before is refused instead of
/// putting the old ciphertext back.
pub fn write_if_unchanged(
    conn: &mut PgConnection,
    id: i32,
    read: &serde_json::Value,
    next: &serde_json::Value,
) -> QueryResult<bool> {
    diesel::update(
        assets::table
            .filter(assets::id.eq(id))
            .filter(assets::connection_config.eq(read)),
    )
    .set((
        assets::connection_config.eq(next),
        assets::updated_at.eq(diesel::dsl::now),
    ))
    .execute(conn)
    .map(|written| written == 1)
}

/// The step over every asset: MCP first, which reads the former ciphertexts
/// of all the others, then SSH, RDP and SQL. Fails when a secret was left, a
/// row changed meanwhile or `--accept-shared` named nobody, once everything
/// that could be sealed is.
pub fn run(
    conn: &mut PgConnection,
    master: &[u8; 32],
    key_version: u32,
    dry_run: bool,
    name_prefix: &str,
    accepted: &HashSet<uuid::Uuid>,
) -> anyhow::Result<(mcp::MigrationReport, AssetReport)> {
    let keys = AssetKeys::new(master, key_version);
    let mcp_keys = MigrationKeys::new(master, key_version);
    println!("MCP assets:");
    let of_mcp = mcp::migrate_named(conn, &mcp_keys, dry_run, name_prefix, accepted)?;
    println!("SSH, RDP and SQL assets:");
    let others = migrate_assets(conn, &keys, dry_run, name_prefix, accepted)?;
    println!("\n--- Summary ---");
    let total = |mcp: usize, others: usize| mcp + others;
    println!(
        "Assets written:            {}",
        total(of_mcp.assets_written, others.assets_written)
    );
    println!(
        "Secrets sealed:            {}",
        total(of_mcp.fields_resealed, others.sealed)
    );
    println!(
        "Secrets already sealed:    {}",
        total(of_mcp.fields_already_sealed, others.already_sealed)
    );
    println!(
        "Secrets left (see above):  {}",
        total(of_mcp.fields_refused, others.refused)
    );
    println!(
        "Assets changed meanwhile:  {}",
        total(of_mcp.assets_changed_meanwhile, others.changed_meanwhile)
    );
    println!("{}", mcp::summary_line(&of_mcp, dry_run));
    println!("{}", summary_line(&others, dry_run));
    mcp::check_report(&of_mcp)?;
    if others.refused > 0 || others.changed_meanwhile > 0 {
        anyhow::bail!(NOT_ALL_SEALED);
    }
    Ok((of_mcp, others))
}

/// The closing JSON line of the SSH, RDP and SQL assets (no secret, no
/// ciphertext).
pub fn summary_line(report: &AssetReport, dry_run: bool) -> String {
    serde_json::json!({
        "event": "asset_secret_migration",
        "dry_run": dry_run,
        "assets_written": report.assets_written,
        "fields_sealed": report.sealed,
        "fields_already_sealed": report.already_sealed,
        "fields_refused": report.refused,
        "assets_changed_meanwhile": report.changed_meanwhile,
    })
    .to_string()
}

/// How many assets still hold secrets of before ADR 016. The supervisor does
/// not start while there is one: no proxy could open them.
pub fn count_not_migrated(conn: &mut PgConnection) -> QueryResult<usize> {
    use diesel::dsl::sql;
    use diesel::sql_types::Bool;
    let configs: Vec<serde_json::Value> = assets::table
        .filter(assets::is_deleted.eq(false))
        .filter(sql::<Bool>(
            "NOT jsonb_exists(connection_config, 'credential_format')",
        ))
        .select(assets::connection_config)
        .load(conn)?;
    Ok(configs.iter().filter(|c| has_a_secret(c)).count())
}

#[cfg(test)]
#[path = "asset_secret_migration_tests.rs"]
mod tests;
