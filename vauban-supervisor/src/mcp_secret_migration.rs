//! Label the secrets of MCP assets for their asset (`migrate-mcp-secrets`).
//!
//! An MCP asset's upstream bearer (`password`) and identity signing seed
//! (`identity_signing_key`) are ciphertext of the vault's `credentials`
//! domain whose text starts with a label: the asset, and what the secret
//! is for (`shared::mcp_secret`). The MCP proxy refuses any other. Two
//! older forms may be stored: a ciphertext of `credentials` without a
//! label, and one of the former `mcp_credentials` / `mcp_identity` domains,
//! sealed for the asset (`vauban_vault::legacy_mcp_seal`). This offline
//! operator step (run once at upgrade, like `migrate-secrets`, with the
//! vault master key) rewrites both. Plaintext only exists inside this
//! process, which already holds the master key, and is wiped after each
//! field.
//!
//! Why offline and not a vault verb web calls: an online "add the label"
//! verb would let a compromised web label an SSH password for its MCP
//! asset, the very swap the label stops. Nothing in an unlabelled
//! ciphertext says which asset it belongs to, so only the operator, holding
//! the master key, may decide.
//!
//! A former seal proves whose secret it is: one of this asset is labelled
//! without asking. An unlabelled ciphertext found verbatim in another
//! asset's row (or in the other secret of the same row) was copied there
//! and is refused: the operator enters that secret again. One found nowhere
//! else is not labelled either unless the operator names its asset
//! (`--accept-shared <asset uuid>`): the SSH asset it was copied from may
//! have been rotated or deleted since, and labelling it would hand an old
//! SSH password to the MCP upstream. The refusal line names the asset and
//! its upstream so the operator can check it. A bearer in clear in an MCP
//! row was typed for that asset and is encrypted with its label; an identity
//! key in clear is refused (nobody types one, and Vauban seals its own). A refused secret
//! is left as it was. A deleted asset holds no secret
//! (`assets_tombstone_no_secrets`); its row is read all the same.
//! Idempotent: a field already labelled for its asset is left as is. Each
//! write lands only over the document that was read, and stamps
//! `updated_at` so an admin save started before it is refused instead of
//! putting the old ciphertext back.
//!
//! Trail: one line per field on stdout / stderr and a closing JSON line
//! ([`summary_line`]). The step runs offline, without the audit service:
//! it writes no WORM event.

// An operator CLI step: its lines on stdout / stderr are the trail.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashSet;

use diesel::pg::PgConnection;
use diesel::prelude::*;
use shared::mcp_secret::{LabelError, McpSecretKind, label, unlabel};
use shared::vault_envelope::is_vault_envelope;
use vauban_db::schema::assets;
use vauban_vault::keyring::Keyring;
use vauban_vault::legacy_mcp_seal::{self as former, Seal};
use zeroize::{Zeroize, Zeroizing};

/// The secret fields of an MCP asset and what each is for.
pub const MCP_SECRET_FIELDS: [(&str, McpSecretKind); 2] = [
    ("password", McpSecretKind::Bearer),
    ("identity_signing_key", McpSecretKind::IdentityKey),
];

/// Every `connection_config` field that may hold a secret, on any asset:
/// a ciphertext found in one of them elsewhere was copied.
const ANY_SECRET_FIELDS: [&str; 4] = [
    "password",
    "private_key",
    "passphrase",
    "identity_signing_key",
];

/// The keyrings of the migration: it reads and writes `shared`, and only
/// reads the two former ones.
pub struct MigrationKeys {
    pub shared: Keyring,
    former_bearer: Keyring,
    former_identity: Keyring,
}

impl MigrationKeys {
    pub fn new(master: &[u8; 32], version: u32) -> Self {
        Self {
            shared: Keyring::new(master, "credentials", version),
            former_bearer: Keyring::new(master, former::DOMAIN_BEARER, version),
            former_identity: Keyring::new(master, former::DOMAIN_IDENTITY, version),
        }
    }
}

/// What happened to one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldOutcome {
    /// Already labelled for this asset: left as is.
    AlreadySealed,
    /// Was plaintext: encrypted with its label.
    SealedPlaintext,
    /// Was an unlabelled ciphertext or one of the former format: encrypted
    /// again with its label.
    Resealed,
    /// Left as is (the proxy keeps refusing it); the sentence says why.
    Refused(&'static str),
}

/// Why a ciphertext copied from elsewhere is not labelled.
pub const COPIED_SECRET: &str =
    "the same ciphertext is stored for another secret or asset: enter this secret again";
/// Why a secret labelled or formerly sealed for another asset is not
/// touched.
pub const SEALED_FOR_ANOTHER_ASSET: &str = "sealed for another asset: enter this secret again";
/// Why a ciphertext that opens in no domain is not touched.
pub const UNREADABLE: &str = "not readable in the credentials domain: enter this secret again";
/// Why a ciphertext whose label cannot be read is not touched.
pub const UNREADABLE_LABEL: &str =
    "its label cannot be read by this version: enter this secret again";
/// Why an unlabelled ciphertext the operator did not name is not labelled.
pub const SHARED_NEEDS_CONSENT: &str = "a ciphertext without a label, maybe another asset's \
     secret: check the upstream, then run again with --accept-shared <asset uuid>, \
     or enter this secret again";
/// Why a secret field holding anything but a string is not touched.
pub const NOT_A_STRING: &str = "not a string: enter this secret again";
/// Why a secret field an MCP asset does not use is left (and counted).
pub const NOT_AN_MCP_SECRET: &str = "not a secret of an MCP asset: remove it from the asset";
/// Why an identity signing key that is not the seed of a composite pair is
/// not sealed, nor passed when it already is: the MCP proxy signs with no
/// other (ADR 015).
pub const NOT_A_SEED: &str = "not the 64-byte seed of an identity key (one made by an earlier \
     build signs with Ed25519 alone and is no longer used): save the asset again to make a new \
     pair, then give its public key to the server";
/// Why `--accept-shared` names an asset in vain (one line per UUID).
pub const ACCEPT_SHARED_NOT_MCP: &str = "no MCP asset has this UUID: nothing is accepted for it";
/// Why the step fails when `--accept-shared` named an asset in vain.
pub const ACCEPT_SHARED_UNKNOWN: &str =
    "--accept-shared names an asset that is not an MCP asset: check the UUIDs and run again";

/// Fragments that mark a `connection_config` key as a secret whatever its
/// exact name (as web's redaction does).
const SECRET_KEY_FRAGMENTS: [&str; 6] = [
    "password",
    "passphrase",
    "private_key",
    "secret",
    "token",
    "hmac",
];

/// Why an identity key stored in clear is not sealed: Vauban never writes
/// one, so whoever did may hold a copy.
pub const CLEAR_IDENTITY_KEY: &str = "an identity key in clear, which Vauban never writes: save \
     the asset again to make a new pair, then give its public key to the server";

/// Length of the seed of an identity key: `shared::composite_sig::SEED_BYTES`,
/// written here because this step signs nothing and needs no signature crate.
const IDENTITY_SEED_BYTES: usize = 64;

/// Whether `key` names a secret an MCP asset does not use.
fn is_other_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    !MCP_SECRET_FIELDS.iter().any(|(f, _)| *f == key)
        && SECRET_KEY_FRAGMENTS.iter().any(|f| lower.contains(f))
}

/// Whether `pt` is a composite seed (ML-DSA-65 then Ed25519, 64 bytes) in
/// standard base64, as the MCP proxy reads it.
fn is_seed(pt: &[u8]) -> bool {
    use base64::Engine as _;
    let Ok(text) = std::str::from_utf8(pt) else {
        return false;
    };
    match base64::engine::general_purpose::STANDARD.decode(text.trim()) {
        Ok(mut raw) => {
            let ok = raw.len() == IDENTITY_SEED_BYTES;
            raw.zeroize();
            ok
        }
        Err(_) => false,
    }
}

/// The new value of one field of the asset `asset_uuid`, or `None` when it
/// stays. `copied` holds every secret string stored elsewhere;
/// `accept_shared`, the operator named this asset: its unlabelled
/// ciphertext is its own secret.
pub fn reseal_field(
    keys: &MigrationKeys,
    kind: McpSecretKind,
    value: &str,
    asset_uuid: &str,
    copied: &HashSet<String>,
    accept_shared: bool,
) -> (Option<String>, FieldOutcome) {
    let (opened, outcome) = match own_secret(keys, kind, value, asset_uuid, copied, accept_shared) {
        Ok(own) => own,
        Err(left) => return (None, left),
    };
    if kind == McpSecretKind::IdentityKey && !is_seed(&opened) {
        return (None, FieldOutcome::Refused(NOT_A_SEED));
    }
    let sealed = std::str::from_utf8(&opened)
        .ok()
        .and_then(|secret| label(kind, asset_uuid, secret))
        .and_then(|text| keys.shared.encrypt(text.as_bytes()).ok());
    match sealed {
        Some(ct) => (Some(ct), outcome),
        None => (None, FieldOutcome::Refused(UNREADABLE)),
    }
}

/// The secret of a field that must be labelled, once it is known to be this
/// asset's own, and how it was stored. `Err` when the field stays as it is.
fn own_secret(
    keys: &MigrationKeys,
    kind: McpSecretKind,
    value: &str,
    asset_uuid: &str,
    copied: &HashSet<String>,
    accept_shared: bool,
) -> Result<(Zeroizing<Vec<u8>>, FieldOutcome), FieldOutcome> {
    let refused = |why| Err(FieldOutcome::Refused(why));
    if !is_vault_envelope(value) {
        if kind == McpSecretKind::IdentityKey {
            return refused(CLEAR_IDENTITY_KEY);
        }
        let typed = Zeroizing::new(value.as_bytes().to_vec());
        return Ok((typed, FieldOutcome::SealedPlaintext));
    }
    let Ok(opened) = keys.shared.decrypt(value).map(Zeroizing::new) else {
        return formerly_sealed(keys, kind, value, asset_uuid);
    };
    // A text that is not UTF-8 holds no label.
    let labelled = std::str::from_utf8(&opened).map_or(Err(LabelError::Unlabelled), |t| {
        unlabel(t, kind, asset_uuid)
    });
    match labelled {
        // Labelled for this asset, and still of no use to the proxy.
        Ok(secret) if kind == McpSecretKind::IdentityKey && !is_seed(secret.as_bytes()) => {
            refused(NOT_A_SEED)
        }
        Ok(_) => Err(FieldOutcome::AlreadySealed),
        Err(LabelError::OtherAsset) => refused(SEALED_FOR_ANOTHER_ASSET),
        Err(LabelError::WrongKind) => refused(COPIED_SECRET),
        Err(LabelError::Unreadable) => refused(UNREADABLE_LABEL),
        Err(LabelError::Unlabelled) if is_copied(value, copied) => refused(COPIED_SECRET),
        Err(LabelError::Unlabelled) if !accept_shared => refused(SHARED_NEEDS_CONSENT),
        Err(LabelError::Unlabelled) => Ok((opened, FieldOutcome::Resealed)),
    }
}

/// Whether the ciphertext `value` is one of those stored elsewhere. The
/// vault reads `v01:` as `v1:`, so the zeros in front of a key version do not
/// count; its base64 has one spelling only.
fn is_copied(value: &str, elsewhere: &HashSet<String>) -> bool {
    let plain = |v: &str| {
        let version = v.strip_prefix('v')?;
        Some(version.trim_start_matches('0').to_string())
    };
    let wanted = plain(value);
    elsewhere.iter().any(|other| plain(other) == wanted)
}

/// [`own_secret`] for a ciphertext the `credentials` domain does not open:
/// the former format says, with the key, whose secret it is.
fn formerly_sealed(
    keys: &MigrationKeys,
    kind: McpSecretKind,
    value: &str,
    asset_uuid: &str,
) -> Result<(Zeroizing<Vec<u8>>, FieldOutcome), FieldOutcome> {
    let (own, other) = match kind {
        McpSecretKind::Bearer => (&keys.former_bearer, &keys.former_identity),
        McpSecretKind::IdentityKey => (&keys.former_identity, &keys.former_bearer),
    };
    if former::seal_of(value, asset_uuid) == Seal::OtherAsset {
        return Err(FieldOutcome::Refused(SEALED_FOR_ANOTHER_ASSET));
    }
    if let Ok(opened) = former::open(own, value, asset_uuid) {
        return Ok((opened, FieldOutcome::Resealed));
    }
    // Sealed for this asset, as its other secret: moved from one field to
    // the other.
    let moved = former::open(other, value, asset_uuid).is_ok();
    Err(FieldOutcome::Refused(if moved {
        COPIED_SECRET
    } else {
        UNREADABLE
    }))
}

/// The new `connection_config` of one MCP asset (or `None` when nothing
/// changes) and the outcome of each secret field present: the two MCP
/// secrets, then every other field named like a secret (an MCP asset uses
/// none: left, and counted refused).
pub fn reseal_config(
    keys: &MigrationKeys,
    asset_uuid: &str,
    config: &serde_json::Value,
    copied_elsewhere: &HashSet<String>,
    accept_shared: bool,
) -> (Option<serde_json::Value>, Vec<(String, FieldOutcome)>) {
    let mut out = config.clone();
    let mut outcomes = Vec::new();
    let mut changed = false;
    let Some(obj) = out.as_object_mut() else {
        return (None, outcomes);
    };
    for (field, kind) in MCP_SECRET_FIELDS {
        let value = match obj.get(field) {
            None | Some(serde_json::Value::Null) => continue,
            Some(serde_json::Value::String(v)) if v.is_empty() => continue,
            Some(serde_json::Value::String(v)) => v.clone(),
            Some(_) => {
                outcomes.push((field.to_string(), FieldOutcome::Refused(NOT_A_STRING)));
                continue;
            }
        };
        // The other secret of the same row counts as "elsewhere".
        let mut copied = copied_elsewhere.clone();
        for (other, _) in MCP_SECRET_FIELDS.iter().filter(|(f, _)| *f != field) {
            if let Some(v) = config.get(*other).and_then(|v| v.as_str()) {
                copied.insert(v.to_string());
            }
        }
        let (new, outcome) = reseal_field(keys, kind, &value, asset_uuid, &copied, accept_shared);
        if let Some(ct) = new {
            obj.insert(field.to_string(), serde_json::Value::String(ct));
            changed = true;
        }
        outcomes.push((field.to_string(), outcome));
    }
    let mut others: Vec<&String> = obj
        .iter()
        .filter(|(k, v)| {
            is_other_secret_key(k) && !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty())
        })
        .map(|(k, _)| k)
        .collect();
    others.sort();
    for key in others {
        outcomes.push((key.clone(), FieldOutcome::Refused(NOT_AN_MCP_SECRET)));
    }
    (changed.then_some(out), outcomes)
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = assets)]
struct AssetSecretsRow {
    id: i32,
    uuid: uuid::Uuid,
    name: String,
    asset_type: String,
    hostname: String,
    port: i32,
    connection_config: serde_json::Value,
}

/// The upstream an MCP asset's secrets are sent to, for the operator.
fn upstream_of(row: &AssetSecretsRow) -> String {
    if row.hostname.contains(':') {
        format!("https://[{}]:{}/mcp", row.hostname, row.port)
    } else {
        format!("https://{}:{}/mcp", row.hostname, row.port)
    }
}

/// Counts of one run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub assets_written: usize,
    pub fields_resealed: usize,
    pub fields_already_sealed: usize,
    pub fields_refused: usize,
    /// Rows changed by someone else between the read and the write.
    pub assets_changed_meanwhile: usize,
    /// The MCP assets named with `--accept-shared`, sorted.
    pub accepted_shared: Vec<uuid::Uuid>,
    /// The UUIDs named with `--accept-shared` that are no MCP asset,
    /// sorted: nothing is accepted for them and the step fails.
    pub accept_shared_unknown: Vec<uuid::Uuid>,
}

/// Label the secrets of every MCP asset. Prints one line per field touched
/// or refused (the operator's trail). `dry_run` writes nothing; `accepted`
/// are the assets whose unlabelled ciphertext the operator vouched for.
pub fn migrate_mcp_secrets(
    conn: &mut PgConnection,
    keys: &MigrationKeys,
    dry_run: bool,
    accepted: &HashSet<uuid::Uuid>,
) -> anyhow::Result<MigrationReport> {
    migrate_named(conn, keys, dry_run, "", accepted)
}

/// [`migrate_mcp_secrets`] over the assets whose name starts with
/// `name_prefix` (every asset still counts for copied ciphertexts).
fn migrate_named(
    conn: &mut PgConnection,
    keys: &MigrationKeys,
    dry_run: bool,
    name_prefix: &str,
    accepted: &HashSet<uuid::Uuid>,
) -> anyhow::Result<MigrationReport> {
    let rows: Vec<AssetSecretsRow> = assets::table
        .select(AssetSecretsRow::as_select())
        .order(assets::id)
        .load(conn)?;
    let mut report = MigrationReport::default();
    let mcp_assets: HashSet<uuid::Uuid> = rows
        .iter()
        .filter(|r| r.asset_type == "mcp")
        .map(|r| r.uuid)
        .collect();
    let (mut known, mut unknown): (Vec<uuid::Uuid>, Vec<uuid::Uuid>) = accepted
        .iter()
        .copied()
        .partition(|u| mcp_assets.contains(u));
    known.sort();
    unknown.sort();
    for u in &unknown {
        eprintln!("  ERROR: --accept-shared {u}: {ACCEPT_SHARED_NOT_MCP}");
    }
    report.accepted_shared = known;
    report.accept_shared_unknown = unknown;
    // Deleted rows too: a tombstone holds `{}`, and were one ever to keep
    // a secret it would be sealed for its asset, never left in clear.
    let mcp = |r: &&AssetSecretsRow| r.asset_type == "mcp" && r.name.starts_with(name_prefix);
    for row in rows.iter().filter(mcp) {
        let copied: HashSet<String> = rows
            .iter()
            .filter(|o| o.id != row.id)
            .flat_map(|o| {
                ANY_SECRET_FIELDS
                    .iter()
                    .filter_map(|f| o.connection_config.get(*f).and_then(|v| v.as_str()))
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        let uuid = row.uuid.to_string();
        let (new, outcomes) = reseal_config(
            keys,
            &uuid,
            &row.connection_config,
            &copied,
            report.accepted_shared.contains(&row.uuid),
        );
        for (field, outcome) in &outcomes {
            match outcome {
                FieldOutcome::AlreadySealed => report.fields_already_sealed += 1,
                FieldOutcome::SealedPlaintext | FieldOutcome::Resealed => {
                    report.fields_resealed += 1;
                    println!(
                        "  '{}' ({uuid}): {field} sealed for the asset{}",
                        row.name,
                        if dry_run { " [DRY RUN]" } else { "" }
                    );
                }
                FieldOutcome::Refused(why) => {
                    report.fields_refused += 1;
                    eprintln!(
                        "  WARNING: '{}' ({uuid}, upstream {}): {field} not re-sealed: {why}",
                        row.name,
                        upstream_of(row)
                    );
                }
            }
        }
        let Some(new) = new.filter(|_| !dry_run) else {
            continue;
        };
        let written = diesel::update(
            assets::table
                .filter(assets::id.eq(row.id))
                .filter(assets::connection_config.eq(&row.connection_config)),
        )
        .set((
            assets::connection_config.eq(&new),
            assets::updated_at.eq(diesel::dsl::now),
        ))
        .execute(conn)?;
        if written == 1 {
            report.assets_written += 1;
        } else {
            report.assets_changed_meanwhile += 1;
            eprintln!(
                "  WARNING: '{}' ({uuid}) changed during the migration; not written. \
                 Run the command again.",
                row.name
            );
        }
    }
    Ok(report)
}

/// The whole operator step: load the keys, re-seal, print the summary.
/// Fails when a secret was left or a row changed meanwhile, so a script
/// running the upgrade stops there.
pub fn run(
    conn: &mut PgConnection,
    master_key_path: &str,
    key_version: u32,
    dry_run: bool,
    name_prefix: &str,
    accepted: &HashSet<uuid::Uuid>,
) -> anyhow::Result<MigrationReport> {
    use anyhow::Context as _;
    println!("\nVAUBAN - Re-seal MCP secrets for their asset");
    println!("============================================\n");
    if dry_run {
        println!("[DRY RUN] No changes will be made.\n");
    }
    let master = vauban_vault::keyring::MasterKey::from_file(master_key_path)
        .with_context(|| format!("Failed to load master key from '{master_key_path}'"))?;
    let keys = MigrationKeys::new(master.as_bytes(), key_version);
    drop(master);
    let report = migrate_named(conn, &keys, dry_run, name_prefix, accepted)?;
    println!("\n--- Summary ---");
    println!("Assets written:            {}", report.assets_written);
    println!("Secrets sealed:            {}", report.fields_resealed);
    println!(
        "Secrets already sealed:    {}",
        report.fields_already_sealed
    );
    println!("Secrets left (see above):  {}", report.fields_refused);
    println!(
        "Assets changed meanwhile:  {}",
        report.assets_changed_meanwhile
    );
    println!("{}", summary_line(&report, dry_run));
    check_report(&report)?;
    Ok(report)
}

/// Fails when a secret was left or a row changed meanwhile: every caller
/// of the MCP step (`migrate-mcp-secrets`, `migrate-secrets`) stops there.
pub fn check_report(report: &MigrationReport) -> anyhow::Result<()> {
    if !report.accept_shared_unknown.is_empty() {
        anyhow::bail!(ACCEPT_SHARED_UNKNOWN);
    }
    if report.fields_refused > 0 || report.assets_changed_meanwhile > 0 {
        anyhow::bail!(NOT_ALL_RESEALED);
    }
    Ok(())
}

/// The closing JSON line of a run, for the operator's log (no secret, no
/// ciphertext): the counts, the MCP assets vouched for, and the UUIDs
/// named in vain.
pub fn summary_line(report: &MigrationReport, dry_run: bool) -> String {
    serde_json::json!({
        "event": "mcp_secret_migration",
        "dry_run": dry_run,
        "assets_written": report.assets_written,
        "fields_sealed": report.fields_resealed,
        "fields_already_sealed": report.fields_already_sealed,
        "fields_refused": report.fields_refused,
        "assets_changed_meanwhile": report.assets_changed_meanwhile,
        "accepted_shared": uuids(&report.accepted_shared),
        "accept_shared_unknown": uuids(&report.accept_shared_unknown),
    })
    .to_string()
}

fn uuids(ids: &[uuid::Uuid]) -> Vec<String> {
    ids.iter().map(uuid::Uuid::to_string).collect()
}

/// Why the step fails when something was left.
pub const NOT_ALL_RESEALED: &str =
    "some MCP secrets were not re-sealed: their assets stay refused until fixed";

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: [u8; 32] = [7u8; 32];
    const ASSET_A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
    const ASSET_B: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    fn keys() -> MigrationKeys {
        MigrationKeys::new(&MASTER, 1)
    }

    fn none() -> HashSet<String> {
        HashSet::new()
    }

    /// A composite seed in standard base64, as web makes one.
    const SEED_A: &str =
        "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ==";

    /// The 32-byte Ed25519 seed an earlier build made.
    const FORMER_SEED_CLEAR: &str = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=";

    /// Really written by the release that sealed MCP secrets for their
    /// asset (commit 8a497129), with [`MASTER`] and for [`ASSET_A`]: the
    /// bearer `bearer-a` with key versions 1 and 2, and
    /// [`FORMER_SEED_CLEAR`].
    const FORMER_BEARER: &str =
        "v1:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8Bwx3MgLbK3wWaNv2/xJGovx7LXwZyFi+XfLOIOWaBzOtGDC8o";
    const FORMER_BEARER_V2: &str =
        "v2:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8B7VyyKJACmeRPhefj5azJe2K63Mk682e8IvppOVgp4PtOkxum";
    const FORMER_SEED: &str = "v1:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8BmJrGPKRXtcAJj+AE8g8H+qH1esRHVF8r3C7nvi7/bcpyNJ3qE1NpbP7exSdrIIr0tvSWFmCOKX1z3kwZ2xYAv303r747UgQB";

    /// The secret the MCP proxy reads in a stored value.
    fn proxy_reads(
        k: &MigrationKeys,
        stored: &str,
        kind: McpSecretKind,
        asset: &str,
    ) -> Result<String, LabelError> {
        let text = String::from_utf8(k.shared.decrypt(stored).unwrap()).unwrap();
        unlabel(&text, kind, asset).map(str::to_string)
    }

    fn stored(k: &MigrationKeys, kind: McpSecretKind, asset: &str, secret: &str) -> String {
        let text = label(kind, asset, secret).unwrap();
        k.shared.encrypt(text.as_bytes()).unwrap()
    }

    /// What the former release sealed for this asset is labelled without
    /// asking (its seal proves whose it is), an old key version included.
    #[test]
    fn a_secret_of_the_former_domains_is_labelled_for_its_asset() {
        let k = MigrationKeys::new(&MASTER, 2);
        for (kind, old, want) in [
            (McpSecretKind::Bearer, FORMER_BEARER, "bearer-a"),
            (McpSecretKind::Bearer, FORMER_BEARER_V2, "bearer-a"),
        ] {
            let (new, outcome) = reseal_field(&k, kind, old, ASSET_A, &none(), false);
            assert_eq!(outcome, FieldOutcome::Resealed);
            let new = new.unwrap();
            assert!(new.starts_with("v2:"), "the current key: {new}");
            assert_eq!(proxy_reads(&k, &new, kind, ASSET_A), Ok(want.to_string()));
            assert_eq!(
                reseal_field(&k, kind, &new, ASSET_A, &none(), false),
                (None, FieldOutcome::AlreadySealed)
            );
        }
    }

    /// SECURITY (ADR 015): the Ed25519-only seed of an earlier build is
    /// refused however it is stored, the operator's consent included, and one
    /// already labelled does not pass for a good one. The row is left as it
    /// is and the step fails.
    #[test]
    fn attack_a_former_ed25519_seed_is_rejected_wherever_it_is_stored() {
        let k = keys();
        let labelled = stored(&k, McpSecretKind::IdentityKey, ASSET_A, FORMER_SEED_CLEAR);
        let unlabelled = k.shared.encrypt(FORMER_SEED_CLEAR.as_bytes()).unwrap();
        // In clear, a good seed is refused like a former one: sealing it
        // would make it the asset's key, known to whoever wrote it.
        for (value, why) in [
            (labelled.as_str(), NOT_A_SEED),
            (&unlabelled, NOT_A_SEED),
            (FORMER_SEED, NOT_A_SEED),
            (FORMER_SEED_CLEAR, CLEAR_IDENTITY_KEY),
            (SEED_A, CLEAR_IDENTITY_KEY),
        ] {
            let kind = McpSecretKind::IdentityKey;
            assert_eq!(
                reseal_field(&k, kind, value, ASSET_A, &none(), true),
                (None, FieldOutcome::Refused(why)),
                "{value}"
            );
        }
        let cfg = serde_json::json!({"identity_signing_key": labelled});
        let (new, outcomes) = reseal_config(&k, ASSET_A, &cfg, &none(), false);
        assert!(new.is_none());
        let report = MigrationReport {
            fields_refused: outcomes.len(),
            ..Default::default()
        };
        assert!(check_report(&report).is_err());
    }

    /// SECURITY: a former ciphertext copied from another MCP asset, moved to
    /// the other field, or damaged is never labelled, consent or not.
    #[test]
    fn attack_a_former_secret_of_another_asset_or_kind_is_not_labelled() {
        let k = keys();
        let damaged = FORMER_BEARER.replace("GDC8o", "GDC8p");
        assert_ne!(damaged, FORMER_BEARER);
        for (kind, value, asset, why) in [
            (
                McpSecretKind::Bearer,
                FORMER_BEARER,
                ASSET_B,
                SEALED_FOR_ANOTHER_ASSET,
            ),
            (
                McpSecretKind::IdentityKey,
                FORMER_SEED,
                ASSET_B,
                SEALED_FOR_ANOTHER_ASSET,
            ),
            (
                McpSecretKind::IdentityKey,
                FORMER_BEARER,
                ASSET_A,
                COPIED_SECRET,
            ),
            (McpSecretKind::Bearer, FORMER_SEED, ASSET_A, COPIED_SECRET),
            (McpSecretKind::Bearer, &damaged, ASSET_A, UNREADABLE),
            // Sealed with a key version this appliance does not have.
            (McpSecretKind::Bearer, FORMER_BEARER_V2, ASSET_A, UNREADABLE),
        ] {
            for consent in [false, true] {
                assert_eq!(
                    reseal_field(&k, kind, value, asset, &none(), consent),
                    (None, FieldOutcome::Refused(why)),
                    "{kind:?} {value}"
                );
            }
        }
    }

    /// SECURITY: the copy of a ciphertext is found however its key version
    /// is written (`v01:` opens as `v1:` does), on either side.
    #[test]
    fn attack_a_copy_with_its_key_version_written_otherwise_is_not_labelled() {
        let k = keys();
        let ssh = k.shared.encrypt(b"root-password").unwrap();
        let respelled = ssh.replacen("v1:", "v001:", 1);
        assert!(
            k.shared.decrypt(&respelled).is_ok(),
            "it opens all the same"
        );
        for (stored, elsewhere) in [(&respelled, &ssh), (&ssh, &respelled)] {
            let copied: HashSet<String> = [elsewhere.clone()].into();
            assert_eq!(
                reseal_field(&k, McpSecretKind::Bearer, stored, ASSET_A, &copied, true),
                (None, FieldOutcome::Refused(COPIED_SECRET))
            );
        }
    }

    /// SECURITY: a labelled secret of another asset, of the other kind, or
    /// whose label cannot be read keeps its label, consent or not.
    #[test]
    fn attack_a_labelled_secret_of_another_asset_or_kind_is_not_relabelled() {
        let k = keys();
        let of_b = stored(&k, McpSecretKind::Bearer, ASSET_B, "bearer-b");
        let seed = stored(&k, McpSecretKind::IdentityKey, ASSET_A, SEED_A);
        let later = k.shared.encrypt(b"vauban-mcp-secret:v2:bearer:x").unwrap();
        for (value, why) in [
            (&of_b, SEALED_FOR_ANOTHER_ASSET),
            (&seed, COPIED_SECRET),
            (&later, UNREADABLE_LABEL),
        ] {
            for consent in [false, true] {
                assert_eq!(
                    reseal_field(&k, McpSecretKind::Bearer, value, ASSET_A, &none(), consent),
                    (None, FieldOutcome::Refused(why))
                );
            }
        }
    }

    fn outs(v: &[(&str, FieldOutcome)]) -> Vec<(String, FieldOutcome)> {
        v.iter().map(|(f, o)| (f.to_string(), o.clone())).collect()
    }

    /// Wire: the field names and domains, and the sentences an operator
    /// reads.
    #[test]
    fn migration_literals_are_frozen() {
        assert_eq!(
            MCP_SECRET_FIELDS,
            [
                ("password", McpSecretKind::Bearer),
                ("identity_signing_key", McpSecretKind::IdentityKey)
            ]
        );
        assert_eq!(
            COPIED_SECRET,
            "the same ciphertext is stored for another secret or asset: enter this secret again"
        );
        assert_eq!(
            SEALED_FOR_ANOTHER_ASSET,
            "sealed for another asset: enter this secret again"
        );
        assert_eq!(
            UNREADABLE,
            "not readable in the credentials domain: enter this secret again"
        );
        assert_eq!(
            SHARED_NEEDS_CONSENT,
            "a ciphertext without a label, maybe another asset's secret: check the \
             upstream, then run again with --accept-shared <asset uuid>, or enter this \
             secret again"
        );
        assert_eq!(
            NOT_ALL_RESEALED,
            "some MCP secrets were not re-sealed: their assets stay refused until fixed"
        );
        assert_eq!(
            UNREADABLE_LABEL,
            "its label cannot be read by this version: enter this secret again"
        );
        assert_eq!(NOT_A_STRING, "not a string: enter this secret again");
        assert_eq!(
            NOT_AN_MCP_SECRET,
            "not a secret of an MCP asset: remove it from the asset"
        );
        assert_eq!(
            NOT_A_SEED,
            "not the 64-byte seed of an identity key (one made by an earlier build signs with \
             Ed25519 alone and is no longer used): save the asset again to make a new pair, then \
             give its public key to the server"
        );
        assert_eq!(
            CLEAR_IDENTITY_KEY,
            "an identity key in clear, which Vauban never writes: save the asset again to make a \
             new pair, then give its public key to the server"
        );
        assert_eq!(
            ACCEPT_SHARED_NOT_MCP,
            "no MCP asset has this UUID: nothing is accepted for it"
        );
        assert_eq!(
            ACCEPT_SHARED_UNKNOWN,
            "--accept-shared names an asset that is not an MCP asset: check the UUIDs and run again"
        );
        let report = MigrationReport {
            assets_written: 1,
            fields_resealed: 2,
            fields_already_sealed: 3,
            fields_refused: 4,
            assets_changed_meanwhile: 5,
            accepted_shared: vec![ASSET_A.parse().unwrap()],
            accept_shared_unknown: vec![ASSET_B.parse().unwrap()],
        };
        assert_eq!(
            summary_line(&report, true),
            "{\"accept_shared_unknown\":[\"7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d\"],\
             \"accepted_shared\":[\"0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01\"],\
             \"assets_changed_meanwhile\":5,\
             \"assets_written\":1,\"dry_run\":true,\"event\":\"mcp_secret_migration\",\
             \"fields_already_sealed\":3,\"fields_refused\":4,\"fields_sealed\":2}"
        );
    }

    /// SECURITY (audit): a shared ciphertext found in no other row (its SSH
    /// asset rotated or hard-deleted since it was copied) was re-sealed
    /// for the MCP asset, handing an old SSH password to the upstream. It
    /// is refused until the operator names the asset.
    #[test]
    fn attack_a_shared_ciphertext_is_not_resealed_without_the_operators_consent() {
        let k = keys();
        let legacy = k.shared.encrypt(b"old-root-password").unwrap();
        assert_eq!(
            reseal_field(&k, McpSecretKind::Bearer, &legacy, ASSET_A, &none(), false),
            (None, FieldOutcome::Refused(SHARED_NEEDS_CONSENT))
        );
        let cfg = serde_json::json!({"password": legacy, "identity_signing_key": SEED_A});
        let (new, outcomes) = reseal_config(&k, ASSET_A, &cfg, &none(), false);
        assert_eq!(
            outcomes,
            outs(&[
                ("password", FieldOutcome::Refused(SHARED_NEEDS_CONSENT)),
                (
                    "identity_signing_key",
                    FieldOutcome::Refused(CLEAR_IDENTITY_KEY)
                ),
            ])
        );
        assert!(new.is_none(), "both left as they were");
        // Consent does not launder a ciphertext found elsewhere.
        let copied: HashSet<String> = [legacy.clone()].into();
        assert_eq!(
            reseal_field(&k, McpSecretKind::Bearer, &legacy, ASSET_A, &copied, true),
            (None, FieldOutcome::Refused(COPIED_SECRET))
        );
    }

    /// The refusal line names the upstream the secret would be sent to,
    /// an IPv6 host in brackets.
    #[test]
    fn the_upstream_of_an_asset_is_shown_as_its_url() {
        let row = |hostname: &str, port| AssetSecretsRow {
            id: 1,
            uuid: ASSET_A.parse().unwrap(),
            name: "a".into(),
            asset_type: "mcp".into(),
            hostname: hostname.into(),
            port,
            connection_config: serde_json::json!({}),
        };
        assert_eq!(
            upstream_of(&row("mcp.example", 8443)),
            "https://mcp.example:8443/mcp"
        );
        assert_eq!(
            upstream_of(&row("2001:db8::7", 443)),
            "https://[2001:db8::7]:443/mcp"
        );
    }

    /// Wire: the operator names assets with `--accept-shared <uuid>`,
    /// repeatable; anything but a UUID is refused by the parser.
    #[test]
    fn accept_shared_takes_asset_uuids() {
        use clap::Parser as _;
        let cli = crate::Cli::try_parse_from([
            "vauban-supervisor",
            "migrate-mcp-secrets",
            "--dry-run",
            "--accept-shared",
            ASSET_A,
            "--accept-shared",
            ASSET_B,
        ])
        .unwrap();
        match cli.command {
            Some(crate::AdminSubcommand::MigrateMcpSecrets {
                dry_run,
                accept_shared,
            }) => {
                assert!(dry_run);
                let want: Vec<uuid::Uuid> =
                    vec![ASSET_A.parse().unwrap(), ASSET_B.parse().unwrap()];
                assert_eq!(accept_shared, want);
            }
            _ => panic!("not migrate-mcp-secrets"),
        }
        assert!(
            crate::Cli::try_parse_from([
                "vauban-supervisor",
                "migrate-mcp-secrets",
                "--accept-shared",
                "web-01",
            ])
            .is_err()
        );
    }

    /// Every caller of the step fails while a secret is left or a row
    /// changed meanwhile, `migrate-secrets` included (audit: it ignored
    /// both and exited 0).
    #[test]
    fn a_report_with_a_secret_left_fails_every_caller() {
        let clean = MigrationReport {
            fields_resealed: 3,
            ..MigrationReport::default()
        };
        assert!(check_report(&clean).is_ok());
        for bad in [
            MigrationReport {
                fields_refused: 1,
                ..clean.clone()
            },
            MigrationReport {
                assets_changed_meanwhile: 1,
                ..clean.clone()
            },
        ] {
            assert_eq!(
                check_report(&bad).unwrap_err().to_string(),
                NOT_ALL_RESEALED
            );
        }
        let admin = include_str!("admin.rs");
        let body = &admin[admin.find("fn cmd_migrate_secrets").unwrap()..];
        let body = &body[..body.find("\nfn ").unwrap()];
        assert!(
            body.contains("mcp_secret_migration::check_report(&mcp)?;"),
            "migrate-secrets must fail like migrate-mcp-secrets"
        );
    }

    #[test]
    fn an_unlabelled_secret_is_labelled_for_its_asset() {
        let k = keys();
        let legacy = k.shared.encrypt(b"upstream-bearer").unwrap();
        let (new, outcome) =
            reseal_field(&k, McpSecretKind::Bearer, &legacy, ASSET_A, &none(), true);
        assert_eq!(outcome, FieldOutcome::Resealed);
        let new = new.unwrap();
        assert_eq!(
            proxy_reads(&k, &new, McpSecretKind::Bearer, ASSET_A),
            Ok("upstream-bearer".to_string())
        );
        assert_eq!(
            proxy_reads(&k, &new, McpSecretKind::Bearer, ASSET_B),
            Err(LabelError::OtherAsset)
        );
        // Idempotent: the second run leaves it.
        assert_eq!(
            reseal_field(&k, McpSecretKind::Bearer, &new, ASSET_A, &none(), true),
            (None, FieldOutcome::AlreadySealed)
        );
    }

    #[test]
    fn a_plaintext_secret_is_encrypted_with_its_label() {
        let k = keys();
        let (new, outcome) = reseal_field(
            &k,
            McpSecretKind::Bearer,
            "typed-by-an-admin",
            ASSET_A,
            &none(),
            true,
        );
        assert_eq!(outcome, FieldOutcome::SealedPlaintext);
        let new = new.unwrap();
        assert_eq!(
            proxy_reads(&k, &new, McpSecretKind::Bearer, ASSET_A),
            Ok("typed-by-an-admin".to_string())
        );
        assert_eq!(
            proxy_reads(&k, &new, McpSecretKind::IdentityKey, ASSET_A),
            Err(LabelError::WrongKind)
        );
    }

    /// SECURITY: a ciphertext copied from another asset (an SSH password
    /// pasted into an MCP row) never gets the label of the MCP asset.
    #[test]
    fn attack_a_copied_ciphertext_is_not_resealed() {
        let k = keys();
        let ssh_password = k.shared.encrypt(b"root-password").unwrap();
        let copied: HashSet<String> = [ssh_password.clone()].into();
        assert_eq!(
            reseal_field(
                &k,
                McpSecretKind::Bearer,
                &ssh_password,
                ASSET_A,
                &copied,
                true
            ),
            (None, FieldOutcome::Refused(COPIED_SECRET))
        );
        // The same ciphertext as bearer and as seed of one row.
        let both = serde_json::json!({
            "password": ssh_password,
            "identity_signing_key": ssh_password,
        });
        let (new, outcomes) = reseal_config(&k, ASSET_A, &both, &none(), true);
        assert!(new.is_none());
        assert_eq!(
            outcomes,
            outs(&[
                ("password", FieldOutcome::Refused(COPIED_SECRET)),
                ("identity_signing_key", FieldOutcome::Refused(COPIED_SECRET)),
            ])
        );
    }

    #[test]
    fn ciphertexts_that_open_nowhere_are_left_as_is() {
        let k = keys();
        let mfa = Keyring::new(&MASTER, "mfa", 1).encrypt(b"JBSW").unwrap();
        assert_eq!(
            reseal_field(&k, McpSecretKind::Bearer, &mfa, ASSET_A, &none(), true),
            (None, FieldOutcome::Refused(UNREADABLE))
        );
        assert_eq!(
            reseal_field(&k, McpSecretKind::Bearer, "x", "not-a-uuid", &none(), true),
            (None, FieldOutcome::Refused(UNREADABLE))
        );
        let legacy = k.shared.encrypt(b"x").unwrap();
        assert_eq!(
            reseal_field(
                &k,
                McpSecretKind::Bearer,
                &legacy,
                "not-a-uuid",
                &none(),
                true
            ),
            (None, FieldOutcome::Refused(UNREADABLE))
        );
    }

    /// SECURITY (audit): a secret field holding a number, an object or an
    /// array was skipped, so the step passed with it left as is. It is
    /// counted refused and the row is not written; `null` and `""` hold
    /// nothing.
    #[test]
    fn attack_a_secret_field_that_is_not_a_string_is_refused() {
        let k = keys();
        for bad in [
            serde_json::json!(42),
            serde_json::json!(true),
            serde_json::json!({"ciphertext": k.shared.encrypt(b"bearer").unwrap()}),
            serde_json::json!([k.shared.encrypt(b"bearer").unwrap()]),
        ] {
            for field in ["password", "identity_signing_key"] {
                let cfg = serde_json::json!({ field: bad.clone(), "mcp_transport": "direct" });
                let (new, outcomes) = reseal_config(&k, ASSET_A, &cfg, &none(), true);
                assert!(new.is_none(), "{field}: {bad}");
                assert_eq!(
                    outcomes,
                    outs(&[(field, FieldOutcome::Refused(NOT_A_STRING))]),
                    "{field}: {bad}"
                );
            }
        }
        let empty = serde_json::json!({"password": null, "identity_signing_key": ""});
        assert_eq!(
            reseal_config(&k, ASSET_A, &empty, &none(), true),
            (None, vec![])
        );
    }

    /// SECURITY (audit): a secret an MCP asset does not use (an SSH key,
    /// its passphrase, a token) left on an MCP row in the shared domain was
    /// not looked at. Each one is counted refused, in key order; the MCP
    /// secrets are still sealed, and fields not named like a secret or
    /// holding nothing are not counted.
    #[test]
    fn attack_another_secret_field_on_an_mcp_row_is_refused() {
        let k = keys();
        let cfg = serde_json::json!({
            "password": "plain-bearer",
            "private_key": k.shared.encrypt(b"-----BEGIN OPENSSH").unwrap(),
            "passphrase": "pp",
            "upstream_API_Token": {"v": 1},
            "client_secret": "",
            "hmac_key": null,
            "identity_public_key": "PUB",
            "mcp_upstream_tls_spki": "SHA256:x",
        });
        let (new, outcomes) = reseal_config(&k, ASSET_A, &cfg, &none(), true);
        assert_eq!(
            outcomes,
            outs(&[
                ("password", FieldOutcome::SealedPlaintext),
                ("passphrase", FieldOutcome::Refused(NOT_AN_MCP_SECRET)),
                ("private_key", FieldOutcome::Refused(NOT_AN_MCP_SECRET)),
                (
                    "upstream_API_Token",
                    FieldOutcome::Refused(NOT_AN_MCP_SECRET)
                ),
            ])
        );
        let new = new.unwrap();
        assert_eq!(new["private_key"], cfg["private_key"], "left as it was");
        assert_eq!(new["passphrase"], "pp");
    }

    /// SECURITY (audit): an identity key re-sealed under the operator's
    /// consent was not checked: any shared secret (an SSH password) became
    /// the asset's signing key. Only a 64-byte composite seed in standard
    /// base64, as the proxy reads it, is labelled; the bearer takes any text.
    #[test]
    fn attack_an_identity_key_that_is_no_seed_is_not_resealed_even_with_consent() {
        use base64::Engine as _;
        let k = keys();
        let short = base64::engine::general_purpose::STANDARD.encode([5u8; 63]);
        for pt in [
            b"root-password".as_slice(),
            short.as_bytes(),
            b"\xff\xfe".as_slice(),
            b"c2VlZA==".as_slice(),
        ] {
            let legacy = k.shared.encrypt(pt).unwrap();
            assert_eq!(
                reseal_field(
                    &k,
                    McpSecretKind::IdentityKey,
                    &legacy,
                    ASSET_A,
                    &none(),
                    true
                ),
                (None, FieldOutcome::Refused(NOT_A_SEED)),
                "{pt:?}"
            );
            if let Ok(text) = std::str::from_utf8(pt) {
                assert_eq!(
                    reseal_field(&k, McpSecretKind::IdentityKey, text, ASSET_A, &none(), true),
                    (None, FieldOutcome::Refused(CLEAR_IDENTITY_KEY)),
                    "{text}"
                );
            }
            // Not a seed, but a bearer may be any text the vault opens.
            let bearer = match std::str::from_utf8(pt) {
                Ok(_) => FieldOutcome::Resealed,
                Err(_) => FieldOutcome::Refused(UNREADABLE),
            };
            assert_eq!(
                reseal_field(&k, McpSecretKind::Bearer, &legacy, ASSET_A, &none(), true).1,
                bearer
            );
        }
        let padded = format!(" {SEED_A}\n");
        let legacy = k.shared.encrypt(padded.as_bytes()).unwrap();
        assert_eq!(
            reseal_field(
                &k,
                McpSecretKind::IdentityKey,
                &legacy,
                ASSET_A,
                &none(),
                true
            )
            .1,
            FieldOutcome::Resealed,
            "the proxy trims the seed"
        );
    }

    proptest::proptest! {
        /// Whatever non-string JSON value a secret field holds, the row is
        /// never written and the field is counted refused.
        #[test]
        fn proptest_a_non_string_secret_is_never_written(
            n in proptest::num::i64::ANY,
            nested in "[a-z]{0,8}",
            pick in 0u8..4,
            field in proptest::sample::select(vec!["password", "identity_signing_key"]),
        ) {
            let bad = match pick {
                0 => serde_json::json!(n),
                1 => serde_json::json!({ nested.clone(): n }),
                2 => serde_json::json!([nested]),
                _ => serde_json::json!(n % 2 == 0),
            };
            let cfg = serde_json::json!({ field: bad });
            let (new, outcomes) = reseal_config(&keys(), ASSET_A, &cfg, &none(), true);
            proptest::prop_assert!(new.is_none());
            proptest::prop_assert_eq!(outcomes, outs(&[(field, FieldOutcome::Refused(NOT_A_STRING))]));
        }

        /// A key is another secret exactly when it is not an MCP secret
        /// field and names a secret, whatever its case.
        #[test]
        fn proptest_other_secret_keys_are_told_by_name(
            prefix in "[a-zA-Z_]{1,6}",
            fragment in proptest::sample::select(SECRET_KEY_FRAGMENTS.to_vec()),
            upper in proptest::bool::ANY,
            plain in "[a-oq-z_]{1,10}",
        ) {
            let frag = if upper { fragment.to_ascii_uppercase() } else { fragment.to_string() };
            let key = format!("{prefix}{frag}");
            proptest::prop_assert!(is_other_secret_key(&key));
            let named_like_one = SECRET_KEY_FRAGMENTS.iter().any(|f| plain.contains(f));
            proptest::prop_assert_eq!(is_other_secret_key(&plain), named_like_one);
            for (f, _) in MCP_SECRET_FIELDS {
                proptest::prop_assert!(!is_other_secret_key(f));
            }
        }
    }

    #[test]
    fn reseal_config_keeps_every_other_field() {
        let k = keys();
        let cfg = serde_json::json!({
            "password": k.shared.encrypt(b"bearer").unwrap(),
            "identity_signing_key": k.shared.encrypt(SEED_A.as_bytes()).unwrap(),
            "identity_public_key": "PUB",
            "mcp_upstream_tls_spki": "SHA256:x",
            "username": "",
        });
        let (new, outcomes) = reseal_config(&k, ASSET_A, &cfg, &none(), true);
        let new = new.unwrap();
        assert_eq!(
            outcomes,
            outs(&[
                ("password", FieldOutcome::Resealed),
                ("identity_signing_key", FieldOutcome::Resealed)
            ])
        );
        assert_eq!(new["identity_public_key"], "PUB");
        assert_eq!(new["mcp_upstream_tls_spki"], "SHA256:x");
        let pw = new["password"].as_str().unwrap();
        let seed = new["identity_signing_key"].as_str().unwrap();
        assert_eq!(
            proxy_reads(&k, pw, McpSecretKind::Bearer, ASSET_A),
            Ok("bearer".to_string())
        );
        assert_eq!(
            proxy_reads(&k, seed, McpSecretKind::IdentityKey, ASSET_A),
            Ok(SEED_A.to_string())
        );
        let (again, outcomes) = reseal_config(&k, ASSET_A, &new, &none(), true);
        assert!(again.is_none());
        assert!(
            outcomes
                .iter()
                .all(|(_, o)| *o == FieldOutcome::AlreadySealed)
        );
        // Nothing to do on a config with no secret, or not an object.
        assert_eq!(
            reseal_config(
                &k,
                ASSET_A,
                &serde_json::json!({"password": ""}),
                &none(),
                true
            ),
            (None, vec![])
        );
        assert_eq!(
            reseal_config(&k, ASSET_A, &serde_json::json!([]), &none(), true),
            (None, vec![])
        );
    }

    // ---- live database: the command as the operator runs it ----------

    fn db() -> PgConnection {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://vauban_test:vauban_test@localhost/vauban_test".to_string()
        });
        PgConnection::establish(&url).expect("test database must be reachable")
    }

    fn seed(
        conn: &mut PgConnection,
        name: &str,
        kind: &str,
        cfg: serde_json::Value,
    ) -> (i32, String) {
        let uuid = uuid::Uuid::new_v4();
        let id = diesel::insert_into(assets::table)
            .values((
                assets::uuid.eq(uuid),
                assets::name.eq(name),
                assets::hostname.eq(format!("{name}.example")),
                assets::asset_type.eq(kind),
                assets::connection_username.eq("root"),
                assets::connection_config.eq(cfg),
            ))
            .returning(assets::id)
            .get_result(conn)
            .expect("seed asset");
        (id, uuid.to_string())
    }

    fn config_of(conn: &mut PgConnection, id: i32) -> serde_json::Value {
        assets::table
            .filter(assets::id.eq(id))
            .select(assets::connection_config)
            .first(conn)
            .expect("asset")
    }

    fn cleanup(conn: &mut PgConnection, prefix: &str) {
        diesel::delete(assets::table.filter(assets::name.like(format!("{prefix}%"))))
            .execute(conn)
            .expect("cleanup");
    }

    fn prefix(tag: &str) -> String {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros();
        format!("{tag}{ts}")
    }

    /// The operator entry point walks every MCP asset of the database: a
    /// legacy row of this test is counted, and the dry run leaves its
    /// bytes as they were.
    #[test]
    fn the_operator_entry_point_dry_runs_over_every_asset() {
        let mut conn = db();
        let p = prefix("mcpdry");
        let cfg = serde_json::json!({"password": "plain-bearer", "mcp_transport": "direct"});
        let (id, _) = seed(&mut conn, &format!("{p}a"), "mcp", cfg.clone());
        let report = migrate_mcp_secrets(&mut conn, &keys(), true, &HashSet::new()).unwrap();
        let after = config_of(&mut conn, id);
        cleanup(&mut conn, &p);
        assert!(report.fields_resealed >= 1, "{report:?}");
        assert_eq!(report.assets_written, 0, "a dry run writes nothing");
        assert_eq!(after.to_string(), cfg.to_string(), "the row is unchanged");
    }

    /// A deleted asset cannot keep a secret to seal: the database refuses
    /// it (`assets_tombstone_no_secrets`). Its row is read all the same.
    #[test]
    fn a_deleted_mcp_asset_cannot_keep_a_secret() {
        let mut conn = db();
        let p = prefix("mcpdel");
        let refused = diesel::insert_into(assets::table)
            .values((
                assets::uuid.eq(uuid::Uuid::new_v4()),
                assets::name.eq(format!("{p}gone")),
                assets::hostname.eq(format!("{p}gone.example")),
                assets::asset_type.eq("mcp"),
                assets::connection_username.eq("root"),
                assets::is_deleted.eq(true),
                assets::connection_config.eq(serde_json::json!({"password": "plain"})),
            ))
            .execute(&mut conn);
        cleanup(&mut conn, &p);
        let err = refused.unwrap_err().to_string();
        assert!(err.contains("assets_tombstone_no_secrets"), "{err}");
    }

    /// E2E on the live database: legacy MCP secrets are left until the
    /// operator names their asset, then re-sealed for it; an SSH password
    /// copied into another MCP asset is refused even when named; SSH rows
    /// are not touched; a second run writes nothing.
    #[test]
    fn e2e_migration_reseals_mcp_rows_and_refuses_a_copied_ssh_password() {
        let mut conn = db();
        let p = prefix("mcpmig");
        let k = keys();
        let ssh_pw = k.shared.encrypt(b"root-password").unwrap();
        let (ssh_id, _) = seed(
            &mut conn,
            &format!("{p}ssh"),
            "ssh",
            serde_json::json!({"password": ssh_pw}),
        );
        let legacy_cfg = serde_json::json!({
            "password": k.shared.encrypt(b"bearer-a").unwrap(),
            "identity_signing_key": k.shared.encrypt(SEED_A.as_bytes()).unwrap(),
            "identity_public_key": "PUB-A",
        });
        let (a_id, a_uuid) = seed(&mut conn, &format!("{p}a"), "mcp", legacy_cfg.clone());
        let (b_id, b_uuid) = seed(
            &mut conn,
            &format!("{p}b"),
            "mcp",
            serde_json::json!({"password": ssh_pw}),
        );
        // Named by the operator, a copied password stays refused all the same.
        let b_uuid: uuid::Uuid = b_uuid.parse().unwrap();
        let before_b = config_of(&mut conn, b_id);

        // Without the operator's word, a shared ciphertext stays.
        let none = HashSet::new();
        let unasked = migrate_named(&mut conn, &k, false, &p, &none).unwrap();
        assert_eq!(
            (
                unasked.fields_resealed,
                unasked.fields_refused,
                unasked.assets_written
            ),
            (0, 3, 0)
        );
        assert_eq!(config_of(&mut conn, a_id), legacy_cfg);
        let accepted: HashSet<uuid::Uuid> = [a_uuid.parse().unwrap(), b_uuid].into();

        // Dry run: counted, nothing written.
        let dry = migrate_named(&mut conn, &k, true, &p, &accepted).unwrap();
        assert_eq!(
            (dry.fields_resealed, dry.fields_refused, dry.assets_written),
            (2, 1, 0)
        );
        assert_eq!(config_of(&mut conn, a_id), legacy_cfg);

        let report = migrate_named(&mut conn, &k, false, &p, &accepted).unwrap();
        let mut named: Vec<uuid::Uuid> = accepted.iter().copied().collect();
        named.sort();
        assert_eq!(
            report,
            MigrationReport {
                assets_written: 1,
                fields_resealed: 2,
                fields_already_sealed: 0,
                fields_refused: 1,
                assets_changed_meanwhile: 0,
                accepted_shared: named,
                accept_shared_unknown: vec![],
            }
        );
        let a = config_of(&mut conn, a_id);
        assert_eq!(
            proxy_reads(
                &k,
                a["password"].as_str().unwrap(),
                McpSecretKind::Bearer,
                &a_uuid
            ),
            Ok("bearer-a".to_string())
        );
        assert_eq!(
            proxy_reads(
                &k,
                a["identity_signing_key"].as_str().unwrap(),
                McpSecretKind::IdentityKey,
                &a_uuid
            ),
            Ok(SEED_A.to_string())
        );
        assert_eq!(a["identity_public_key"], "PUB-A");
        assert_eq!(
            config_of(&mut conn, b_id),
            before_b,
            "the copied SSH password stays refused"
        );
        assert_eq!(config_of(&mut conn, ssh_id)["password"], ssh_pw);

        // Idempotent.
        let again = migrate_named(&mut conn, &k, false, &p, &none).unwrap();
        assert_eq!((again.assets_written, again.fields_already_sealed), (0, 2));
        assert_eq!(config_of(&mut conn, a_id), a);
        cleanup(&mut conn, &p);
    }

    /// E2E on the live database: `--accept-shared` naming a UUID no asset
    /// has, or an SSH asset, accepts nothing for it, is not listed as
    /// accepted, and fails the step; the MCP asset named with it is
    /// re-sealed all the same.
    #[test]
    fn e2e_accept_shared_naming_an_unknown_or_non_mcp_asset_fails_the_step() {
        let mut conn = db();
        let p = prefix("mcpacc");
        let k = keys();
        let ssh_pw = k.shared.encrypt(b"root-password").unwrap();
        let (_, ssh_uuid) = seed(
            &mut conn,
            &format!("{p}ssh"),
            "ssh",
            serde_json::json!({"password": ssh_pw}),
        );
        let (a_id, a_uuid) = seed(
            &mut conn,
            &format!("{p}a"),
            "mcp",
            serde_json::json!({"password": k.shared.encrypt(b"bearer-a").unwrap()}),
        );
        let ghost = uuid::Uuid::new_v4();
        let ssh: uuid::Uuid = ssh_uuid.parse().unwrap();
        let a: uuid::Uuid = a_uuid.parse().unwrap();
        let accepted: HashSet<uuid::Uuid> = [ghost, ssh, a].into();
        let report = migrate_named(&mut conn, &k, false, &p, &accepted).unwrap();
        let mut vain = vec![ghost, ssh];
        vain.sort();
        assert_eq!(report.accepted_shared, vec![a]);
        assert_eq!(report.accept_shared_unknown, vain);
        assert_eq!(report.fields_resealed, 1);
        assert_eq!(
            proxy_reads(
                &k,
                config_of(&mut conn, a_id)["password"].as_str().unwrap(),
                McpSecretKind::Bearer,
                &a_uuid
            ),
            Ok("bearer-a".to_string())
        );
        let line = summary_line(&report, false);
        assert!(
            line.contains(&format!("\"accepted_shared\":[\"{a}\"]")),
            "{line}"
        );
        assert_eq!(
            check_report(&report).unwrap_err().to_string(),
            ACCEPT_SHARED_UNKNOWN
        );
        // The operator step fails with the sentence.
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, MASTER).unwrap();
        let only_ghost: HashSet<uuid::Uuid> = [ghost].into();
        let err = run(
            &mut conn,
            key_path.to_str().unwrap(),
            1,
            true,
            &p,
            &only_ghost,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), ACCEPT_SHARED_UNKNOWN);
        cleanup(&mut conn, &p);
    }

    /// E2E on the live database: a nested bearer and an SSH key left on an
    /// MCP row fail the step; the row is not written.
    #[test]
    fn e2e_a_nested_secret_or_an_ssh_key_on_an_mcp_row_fails_the_step() {
        let mut conn = db();
        let p = prefix("mcpodd");
        let k = keys();
        let cfg = serde_json::json!({
            "password": {"v1": k.shared.encrypt(b"bearer").unwrap()},
            "private_key": k.shared.encrypt(b"-----BEGIN OPENSSH").unwrap(),
        });
        let (id, _) = seed(&mut conn, &format!("{p}a"), "mcp", cfg.clone());
        let report = migrate_named(&mut conn, &k, false, &p, &HashSet::new()).unwrap();
        assert_eq!((report.fields_refused, report.assets_written), (2, 0));
        assert_eq!(config_of(&mut conn, id), cfg);
        assert_eq!(
            check_report(&report).unwrap_err().to_string(),
            NOT_ALL_RESEALED
        );
        cleanup(&mut conn, &p);
    }

    /// The operator step end to end: keys from the master key file, the
    /// summary, and a failure while a secret is left.
    #[test]
    fn e2e_the_operator_step_reseals_and_fails_while_a_secret_is_left() {
        let mut conn = db();
        let p = prefix("mcprun");
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, MASTER).unwrap();
        let key_path = key_path.to_str().unwrap();
        let k = keys();
        let (id, uuid) = seed(
            &mut conn,
            &format!("{p}a"),
            "mcp",
            serde_json::json!({"password": k.shared.encrypt(b"bearer").unwrap()}),
        );
        let none = HashSet::new();
        let unasked = run(&mut conn, key_path, 1, false, &p, &none).unwrap_err();
        assert_eq!(unasked.to_string(), NOT_ALL_RESEALED);
        let accepted: HashSet<uuid::Uuid> = [uuid.parse().unwrap()].into();
        let report = run(&mut conn, key_path, 1, false, &p, &accepted).unwrap();
        assert_eq!((report.assets_written, report.fields_resealed), (1, 1));
        let pw = config_of(&mut conn, id)["password"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            proxy_reads(&k, &pw, McpSecretKind::Bearer, &uuid),
            Ok("bearer".to_string())
        );
        let report = run(&mut conn, key_path, 1, true, &p, &none).unwrap();
        assert_eq!(report.fields_already_sealed, 1);
        seed(
            &mut conn,
            &format!("{p}b"),
            "mcp",
            serde_json::json!({"password": "v1:JUNK"}),
        );
        let err = run(&mut conn, key_path, 1, false, &p, &none).unwrap_err();
        assert_eq!(err.to_string(), NOT_ALL_RESEALED);
        let missing = run(&mut conn, "/nonexistent/master.key", 1, false, &p, &none).unwrap_err();
        assert!(
            missing
                .to_string()
                .starts_with("Failed to load master key from '/nonexistent/master.key'"),
            "{missing}"
        );
        cleanup(&mut conn, &p);
    }

    /// Battle: an admin save of the row lands between the migration's read
    /// and its write (forced: the save holds the row lock until the
    /// migration's UPDATE is seen waiting on it). The migration writes
    /// nothing over it and says so.
    #[test]
    fn battle_an_admin_save_during_the_migration_is_not_overwritten() {
        let mut setup = db();
        let p = prefix("mcprace");
        let k = keys();
        let (id, uuid) = seed(
            &mut setup,
            &format!("{p}a"),
            "mcp",
            serde_json::json!({"password": k.shared.encrypt(b"old-bearer").unwrap()}),
        );
        let accepted: HashSet<uuid::Uuid> = [uuid.parse().unwrap()].into();
        let saved = serde_json::json!({"password": "v1:ADMINSAVED", "mcp_transport": "direct"});
        let mut admin = db();
        let app = p.clone();
        let migration = admin
            .transaction::<_, diesel::result::Error, _>(|admin| {
                diesel::update(assets::table.filter(assets::id.eq(id)))
                    .set(assets::connection_config.eq(&saved))
                    .execute(admin)?;
                let (prefix, name, accepted) = (p.clone(), app.clone(), accepted.clone());
                let handle = std::thread::spawn(move || {
                    let mut conn = db();
                    diesel::sql_query(format!("SET application_name = '{name}'"))
                        .execute(&mut conn)
                        .unwrap();
                    migrate_named(&mut conn, &keys(), false, &prefix, &accepted).unwrap()
                });
                #[derive(QueryableByName)]
                struct Waiting {
                    #[diesel(sql_type = diesel::sql_types::BigInt)]
                    n: i64,
                }
                let mut probe = db();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                loop {
                    let w: Waiting = diesel::sql_query(format!(
                        "SELECT count(*) AS n FROM pg_stat_activity \
                         WHERE wait_event_type = 'Lock' AND application_name = '{app}'"
                    ))
                    .get_result(&mut probe)?;
                    if w.n > 0 {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the migration never reached its write"
                    );
                    std::thread::yield_now();
                }
                Ok(handle)
            })
            .unwrap();
        let report = migration.join().unwrap();
        assert_eq!(report.fields_resealed, 1, "it read the old document");
        assert_eq!(report.assets_written, 0);
        assert_eq!(report.assets_changed_meanwhile, 1);
        let mut conn = db();
        assert_eq!(config_of(&mut conn, id), saved, "the admin save is kept");
        cleanup(&mut conn, &p);
    }
}
