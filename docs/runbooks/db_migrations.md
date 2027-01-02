# Runbook -- Database schema migrations

> Embedded, baseline-aware migration runner: `vauban-supervisor migrate`.
> Every migration under `vauban-db/migrations/` is compiled into the
> binary (`diesel_migrations::embed_migrations!`) and tracked in the
> `__diesel_schema_migrations` table, one transaction per migration.
> The FreeBSD package (`pkg/+POST_INSTALL`) invokes the runner for both
> fresh installs and upgrades; any failure aborts the package
> installation loudly.
>
> Audience: on-call operators, release engineers.
> Severity: HIGH whenever `migrate` fails or the supervisor refuses to
> boot on pending migrations -- the services will not start until the
> schema is complete.

## Model at a glance

- **Single mechanism, four states.** On every run the runner classifies
  the database before writing anything:

  | State | Detection | Action |
  |---|---|---|
  | Nominal | `__diesel_schema_migrations` exists | apply the pending delta |
  | Fresh | no tracking table, no `asset_groups` table | apply the full embedded chain |
  | Baseline | no tracking table, schema present, sentinels OK | stamp the baseline versions (no SQL re-executed), then apply the delta |
  | Unknown / partial | schema present, sentinels FAIL | refuse loudly, zero writes |

- **Baseline.** Installations provisioned before the runner existed
  received the consolidated schema (every migration up to
  `20260628000000`) without a tracking table. The runner adopts them by
  *stamping* those versions as applied -- but only after sentinel probes
  prove the schema really is the frozen baseline: the
  `idx_users_username_lower` unique index (artifact of the last baseline
  migration) and the `__all-assets__` / `__all-iacs-assets__` virtual
  group seeds. A partial schema fails the probes and is refused.

- **Transactions.** Each migration runs in its own transaction. A
  failure leaves the database at the boundary of the last successful
  migration with a consistent tracking table: fix the cause and re-run,
  already-applied migrations are skipped.

- **Boot invariant.** At boot the supervisor performs a read-only check:
  pending migrations abort the boot with a clear error (it never
  auto-migrates); an unreachable database only warns (PostgreSQL may
  still be starting; the services are fail-closed on DB access anyway).

- **History is append-only.** Never edit a shipped `up.sql`; add a new
  migration instead. The baseline history is frozen by tests
  (`vauban-db/tests/migrate_runner_test.rs`), including a byte-exact
  fixture of the consolidated baseline schema
  (`vauban-db/tests/fixtures/vauban_schema.sql`).
- New migrations must stay transaction-safe: no `CREATE INDEX
  CONCURRENTLY`, no `metadata.toml` with `run_in_transaction = false`
  (pinned by the same test suite).

## Commands

```sh
# Apply pending migrations (config-file connection, run as root):
vauban-supervisor migrate

# Same, as the postgres OS user over the local socket (what the
# package post-install runs; works without access to vauban.conf):
su -m postgres -c "/usr/local/libexec/vauban/vauban-supervisor migrate --database-url postgresql:///vauban"

# Read-only check: exit 0 when up to date, non-zero (with the list)
# when migrations are pending. No writes, safe for monitoring.
vauban-supervisor migrate --check
```

URL resolution order: `--database-url` flag, then the `DATABASE_URL`
environment variable, then `[database].url` from `vauban.conf`.

## Release / upgrade procedure (FreeBSD package)

1. `pkg upgrade vauban` (or `pkg add` the new package). The package
   scripts handle the rest:
   - `+PRE_INSTALL` stops a running Vauban service, so migrations never
     run under the previous version's binaries;
   - `+POST_INSTALL` runs `vauban-supervisor migrate` (fresh installs
     create the database and role first) and re-asserts the `vauban`
     role GRANTs;
   - any migration failure fails the package installation with a
     visible error banner (`DB_SETUP_FAILED`, exit 1).
2. `service vauban start`.
3. Optional sanity check: `vauban-supervisor migrate --check`.

## Before `migrate` on 0.9.47

`20261005120000_contestation_once_per_decision` adds
`uq_contestation_per_decision`. The migration fails if two contestation
rows already share one access decision. Check first, and collapse the
duplicates before `migrate`:

```sql
SELECT decision_id, count(*)
FROM access_contestations
GROUP BY decision_id
HAVING count(*) > 1;
```

An empty result is the expected state. A row here means `migrate` will
stop on that unique index.

## Upgrading to 0.9.68

`20261226120000_asset_api_key_provenance` adds a nullable column and an
index to `assets`. It needs no preparation. Three behaviors change with
that release:

- **Custom Casbin policy.** Issuing an API key with the `admin` or
  `provision` scope needs `api_keys:issue_admin` or
  `api_keys:issue_provision`. The shipped policy grants both to staff.
  A policy file of your own is not touched: add the lines for the roles
  that may issue these keys, then restart. Until then, only a role with
  the wildcard can. Keys already issued keep working.
- **Credentials need the vault.** The asset forms stored passwords and
  private keys in clear when `vauban-vault` was not available. They are
  now refused, and nothing is written. Edits that bring no new secret
  still work. Assets saved in clear before are not converted by the
  migration: save them again with the vault running.
- **Refusals of the API.** A request that fails validation names the
  field and the rule, no longer the value that was sent. Do not parse
  the former text.

Reverting the migration drops the provenance: after a new `migrate`, no
`provision` key reaches the assets it had created.

## Upgrading to 1.0.0-rc.1

`20261228090000_mcp_decisions_and_recording_seals` adds columns to
`proxy_sessions` and `mcp_mandates`, and the table
`mcp_recording_seals`. It runs in one transaction and locks
`proxy_sessions`, so Vauban has to be stopped (the package stops it).
Take a backup of the database **and** of the vault master key first.

Every appliance has one more step. With Vauban still stopped, after
`migrate`, as `root` (the command reads the vault master key):

```sh
vauban-supervisor migrate-asset-secrets --dry-run
vauban-supervisor migrate-asset-secrets
```

It encrypts each stored secret again, for the one proxy that uses it and
with the name of its asset ([ADR 016](../adr/016-vault-domain-per-protocol.md)).
Vauban does not start before (*refusing to start: … asset(s): asset secrets
are not sealed per protocol yet*). Read the list of the dry run: each line is
a secret that will belong to the asset it names.

The command exits non-zero when it leaves a secret, and names its asset. Vauban
starts all the same, and that asset opens no session until it is fixed:

- *the same ciphertext is stored on another asset*: a secret was copied. Find
  out whose it is, then run the command again with
  `--accept-shared <asset uuid>` (repeatable, one owner for each secret), which
  removes the copies; or enter the secret again on the page of the asset.
- *an old ciphertext that was not there when the secrets were migrated*: it
  comes from a backup, or somebody put it there. Enter the secret again.
- *a ciphertext without a label*, on an MCP asset: check the upstream it names,
  then the same.
- *not the 64-byte seed of an identity key*: only an appliance that ran a
  development build with Forward identity has one. Start Vauban, save the
  asset, and give its new public key to the server.
- *no key opens it*: the ciphertext is damaged, or the key version is not the
  one it was written with. Enter the secret again.

The command is done or not done: it works in one transaction. It can be run
again at any time, and what is sealed stays as it is.
Going back to the former release needs the backup of the database.

Details: [MCP Architecture 1.1, §14](../technical/Vauban_MCP_Architecture_EN(1.1).md#14-upgrade-and-deployment).

The FreeBSD package of this release is named `vauban-1.0.0.r1`: pkg(8)
would order `1.0.0-rc.1` before 0.9.68 and never offer the upgrade.

Reverting the migration is refused while a session keeps the author of the
decision that ended it: the separation of duties on contestations rests on
it. Restore the backup instead.

## Failure recovery

- **`migrate` failed mid-chain.** The error banner contains the failing
  SQL. The database sits at the last successful migration; nothing is
  half-applied. Fix the cause (e.g. install a missing PostgreSQL
  extension package) and re-run the migrate command from the banner.
- **`refusing to migrate: ... does NOT match the expected baseline`.**
  The database has a schema but no tracking table AND the sentinel
  probes failed: this is a partial or hand-modified schema. Do NOT
  force anything. Diagnose with the missing artifacts listed in the
  error, restore the schema to the baseline state (or restore from
  backup), then re-run. The runner wrote nothing.
- **Supervisor refuses to boot with pending migrations.** Run
  `vauban-supervisor migrate`, then `service vauban start`.
- **PostgreSQL was not running at install time.** The post-install
  printed a warning and skipped database provisioning. Start
  PostgreSQL, then run the `su -m postgres -c "... migrate ..."`
  command shown above.

## Upgrading past 1.0.0-rc.1

`20261229090000_accounts_and_directory` adds `api_keys.revoked_at`,
`users.directory_id` and the tables of what is withheld from the directory. A
key already inactive counts as revoked at the upgrade: it stays listed 90 days
more. Keys revoked before the upgrade do not work again when their account is
opened again.

Reverting it forgets what administrators took: the directory gives it back at
the next login.

`20261230090000_cancelled_requests` adds the status `cancelled`. It locks
`proxy_sessions` while it checks every row. Reverting it stores the cancelled
requests as expired again.

`20261231090000_recording_seals` adds the table `recording_seals`, and
clears `is_recorded` on SSH and RDP sessions that were never connected:
they had no recording and were counted as hydrating. The digests of older
recordings are kept the first time each is read. Reverting the migration
drops the digests.

Reverting `20260817000000_iacs_protocol_profiles` keeps every asset: the
migration before it allows the same types. It used to fail as soon as
there was an EtherNet/IP, BACnet/SC, DNP3, IEC 61850 or MCP asset.
Reverting `20260726000000_mcp_asset` too deletes the assets of these five
types, with their sessions: they have no type to go back to.
