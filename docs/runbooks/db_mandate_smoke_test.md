# Runbook -- SQL mandate smoke test

> Manual validation after shipping **SQL access for native clients**
> (crates **0.9.65+**): an SSH listener in `vauban-proxy-db` limited
> to `direct-tcpip` channels, a mandate issued after TOTP, three
> routes to the engine opened through the supervisor broker, one
> protocol adapter per engine, and a journal per SQL connection. CI
> covers the listener and the adapters against real engines on the
> build host; staging proves graphical clients, real sandboxing, the
> package and the restart path.
>
> Audience: release / staging operators.
> Severity: **BLOCKING** for **0.9.65** (coordinated supervisor,
> proxy-db, access, audit, web, shared, and a database migration).
> Do not enable the service in production without A-F.

Related:

- [SQL Access Architecture 1.0](../technical/Vauban_DB_Architecture_EN(1.0).md)
- [ADR 012](../adr/012-db-mandate.md)
- [SQL User Guide](../user/Vauban_DB_User_Guide_EN.md)
- [Remote Credential Guard smoke test](rdp_remote_credential_guard_smoke_test.md),
  for the shared RDP badge on the same two catalogues
- [Signed session tokens](signed_session_tokens_smoke_test.md),
  to replay first: 0.9.65 changes the token contract of every proxy
- [IPC topology debugging](ipc_topology_debugging.md),
  [linked restarts](linked_restart_smoke_test.md)
- Lint: `pkg/check-db-pkg.sh`

## Automated prerequisites

The database-backed suites share one test database: run them in
series, and never two runs at once.

```bash
rtk cargo fmt --all -- --check
rtk cargo clippy --workspace --all-targets --all-features -- -D warnings
bash pkg/check-db-pkg.sh
rtk cargo test -p shared --all-features db_
rtk cargo test -p vauban-proxy-db --all-features
rtk cargo test --all-features -p vauban-access -p vauban-supervisor -p vauban-web -- db_ --test-threads=1
rtk cargo test --all-features -p vauban-web -- asset_list_identity -- --test-threads=1
# hand-off:
just validate
```

The suite of `vauban-proxy-db` starts real PostgreSQL, MySQL and
MariaDB servers in temporary directories and drives them with
`psql`, `mysql`, `mariadb` and OpenSSH. A test returns without
running when its engine is not installed: read the list of tests
that ran, not only the count. `VAUBAN_TEST_MYSQL_BINDIR` and
`VAUBAN_TEST_MARIADB_BINDIR` name the directory of the engine
binaries when they are not in the default place.

## Lab prerequisites

- Binaries **0.9.65+** coordinated, on FreeBSD (Capsicum).
- Database migrated (`db_mandates` table present).
- `[ssh.database]` with `enabled = true`, a `bind_addr`, an
  `advertised_host`, a `host_key_path`; `[recording]` with
  `enabled = true` and `database = true`.
- Synthetic engines only, with synthetic data: one PostgreSQL, one
  MySQL, one MariaDB, each with TLS under a lab CA, a role `app` and
  a database `appdb`. One SSH host `gw01` that reaches them, with a
  pinned host key, and one engine bound to the loopback of an SSH
  host.
- Two user accounts with TOTP: U1 and U2. One supervisor account.
- Two workstations with different addresses: W1 and W2.
- On W1: OpenSSH, `psql`, `mysql`, `mariadb`, and each graphical
  client the release will announce (DBeaver, DataGrip).
- Ability to read supervisor, proxy-db, access, audit and web logs.

## A -- Catalogue and start-up

1. Section absent, then `enabled = false`: start Vauban. Expect no
   socket on the port, no host key file, no `vauban-proxy-db`
   child, no **SQL access** button, no SQL box in access rules.
2. `enabled = true` with `[recording] database = false`: expect the
   supervisor to stop at start-up with a message naming the key.
3. `enabled = true` with `bind_addr` equal to the SFTP listener's:
   expect a refusal at start-up.
4. `ca_cert_file` naming a missing file, then an empty file, then a
   file that is not PEM: expect a refusal each time. With `""`:
   starts.
5. `enabled = true`, valid: the child runs under `vb-db`, the port
   answers `SSH-2.0-Vauban`, the host key file exists with mode
   0600.
6. Create one asset per route. Expect the form to refuse: a gateway
   on the direct route; no gateway on a gateway route; a hostname
   other than `127.0.0.1` or `::1` on the loopback route; a TLS
   server name on the loopback route; a missing TLS server name on
   the two others. Same refusals through the API.
7. Try to delete the SSH asset used as a gateway: expect a refusal
   that names the database asset.
8. On the page of each asset, click **Test connection**: expect
   "Connection succeeded". Set a wrong password, save, test: expect
   a code ending in `engine_refused`. Set a wrong TLS server name,
   save, test: expect `tls_name_mismatch`. Expect no session and no
   recording for any of these tests.
9. Open `/assets` and `/assets/manage`. Expect the same SQL badge
   on each database row (`SQL · PostgreSQL` or `SQL · MySQL / MariaDB`).
   On the loopback asset, expect the endpoint
   `127.0.0.1:<port> running on` followed by the hostname of `gw01`.
   An SSH row shows neither a SQL badge nor an RDP authentication
   badge.

Pass: every refusal is explicit; no fourth route can be saved; both
catalogues show the same SQL identity.

## B -- A working day

1. U1 clicks **SQL access** on the PostgreSQL asset, types a TOTP
   code. Expect the dialog with its two parts and the shared-role
   notice. Reload the page: the secret is not shown again.
2. From W1, open the tunnel with the command of the dialog and run
   `SELECT current_user;`. Expect the role of the asset.
3. Open a second console in the same tunnel. Expect two SQL
   sessions for U1 in **Sessions**.
4. Wait until **Open the tunnel before** has passed. Open a third
   console in the same tunnel: expect success, no code asked.
5. Close the tunnel. Reopen it with the same secret: expect
   `Permission denied`, or a connection closed at once when no other
   access of this address may be opened any more.
6. U1 gets a new SQL access to the same asset while a tunnel of the
   previous one is open: the old tunnel goes on and stays listed;
   the old secret opens nothing.
7. U1 revokes the access in **SQL access**: expect the tunnel and
   its SQL connections to close within seconds.
8. From W2, with a valid secret requested from W1: expect the
   connection closed at once, before any SSH exchange. The client is
   told nothing more, on purpose. The audit log has a `MandateRefused`
   line with the address of W2 and the reason `unknown_address`.

## C -- Transports

For each engine and each route (nine cells):

1. Connect and run a read, a write in a transaction that is rolled
   back, a statement that fails, then a read again.
2. On the engine, check the source address of the connection (the
   bastion on the direct route, the gateway otherwise) and, on the
   TLS routes, that the connection is encrypted.

Then, on one engine per family:

3. Set a wrong **TLS server name**: expect `tls_name_mismatch` in
   the client message; on the engine, no authentication attempt and
   no second connection in clear.
4. Set a wrong **Certificate pin**: expect `tls_pin_mismatch`.
5. Remove the **Private CA** of an asset signed by the lab CA:
   expect `tls_unknown_issuer`.
6. Change the gateway's host key: expect `gateway_invalid_key` and
   nothing sent to the engine.
7. Renew the engine certificate under the same CA and name: expect
   no action needed.
8. Change the private CA of an asset while a tunnel is open: expect
   no new SQL connection on that tunnel, and the open ones to end
   within the recheck interval.
9. Reach an engine over IPv6 on the direct route.

## D -- Clients

For each announced client and each engine family:

1. Fill the two tabs from the user guide only. Note every field
   whose name differs from the guide, and fix the guide.
2. Open a console, browse the schema tree, run a prepared statement
   if the client uses them.
3. Start a long statement (`SELECT pg_sleep(60)`, `SELECT SLEEP(60)`)
   and press the stop button: expect the statement to stop and the
   console to stay usable.
4. With U1 and U2 on the same asset, U2 presses stop while U1 runs
   a long statement: expect U1's statement to go on.
5. Open consoles until `max_channels_per_transport` is reached:
   expect a refusal of the next one and the others unaffected.
6. Read a result of several hundred megabytes; write a large batch.
   Watch the memory of `vauban-proxy-db`: it must not grow with the
   result.
7. Put W1 to sleep past the mandate window and wake it: note what
   the client does (silent retries, error shown) and record it per
   client.
8. Close one console among three: expect the two others unaffected.

Record per client: how many tunnels and channels it opens for one
console, how it cancels, how it reconnects.

## E -- Evidence

1. Open the journal of a session of B or C from **Recordings**.
   Expect each statement with its values replaced by `?`, and no
   constant, comment or row of the lab data anywhere in the file.
2. Find the rolled-back transaction: a `begin` line, the statement
   with status ok, a `rollback` line.
3. Cut a tunnel in the middle of a transaction: expect a transaction
   line with an unknown outcome and the session ended with
   `transport_closed`.
4. Expect the integrity banner to say the journal matches its seal.
   Change one byte of the file on disk: expect the banner to report
   the difference.
5. As a user who does not administer recordings, request the journal
   URL: expect "not found".
6. Fill the recording file system (or revoke write access in the
   lab): expect the SQL connection to end with `journal_lost` and
   the recording to be listed as incomplete.
7. Check that retention removes a SQL recording like any other.

## F -- IPC and supervision

1. Start with SQL access off, then on. Compare the number of
   children, the peers of `vauban-access`, `vauban-vault` and
   `vauban-audit` (each gains `PROXY_DB`), and the readiness shown
   by the interface.
2. With two tunnels carrying statements, stop Vauban in order:
   expect every journal to have its end line and its seal.
3. With traffic, kill `vauban-proxy-db` (`kill -9`). Expect: the
   supervisor restarts it together with `vauban-web` and the proxies
   linked to it; the tunnels and SQL sessions of the previous life
   are closed in the session list; their journals are listed as
   incomplete, never as complete; the interface does not show the
   **SQL access** button until the proxy is ready.
4. Repeat step 3 a second time in a row.
5. After each recovery, connect again by following the user guide
   from the start. A secret still inside its window opens a new
   tunnel; an older one needs a new SQL access.
6. Compare the open descriptors of `vauban-proxy-db` before the
   traffic and after everything is closed: the same count.

**Blocking failures:** an absent proxy announced as ready; an
incomplete journal presented as complete; a SQL connection that
continues after its journal was lost; any connection opened without
TLS on a TLS route.

## Package (FreeBSD)

On a fresh install and on an upgrade from 0.9.64:

```bash
sh pkg/check-db-pkg.sh --live
```

Expect: the `vb-db` account exists with UID and GID 911; the
supervisor passes its file layout check; with the service on, the
proxy enters capability mode. On the upgrade, check what became of
an edited `vauban.conf`: with no `[ssh.database]` section the
bastion must start as before.

## Rollback

1. Stop issuing: untick the SQL boxes of the access rules.
2. Revoke the live accesses in **SQL access** (supervision). Wait
   for the sessions to close and their journals to be sealed.
3. Set `[ssh.database].enabled = false` and restart.
4. Keep the recordings and the `db_mandates` rows: history and
   links must survive. Do not drop columns still read by the
   running version.

## Cleanup

Revoke every access of U1 and U2, delete the lab assets (the
database assets before their gateway), drop the lab databases, and
remove the lab CA from `ca_cert_file` if it was added.

## Results

| Section | Date | Version | Result | Notes |
|---|---|---|---|---|
| A | | | | |
| B | | | | |
| C | | | | |
| D | 2026-12-20 | 0.9.65 | Partly | TablePlus on macOS against PostgreSQL: connection through its own SSH tunnel, tree browsing, journal with masked statements. Steps 3 to 8 and the other clients not run |
| E | | | | |
| F | | | | |
| Package | 2026-12-20 | 0.9.65 | Passed | FreeBSD, service enabled, native `mysql` and `psql` clients. Graphical clients not run |
