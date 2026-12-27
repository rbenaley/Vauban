# Runbook -- Asset provisioning API smoke test

> Manual validation after shipping the **`provision` scope** and the
> credentials, pinning and connection tests of
> `/api/v1/assets/manage`. CI covers the rules against stand-ins for the
> vault, the SSH and RDP proxies and the SQL proxy; staging proves the
> real ones, under the supervisor broker.
>
> Audience: release / staging operators, and whoever writes the
> automation.
> Severity: **BLOCKING** for **0.9.68**. Do not
> hand a `provision` key to an automation without A-E.

Related:

- [IAM Architecture 1.2](../technical/Vauban_IAM_Architecture_EN(1.2).md), §5.7
- [User guide](../user/Vauban_Provisioning_API_User_Guide_EN.md)
- [Upgrade notes](db_migrations.md#upgrading-to-0968)
- [Authorization gaps](authz_gaps_smoke_test.md), section D: issuing
- [SQL mandate smoke test](db_mandate_smoke_test.md): the SQL lab
- [Virtual asset group](virtual_asset_group.md)
- [Adversarial review](adversarial_review.md)

## Automated prerequisites

The database-backed suites share one test database: run them in
series, and never two runs at once.

```bash
rtk cargo fmt --all -- --check
rtk cargo clippy --workspace --all-targets -- -D warnings
bash vauban-web/scripts/check_ssh_key_auth_paths.sh
bash vauban-web/scripts/check_connection_config_writes.sh
bash shared/scripts/check_security_claims.sh
rtk cargo test -p vauban-db --all-features
rtk cargo test -p vauban-web --all-features --lib -- asset_credentials connection_test api_key
rtk cargo test -p vauban-web --all-features --test integration_tests -- provision -- --test-threads=1
```

## Lab prerequisites

- A supervisor-launched bastion with `[api].enabled = true`,
  `[ssh.database].enabled = true` and every service running.
- Synthetic targets only: one SSH host `gw01`, one RDP host `win01`,
  and the engines of the SQL lab.
- The fingerprints of `gw01` and `win01`, read **on the targets**:

  ```bash
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
  ```

- A staff account `sam`, a `provision` key `$KEY` and an `admin` key
  `$ADMIN` of that account.

```bash
API=https://bastion.contoso.com/api/v1/assets/manage
```

## Rules for the automation

- Keep the UUID each creation returns: there is no route to list assets
  with this key.
- Read fingerprints on the target or from its inventory, never from the
  answer of a refused pin.
- Order: create the SSH gateway, pin it, authorize its public key on
  the host, test it; then create the SQL assets, and test them.
- Test one asset at a time, two at most. The SQL proxy runs four tests
  at once, shared with the web pages.
- On 429, wait for `Retry-After`. The limits are 30 requests to targets
  per key and 6 tests per asset, each minute.
- `key_source: generated` creates a **new** pair each time it is sent:
  authorize the new public key on the target after each use.
- An asset is reachable as soon as it exists if an access rule covers
  "All assets". Create the assets before such a rule, or review it.

| Status | Meaning |
|---|---|
| 400, 415, 422 | The body or a field is not accepted; a group was sent; a credential does not apply, or already looks encrypted; credentials must be sent again; the expected fingerprint is missing |
| 401 / 403 | Unknown or expired key / route or permission refused |
| 404 | Unknown asset, or not created by this key |
| 409 | In a group; gateway in use; another identity pinned or presented; changed meanwhile; name taken |
| 429 | Limit reached, or every test slot taken |
| 502 / 503 | The vault, a proxy or the target's connection failed / the service is absent. Nothing was written |

A test that ran answers 200, with `success`, `check`, `code` and
`message`, also when the target refused.

## A -- An SSH gateway, from creation to test

1. Create it with a generated key:

   ```bash
   rtk curl -sS -X POST "$API" -H "Authorization: Bearer $KEY" \
     -H "Content-Type: application/json" \
     -d '{"name":"gw01","hostname":"gw01.contoso.com","asset_type":"ssh","credentials":{"username":"vauban","key_source":"generated"}}'
   ```

2. Authorize `connection_config.ssh_public_key` of the answer for the
   account on `gw01`.
3. `POST $API/<uuid>/ssh-host-key` without a fingerprint, then with
   `?expected_new_fingerprint=` and a wrong one, then the right one
   (URL-encoded), twice.
4. `POST $API/<uuid>/test-connection`.

Pass criteria:

- Step 1: `credentials_present` is `["private_key"]`. No private key and
  no `v1:` value in the answer.
- Step 3: 400, 409, 200, then 200 with `already_pinned`. After the 409,
  `GET .../ssh-host-key` says `no_key`.
- Step 4: `success: true`, `check: ssh_key`.
- In the database, `connection_config->>'private_key'` starts with `v`
  and a number.

## B -- Nine SQL routes

For MySQL, MariaDB (`asset_type: mysql`) and PostgreSQL, create one asset
for each of `ssh_loopback`, `direct_tls` and `ssh_tls`, with `db_role` and
`credentials.password`, then test it. Repeat one test with a wrong
password, one with a wrong `db_tls_server_name`, one with a CA that did
not sign the engine.

Pass criteria:

- Nine times `success: true`, `check: sql_sign_in`. The log of each
  engine shows one sign-in and no statement.
- The three failures give a code of the sign-in or of TLS. None of them
  falls back to another route, and the engine sees no clear-text
  connection.
- Record the engines that were not available: an untested route is not a
  passed one.

## C -- RDP

1. Create `win01` with a password, pin its certificate with the expected
   fingerprint, test it.
2. Create an SSH asset with a password only, and test it.

Pass criteria:

- Step 1: `check: rdp_certificate`. This is not a sign-in: open a
  session from the web pages to check the account.
- Step 2: `code: unsupported`, and the target sees no connection.

## D -- What the key cannot do

1. `PUT` another `hostname` on a SQL asset, alone; then with
   `credentials.password`; then back with `credentials.clear: true`.
2. `PUT` another `port` on the gateway used in B.
3. `GET` and `PUT` an asset created from the web pages.
4. Create an asset with `group_ids`.
5. From the web pages, add an asset of the key to a group. `PUT` its
   description, pin it, test it, read it.
6. Take it out of the group and `PUT` its description again.

Pass criteria:

- Step 1: 400, 200, 200. After the 400, the asset is unchanged and the
  new host saw no connection.
- Step 2: 409. Step 3: 404 twice. Step 4: 400 and no asset.
- Step 5: 409, 409, 200, 200. Step 6: 200.

## E -- Vault stopped

1. Stop `vauban-vault` on the staging bastion.
2. Create a SQL asset with a password by API, then from the web form.
3. `PUT` the description of an asset that has credentials.
4. Restart the service.

Pass criteria:

- Step 2: an error in both cases, and no new asset.
- Step 3: 200, and the credentials still work after step 4.

## Audit trail

Pass: for each section, one `AssetCreated` or `AssetUpdated` per accepted
write, one `AssetAnchorPinned` per pin, refused ones included, one
`AssetConnectionTested` per test. Each names the account, the key and the
asset, and no event holds a password, a key or a `v1:` value.

## Rollback signal

A secret in an answer, a log or an event, a write accepted on an asset in
a group, or a connection to a host that was only named in a refused
request: revoke the `provision` keys, then revert the release.
