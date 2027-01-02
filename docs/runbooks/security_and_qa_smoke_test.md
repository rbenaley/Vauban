# Smoke test: security and QA corrections

**Audience:** operators who install a build that holds these corrections on a
staging bastion.
**Severity if a step fails:** see each section. Do not go to production with a
failed step of a section marked *security*.
**Duration:** about 15 minutes for each section.

Every value below is an example: replace `srv01.contoso.com`, `jdoe` and the
UUIDs with yours.

## Automated prerequisites

```bash
just validate
```

Every test must pass. The steps below cover only what it cannot: real
services, a real browser and a real sandbox.

## 1. Pages and stopped services (*security*)

### 1.1 A link runs nothing in the page that creates an asset

1. Sign in as an administrator of assets.
2. Open `/assets/manage/new?asset_type=x'),alert(1),('`.

**Pass:** no dialog opens, and the type shown is SSH.

### 1.2 An asset name runs nothing in the page of a group

1. Create an asset named `L'actif de test`.
2. Open an asset group, then *Add asset*.
3. Type `l'act` in the search field.

**Pass:** the asset stays listed, the others are hidden, and the console of the
browser shows no error.

### 1.3 The buttons of the asset list still open their dialogs

On `/assets` and on `/sessions/my-requests`, press *Connect*, *Request*, *SFTP*
and *SQL access* where they are shown.

**Pass:** each dialog opens for the asset of its row. The copy buttons of a new
API key and of the MFA page copy the whole value.

### 1.4 A service stopped for good does not stop the bastion

On a staging bastion only.

1. Note the process of `vauban-mailer`, and kill it eleven times within an
   hour, each time after it was started again:
   `pkill -KILL -f vauban-mailer`.
2. Wait for one minute.

**Pass:** the log of the supervisor says `mailer has crashed too many times,
not respawning`. The supervisor, the web page and an open SSH session go on.
Restart Vauban to bring the service back.

**Fail:** the log shows a stop of every service. The supervisor signalled its
own process group.

## 2. Rules and forms (*security*)

### 2.1 A rule refused comes back filled

1. Open *New Access Rule*. No protocol is ticked.
2. Fill the form with an end that is already past, and save.

**Pass:** the page shows `"Valid until" is already past`, and every field holds
what was typed. Nothing was saved.

### 2.2 The state follows the dates

1. Create a rule that begins tomorrow.

**Pass:** the list and the page of the rule show `Scheduled`, the dashboard does
not count it, and a user of the group cannot open a session with it.

### 2.3 Two people edit one rule

1. Open the edit page of one rule in two browsers.
2. Save in the first one, then in the second one.

**Pass:** the second save is refused with *This rule was changed since the page
was loaded*. The same on the edit page of an asset.

### 2.4 The host key taken from the edit page does not block its save

1. On the edit page of an SSH asset, fetch the host key.
2. Change the description and save, without reloading.

**Pass:** the asset is saved.

### 2.5 A rule that is narrowed cuts at once

1. Open an SSH session and an RDP session under one rule.
2. Remove SSH and RDP from the rule.

**Pass:** both sessions end within a few seconds, not at the next periodic check.

## 3. Audit log (*security*)

`<seg>` is a segment under the `audit/` directory of the recordings, `<pub>`
the public key written by `vauban-vault seal-audit-key`.

### 3.1 No action without its line

1. Stop `vauban-audit` and keep it stopped: `pkill -STOP -f vauban-audit`.
2. Within a few seconds: create a group, edit an asset, revoke an API key,
   remove a member from a group.
3. `pkill -CONT -f vauban-audit`.

**Pass:** each action answers *Nothing was saved: the audit log did not confirm
this action*, and nothing changed. An open SSH session can still be ended from
its page, and *Log out* still works.

### 3.2 What was done is in the log, before it was done

1. Create an asset, rename it, delete it.
2. `grep -E 'Asset(Created|Updated|Deleted)' <seg>`

**Pass:** one line for each, with the account. None carries `"applied"`.

### 3.3 A full disk loses no order

On a staging bastion, with the recordings on a small file system of their own.

1. Fill the file system. Edit an asset: it is refused.
2. Free some space. Edit the asset again: it is saved.
3. `vauban-audit verify --pubkey <pub> <every segment since the start, in order>`

**Pass:** `OK`, and a `NOTE` that one segment ends with a line that could not be
written. The refused edit is in no line.

### 3.4 A stop ends with a seal

1. Stop Vauban cleanly, then verify the last segments.

**Pass:** `OK`, without the `WARNING` about events after the last seal. Each run
of the service before the last one has a `WARNING` that says where it ends:
expected.

## 4. Accounts, keys and the directory (*security*)

The lock and the codes: [MFA TOTP lockout](mfa_totp_lockout_smoke_test.md).

### 4.1 A closed account keeps nothing

1. Issue an API key for a test user, log in with them elsewhere, open an SSH
   session.
2. Deactivate the user, then activate them again.

**Pass:** the browser is sent to the login page and the SSH session ends. The
key is listed as *Revoked* with its date and still answers 401 once the account
is active again.

### 4.2 A key is what was chosen

1. *API Keys*, *Create*: untick every scope and submit. Then tick *Provision*.

**Pass:** the first is refused with its reason. *Provision* unticks the other
scopes, and another scope unticks *Provision*. *90 days* is proposed.

### 4.3 What is taken from a directory user stays taken

With a directory user who gets a group from the directory.

1. Remove them from the group in Vauban. They log in again.
2. *Users*, *Withheld from the directory*: *Allow again*. They log in again.
3. Delete the user. They try to log in, then log in with the other form of their
   name (`user@domain`) if the directory accepts it.
4. *Allow again* on the same page. They log in.

**Pass:** 1 gives no group back; 2 does. 3 is refused both times as a wrong
password. 4 makes a new account. The audit log holds one
`DirectoryHoldReleased` for each *Allow again*.

### 4.4 A burst of logins

1. Start twice as many logins at once as `[database].max_connections`.

**Pass:** all are answered within a few seconds.

## 5. Approvals and their sessions (*security*)

With a rule that requires an approval and allows 10 minutes.

### 5.1 Nobody grants more than the rule

1. Request access, then approve it as an administrator with 30 minutes.
2. Approve it with 5 minutes.

**Pass:** 1 is refused, *longer than the access rule allows*. 2 is accepted.

### 5.2 A session ends with its approval

1. Wait 4 minutes, then open the SSH session.

**Pass:** it ends about one minute later, 5 minutes after the approval.

### 5.3 Revoking ends what was opened

1. Approve an SSH request and an SFTP one on the same asset. Open both.
2. Revoke the SSH grant.

**Pass:** the SSH session ends within seconds. The SFTP connection stays.

### 5.4 A cancelled request

1. *My requests*: *Cancel* a pending request, and confirm.

**Pass:** *Request cancelled*, and the request reads *Cancelled*, for its author
and in the approvals.

### 5.5 Rules that cannot be read cut nobody at once

On a staging bastion.

1. Open an SSH session.
2. In `psql`: `BEGIN; LOCK TABLE access_rules; SELECT pg_sleep(40); ROLLBACK;`
3. Meanwhile, try to open a second session.

**Pass:** the first session goes on. The second is refused. No page says that a
rule or a group was not found.

## 6. Assets, sessions and lists (*security*)

### 6.1 An asset moves with its secret

With an SSH, an RDP, an MCP and a SQL asset that work, each with a stored
secret. For each of them:

1. Give the same server a second name or address. Edit the asset: change the
   hostname only, leave the secret blank, save. Open a session.
2. Change the hostname to another server of the same type. Open a session.

**Pass:** 1 opens without typing the secret again. 2 is refused, and the log of
the other server shows no sign-in attempt. The asset page says that the server
did not show the accepted identity. SFTP behaves like SSH.

### 6.2 The identity of a SQL server is confirmed

1. Edit the SQL asset: change the TLS server name, save.
2. Do it again with *send the stored secret to the server they now name*.

**Pass:** 1 is refused and asks for the confirmation. 2 is saved, and the audit
line has `secret_kept_over`.

### 6.3 A session ends once

1. End a live SSH session from *Active sessions*. Note its end time.
2. `POST /api/v1/sessions/<uuid>/terminate` on the same session.

**Pass:** 2 answers 200 with the same end time, and the audit log has one
`SessionTerminated` line for the session.

### 6.4 Lists

1. Search the assets for `a&b`, then go to the next page if there is one.
2. `GET /api/v1/sessions?limit=100000`.

**Pass:** the search field still holds `a&b`. 2 answers at most 500 rows.

## 7. Connections and services (*security*)

### 7.1 A silent target stops nobody

1. Create an SSH and an RDP asset on an address that answers nothing (an unused
   address of a routed network). Open both.
2. Meanwhile, open a session to another asset, and sign in with a directory
   account.

**Pass:** 2 opens at its usual speed. Each of 1 is refused after about 10
seconds. No service is restarted (`grep -i respawn` in the log of the
supervisor).

### 7.2 The bastion is no target

With `[targets]` as it is delivered.

1. Create an SSH, an RDP and an IACS asset with the host `localhost`, then with
   the address of the bastion. Open each.
2. On a cloud machine: an SSH asset on the metadata address, port 80.

**Pass:** each is refused with *Access denied*, and the log of the supervisor
has *anti-SSRF* with the address.

### 7.3 A busy service is not restarted

1. Open 30 SSH sessions at once with a script, recording on.

**Pass:** no *unresponsive* line in the log of the supervisor.

### 7.4 A stopped service

On a staging bastion.

1. `kill -STOP` the process of `vauban-vault`. Create an asset with a secret.
2. Wait for the supervisor to restart the vault. Create the asset again.

**Pass:** 1 answers within about 10 seconds that the vault is unavailable, and
the other pages go on. 2 works. The open sessions are not cut.

### 7.5 Renewal of the certificate

Only with ACME configured.

1. Point `directory_url` at a host that does not answer, restart, and wait for
   the renewal to begin.

**Pass:** sessions open normally during the two minutes it takes to give up.

### 7.6 A paste nobody reads

1. In an SSH terminal, run `sleep 600` and paste several megabytes of text.
2. Meanwhile, use another SSH terminal, and end the SFTP connection of a third
   user from *Active sessions*.
3. End the session of step 1 the same way.

**Pass:** the other terminal answers at its usual speed, the transfer stops at
once, and so does the first terminal. `vauban-proxy-ssh` is not restarted.

## 8. Secrets in the vault (*security*)

Needs a copy of the database of before the upgrade, with an SSH, an RDP, a SQL
and an MCP asset that open, and a SQL asset behind an SSH gateway.

### 8.1 The upgrade

1. Install, run `migrate`, and start Vauban.
2. Stop it. Run `vauban-supervisor migrate-asset-secrets --dry-run`, then
   without `--dry-run` (with `--accept-shared` for the MCP asset). Start Vauban.
3. Run the command once more.

**Pass:** 1 is refused and names the command. After 2 every asset opens, the one
behind the gateway too, with no secret typed. 3 seals nothing.

### 8.2 A copied secret

On a staging bastion, after 8.1.

1. In the database, copy `connection_config.password` of one RDP asset onto
   another one. Open the second.
2. Do the same between two SSH assets, and test the key of an SSH asset that was
   given the `private_key` of another.

**Pass:** each is refused, the log of the proxy says *the stored secret is the
one of another asset* or *secret refused* with the asset, and the target sees no
attempt to sign in. Enter the secret again: the asset opens.

### 8.3 A copied secret at the upgrade

On the copy of the database, before the migration.

1. Copy the password of an SSH asset onto an RDP one. Run the command.
2. Run it again, then with `--accept-shared` and the UUID of the SSH asset.
3. Take the password of the SSH asset from the database of before, write it in
   the RDP asset, remove `credential_format` there, and start Vauban. Run the
   command.

**Pass:** 1 and 2 name both assets. After the last run of 2 the SSH asset opens,
and the RDP one has no secret any more. In 3 Vauban starts with a warning, and
the command refuses the secret.

## 9. Recordings (*security*)

### 9.1 A recording of each protocol

1. Record an SSH, an RDP, an SFTP, a SQL and an industrial session. End them.
2. Open the page of each recording, play it, and download it.

**Pass:** each page says *Verified: the files are what was sealed when the
session ended* and *Append-only audit log entry*. The player moves freely in the
RDP video.

### 9.2 A changed recording

On a staging bastion, as `root`.

1. Change one byte of `session.cast`, and the `blake3_hex` of its `meta.json` to
   match. Open the page, the player and the download.
2. Do the same with one segment of an RDP recording, then ask for its ZIP.
3. Put the files back. Open the pages again.

**Pass:** nothing of these recordings is shown, each page says it was changed
after it was sealed, and the audit log has one `RecordingAltered` line for each.
3 changes nothing.

### 9.3 Waiting recordings

1. Read the tile *Evidence chain* of the dashboard, with no session open.

**Pass:** *hydrating* is 0 a few minutes after the start. Recordings whose files
are gone are counted as *lost*.

### 9.4 Retention

1. Set `retention_max_size_gib` just under the present total, and restart.

**Pass:** the oldest recordings go until the total is under the limit, and not
one more. The audit log has one `RecordingDeleted` line for each.

## 10. Pages, lists and counters

### 10.1 Addresses and refusals

1. As a plain user, open `/nothing-here`, then `/accounts/users`.
2. Ask for the same with `curl` and the same cookie.

**Pass:** 1 shows a page (404, 403) with a sentence and a link home. 2 gives JSON
with the same status.

### 10.2 A session an operator ends

1. Open an SSH session and an RDP session as a user. Type a few commands.
2. As an operator, watch one, then end both with **Disconnect Session**.

**Pass:** the user reads *An operator ended this session.*, and there is no
**Disconnect** button any more. The view of the operator offers no **Watch
again**. The page of each session says why it ended and shows the bytes that
went through. No number of commands is shown for SSH and RDP.

### 10.3 A mandate used from elsewhere (*security*)

1. Get an SFTP access from one machine, and use its secret from another one.

**Pass:** the connection is closed before any SSH exchange. The audit log has a
`MandateRefused` line with the address of the second machine.

### 10.4 Lists

1. In **Sessions**, filter on MCP, then on *Failed*. In **Recordings**, on MCP.
2. Open **My requests** with more than 30 requests.
3. Open **Active sessions** and look at the network panel of the browser.

**Pass:** each row of a list can be found with a filter, and the number in the
tab is the one below the list. One `/ws/notifications` and one
`/ws/sessions/active` are open.

### 10.5 Dashboard

**Pass:** the *unrecorded sessions* anomaly does not appear for requests that
were refused, expired or never connected. The version is at the bottom of the
side menu.

### 10.6 Small screen

1. At 375 px: the pages of 10.1, a recording, the form of a user, an access rule
   and an asset.

**Pass:** nothing is wider than the screen.

## Related

- [Adversarial review](adversarial_review.md)
- [Linked restart](linked_restart_smoke_test.md)
