# Runbook -- SFTP mandate smoke test

> Manual validation after shipping **SFTP access for native clients**
> (crates **0.9.64+**): an SSH listener in `vauban-proxy-ssh` limited
> to the `sftp` subsystem, a one-time mandate issued after TOTP, a
> second hop opened by the supervisor broker, and a per-request
> journal. CI covers the listener against a test SFTP server; staging
> proves real clients, real sandboxing, and the restart path.
>
> Audience: release / staging operators.
> Severity: **BLOCKING** for **0.9.64** (coordinated supervisor,
> proxy-ssh, access, audit, web, shared, and a database migration).
> Do not ship without A-J.

Related:

- [SFTP Architecture 1.0](../technical/Vauban_SFTP_Architecture_EN(1.0).md)
- [ADR 011](../adr/011-sftp-mandate.md)
- [ADR 001](../adr/001-recording-durability-per-protocol.md) (amended)
- [SFTP User Guide](../user/Vauban_SFTP_User_Guide_EN.md)
- Lints: `vauban-proxy-ssh/scripts/check_sftp_no_direct_socket.sh`,
  `vauban-proxy-ssh/scripts/check_ssh_recording_fd.sh`,
  `pkg/check-sftp-pkg.sh`

## Automated prerequisites

The database-backed suites share one test database: run them in
series, and never two runs at once.

```bash
rtk cargo fmt --all -- --check
rtk cargo clippy --workspace --all-targets --all-features -- -D warnings
bash vauban-proxy-ssh/scripts/check_sftp_no_direct_socket.sh
bash vauban-proxy-ssh/scripts/check_ssh_recording_fd.sh
bash pkg/check-sftp-pkg.sh
rtk cargo test -p shared sftp
rtk cargo test -p vauban-proxy-ssh
rtk cargo test -p vauban-proxy-ssh --test sftp_server_handshake_test -- --ignored
rtk cargo test --all-features -p vauban-access -p vauban-supervisor -p vauban-web -- sftp --test-threads=1
# hand-off:
just validate
```

The suite of `vauban-proxy-ssh` logs in with the OpenSSH `sftp`
binary of the test host, as a user would, and lists a directory; it
is skipped on a host without the binary. The `--ignored` test checks
the algorithms OpenSSH negotiates.

## Lab prerequisites

- Binaries **0.9.64+** coordinated, on FreeBSD (Capsicum).
- Database migrated (`sftp_mandates` table present).
- `[ssh.sftp]` configured with `enabled = true`, a `bind_addr`, an
  `advertised_host`, a `host_key_path`. SSH recording enabled.
- One SSH asset with a pinned host key, an account that can write to
  a scratch directory, and at least 2 GiB free on the asset.
- Two user accounts with TOTP: U1 (holder) and U2 (another user).
  One supervisor account.
- Two workstations with different addresses: W1 and W2.
- FileZilla, WinSCP and OpenSSH `sftp` available on W1.
- Ability to read supervisor, proxy-ssh, access, audit and web logs.

## A -- Start-up

1. With `enabled = false`: start Vauban. Expect no socket on the SFTP
   port, no host key file created, no SFTP button anywhere.
2. With `enabled = true` and an empty `advertised_host`: expect the
   supervisor to stop at start-up with a message naming the key.
3. With `enabled = true` and SSH recording disabled: expect the
   supervisor to stop at start-up.
4. With a valid section: start Vauban. Expect the port bound, the
   host key file created with mode 0600, and `vauban-proxy-ssh`
   inside its sandbox (`procstat -C` shows capability mode).
5. Note the fingerprint of the host key, shown as "Server key" in
   the first mandate dialog of section C.

Pass: off means nothing bound; a bad section stops the boot; on means
a bound port held by a sandboxed proxy.

## B -- Rule and approval

1. Rule R1 allows **SSH only** for U1 on the asset. Expect no SFTP
   button for U1 on the asset row or in the terminal toolbar.
2. Edit R1 to allow **SFTP only**. Expect the SFTP button, and no way
   to open a terminal.
3. Edit R1 to allow SSH and SFTP, with approval required. As U1,
   request access for SSH and have it approved. Expect the terminal
   to open and the SFTP dialog to answer that an approval is
   required.
4. Request access for SFTP and have it approved. Expect the SFTP
   dialog to issue.

Pass: the two protocols and their approvals are independent.

## C -- Issuance

1. As U1 on W1, click SFTP on the asset row. Submit a wrong TOTP
   code. Expect a refusal and no line in "My SFTP access".
2. Submit the current code. Expect host, port, user `vauban`, a
   password starting with `vbs_`, the server key, and "Connect
   before" about 15 minutes ahead, in the local time zone.
3. Submit the same code again in the same 30-second window. Expect a
   refusal.
4. Open a terminal on the asset, click SFTP in the toolbar, submit a
   fresh code. Expect a new password; in "My SFTP access" the first
   line is now revoked (superseded).
5. Search the web, access and proxy-ssh logs and the audit events
   for the passwords of steps 2 and 4. Expect no match.

Pass: TOTP every time, secret shown once and logged nowhere, one
live mandate per user and asset.

## D -- Address filter

1. From W2 (no mandate), `nc -v <host> <port>`. Expect a reset and no
   `SSH-2.0-` banner.
2. From W1 (mandate open), same command. Expect the banner
   `SSH-2.0-Vauban` and nothing more.
3. From W1, copy the password of U1 to W2 and connect from W2.
   Expect a reset.
4. From W1, `ssh -p <port> vauban@<host>` (a shell request) with the
   password. Expect authentication to succeed and the shell to be
   refused. Try `ssh -N -L 8080:192.0.2.20:80 ...`. Expect the
   forward to be refused.
5. From W1, try user `root` with the password. Expect a failure
   identical to a wrong password.

Pass: no banner without a mandate; the secret is useless elsewhere;
nothing but `sftp`.

## E -- Transfer with three clients

For each of OpenSSH `sftp`, FileZilla and WinSCP, with a fresh
mandate:

1. Connect. Compare the key the client shows with the server key of
   the dialog.
2. Upload a 1 GiB file. Download it back under another name. Compare
   checksums on W1.
3. Rename a file, create and remove a directory, remove a file.
4. Try to read a path the asset account cannot read. Expect the
   client to report a permission error.
5. With FileZilla limited to 2 simultaneous connections, queue ten
   files. Expect all to transfer. Raise the limit to 3. Expect the
   third connection to fail and the queue to still complete on two.

Pass: the three clients work unmodified; throughput is acceptable
for a 1 GiB file; the per-mandate limit holds.

## F -- Journal and content hash

1. Open the recording of an OpenSSH session of section E, then its
   journal. Expect the integrity banner to say verified.
2. Find the `SSH_FXP_CLOSE` line of the 1 GiB upload. Compare
   `blake3_written` with `b3sum` of the file on W1. Expect equality.
   Do the same for the download with `blake3_read`.
3. Expect the refused read of E.4 with its `SSH_FX_PERMISSION_DENIED`
   status, and the rename and removals with their paths.
4. Expect the last line to be `VAUBAN_SESSION_END` with the cause
   `client_closed`.
5. Resume a partial download in FileZilla. Expect the close line to
   carry an omitted hash with a reason, not a hash.
6. Upload a file named `<img src=x onerror=alert(1)>.txt`. Expect
   the journal page to show the name as text.
7. On the host, change one byte of `session.sftp.jsonl` of a test
   session, then reload its journal. Expect the banner to say the
   check failed. Restore the byte.
8. As U1 (not an administrator), open the journal URL. Expect 404.

Pass: the journal tells what happened, the hashes match, tampering
is visible, and the page is reserved to administrators.

## G -- The two clocks

Set `max_mandate_minutes = 2` for this section.

1. Issue a mandate; connect within 2 minutes; start a long upload.
2. After 2 minutes, try a second connection with the same password.
   Expect a failure. Expect the upload of step 1 to continue.
3. Give R1 a validity that ends in 5 minutes; issue a mandate;
   connect and start a long upload. Expect the connection to close
   at the end of validity, and the journal to end with the cause
   `deadline` or `access_revoked`.
4. With an open transfer, disable R1. Expect the connection to close
   within about 30 seconds with the cause `access_revoked`.

Restore `max_mandate_minutes`.

Pass: the window bounds openings only; the rule bounds the
connection.

## H -- Revocation and termination

1. With an open transfer, U1 clicks Revoke in "My SFTP access".
   Expect the transfer to stop at once, the line to update without a
   page reload, and the journal to end with `mandate_revoked`.
2. Issue again; as the supervisor, revoke from the supervision view.
   Same expectations.
3. As U2, call the revoke URL of a mandate of U1. Expect a refusal.
4. Issue again; with an open transfer, terminate the session from
   the session list. Expect the cause `terminated`.
5. Issue again; with an open transfer, deactivate U1. Expect the
   transfer to stop and the mandate to be revoked.

Pass: every way of ending access closes the connection and names its
cause.

## I -- Disk full

1. Lab: fill the recording filesystem, or make the recording
   directory unwritable for new files.
2. Try to connect with a fresh mandate. Expect authentication to
   fail (no journal, no connection).
3. Lab: start a long transfer, then fill the filesystem. Expect the
   transfer to stop within a few seconds, with the session marked
   and a `journal_lost` cause where the line could be written.
4. Free the space. Expect new connections to work.

Pass: no transfer without a journal.

## J -- Restart

1. With an open transfer, `kill` the `vauban-proxy-ssh` process.
   Expect the transfer to stop, the proxy and `vauban-web` to
   restart, and the SFTP port to stay bound throughout
   (`sockstat -l` before and after shows the same socket).
2. With the mandate still inside its window, connect again with the
   same password. Expect success: the proxy reloaded the announced
   addresses.
3. Compare the server key shown by the client with the one of
   section A. Expect the same key.
4. Restart Vauban entirely. Repeat step 3.

Pass: a restart costs the transfers in progress and nothing else.

## Pass criteria

All of A-J pass on FreeBSD with the three clients. Record the result
as "passed on <date> with <version>".

## Rollback notes

- Set `[ssh.sftp] enabled = false` and restart. The port closes, the
  buttons disappear, no role holds `assets:connect_sftp`. Terminal
  sessions are unaffected.
- The `sftp_mandates` table and the `sftp` session rows may stay;
  they are inert with the feature off. Existing SFTP recordings
  remain readable.
- Access rules that list `sftp` keep the value; it grants nothing
  while the feature is off.
