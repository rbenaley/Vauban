# User guide — SFTP through Vauban

> For administrators who enable SFTP and users who transfer files.  
> Date: 2026-11-29 (crates 0.9.64)

---

## What it is

You keep your SFTP client (FileZilla, WinSCP, or the OpenSSH `sftp`
command). Instead of connecting to the server, the client connects to
Vauban with a one-time **password** that Vauban gives you after you
type a code from your authenticator app. Vauban connects to the
server for you and records every file operation.

```mermaid
flowchart LR
  Client[Your SFTP client] -->|one-time password| Vauban
  Vauban -->|credential from the vault| Server[SSH server]
```

You never type the password or the key of the server, and it is never
stored on your workstation.

---

## Words you will see

| Term | Meaning |
|------|---------|
| **SFTP access** | The one-time password and its connection details, shown in a dialog |
| **Connect before** | The time until which the password can open a connection (15 minutes by default) |
| **Server key** | The fingerprint of Vauban's SFTP server; your client shows it at the first connection |
| **My SFTP access** | The page that lists what you were given, and where you revoke it |
| **SFTP journal** | The recording of an SFTP session: one line per file operation |

---

## For administrators

### 1. Enable the listener

In `vauban.conf`, set the `[ssh.sftp]` section and restart Vauban:

```toml
[ssh.sftp]
enabled = true
bind_addr = "192.0.2.10:2222"
advertised_host = "bastion.contoso.com"
host_key_path = "/var/lib/vauban/sftp_host_ed25519"
max_mandate_minutes = 15
max_connections_per_mandate = 2
```

| Key | Meaning |
|-----|---------|
| `bind_addr` | Address and port the SFTP server listens on |
| `advertised_host` | Host name shown to users; the one they type in their client |
| `host_key_path` | Host key of the SFTP server, created at the first start |
| `max_mandate_minutes` | How long a password can open a connection (1 to 1440) |
| `max_connections_per_mandate` | Connections one password may hold open at once (1 to 16) |

SSH recording must be enabled: Vauban refuses to start with SFTP on
and recording off. Open the port of `bind_addr` in your firewall for
the workstations that will transfer files.

### 2. Prepare the asset

SFTP works for **SSH assets** whose **host key is pinned**. Open the
asset and fetch its SSH host key if it has none.

### 3. Grant the protocol

In an access rule, tick **SFTP** in the protocol list. SFTP and SSH
are granted separately:

| Rule allows | The user can |
|-------------|--------------|
| SSH only | Open a terminal. No SFTP button. |
| SFTP only | Transfer files. No terminal. |
| SSH and SFTP | Both |

A rule that already allowed SSH does not allow SFTP until you tick
it. If the rule requires approval, users request access **for SFTP**;
an approval given for a terminal does not cover file transfer, and
the reverse.

Users also need a TOTP device: the code is asked every time.

### 4. Supervise

| Where | What |
|-------|------|
| **SFTP access**, supervision view | Every access given, its state, its address, its open connections; revoke any of them |
| **Sessions** | SFTP sessions with their own type; terminate one like any session |
| **Recordings** | Open an SFTP recording to read its journal, check its integrity, or download it |

The journal shows each operation (open, close, rename, remove, and so
on) with its path, its result, the bytes transferred and, for a file
transferred in one pass, its BLAKE3 hash. A banner says whether the
journal matches the seal written when the session ended.

---

## For users

### 1. Get your SFTP access

From the **asset list**, click **SFTP** on the row of the server. Or,
in an open **SSH terminal**, click **SFTP** in the toolbar.

Type the 6-digit code of your authenticator app. Vauban shows:

| Field | Use |
|-------|-----|
| Host | The host to type in your client |
| Port | The port |
| User name | Always `vauban` |
| Password | The one-time password. **Shown once.** Copy it now. |
| Server key | Compare it with what your client shows at the first connection |
| Connect before | After this time the password opens nothing |

### 2. Configure your client

**FileZilla.** Site Manager, new site: protocol *SFTP - SSH File
Transfer Protocol*, the host and port, logon type *Normal*, user
`vauban`, the password. In the *Transfer Settings* tab, limit the
number of simultaneous connections to **2**.

**WinSCP.** New site: file protocol *SFTP*, the host and port, user
name `vauban`, the password. Do not save the password: it expires.

**OpenSSH.** Use the command line shown in the dialog. It has this
form:

```bash
sftp -P 2222 vauban@bastion.contoso.com
```

Paste the password when asked.

At the first connection your client shows the key of the server.
Accept it only if it matches the **Server key** of the dialog.

### 3. What to expect

- Connect **before** the time shown. Once connected, your transfer
  continues after that time; it ends when your access to the server
  ends.
- Connect **from the computer where you requested the access**. The
  password works only from the network address your browser used.
- One password holds **two connections** at once. A third is refused.
- Asking for a new SFTP access to the same server cancels the
  previous password. Transfers in progress continue.
- You get file transfer only: no shell, no port forwarding.

### 4. Revoke

Open **My SFTP access**, find the line, click **Revoke**. The
password stops working and the connections it opened are closed. Do
this if you pasted the password somewhere you should not have.

---

## Messages

In the web interface:

| Message | What to do |
|---------|-----------|
| "SFTP access is not enabled on this bastion." | Ask an administrator to enable `[ssh.sftp]` |
| "No access rule grants you SFTP access to this asset." | Ask for the SFTP protocol on a rule that covers this server |
| "SFTP access to this asset requires an approval. Submit a request first." | Request access for SFTP and wait for the approval |
| "SFTP access is available for SSH assets only." | The server is not an SSH asset |
| "No SSH host key is pinned for this asset. An administrator must fetch and pin the host key first." | Ask an administrator to pin the host key |
| "Your network address could not be determined. SFTP access cannot be granted." | Report it to an administrator |
| "SFTP access could not be granted. Try again in a moment." | Try again; if it persists, report it |

In the SFTP client, Vauban gives no detail on purpose. The client
says only that the connection or the authentication failed:

| Symptom | Likely cause |
|---------|--------------|
| Connection reset or refused at once | You connect from another address than your browser, the "Connect before" time has passed, or the access was revoked. An administrator finds the attempt in the audit log |
| "Authentication failed" / "Permission denied" | Wrong or expired password, user name other than `vauban`, a third connection, or the server could not be reached |
| Client asks for a key or a code | Set the logon type to password; Vauban accepts nothing else |
| Transfer stops in the middle | Your access ended, the access was revoked, an operator terminated the session, or Vauban restarted |

When in doubt, get a new SFTP access and connect again.
