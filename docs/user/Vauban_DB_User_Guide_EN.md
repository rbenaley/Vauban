# User guide — SQL access through Vauban

> For administrators who enable SQL access and developers who work
> with a SQL client.  
> Date: 2026-12-19 (crates 0.9.65)

---

## What it is

You keep your SQL client (DBeaver, DataGrip, `psql`, `mysql`,
`mariadb`). Instead of connecting to the database, the client opens
an **SSH tunnel** to Vauban with a **short-lived secret displayed
once**, which Vauban gives you after you type a code from your
authenticator app. Vauban connects to the database for you and
records every statement.

```mermaid
flowchart LR
  Client[Your SQL client] -->|SSH tunnel, short-lived secret| Vauban
  Vauban -->|credential from the vault| Database[MySQL, MariaDB, PostgreSQL]
```

You never type the password of the database, and it is never stored
on your workstation.

**What stays in your client.** The profile: the host and port of
Vauban, the user name `vauban`, the settings of the SQL tab. You set
it once.

**What changes every time.** The secret. Do not save it: it stops
opening tunnels after a few minutes.

**What Vauban records.** Each statement you run, with its values
replaced by `?`, its result (success or error, number of rows, how
long it took), and how each transaction ended. Not the rows you
read.

---

## Words you will see

| Term | Meaning |
|------|---------|
| **SQL access** | The short-lived secret and its connection details, shown in a dialog. Also the button that gives it and the page that lists what you were given |
| **SSH password** | The short-lived secret displayed once. It is the password of the tunnel, not of the database |
| **Open the tunnel before** | The time until which the secret can open a tunnel (15 minutes by default) |
| **Server key** | The fingerprint of Vauban's SSH server for SQL access; your client shows it at the first connection |
| **Tunnel** | The SSH connection from your client to Vauban. One secret can open several, within a limit |
| **SQL connection** | One session on the database. Your client opens one per console, sometimes more |
| **Journal** | The recording of a SQL connection: one line per statement |

A tab in your client, a tunnel and a SQL connection are three
things. One tunnel carries several SQL connections. Closing a
console closes its SQL connection and leaves the tunnel and the
other consoles alone.

---

## For administrators

### 1. Enable the service

In `vauban.conf`, set the `[ssh.database]` section, make sure
recording covers databases, and restart Vauban:

```toml
[ssh.database]
enabled = true
bind_addr = "192.0.2.10:2223"
advertised_host = "bastion.contoso.com"
host_key_path = "/var/lib/vauban/database_host_ed25519"
max_mandate_minutes = 15
max_transports_per_mandate = 4
max_channels_per_transport = 16
transport_idle_minutes = 30
ca_cert_file = ""
allow_loopback_targets = false

[recording]
enabled = true
database = true
```

| Key | Meaning |
|-----|---------|
| `enabled` | Off by default. Off: nothing listens, no key is created, no SQL button is shown |
| `bind_addr` | Address and port the SSH server for SQL access listens on. One port for the three engines |
| `advertised_host` | Host name shown to users; the one they type in the SSH tab of their client |
| `host_key_path` | Host key of that SSH server, created at the first start. Its fingerprint is the **Server key** |
| `max_mandate_minutes` | How long a secret can open a tunnel (1 to 1440) |
| `max_transports_per_mandate` | Tunnels one secret may hold open at once (1 to 16) |
| `max_channels_per_transport` | SQL connections one tunnel may carry at once (1 to 64). A graphical client opens several per console |
| `transport_idle_minutes` | After how long a tunnel without a SQL connection is closed (1 to 1440) |
| `ca_cert_file` | Optional PEM file of extra certificate authorities for the TLS of the databases. Empty: public authorities only |
| `allow_loopback_targets` | Development only. Leave `false` |

`[ssh.database]` is not `[database]`. `[database]` is Vauban's own
internal database and has nothing to do with SQL access.

Vauban refuses to start with SQL access on and database recording
off, with a port another listener uses, or with a `ca_cert_file`
that is missing, empty or invalid.

Open the port of `bind_addr` (2223 in the example) in the firewall
of the bastion for the workstations of your developers. It is
different from the SFTP port.

**Check that it is ready.** After the restart, a MySQL, MariaDB or
PostgreSQL asset shows the **SQL access** button to a user allowed
to use it. If it shows **SQL access unavailable**, the service is
not ready: read the logs of the supervisor.

### 2. Choose how Vauban reaches the database

Each database asset has one route, chosen in the asset form.

| Route | Use it when | You provide |
|-------|-------------|-------------|
| **Direct, verified TLS** | Vauban can reach the database over the network and the database offers TLS | Hostname and port of the database, the **TLS server name** of its certificate |
| **Through an SSH gateway, verified TLS** | The database is reachable only from another machine that Vauban reaches by SSH | The same, as seen **from the gateway**, and the **SSH gateway** |
| **Through an SSH gateway to its own loopback, no SQL TLS** | The database listens only on the loopback of the machine it runs on, and Vauban reaches that machine by SSH | Hostname exactly `127.0.0.1` or `::1`, and the **SSH gateway** |

Examples:

| Route | Hostname | Port | TLS server name | SSH gateway |
|-------|----------|------|-----------------|-------------|
| Direct | `db01.contoso.com` | 5432 | `db01.contoso.com` | none |
| Gateway, TLS | `198.51.100.20` | 3306 | `orders-db.contoso.com` | `gw01` |
| Gateway, loopback | `127.0.0.1` | 5432 | none | `db-host-03` |

The **TLS server name** is the name in the certificate of the
database. It may differ from the hostname Vauban routes to, as in
the second example.

**Certificates.** If the certificate of the database is signed by a
private authority, paste that authority in **Private CA
(optional)**. Vauban then trusts that authority alone for this
asset. **Certificate pin (optional)** adds a check on the exact
certificate; remember to update it before the certificate is
renewed.

**The gateway.** It is an SSH asset of Vauban, active, with a
pinned host key and a credential in the vault. Its SSH account
should be allowed to open connections only to the databases you
administer. Using an asset as a gateway gives nobody a terminal or
SFTP on it.

On the loopback route the connection between the gateway's SSH
server and the database is not encrypted by SQL TLS: the gateway
machine is trusted. If the database requires TLS, use the second
route.

Vauban never falls back from one route to another, and never tries
without TLS when a check fails.

**Test the asset.** After you save the asset, its page has a
**Test connection** button. Vauban opens the route you configured,
checks the certificate, signs in with the role and closes; it runs
no statement. "Connection succeeded" means the route and the
credential are right. Otherwise the page shows a sentence and a
code, the same codes as in the troubleshooting table below. The
button tests the asset as saved: save a change before you test it.

### 3. Set the role

In the asset, the user name and the password are those of the **SQL
role** Vauban signs in with. Every user of the asset works under
that role. Give it the rights your developers need, no more.

Because the role is shared, two users connected to the same asset
at the same time can see each other's running statements in the
activity view of the database and can stop them with a SQL
statement. This is the rule of the database for sessions of one
account. Vauban records who ran what. If two teams must not see
each other, give them two assets with two roles.

### 4. Grant the protocol

In an access rule, tick **DB - MySQL / MariaDB (SQL clients)** or
**DB - PostgreSQL (SQL clients)**. They are two protocols:

| Rule allows | The user can |
|-------------|--------------|
| MySQL / MariaDB only | Get SQL access to MySQL and MariaDB assets of the rule |
| PostgreSQL only | Get SQL access to PostgreSQL assets of the rule |
| SSH | Nothing on database assets |

If the rule requires approval, users request access for that
engine. An approval for one engine is not an approval for the
other.

Users also need a TOTP device: the code is asked every time.

### 5. Supervise

| Where | What |
|-------|------|
| **SQL access**, "All SQL access (supervision)" | Every access given, its state, its address; **revoke** any of them. Revoking closes its tunnels and their SQL connections |
| **Sessions** | SQL connections with their own type; terminate one like any session. The other consoles of the user go on |
| **Recordings** | Open the recording of a SQL connection to read its journal, check its integrity, or download it |

The journal shows each statement with its values replaced by `?`,
its result, the number of rows and its duration, and separate lines
for the start and the end of each transaction. Filters show errors,
transactions or copies only. A banner says whether the journal
matches the seal written when the connection ended, and whether the
journal is complete.

A statement that succeeded inside a transaction is not proof that
it was committed: read the transaction line that follows. When a
connection is cut in the middle of a transaction, the journal says
the outcome is unknown.

---

## For developers

### 1. Get your SQL access

From **Assets**, click **SQL access** on the row of the database.
Type the 6-digit code of your authenticator app. Vauban shows two
parts.

**1. SSH tunnel of your SQL client**

| Field | Use |
|-------|-----|
| SSH host | The host to type in the SSH tab |
| SSH port | The port (2223 by default) |
| SSH user name | Always `vauban` |
| SSH password | The short-lived secret. **Shown once.** Copy it now |
| Server key | Compare it with what your client shows at the first connection |
| Open the tunnel before | After this time the secret opens nothing |

**2. Database, through the tunnel**

| Field | Value |
|-------|-------|
| SQL host | `127.0.0.1` |
| SQL port | `5432` for PostgreSQL, `3306` for MySQL and MariaDB |
| SQL user | The role shown in the dialog |
| SQL password | Leave it empty |
| Database | The database shown in the dialog |
| SSL / TLS | Disabled in the client |

There are two passwords in your client and only one is yours: the
**SSH password** is the secret; the **SQL password** stays empty.

SSL is disabled in the client because the SSH tunnel already
protects the path from your workstation to Vauban. This setting
does not decide how Vauban talks to the database: Vauban uses TLS
or its SSH gateway there, as the administrator configured.

### 2. Configure your client

Fill the SSH tab with part 1 and the main tab with part 2.

**DBeaver and DataGrip, PostgreSQL**

| Tab | Field | Value |
|-----|-------|-------|
| SSH | Host | `bastion.contoso.com` |
| SSH | Port | `2223` |
| SSH | User name | `vauban` |
| SSH | Authentication | Password; paste the secret; do not save it |
| Main | Host | `127.0.0.1` |
| Main | Port | `5432` |
| Main | User | The role of the dialog |
| Main | Password | Empty |
| Main | Database | The database of the dialog |
| SSL | Use SSL | Off |

**DBeaver and DataGrip, MySQL and MariaDB**

The same, with port `3306` in the main tab.

> DBeaver and DataGrip were not run against this version. The
> tables are the settings Vauban expects; the names of the fields
> may differ in your version of the client. The command line below
> was run with the three engines, and TablePlus on macOS was run
> against PostgreSQL, with the SSH option of its connection form
> filled with part 1 and the other fields with part 2.

**Command line**

Open the tunnel without a shell, then point your client at its
local end:

```bash
ssh -N -o ExitOnForwardFailure=yes -p 2223 -L 127.0.0.1:15432:127.0.0.1:5432 vauban@bastion.contoso.com
```

```bash
psql -h 127.0.0.1 -p 15432 -U app orders
```

For MySQL and MariaDB, forward to `3306` and use your usual client
with `--protocol=tcp`, `--ssl-mode=DISABLED` (MySQL) or
`--skip-ssl` (MariaDB), and no password.

Three ports appear in that command and they are different things:
`2223` is Vauban's SSH port, `15432` is any free port on your
workstation, and `5432` is the logical port of the engine. Vauban
ignores the address and port after the second colon: the database
you reach is the one of your SQL access.

At the first connection your client shows the key of the SSH
server. Accept it only if it matches the **Server key** of the
dialog.

### 3. First steps

1. Run a statement with no side effect, for example
   `SELECT current_user;` (PostgreSQL) or `SELECT CURRENT_USER();`
   (MySQL, MariaDB). You see the role of the asset.
2. Open a second console. It works without a new code.
3. Close one console. The other goes on.
4. Quit the client, or stop the `ssh` command. The tunnel closes.

### 4. What to expect

- Open the tunnel **before** the time shown. A tunnel already open
  continues after that time.
- Open it **from the computer where you requested the access**. The
  secret works from that address only.
- Each SQL connection is checked when it opens and while it is
  open. If your access is withdrawn, it ends.
- A tunnel with no SQL connection is closed after a while (30
  minutes by default).
- **After sleep, a network change or a restart of Vauban**, your
  client will try to reopen the tunnel with the old secret and
  fail once the time shown has passed. Get a new SQL access and
  paste the new secret. An interrupted statement is not replayed
  and an open transaction is rolled back by the database.
- A new SQL access to the same database replaces the previous
  secret. Tunnels already open go on.

**Stopping a statement.** The stop button of your client stops your
own statement. If it does nothing, close the console: the database
then stops the statement.

### 5. When you are done

Close the tunnel. Open **SQL access** in the menu and **revoke** the
access if you do not need it any more, or if the secret went
somewhere it should not.

---

## Your workstation

While the tunnel is open, **every program on your workstation** can
reach the database through its local port, without a password. The
tunnel is the authentication.

- Bind the local end to `127.0.0.1` explicitly, as in the command
  above. Never to all addresses.
- Do not open a tunnel on a shared workstation or a jump host that
  others use.
- Close the tunnel when you are done.
- When in doubt, revoke the access.

---

## Troubleshooting

Messages from Vauban carry a code. Give that code to your
administrator; it says what was refused without revealing anything
about the database.

| You see | It means | Do this |
|---------|----------|---------|
| No **SQL access** button | Your rule does not allow this engine, or the service is off | Ask your administrator |
| **SQL access unavailable** | The service is not ready | Try again in a minute; then tell your administrator |
| The SSH tab fails: permission denied | The time shown has passed, the access was replaced or revoked, or you connect from another address | Get a new SQL access from the computer you connect from |
| Too many tunnels | Your client opened more tunnels than allowed | Close unused connections in the client; revoke and get a new access if tunnels are stuck |
| `pg_role_refused`, `my_role_refused` | The SQL user of your profile is not the role of the asset | Use the role shown in the dialog |
| `my_password_sent` | Your profile holds a SQL password | Empty the SQL password field |
| `pg_database_refused`, `my_database_refused` | Your profile names another database | Use the database shown in the dialog |
| `my_tls_asked`, or the client insists on SSL | SSL is on in the SQL tab | Turn it off: the tunnel protects this path |
| A code starting with `tls_` or `gateway_` | Vauban could not verify the database or its gateway | Tell your administrator. This protects you: do not look for a way around it |
| A code ending with `engine_refused` | The database refused Vauban's sign-in | Tell your administrator |
| The connection ended: maximum duration | The session duration of your rule was reached | Open a new console; get a new access if the tunnel is gone |
| The connection ended: terminated | A supervisor terminated it | Ask before reconnecting |

Administrators: never resolve a `tls_` or `gateway_` code by
removing a check. Fix the certificate authority, the name or the
key. The meaning of every code is in the
[architecture document](../technical/Vauban_DB_Architecture_EN(1.0).md#13-stable-codes);
step-by-step checks are in the
[runbook](../runbooks/db_mandate_smoke_test.md).
