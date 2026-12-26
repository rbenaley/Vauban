# User guide — Provisioning assets with the API

> For administrators who issue the key, people who write or run the
> automation, and those who decide who gets access.  
> Date: 2026-12-26 (crates 0.9.68)

---

## What it is

A script, or a tool you already use to build servers, can declare
those servers in Vauban for you. It creates the asset, gives Vauban the
account to sign in with, tells it how to recognize the server, and
checks that the connection works.

It stops there. **A person** decides who may use the asset, by placing
it in a group. From that moment, the script can look at the asset and
test it, but no longer change it.

```mermaid
flowchart LR
  Admin([Administrator]) -->|issues a provision key| Script[Your automation]
  Script -->|creates, configures, tests| Asset[Asset in Vauban]
  Person([Person in charge of access]) -->|places it in a group| Asset
  Asset -->|access rules of the group| Users([Users])

  classDef human fill:#fde68a,stroke:#b45309,color:#1f2937
  classDef api fill:#bfdbfe,stroke:#1d4ed8,color:#1f2937
  class Admin,Person,Users human
  class Script,Asset api
```

In every diagram of this guide, **yellow** is something a person does
and **blue** is something the automation does through the API.

---

## Words you will see

| Term | Meaning |
|------|---------|
| **Asset** | A server or a database declared in Vauban |
| **Provision key** | An API key that can only create and prepare assets, and only reaches the ones it created |
| **Automation** | The script or tool that holds the key |
| **Fingerprint** | A short text that identifies a server, such as `SHA256:nThbg6k...`. It is how Vauban knows it is talking to the right one |
| **Pin** | To store the fingerprint of a server, so that another server answering in its place is refused |
| **Handover** | The moment the asset joins a group: people take over from the automation |
| **Gateway** | An SSH asset Vauban goes through to reach a database |

---

## Who does what

The work goes back and forth between people and the automation. Read
this diagram first: the rest of the guide follows it.

```mermaid
flowchart TB
  subgraph P1[1 - Prepare]
    A1[Issue a provision key]
    A2[Read the fingerprint<br/>on the server itself]
  end
  subgraph P2[2 - Declare]
    B1[Create the asset<br/>with its credentials]
    B2[Authorize the new public key<br/>on the server]
    B3[Pin the server<br/>with the expected fingerprint]
  end
  subgraph P3[3 - Check]
    C1[Test the connection]
    C2{Did it work?}
    C3[Correct the asset<br/>or the server]
  end
  subgraph P4[4 - Hand over]
    D1[Review the asset]
    D2[Place it in a group]
    D3[Users get access<br/>by the access rules]
  end

  A1 --> A2 --> B1 --> B2 --> B3 --> C1 --> C2
  C2 -->|no| C3 --> C1
  C2 -->|yes| D1 --> D2 --> D3

  classDef human fill:#fde68a,stroke:#b45309,color:#1f2937
  classDef api fill:#bfdbfe,stroke:#1d4ed8,color:#1f2937
  classDef phase fill:transparent,stroke:#94a3b8
  class A1,A2,B2,C3,D1,D2,D3 human
  class B1,B3,C1,C2 api
  class P1,P2,P3,P4 phase
```

| Step | Who | Why it is not the other one |
|------|-----|-----------------------------|
| Issue the key | A person | Vauban has no way to issue a key by API |
| Read the fingerprint | A person, or your inventory | It must come from the server, not from the network, or an impostor could supply its own |
| Create, pin, test | The automation | Repetitive, and easy to get wrong by hand |
| Authorize the public key | A person, or the tool that builds the server | Vauban has no access to the server yet |
| Place in a group | A person | This is the decision to open access |

---

## For administrators

### 1. Switch the API on

The API is off in the configuration delivered with the package. In
`vauban.conf`, then restart Vauban:

```toml
[api]
enabled = true
```

`vauban-vault` must be running. Vauban encrypts every password and
private key before storing it, and refuses them when it cannot.

For databases, `[ssh.database]` must be enabled as well: see the
[SQL guide](Vauban_DB_User_Guide_EN.md).

### 2. Check who may issue the key

| Policy | What to do |
|--------|------------|
| The policy shipped with Vauban | Nothing. Staff accounts and superusers may issue provision keys |
| A policy file of your own | The upgrade does not touch your file. Add the line below for each role that may issue them, then restart Vauban |

```csv
p, role:staff, api_keys, issue_provision
```

The owner of the key must also be allowed to manage assets
(`assets:manage`). If that person loses the right, the key stops
working.

### 3. Issue the key

1. Open **API keys**, then **Create API Key**.
2. Give it a name that says which automation uses it.
3. Untick **Read** and tick **Provision**. It is used alone: Vauban
   refuses it together with another scope.
4. Choose an expiry, as short as the work allows.
5. Copy the key. **It is shown once.**

Store it in the secret store of your automation, never in a script or
a repository. Use one key per automation, so that you can revoke one
without stopping the others.

### 4. Look at your rules on "All assets"

An access rule on **All assets** covers a new asset **as soon as it is
created**, before anybody placed it in a group. If you have such a
rule, its users can reach the asset during the preparation. Limit the
rule to groups first if that is not what you want.

---

## For the person who writes the automation

The examples use `curl`. Any tool that sends web requests will do.

```bash
API=https://bastion.contoso.com/api/v1/assets/manage
KEY=<your provision key>
```

### 1. Declare an SSH server

This is the full exchange, people included:

```mermaid
sequenceDiagram
  box rgba(245,158,11,0.25) People
    actor P as Person
  end
  box rgba(59,130,246,0.25) API
    participant S as Automation
  end
  participant V as Vauban
  participant T as Server

  P->>T: Read the fingerprint on the server
  P->>S: Give the fingerprint
  S->>V: Create the asset, ask for a new key pair
  V-->>S: Asset number and public key
  S->>P: Public key to authorize
  P->>T: Authorize the public key for the account
  S->>V: Pin the server, with the expected fingerprint
  V->>T: Who are you?
  T-->>V: Fingerprint
  Note over V: Same as expected: stored<br/>Different: refused, nothing stored
  S->>V: Test the connection
  V->>T: Sign in, then leave
  V-->>S: success
  P->>V: Place the asset in a group
```

**Read the fingerprint, on the server.** Take the Ed25519 key when the
server has one:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Keep the part that starts with `SHA256:`.

**Create the asset.** With `"key_source": "generated"`, Vauban makes
the key pair and keeps the private half. Nobody ever sees it.

```bash
curl -X POST "$API" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "web01",
    "hostname": "web01.contoso.com",
    "asset_type": "ssh",
    "credentials": { "username": "vauban", "key_source": "generated" }
  }'
```

Keep two things from the answer:

| Field | Use |
|-------|-----|
| `uuid` | The number of the asset. Every later request needs it, and **this key has no way to list assets**: store it |
| `connection_config.ssh_public_key` | The public key to authorize on the server |

**Authorize the public key.** Add it to the `authorized_keys` file of
the account, by hand or with the tool that builds the server. An
administrator can also do it from the page of the asset, with **Push
public key to asset**, once the server is pinned.

**Pin the server.** `-G -X POST` and `--data-urlencode` let `curl`
write the fingerprint correctly in the address:

```bash
curl -G -X POST "$API/<uuid>/ssh-host-key" \
  -H "Authorization: Bearer $KEY" \
  --data-urlencode "expected_new_fingerprint=SHA256:..."
```

**Test.**

```bash
curl -X POST "$API/<uuid>/test-connection" \
  -H "Authorization: Bearer $KEY"
```

```json
{
  "success": true,
  "check": "ssh_key",
  "code": "ok",
  "message": "The test succeeded."
}
```

**Read `success`.** When a test runs, Vauban answers normally (200)
even if the server refused the connection. `code` and `message` say
why.

### 2. Declare a database

A database is reached directly, or through a gateway. The gateway is an
SSH server declared as above, and it comes **first**: a database cannot
name a gateway that is not pinned.

```mermaid
flowchart TB
  G1[Create the gateway] --> G2[Authorize its public key]
  G2 --> G3[Pin the gateway] --> G4[Test the gateway]
  G4 --> D1[Create the database asset<br/>naming the gateway]
  D1 --> D2[Test the database]
  D2 --> D3[Place both in groups]

  classDef human fill:#fde68a,stroke:#b45309,color:#1f2937
  classDef api fill:#bfdbfe,stroke:#1d4ed8,color:#1f2937
  class G2,D3 human
  class G1,G3,G4,D1,D2 api
```

The gateway must be one that **the same key** created. It can already
be in a group.

```bash
curl -X POST "$API" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "orders-db",
    "hostname": "127.0.0.1",
    "asset_type": "postgres",
    "db_route_mode": "ssh_loopback",
    "db_gateway_asset_uuid": "<uuid of the gateway>",
    "db_role": "app",
    "credentials": { "password": "<password of the role>" }
  }'
```

| Route | `db_route_mode` | Also send |
|-------|-----------------|-----------|
| Direct, verified TLS | `direct_tls` | `db_tls_server_name` |
| Through a gateway, verified TLS | `ssh_tls` | `db_tls_server_name` and `db_gateway_asset_uuid` |
| Through a gateway, to its own loopback | `ssh_loopback` | `db_gateway_asset_uuid`, and `127.0.0.1` or `::1` as `hostname` |

Use `postgres` for PostgreSQL, and `mysql` for both MySQL and MariaDB.
The [SQL guide](Vauban_DB_User_Guide_EN.md) explains how to choose a
route. There is nothing to pin on a database: its certificate is
checked by the route.

The test signs in with the role and leaves. It runs no statement.

### 3. Declare a Windows server

The steps are those of an SSH server, with a password instead of a key
pair. Pin it with `rdp-server-cert` in place of `ssh-host-key`.

```json
{
  "name": "win01",
  "hostname": "win01.contoso.com",
  "asset_type": "rdp",
  "rdp_domain": "contoso.com",
  "credentials": { "username": "svc-vauban", "password": "<password>" }
}
```

The fingerprint is that of the **public key** of the certificate, not
the "thumbprint" Windows displays. From the certificate exported on the
server, as text (Base-64 X.509):

```bash
echo "SHA256:$(openssl x509 -in win01.cer -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl base64)"
```

**The test checks the certificate, not the account.** To be sure the
password is right, a person opens a session once.

### 4. Correct something

| You want to | Send |
|-------------|------|
| Change the description or the name | Only that field |
| Change the password | `credentials` with the new password |
| Change the SSH key | `credentials` with `"key_source": "generated"`. It makes a **new** pair each time: authorize the new public key |
| Remove the stored credentials | `"credentials": { "clear": true }` |
| Change the address | The new address **and** the credentials again |

Requests to correct an asset use `PUT` on `$API/<uuid>`. What you do
not mention stays as it is.

**Why send the credentials again?** They were given for one server. If
an address could be changed alone, anyone holding the key could send a
stored password to a server of their own. The same goes for a change of
gateway, route, certificate or Windows domain.

```mermaid
flowchart TB
  X[The address was wrong] --> Y[Send the new address<br/>and the credentials again]
  Y --> Z{New key pair?}
  Z -->|yes| K[Authorize the new public key]
  Z -->|no| R
  K --> R[Read the fingerprint<br/>on the right server]
  R --> W[Pin again] --> T[Test again]

  classDef human fill:#fde68a,stroke:#b45309,color:#1f2937
  classDef api fill:#bfdbfe,stroke:#1d4ed8,color:#1f2937
  class K,R human
  class X,Y,Z,W,T api
```

After a change of address, Vauban forgets the former fingerprint. The
asset cannot be tested until it is pinned again.

### 5. Do not go too fast

| Limit | Value |
|-------|-------|
| Pins and tests, per key | 30 per minute |
| Tests of one asset | 6 per minute |
| Database tests at the same time, for the whole bastion | 4 |

Test one asset at a time, two at most. If Vauban answers 429, wait for
the number of seconds given by the `Retry-After` header, then send the
same request again.

Running a script twice is safe for pins: if the fingerprint is already
the right one, Vauban says so and changes nothing. Creating the same
name twice is refused.

---

## For the person in charge of access

### The handover

When the tests pass, the asset waits for you.

1. Open **Assets** in the administration part of the menu and find the
   new asset.
2. Check its name, its address and, for a server, that its fingerprint
   is the right one.
3. Open **Asset Groups** and add the asset to a group.

The access rules of that group apply at once. The automation can no
longer change the asset.

```mermaid
flowchart TB
  Create[The automation<br/>creates the asset] --> Prep
  Prep["<b>In preparation</b><br/>The automation configures,<br/>pins and tests"]
  Prep --> Join[A person adds it<br/>to a group]
  Join --> Service["<b>In service</b><br/>The automation can only<br/>read and test"]
  Service --> Leave[A person removes it<br/>from all its groups]
  Leave --> Prep

  classDef human fill:#fde68a,stroke:#b45309,color:#1f2937
  classDef api fill:#bfdbfe,stroke:#1d4ed8,color:#1f2937
  classDef state fill:#f8fafc,stroke:#475569,color:#1f2937
  class Join,Leave human
  class Create api
  class Prep,Service state
```

| | In preparation | In service |
|---|---|---|
| Is in a group | No | Yes |
| The automation can change it | **Yes** | **No** |
| The automation can read and test it | Yes | Yes |
| A person can change it, from the web pages | Yes | Yes |
| Users can reach it | Only through a rule on "All assets" | By the rules of its groups |

### If the automation has to change it again

Take the asset out of **all** its groups, let the automation work, then
put it back. Its users lose access meanwhile, except through a rule on
"All assets". For a small change, use the web pages instead.

### If a server presents another fingerprint

A test that meets another server than the pinned one marks the asset,
and Vauban refuses to open sessions on it. The automation cannot repair
this, on purpose. Find out why the fingerprint changed. If the server
was reinstalled, accept the new one from the page of the asset.

---

## When the key is lost, or no longer needed

Open **API keys** and click **Revoke**. It takes effect at once.

The assets stay, and so does the access they give. A new key does
**not** take over the assets of the former one: from then on, change
them from the web pages, or with a key that has the **Admin** scope.

If the key was stolen, look at the assets it created and that are not
in a group yet: those are the ones it could change.

---

## What the audit journal keeps

| Event | Meaning |
|-------|---------|
| `ApiKeyIssued`, `ApiKeyRevoked` | A key was issued or revoked, and by whom |
| `AssetCreated`, `AssetUpdated` | An asset was created or changed, and with which key |
| `AssetAnchorPinned` | A pin was asked for. Refused ones are written too |
| `AssetConnectionTested` | A connection was tested, with the result |

No event contains a password or a key.

---

## Messages

The number is the HTTP status of the answer. The sentence is in the
`error` field.

| Answer | What happened | What to do |
|--------|---------------|------------|
| 400, "...stored credentials would follow..." | You change where the asset leads, without its credentials | Send every credential again, or clear them |
| 400, "expected_new_fingerprint is required..." | The pin does not say which server you expect | Read the fingerprint on the server and send it |
| 400, "A provision key cannot place an asset in a group..." | The request has a group | Remove it: a person does this |
| 400, "Validation failed: ..." | A field is not accepted. Its name follows | Correct that field |
| 401 | The key is wrong, expired or revoked | Issue a new one |
| 403, "A provision key cannot use this route" | This request is not for this kind of key | Do it from the web pages |
| 404, "Asset not found" | The asset does not exist, or **another key or a person** created it | Check the number. Otherwise, use the web pages |
| 409, "This asset belongs to a group..." | The handover took place | See [For the person in charge of access](#for-the-person-in-charge-of-access) |
| 409, "The target does not present the expected fingerprint..." | Another server answers, or the fingerprint was misread | **Stop.** Check the address, then the fingerprint on the server. Do not copy the one that was presented |
| 409, "Another identity is pinned on this asset..." | The asset is already pinned, to something else | A person checks and accepts the change |
| 409, "SQL assets use this asset as their gateway..." | The gateway cannot be moved while databases use it | A person changes it from the web pages |
| 409, "An asset with this name already exists" | The name is taken | Choose another, or find the number of the existing one |
| 429 | Too many requests, or every test slot is taken | Wait for `Retry-After`, then try again |
| 502, 503 | The vault, or the service that reaches the server, does not answer. Nothing was saved | Try again later. If it persists, tell an administrator |

Results of a test, when `success` is `false`:

| `code` | What to do |
|--------|------------|
| `no_credentials` | The asset has no key to test: send its credentials |
| `no_pinned_identity` | Pin the server first |
| `authentication_failed` | The server refused the key: check that the public key is authorized for that account |
| `connection_failed`, `unreachable` | Check the address, the port and the network path from the bastion |
| `host_key_mismatch`, `server_certificate_mismatch` | Another server answers. See [If a server presents another fingerprint](#if-a-server-presents-another-fingerprint) |
| `unsupported` | There is no test for this asset: SSH with a password, MCP and industrial assets |
| Any other, such as `tls_name_mismatch` | A database. The `message` says what to check; for more, see the troubleshooting table of the [SQL guide](Vauban_DB_User_Guide_EN.md#troubleshooting) |

---

## Limits to remember

- A provision key cannot delete an asset, list assets, or manage groups,
  users and access rules.
- It only reaches the assets it created itself.
- It pins a server once. Accepting a **changed** fingerprint is for a
  person.
- MCP and industrial assets can be created, but take no credentials.

---

## Where next

- [SQL access](Vauban_DB_User_Guide_EN.md): routes and roles of the
  databases
- [SFTP](Vauban_SFTP_User_Guide_EN.md): file transfer on the SSH servers
  you declared
- [Acceptance run](../runbooks/asset_provisioning_api_smoke_test.md): to
  replay on your platform before production
- [IAM Architecture](../technical/Vauban_IAM_Architecture_EN(1.2).md),
  §5.7: the exact rules of the key
