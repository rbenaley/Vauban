# User guide — Watching a session live

> For administrators who enable the live view, operators who watch,
> and users whose sessions may be watched.  
> Date: 2026-12-21 (crates 0.9.67)

---

## What it is

An operator can see the screen of an SSH or RDP session while it is
running, from **Active Sessions**. The view is read-only: the
operator cannot type or click in the session. The
person whose session is watched is told for as long as it lasts.
Every view is written to the audit journal with the reason the
operator gave.

```mermaid
flowchart LR
  Owner[Session owner] -->|works as usual| Vauban
  Vauban -->|copy of the screen| Operator[Operator]
  Vauban -->|"An operator is watching this session"| Owner
  Vauban -->|who, when, why| Journal[Audit journal]
```

It is not a recording and does not replace one: nothing of what the
operator sees is stored.

---

## Words you will see

| Term | Meaning |
|------|---------|
| **View Session** | The button that opens a live view, in Active Sessions |
| **Reason** | The sentence you type before watching. It goes to the audit journal |
| **Synchronizing** | The view is open and waits for the current screen |
| **LIVE** | What you see is the session as it is now |
| **Behind the session** | The session prints faster than your browser can draw: what you see is a few seconds old. It returns to **LIVE** by itself |
| **Paused - owner disconnected** | The owner's connection was lost; the view waits |
| **Stop Viewing** | Ends your view. The session goes on |
| **Disconnect Session** | Ends the session itself, for its owner too |
| **"An operator is watching this session"** | The banner the owner sees; with several, "N operators are watching this session" |

---

## For administrators

### 1. Check the configuration

The feature is delivered switched on. In `vauban.conf`:

```toml
[live_observation]
enabled = true
max_observers_per_session = 3
max_observations_per_operator = 3
max_total_observations = 20
max_duration_seconds = 3600
notice_ack_timeout_ms = 2000
owner_detach_grace_seconds = 60
max_memory_bytes = 67108864
keyframe_cooldown_ms = 1500
```

| Key | Meaning |
|-----|---------|
| `enabled` | The live view exists. Set it to `false` to remove the button, the pages and the socket. A file without the section leaves the feature off |
| `max_observers_per_session` | Operators who may watch one session at the same time (1 to 16) |
| `max_observations_per_operator` | Sessions one operator may watch at the same time (1 to 16) |
| `max_total_observations` | Live views open on the whole bastion (1 to 256) |
| `max_duration_seconds` | Longest duration of one view (60 to 86400) |
| `notice_ack_timeout_ms` | Time the owner's browser has to show the banner. Past it, the view is refused (250 to 30000) |
| `owner_detach_grace_seconds` | Time a view stays paused after the owner's connection is lost (1 to 3600) |
| `max_memory_bytes` | Memory Vauban may hold for live views: half for the screen of every connected SSH session, half for what operators have not read yet (1 MiB to 1 GiB) |
| `keyframe_cooldown_ms` | Shortest interval between two full pictures asked of one RDP session. Operators arriving within it share one (1000 to 60000) |

Restart Vauban. A value outside its range stops the start with a
message naming the key.

Size `max_memory_bytes` for your SSH sessions: Vauban keeps the
screen of every connected SSH session so that it can be shown to an
operator who arrives, about 0.6 MiB for a terminal of 200 x 60. The
default suits about 50 such sessions at the same time. Past that,
the sessions opened last cannot be watched until others close, and
the log of `vauban-web` says so.

`vauban-audit` must be running. Without it, every view is refused:
Vauban does not let anybody watch a session without writing it down.

Run the
[acceptance run](../runbooks/live_session_monitoring_smoke_test.md)
on your platform before you rely on the feature in production, and
set `enabled = false` until it has passed if you prefer to wait.

### 2. Grant the permission

Watching needs two permissions together: `admin:view` and
`sessions:observe`.

| Policy | What to do |
|--------|------------|
| The policy shipped with Vauban (`policy_path` left as installed) | Nothing. Staff accounts hold both; plain users hold neither |
| A policy file of your own (`[access] policy_path` points to it) | The upgrade does not touch your file. Add the line below for each role that may watch, then restart Vauban |

```csv
p, role:staff, sessions, observe
```

`sessions:supervise` does not give the live view, and
`sessions:observe` does not give supervision. Grant
`sessions:observe` only to people who are entitled to see the content
of other people's sessions: whoever holds it can watch any SSH or RDP
session, those of superusers included.

### 3. Tell your users

The banner tells a user that a session is being watched while it
happens. It does not replace what your organisation owes its
administrators beforehand: a policy that says sessions through the
bastion may be watched, by whom and for what purposes. Check the
rules that apply to you, and set `enabled = false` if they are not
met.

### 4. After the upgrade

A terminal or desktop page that was open before the upgrade does not
know the banner. Views of such a session are refused, with a message
that says so, until the owner reloads the page. Nothing else changes
for that owner.

### 5. Read the journal

Four events, all with the operator, the session, the owner, the asset
and the reason:

| Event | Meaning |
|-------|---------|
| `SessionObservationStarted` | A view began |
| `SessionObservationStopped` | A view ended: the operator stopped, the session closed, the time limit was reached |
| `SessionObservationRevoked` | A view was cut because the operator lost the right, or the right could not be checked |
| `SessionObservationDenied` | An attempt was refused |

The start and the end of one view share the same `observation_id`.

---

## For operators

### Watch a session

1. Open **Active Sessions**.
2. On the row of an SSH or RDP session, click **View Session**. The
   button is left of **Disconnect**. If it is not there, the feature
   is off, you do not hold the permission, or the session is of
   another kind.
3. Type the **reason**: one line, 5 to 500 characters. Write what an
   auditor will understand in six months ("Incident INC-4821: unusual
   activity on db-01"), not "check".
4. The page shows **Connecting**, **Synchronizing**, then **LIVE** with the screen of
   the session.
5. Click **Stop Viewing** when you are done. Closing the tab does the
   same.

The bar above the screen also shows how long the session has been
open, and two other buttons:

- **Fullscreen** enlarges the screen of the session to yours. Its
  proportions are kept and nothing changes for the owner. The state of
  the view stays visible in a corner. Press **Esc** to leave; the page
  leaves by itself when the view ends.
- **Disconnect Session** closes the session of the owner, after a
  confirmation. Unsaved work in it may be lost. The button is there
  only if you hold the right to disconnect sessions.

### What you can and cannot do

| You can | You cannot |
|---------|------------|
| See the screen as it is now and as it changes | Type, click, paste or resize in the session |
| Watch again after a view ended, with a new reason | See what was on the screen before you arrived (scroll back) |
| Disconnect the session, from this page or from Active Sessions, if you hold that right | Watch without the owner being told |
| Watch several sessions, up to the configured limit | Keep the view open after your own login expires |

The owner sees that somebody is watching and how many, not who and
not why.

### If the view does not open, or ends

| Message | What it means | What to do |
|---------|---------------|------------|
| The session owner is not connected right now | The owner's page is not open on the session | Try again in a moment |
| The session owner's page could not display the observation notice | The owner's page is older than the feature | Ask the owner to reload the page, or wait |
| The audit journal is unavailable / refused the event | The view cannot be recorded, so it does not start | Tell an administrator |
| Too many operators are already watching this session | A limit is reached | Wait for somebody to leave |
| The current screen of this session is not available | Vauban had no memory left to keep the screen of this session, or the session printed something too costly to follow | Tell an administrator: the log of `vauban-web` says which (`max_memory_bytes` for the first) |
| The session has ended | The owner closed it, lost the connection, or it was disconnected | Nothing: use the recording if there is one |
| Your connection is too slow to follow this session live | Your browser could not keep up | Check your link; the owner was not affected |
| This page is too slow to follow the output of this session live | The session printed much more than your browser could draw | Open a new view, and keep its tab in front; the owner was not affected |
| Your right to watch could not be re-checked | Vauban could not verify your permission and closed the view | Open it again in a moment |
| Your login session has expired | Looking is not activity: an idle login expires as usual | Log in again |
| The maximum duration of a live view was reached | A view lasts one hour at most by default | Open a new view, with a reason |

A view never reopens by itself. Each view needs a reason.

### RDP: if the picture does not appear

The first picture of a desktop takes up to a second or two. If the
owner uses H.264 video and your browser cannot decode it, the page
says so: use a current Chrome, Edge, Firefox or Safari. The owner's
display is never changed to suit yours.

### SSH: what the first screen shows

You get the screen as it is, including a full-screen program such as
`vim` or `top`, with its colours and its cursor. You do not get what
scrolled away before you arrived. Rarely, a letter written as a base
letter plus a separate accent appears without its accent until its
line is redrawn.

---

## For users whose session is watched

While an operator watches, a banner in your terminal or desktop says
**"An operator is watching this session"**. It stays in
fullscreen. It disappears when the last operator leaves.

- The operator sees your screen. The operator cannot type or act in
  your session.
- Your session is not slowed down or interrupted when somebody
  starts or stops watching.
- The view, its time and the reason the operator gave are in the
  audit journal.
- Nothing is sent to an operator before the banner is on your screen.

If you kept a session page open across an upgrade of Vauban, reload
it once.

---

## Related documents

- [Live Session Monitoring Architecture](../technical/Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md)
- [ADR 014](../adr/014-live-session-monitoring.md)
- [Acceptance run](../runbooks/live_session_monitoring_smoke_test.md)
