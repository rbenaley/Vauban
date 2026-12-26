# Vauban Live Session Monitoring Architecture

**Version:** 1.0  
**Date:** 21 December 2026  
**Author:** Richard Ben Aleya

> This document describes the live view of SSH and RDP sessions,
> introduced with crates **0.9.67**. It is written for a security
> architect, an auditor or an integrator who knows what a bastion is
> and is new to Vauban. It answers four questions without opening the
> code: who sees what, how the owner of a session is told, what is
> recorded, and what cuts a view.
>
> The feature is **switched on** in every configuration file shipped
> with 0.9.67 (`[live_observation] enabled = true`). The acceptance
> run of the
> [smoke test](../runbooks/live_session_monitoring_smoke_test.md) on a
> FreeBSD instance has passed (recorded on 22 December 2026, §14).

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [Who Holds What](#3-who-holds-what)
4. [Life of a View](#4-life-of-a-view)
5. [The Clocks and the Re-check](#5-the-clocks-and-the-re-check)
6. [The First Picture](#6-the-first-picture)
7. [Live View and Replay](#7-live-view-and-replay)
8. [Confinement and IPC](#8-confinement-and-ipc)
9. [Permission and Decision](#9-permission-and-decision)
10. [Audit Journal](#10-audit-journal)
11. [Web Surfaces](#11-web-surfaces)
12. [Stable Codes](#12-stable-codes)
13. [Architecture Decisions and Limits](#13-architecture-decisions-and-limits)
14. [Test Pyramid](#14-test-pyramid)
15. [Diagnosis](#15-diagnosis)

---

## 1. Introduction

### 1.1 A Scenario

Bob, an administrator, has an SSH session open on `db-01` through
Vauban. Alice, on the security team, receives an alert about that
server and wants to see what is happening on it now, not in a
recording an hour later.

Alice opens **Active Sessions**, finds Bob's session and clicks
**View Session**. Vauban asks her why. She types "Incident INC-4821:
unusual activity on db-01". From here, in this order:

1. Bob's page shows a banner: "An operator is watching this
   session". It tells Vauban that the banner is on screen.
2. Vauban writes to the audit journal that Alice started watching
   Bob's session, with her reason, and waits for the journal to
   confirm that the line is on disk.
3. Alice's page shows Bob's terminal as it is at that instant, then
   everything it prints.

Alice can look. She cannot type, resize, paste or close anything in
Bob's session. When she leaves, Bob's banner disappears, the journal
records the end, and Bob's session goes on as if nobody had come.

If any of the three steps fails, Alice sees nothing: no banner shown,
no view; no journal, no view.

### 1.2 What Vauban Adds

| Concern | Answer |
|---|---|
| Who may watch | An operator holding both `admin:view` and `sessions:observe`, for SSH and RDP sessions that are active and connected. No other protocol has a live view. |
| Passivity | The socket of the operator carries nothing towards the session. Its task holds no client of a proxy. |
| Announcement | The owner's page shows how many operators watch, for as long as they do, inside the element that goes fullscreen. Nothing is sent to an operator before that page acknowledged the notice. |
| Evidence | Four audit events (`SessionObservationStarted`, `Stopped`, `Denied`, `Revoked`), correlated by an observation identifier, with the reason. The first image waits for the durable acknowledgement of the opening event. |
| Control | A view is re-checked every 30 seconds and cut at once on logout, on revocation of login sessions and when the session ends. Any check that cannot be answered ends the view. |
| Bounds | Operators per session, views per operator, views on the bastion, duration of a view, queue per operator and memory held for the feature are all capped. |

### 1.3 Vocabulary

| Term | Meaning |
|---|---|
| Owner | The user whose SSH or RDP session is watched. |
| Operator | The user who watches. Called the observer in the code. |
| Observation, view | One operator watching one session, from the audit event that opens it to the one that closes it. |
| Reason | The sentence the operator types before watching. 5 to 500 characters, one line. |
| Ticket | A single-use secret that ties the page where the reason was typed to the socket that carries the view. 64 hexadecimal digits, 30 seconds. |
| Notice | The message that tells the owner's page how many operators watch. It carries a generation number. |
| Acknowledgement | The answer of the owner's page: "the notice of this generation is on screen". |
| Hub | The in-memory component of `vauban-web` between the owner's socket and the operators' sockets. |
| Stream generation | A counter that changes each time the view of a session restarts from a new first picture. |
| First picture | What brings an operator who arrives in the middle of a session to the current screen: a terminal snapshot for SSH, a key frame or a set of tiles for RDP. |
| Seam | The single function of `vauban-web` that asks `vauban-access` whether a user may do something with a session. |

### 1.4 Related Documents

| Document | Relation |
|---|---|
| [Privilege Separation Architecture](Vauban_Privsep_Architecture_EN(1.5).md) | Process model, pipes, sandbox |
| [IAM Architecture](Vauban_IAM_Architecture_EN(1.2).md) | Permissions, access rules, the session-access seam |
| [AccessGuard Architecture](Vauban_AccessGuard_Architecture_EN(1.1).md) | Periodic re-check of an open session |
| [Session Recording Architecture](Vauban_Recording_Architecture_EN(1.11).md) | What a recording is; a live view is not one (§7) |
| [ADR 014](../adr/014-live-session-monitoring.md) | Why the view is announced, passive and rebuilt on the server |
| [Live monitoring smoke test](../runbooks/live_session_monitoring_smoke_test.md) | Acceptance procedure on a live instance |
| [Live Session Monitoring User Guide](../user/Vauban_Live_Session_Monitoring_User_Guide_EN.md) | Administrator, operator and owner walkthrough |

---

## 2. Architecture Overview

The live view adds no process and no pipe. Everything an operator
sees already passes through `vauban-web`, in the socket loop that
relays a session to its owner's browser. The hub takes a copy there.

```mermaid
flowchart LR
    O[Owner's browser] <-->|"/ws/terminal or /ws/rdp"| OL[Owner socket loop]
    OL <-->|"output, input"| P[vauban-proxy-ssh / vauban-proxy-rdp]
    OL -->|"copy of the output"| H[Hub]
    H -->|"notice, picture request"| OL
    H -->|"bounded queue"| VL[Operator socket loop]
    VL -->|"/ws/sessions/id/live"| V[Operator's browser]
    VL -->|"may this go on?"| A[vauban-access]
    VL -->|"Started, Stopped, Revoked, Denied"| U[vauban-audit]
    P -->|session| T[Asset]

    subgraph vauban-web
        OL
        H
        VL
    end
```

Three properties can be read on the diagram.

- **One consumer of the proxy.** The owner's loop is the only one that
  reads the proxy stream and the only one that writes to the proxy.
  The hub does not subscribe to anything.
- **One direction for the operator.** There is no arrow from the
  operator's loop to a proxy, nor to the hub's input.
- **The owner's loop never waits for an operator.** What it hands to
  the hub goes into bounded queues without blocking; an operator who
  does not read is dropped alone.

| Crate | What it gained |
|---|---|
| `shared` | Session-access intent `Observe`; four audit event types; messages `RdpRequestDisplaySync` and `RdpSnapshotTile`; the tile size limit |
| `vauban-access` | Decision of the `Observe` intent; permission `sessions:observe` in the shipped policy |
| `vauban-audit` | The four event types in the journal |
| `vauban-proxy-rdp` | A complete picture on request: forced key frame or PNG tiles, with its own minimum interval |
| `vauban-web` | Configuration section `[live_observation]`, the hub, the terminal screen state, the re-check, the journal writer, two pages, one socket, the banner and the passive viewers |

`vauban-proxy-ssh`, `vauban-supervisor`, `vauban-vault` and the
database schema are unchanged.

---

## 3. Who Holds What

| Element | Held by | Never held by |
|---|---|---|
| Client of the SSH or RDP proxy | The owner's socket loop | The operator's socket loop, the hub |
| Screen state of an SSH session | The hub, in memory, rebuilt from the proxy output | The owner's browser as a source (§13.1) |
| Reason | The server: the ticket in memory, then the audit journal | A URL, the owner's page |
| Ticket | The operator's page, in the document, for 30 seconds; the hub keeps a BLAKE3 hash | A URL, a cookie, browser storage, the logs |
| Identity of the operators | The audit journal and the logs of `vauban-web` | The owner's page: the banner gives a count, no name and no reason |
| Decision "may this session be watched" | `vauban-access` | `vauban-web` |

The operator's loop is passive by construction, not by filtering. It
reads its socket for two things: a `stop` message and the end of the
connection. Everything else the page sends is dropped where it is
read. The loop has no handle through which it could forward it
(`live_socket_is_passive_by_construction`,
`observer_socket_task_holds_no_proxy_client`).

---

## 4. Life of a View

### 4.1 Start

```mermaid
sequenceDiagram
    participant V as Operator's page
    participant W as vauban-web
    participant A as vauban-access
    participant H as Hub
    participant O as Owner's page
    participant U as vauban-audit

    V->>W: POST /sessions/{id}/live/start (reason, CSRF)
    W->>A: may this operator observe this session?
    A-->>W: allowed
    W->>H: reserve a place, issue a ticket
    W-->>V: viewer page carrying the ticket (no-store)
    V->>W: WebSocket, ticket offered as a subprotocol
    W->>H: redeem the ticket (single use)
    W->>A: may this operator observe this session? (again)
    W-->>V: 101 Switching Protocols
    W->>H: join
    H->>O: notice (generation n, 1 operator)
    O-->>H: acknowledgement (generation n)
    W->>A: login, rights and session once more
    W->>U: SessionObservationStarted
    U-->>W: AuditAck (on disk)
    W->>H: go live
    H-->>V: sync, then the first picture, then the stream
```

Each step refuses with a stable cause (§12), and a refusal after the
upgrade sends no picture:

| Step | Refusal | Test |
|---|---|---|
| Rights, feature switch | 403, 404 before the upgrade | `attack_plain_user_observation_is_rejected`, `disabled_feature_is_rejected_as_not_found` |
| Reason | No ticket | `forged_reason_is_rejected` |
| Ticket | 403 before the upgrade, `ticket_invalid` | `attack_missing_replayed_or_stolen_ticket_is_rejected` |
| Session not observable | 404 or 410 before the upgrade | `attack_observing_other_protocols_is_rejected` |
| No audit client | `audit_unavailable`, the owner is not even told | `observation_without_audit_client_is_rejected` |
| No owner socket | `owner_absent` | `observation_without_an_owner_page_is_rejected` |
| No acknowledgement in time | `owner_client_unsupported` | `observation_without_owner_ack_is_rejected` |
| A right withdrawn since the ticket was presented | The cause of the re-check (§5) | `attack_login_revoked_before_the_first_picture_is_rejected` |
| Journal refuses or stays silent | `audit_refused`, `audit_unavailable` | `observation_without_audit_ack_is_rejected` |

The order of these steps is pinned in the source
(`live_socket_shows_nothing_before_the_durable_audit_event`,
`rights_are_asked_again_between_the_notice_and_the_first_picture`) and
checked on the wire
(`gwt_operator_watches_an_ssh_session_after_notice_and_audit`).

### 4.2 The Ticket

The reason is typed in an HTTP form; the view travels on a WebSocket.
The ticket ties the two. It is 32 random bytes, shown once in the
viewer page as 64 hexadecimal digits. The hub keeps its BLAKE3 hash
and what it stands for: the session, the operator, the login session,
the reason, the observation identifier and the reserved place.

The browser offers it as a second WebSocket subprotocol
(`vauban-live.v1`, then `vauban-live.ticket.<64 hex>`); the server
answers with the first only. The ticket is never in a URL, so never
in an access log, a history or a `Referer`
(`reason_and_ticket_never_travel_in_a_url`,
`viewer_offers_the_ticket_as_a_subprotocol_and_never_in_a_url`). The
page that carries it is served with `Cache-Control: no-store`.

Presenting a ticket destroys it, whatever the outcome. A ticket shown
by another operator, for another session, from another login session
or after 30 seconds is refused, and is no longer good for its holder
either (`attack_stolen_ticket_is_rejected_and_burned`).

### 4.3 The Notice and Its Acknowledgement

The owner's socket already exists; the notice travels on it:

```json
{"type":"observation_notice","generation":7,"observer_count":1}
```

The page renders the banner and answers on the same socket:

```json
{"type":"observation_ack","generation":7}
```

The generation grows with every change of the count. An operator is
let through once the page acknowledged a notice at least as recent as
the one that counted it in. A page that does not know the notice (an
old page kept open across the upgrade, or a tampered one) does not
answer, and the view is refused after `notice_ack_timeout_ms`.

The acknowledgement is a message to `vauban-web`. It is recognised
before anything else is done with the frame: it is not written to the
terminal, not sent to the RDP proxy, and does not count as activity
of the owner, so it cannot keep an idle login alive
(`attack_observation_ack_never_reaches_the_pty_nor_extends_the_login`,
`attack_rdp_observation_ack_never_reaches_the_proxy_nor_extends_the_login`).

What the acknowledgement proves is bounded: see §13.3.

### 4.4 While It Runs

The operator's socket receives one JSON control message when a stream
starts, then binary frames.

```json
{"type":"sync","protocol":"ssh","cols":120,"rows":40,"stream_generation":3,"seq":118}
```

Every binary frame starts with a 13-byte header: kind (1 byte),
stream generation (4 bytes, little endian), sequence (8 bytes, little
endian).

| Kind | Content |
|---|---|
| `0x01` | RDP: a frame of the main H.264 stream, as the owner receives it |
| `0x02` | RDP: a frame of the auxiliary chroma stream (AVC444) |
| `0x03` | RDP: a PNG region (`x`, `y`, `width`, `height`, then the image) |
| `0x04` | RDP: one tile of a complete picture; the first byte says whether it is the last |
| `0x10` | SSH: the terminal snapshot |
| `0x11` | SSH: output bytes |
| `0x12` | SSH: a resize (`cols`, `rows`) |

The viewer checks the generation and that the sequence has no hole. A
frame of another generation, or a hole, ends the view on the page: a
screen that may be wrong is not shown. A stream that restarts (§5) is
announced by a new `sync` with a higher generation.

### 4.5 End

A view ends for one of the causes of §12.3. The operator's page
receives `{"type":"ended","cause":"...","message":"..."}` and a close
frame, and never reconnects by itself: a new view needs a new reason.

The operator leaves the hub first, which corrects the owner's banner
at once. The journal then gets exactly one closing event
(`live_socket_writes_exactly_one_end_event`). It is written beside
the farewell to the page, not after it, so that a page slow to take
its last message does not delay the journal
(`battle_stalled_observer_never_slows_the_owner`).

---

## 5. The Clocks and the Re-check

| Clock | Value | What happens at the end |
|---|---|---|
| Ticket | 30 s | The ticket is refused; its reserved place is given back |
| Acknowledgement of the notice | `notice_ack_timeout_ms` (2 s) | The view is refused: `owner_client_unsupported` |
| Audit acknowledgement | 6 s for the whole write, queueing included | The view is refused: `audit_unavailable` |
| First picture | 10 s after a `sync` | The view ends: `sync_timeout` |
| Re-check | every 30 s | See below |
| Answer to a re-check | 10 s | The view ends: `revalidation_unavailable` |
| Pause | `owner_detach_grace_seconds` (60 s) | The view ends: `owner_detached` |
| Duration of a view | `max_duration_seconds` (1 h) | The view ends: `max_duration` |

**The re-check.** Every 30 seconds, and at once when the view is
paused, three questions are asked for each view:

1. Is the operator's login session still alive, and what are the
   roles of the account now?
2. Does the account, with those roles, still hold `admin:view` and
   `sessions:observe`?
3. Does `vauban-access` still allow this session to be observed?

The rights are asked for the account as it is in the database at that
moment, not as the token said when the socket was opened: a demotion
counts within 30 seconds on a socket opened before it
(`gwt_demoted_operator_is_cut_at_the_next_recheck`).

**Fail closed.** The owner's sockets keep a session open while the
database is out of reach: cutting every administrator's work because
of an outage would be worse than the risk. They close when the
database is reached and the query fails
(`owner_socket_survives_an_outage_but_not_a_failed_question`). A view
is the stricter case. A question that cannot be answered, or is not within 10
seconds, ends the view with `revalidation_unavailable`
(`gwt_unreachable_database_fails_closed`,
`gwt_unreachable_decision_service_fails_closed`,
`gwt_silent_decision_service_fails_closed`). The re-check runs
beside the stream, so a slow answer does not hold frames back.

**Immediate cuts.** Four events do not wait for the next re-check:

| Event | Effect |
|---|---|
| The operator logs out | Views opened from that login end with `auth_expired` (`gwt_logout_ends_the_view_at_once`) |
| The operator logs in again from the same browser and address | The new login replaces the old one; views opened from the old one end with `auth_expired` (`gwt_new_login_from_the_same_browser_ends_the_replaced_view`) |
| Login sessions of the operator are revoked | The views opened from them end with `auth_expired`; tickets not yet used are destroyed (`attack_ticket_of_a_revoked_operator_is_rejected`). The same holds for a login the operator revokes from **My Login Sessions** (`gwt_revoking_ones_own_login_ends_its_view_at_once`); naming somebody else's login there cuts nothing (`attack_cutting_a_view_by_naming_anothers_login_is_rejected`) |
| The session is terminated or closes | Every view of it ends with `session_ended` (`gwt_terminating_the_session_ends_the_view`) |

The login is deleted before the views are cut, and a view being
opened takes its place in the hub before the rights are asked for the
last time (§4.1). A withdrawal therefore meets the view on one side or
the other (`logout_deletes_the_login_before_it_cuts_the_views`).

**Pause.** When the owner's socket goes away, the operators receive
`{"type":"paused","cause":"owner_disconnected"}` and no more frames.
A socket that takes the session back must acknowledge a new notice
before anything is streamed again, and the stream then restarts from
a new first picture under a new generation. How often this path is
taken in practice is limited by two behaviours of the owner's sockets
that are older than the live view: see §13.3.

---

## 6. The First Picture

An operator who arrives in the middle of a session has nothing to
draw from the stream alone: a terminal only receives what is printed
next, a video decoder cannot start on a delta frame, and a still
desktop sends nothing at all.

### 6.1 SSH

`vauban-web` keeps the visible state of the terminal of each SSH
session whose owner is connected, when the feature is on. It feeds
every output byte to a VT emulator (the `avt` crate) and follows the
owner's resizes. When an operator arrives, the state is turned into a
byte sequence that a blank terminal of the same size replays: both
buffers (normal and alternate), colours, scroll margins, tab stops,
modes, cursor, and an escape sequence cut in half by a frame
boundary. Nothing older than the visible grid is kept: the operator
gets no scrollback from before its arrival.

The state is taken and the operator's place in the stream is opened
under the same lock, so no output is lost or doubled between the
snapshot and what follows.

**Two emulators, one layout.** The owner's terminal is the bundled
xterm.js 5.5, which measures characters with tables frozen at Unicode
6: an emoji takes one column, a combining mark none. `avt` follows a
recent Unicode. The text is adapted before it reaches `avt`, so that
`avt` lays it out as the owner's terminal does, and the characters
get their own code points back in the snapshot. The width tables are
transcribed from the bundled file and a test fails when they differ
(`combining_tables_are_those_of_the_bundled_xterm`,
`width_rules_are_those_of_the_bundled_xterm`).

**Hostile output.** What a session prints is chosen by the remote
host, and a few bytes can ask an emulator for a lot: `ESC[65535b`
prints one character 65,535 times, `ESC c` rebuilds the grid. The
output is given to `avt` in pieces that each add a bounded number of
cells, and the sequences that cost more than their own bytes are paid
from a credit: 10 million cells at once, refilled at 20,000 cells per
millisecond, which is one hundred full screens of the largest size per
second. A session that spends it is no longer tracked: it cannot be
watched any more (`screen_unavailable`, with a warning in the log),
its memory is given back, its owner notices nothing and an operator
already watching goes on
(`attack_repeated_character_cannot_exhaust_the_memory`,
`attack_costly_sequences_are_cut_short`,
`attack_costly_output_ends_the_tracking_not_the_session`). Ordinary
output does not reach the bound
(`gwt_ordinary_output_never_spends_the_credit`).

The operator's terminal has the owner's size, no keyboard
(`disableStdin`) and no handler that could send anything
(`viewer_terminal_has_no_keyboard`).

**High output.** xterm.js starts a write on a timer, and a browser
makes every timer turn last at least 4 ms, or a second in a hidden
tab. The page therefore never waits for one frame to be drawn before
giving the next: it keeps up to 64 KiB in the terminal and gives more
from inside the same turn
(`battle_high_output_is_drawn_without_a_timer_turn_per_frame`,
`gwt_hidden_tab_draws_a_burst_in_few_turns`). The terminal is also
kept out of the reactive state of the page, whose proxies slow down
every access to the grid
(`viewer_terminal_is_kept_supplied_and_says_when_it_is_late`). Resizes keep their place
between the frames (`prop_order_of_output_and_resizes_is_kept`). When
what is drawn is more than 3 seconds old, the badge says **Behind the
session** instead of **LIVE** (`gwt_late_picture_is_not_called_live`).
Beyond 32 MiB waiting, the page ends the view, which the journal
records as `operator_disconnected`
(`limit_backlog_ends_the_view_and_blanks_it`). The view stays on the
last line unless the operator scrolls
(`gwt_view_follows_the_output_unless_the_operator_scrolls`).

### 6.2 RDP

`vauban-web` asks the proxy for a complete picture
(`RdpRequestDisplaySync`). What the proxy does depends on how the
owner's page draws the session.

| Owner's mode | Complete picture | Sent to |
|---|---|---|
| H.264 video (AVC420 or AVC444) | The encoder is forced to produce a key frame, even on a still desktop | Owner and operators: it is a frame of the one stream |
| PNG regions | The framebuffer is cut into tiles of 192 pixels, each a PNG of at most 128 KiB, so that a tile always fits in one IPC message (256 KiB) | Operators only (`RdpSnapshotTile`): the owner's page already shows that content |

An operator receives no video frame before the first key frame that
follows its arrival. In PNG mode the viewer draws the tiles together
when the last one is there, then the regions that arrived meanwhile.

**Two throttles.** A complete picture costs CPU, and a key frame also
costs bytes in the recording. `vauban-web` spaces its requests per
session by `keyframe_cooldown_ms` (1.5 s by default): operators who
arrive within the interval share one picture
(`battle_arrival_burst_respects_the_picture_cooldown`). The proxy has
its own floor of 500 ms, independent of the configuration, so that a
faulty `vauban-web` cannot turn requests into an encoding storm
(`prop_pictures_are_spaced_and_no_request_is_lost`).

**Operator's browser.** The viewer reuses the decoding code of the
owner's viewer and none of its input code
(`viewer_desktop_listens_to_no_input`). It never asks the session to
change mode. An operator whose browser cannot decode H.264 while the
owner uses it gets an explicit message; the owner's mode is not
degraded for the operator's sake.

---

## 7. Live View and Replay

| | Live view | Replay of a recording |
|---|---|---|
| Source | The stream as it passes through `vauban-web` | Files written by the proxies and sealed by `vauban-audit` |
| Depends on recording | No: a session that is not recorded can be watched, and watching does not turn recording on | Yes |
| Leaves on disk | Audit events only. No frame, no terminal state | The recording |
| Owner is told | Yes, for the duration | No |
| Reason required | Yes | No |
| Completeness | From the arrival of the operator, without earlier scrollback | The whole session |
| Evidence value | That somebody watched, when and why | What happened |

`gwt_recorded_session_is_observed_the_same_way` checks that watching
leaves the recording flag as it was.

---

## 8. Confinement and IPC

No service, no pipe, no listening socket, no file and no database
table was added. The sandbox profile of every service is unchanged.

| Message | Direction | Purpose |
|---|---|---|
| `VerifySessionAccess` with intent `Observe` | web to access | The decision of §9.2 |
| `AuditEvent` with one of the four types | web to audit | The journal of §10 |
| `RdpRequestDisplaySync` | web to proxy-rdp | Ask for a complete picture |
| `RdpSnapshotTile` | proxy-rdp to web | One tile of a complete picture |

The IPC enumeration is append-only: the new variants are at the end
and their indices are pinned
(`rdp_display_sync_message_indices_are_frozen`,
`observe_is_the_last_byte_of_a_verify_session_access_request`,
`session_observation_audit_events_are_the_tail_of_the_catalogue`). An
IPC message is at most 256 KiB; a tile is at most 128 KiB
(`limit_snapshot_tile_fits_in_one_ipc_message`,
`limit_incompressible_picture_stays_under_the_tile_limit`).

**Memory.** The hub holds the terminal state of every SSH session
whose owner is connected, watched or not, and, per operator, a queue
of at most 512 frames and 8 MiB. `max_memory_bytes` (64 MiB by
default) caps the total, as two pools of equal size.

| Pool | Holds | When it is full |
|---|---|---|
| Terminal states | Two grids per SSH session, 48 bytes per cell: 90 KiB at 80 x 24, 563 KiB at 200 x 60, 6.9 MiB at the largest size (500 x 300) | The state of the session that asked is not kept. A view of that session is refused or ends with `screen_unavailable`; a state that was dropped is never replaced by a blank one (`terminal_without_memory_is_rejected_not_shown_blank`) |
| Queued frames | What operators have not read yet | An operator is dropped with `memory_limit`; the owner's stream is never held back (`limit_memory_budget_drops_the_observer_not_the_owner`) |

The pools are separate because the size of a terminal is chosen by
its owner: with one pool, a few very large terminals would leave no
room for a frame and end every view of the instance
(`attack_huge_terminals_cannot_end_the_views_of_other_sessions`).
What remains possible is stated in §13.3. Forty views
in a row leave the counters and the open descriptors where they were
(`battle_repeated_views_leak_nothing`).

---

## 9. Permission and Decision

### 9.1 The Permission

`sessions:observe` is a permission of its own. It is not implied by
`sessions:supervise`, which opens the lists and the read-only
metadata of other users' sessions, and it does not imply it. A live
view needs `admin:view` and `sessions:observe` together. The shipped
policy grants both to `role:staff`; `role:superuser` holds them by
wildcard; `role:user` holds neither.

An installation whose `[access] policy_path` points to a policy file
of its own does not gain the permission by upgrading: the upgrade
only brings the shipped file. An administrator adds the line. See the
upgrade note of the
[user guide](../user/Vauban_Live_Session_Monitoring_User_Guide_EN.md).

Holding the permission opens the passive view and nothing else. The
owner's sockets stay the owner's: an operator who connects to
`/ws/terminal` or `/ws/rdp` of somebody else's session gets a 404, as
before (`attack_operator_on_the_owner_sockets_is_rejected`,
`attack_observe_does_not_open_the_interactive_intents_to_a_non_owner`).

### 9.2 The Decision

`vauban-web` does not decide whether a session may be watched. It
asks `vauban-access`, through the seam, with the intent `Observe`.
`vauban-access` allows it when all of these hold:

| Condition | Otherwise |
|---|---|
| The session is an SSH or RDP session | Not found (`test_observe_denied_for_every_other_protocol`) |
| It exists and has not ended | Gone (`test_observe_denied_gone_for_finished_sessions`) |
| It is not past its expiry | Gone (`test_observe_denied_gone_past_expires_at`) |
| It is active and connected | Not found (`test_observe_denied_until_active_and_connected`) |
| The access rule under which the owner opened it still applies | Not found |

The question is asked when the ticket is issued, before the socket is
upgraded, before the first picture, and at every re-check.

### 9.3 The Gates of a Request

| Layer | Where | Checks |
|---|---|---|
| Route | Middleware of the two pages and of the socket | Authenticated, second factor verified, both permissions; for the socket, the feature switch as well |
| Handler | Body of each handler | The same permissions again, the feature switch, then CSRF (POST), reason, ticket |
| Seam | `vauban-access` | The conditions of §9.2 |

The **View Session** button is shown per connection, from the
permissions of the user who loads the page, never from a role tested
in a template (`gwt_view_session_button_is_hidden_without_the_right`).
Hiding the button is a courtesy; the gates above are the control.

---

## 10. Audit Journal

| Event | When | Blocking |
|---|---|---|
| `SessionObservationStarted` | Before the first picture | Yes: no durable acknowledgement, no view |
| `SessionObservationStopped` | A view ends for a cause that is not a withdrawal of right | No: the view is already cut |
| `SessionObservationRevoked` | A view ends because a right was withdrawn or could not be checked (`auth_expired`, `permission_revoked`, `access_revoked`, `revalidation_unavailable`) | No |
| `SessionObservationDenied` | An attempt is refused, before or after the upgrade | No, and within 10 seconds at most one per operator and session, and eight per operator |

Every event carries the operator as the acting user, the session, the
source address and a JSON body:

```json
{
  "observation_id": "0e49aabc-d9aa-4c65-a8cd-61753cd6b898",
  "operator": "2f221655-5a92-4e54-a5de-8fdcbcc392a0",
  "operator_username": "alice",
  "owner": "a7dd7aba-f49c-4659-90f7-0e307c0b9e47",
  "owner_username": "bob",
  "asset": "db-01",
  "hostname": "db-01.example.org",
  "protocol": "ssh",
  "reason": "Incident INC-4821: unusual activity on db-01",
  "cause": "operator_stopped",
  "duration_ms": 184211
}
```

`cause` and `duration_ms` are present on the closing events, `cause`
on a refusal. The opening and the closing event of one view share
`observation_id`. A view that was opened is closed exactly once, by
`Stopped` or by `Revoked`, never both
(`battle_simultaneous_observers_share_one_stream`,
`battle_view_opening_races_with_the_session_end`). The journal of a
view verifies against the pinned key, and no longer does once a reason
is rewritten or an end removed
(`gwt_the_journal_of_a_view_verifies_against_the_pinned_key`,
`forged_journal_of_a_view_is_rejected`).

One case has a `Started` without a view. When the journal does not
answer in time, the view is refused, but the journal may have written
the event all the same. A `Stopped` with the same `observation_id`,
the cause `audit_unavailable` and a duration of zero is then sent, so
that the opening event does not stay without an end
(`observation_without_audit_ack_is_rejected`). A journal that answers
with a refusal wrote nothing: nothing is closed. An end can still be
missing after a crash: see §13.3.

**No journal, no view, in every environment.** `vauban-web` refuses to
start without its channel to `vauban-audit`
(`attack_a_web_without_its_audit_channel_is_rejected`). The absence of
the audit client is a refusal here as well
(`observation_without_audit_client_is_rejected`): a view that leaves
no trace must not be possible by misconfiguration.

The whole write of the opening event is bounded, queueing included (6
seconds). Refusals are written without waiting and are rate limited
per operator and session, so that a script retrying a forged ticket
cannot fill the journal
(`limit_denied_audit_once_per_interval_per_operator`), and a refusal
on one session does not hide one on another
(`attack_refusal_on_one_session_does_not_hide_one_on_another`). An
operator has at most eight sessions journaled this way within 10
seconds: naming sessions at random neither floods the journal nor
silences the refusals of others
(`attack_random_sessions_neither_flood_nor_silence_the_denied_journal`).

---

## 11. Web Surfaces

| Surface | Who | What |
|---|---|---|
| **Active Sessions** | Operators | A **View Session** button, left of **Disconnect**, on SSH and RDP rows, when the user holds the right and the feature is on |
| `GET /sessions/{uuid}/live` | Operators | The form that asks for the reason |
| `POST /sessions/{uuid}/live/start` | Operators | Checks, issues the ticket, renders the viewer. Not cacheable |
| `GET /ws/sessions/{uuid}/live` | The viewer page | The view |
| Banner in the terminal and RDP pages | Owners | "An operator is watching this session", or "N operators are watching this session". A status region announced by screen readers, inside the fullscreen element, that does not take the pointer |

The viewer shows its state in words: synchronising, live, behind the
session (§6.1), paused,
ended with the sentence of the cause. A view that ended is blanked: a
stale screen is never left under a live badge.

| Control of the viewer | Shown when | What it does |
|---|---|---|
| Duration | Always | Time since the session was opened, computed by the server and advanced by the page. It is outside the region announced by screen readers, which would otherwise speak every second |
| **Fullscreen** | A view is running and the browser allows it | Enlarges the picture in the operator's page only. A terminal keeps the owner's columns and rows and is scaled; a desktop keeps its proportions. The state of the view stays visible, and the page leaves fullscreen when the view ends |
| **Stop Viewing** | A view is running | Ends the view (`operator_stopped`) |
| **Disconnect Session** | A view is running and the user holds `sessions:write` | Ends the session, after a confirmation |

**Disconnect Session** is not a message of the view. It is the same
`POST /sessions/{uuid}/terminate` as the button of Active Sessions,
with its own CSRF check, permission and decision; the socket of the
view accepts nothing that acts on the session. The view then ends
like any other view of a session that closed
(`gwt_operator_disconnects_the_session_from_the_live_page`,
`attack_disconnect_without_sessions_write_is_rejected`).

Watching does not count as activity of the operator. An operator who
only looks is logged out by the idle timeout like anybody else;
moving the pointer or pressing a key in the viewer page counts, as on
any page.

---

## 12. Stable Codes

### 12.1 Configuration

Section `[live_observation]`, read by `vauban-web` at start.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `true` in every shipped file; `false` when the section is absent | | The feature exists or not |
| `max_observers_per_session` | 3 | 1 to 16 | Operators on one session at the same time |
| `max_observations_per_operator` | 3 | 1 to 16 | Sessions one operator watches at the same time |
| `max_total_observations` | 20 | 1 to 256 | Views open on the bastion |
| `max_duration_seconds` | 3600 | 60 to 86400 | Longest view |
| `notice_ack_timeout_ms` | 2000 | 250 to 30000 | Time the owner's page has to acknowledge |
| `owner_detach_grace_seconds` | 60 | 1 to 3600 | Longest pause |
| `max_memory_bytes` | 67108864 | 1 MiB to 1 GiB | Memory held for the feature: half for the terminal states, half for the frames queued for operators (§8) |
| `keyframe_cooldown_ms` | 1500 | 1000 to 60000 | Shortest interval between two complete pictures of one RDP session |

### 12.2 HTTP Answers Before the Upgrade

| Status | Meaning |
|---|---|
| 401 | Not authenticated |
| 403 | Second factor missing; permissions missing; ticket missing, malformed, unknown, used, expired or not issued for this operator, session and login |
| 404 | Feature off; session unknown or not observable |
| 410 | Session ended or expired |

The 403 of a refused ticket does not say which of its conditions
failed.

### 12.3 Cause of the End of a View

The `cause` of the `ended` message, of the audit events and of the
`end_cause` log field. The close code is the one of the WebSocket
close frame.

| Cause | Close code | Audit event | Meaning |
|---|---|---|---|
| `operator_stopped` | 1000 | Stopped | The operator clicked Stop |
| `operator_disconnected` | none | Stopped | The operator's page went away |
| `session_ended` | 4410 | Stopped | The session closed or was terminated |
| `owner_detached` | 4410 | Stopped | The owner's socket did not come back within the grace period |
| `slow_observer` | none | Stopped | The operator's page did not read fast enough |
| `sync_timeout` | 4410 | Stopped | No first picture within 10 seconds |
| `screen_unavailable` | 4410 | Stopped | The terminal state of the session is lost (no memory left, or output that asked too much of the emulator, §6.1), or its snapshot is larger than the queue of an operator |
| `max_duration` | 4410 | Stopped | The longest view was reached |
| `memory_limit` | 4410 | Stopped | The memory budget of the feature was reached |
| `auth_expired` | 4401 | Revoked | The operator's login ended |
| `permission_revoked` | 4403 | Revoked | The account no longer holds the permissions |
| `access_revoked` | 4403 | Revoked | The session may no longer be observed |
| `revalidation_unavailable` | 4403 | Revoked | A re-check could not be answered |

4401 and 4403 are the codes the owner's sockets already use for the
same situations; 4410 is specific to the end of a view.

### 12.4 Cause of a Refusal

Sent in an `ended` message when the refusal comes after the upgrade,
shown as a message in the page when it comes before, and written in
the `Denied` event.

| Cause | Meaning |
|---|---|
| `disabled` | The feature is off |
| `ticket_invalid` | See §4.2 |
| `quota_session`, `quota_operator`, `quota_total` | A bound of §12.1 is reached |
| `owner_absent` | No socket of the owner is attached to the session |
| `owner_client_unsupported` | The owner's page did not acknowledge the notice in time |
| `audit_unavailable` | No audit client, or no answer of the journal in time |
| `audit_refused` | The journal answered that it could not write |
| `auth_expired`, `permission_revoked`, `access_revoked`, `session_ended`, `revalidation_unavailable` | The last check before the first picture failed; same meaning as in §12.3 |
| `screen_unavailable` | The terminal state of the session is lost; same meaning as in §12.3 |

---

## 13. Architecture Decisions and Limits

### 13.1 Decisions

The reasons are in [ADR 014](../adr/014-live-session-monitoring.md).

| Decision | Short reason |
|---|---|
| The view is announced, always | Covert watching of an administrator is a different product, with different legal ground. There is no configuration key to hide the banner |
| A permission of its own | Seeing the list of sessions and seeing a screen are different privileges |
| The fan-out is in `vauban-web` | The stream already passes there; no proxy has to know that operators exist |
| The first picture is rebuilt on the server | A screen sent by the owner's browser could be forged by the workstation being watched |
| Fail closed on every check | Losing a view costs a click; a view that outlives a right is an incident |
| No takeover, no shared keyboard | A view that can act is an access, and needs the rule, the approval and the recording of one |

### 13.2 Benefits

- No new process, pipe, port, table or file to operate.
- A view cannot slow, alter or close the session being watched.
  Disconnecting it is a separate request, with its own permission.
- Every view has a named operator, a stated reason, a start and an
  end in a journal the operator cannot write to.

### 13.3 Limits

**What the acknowledgement proves.** It proves that the owner's page
ran the code that renders the banner. It does not prove that a human
read it, nor that the workstation did not hide it. The owner's
workstation is not trusted by Vauban for anything else either; what
the design guarantees is that an unmodified page shows the banner
before the first picture leaves, and that an old page blocks the view
instead of letting it go unannounced.

**A lost owner socket ends the view.** When the owner's socket
closes, for any reason, its teardown marks the session row as
disconnected. That behaviour is older than the live view. The
re-check that the pause triggers then finds the session over, and the
view ends with `session_ended` within moments
(`gwt_view_ends_when_the_owner_socket_is_lost`). The pause and its
grace period therefore last only for the time of that re-check; they
remain as the fallback for the case where the row could not be
updated.

**A second tab ends the session.** Opening the same session in a
second tab takes the proxy stream from the first, whose teardown
closes the stream for both. This too is older than the live view. The
operators see the end of the session, and nothing that the page in
charge did not announce
(`gwt_second_owner_tab_ends_the_view_and_shows_nothing_in_between`).

**The first SSH picture is the visible grid.** No scrollback from
before the arrival. Output dropped by the proxy while the owner had
no socket attached never reached the emulator either. Attributes the
emulator does not model (underline styles, hyperlinks, mouse modes)
are absent from the snapshot and come back with the next output that
sets them. A combining mark is absent from the snapshot until its
line is printed again: `e` followed by a combining acute is restored
as `e`. Precomposed characters are not concerned. The adaptation
covers the characters xterm.js shows on fewer columns than the
emulator. The reverse case exists for 87 code points of the CJK
ranges, such as the unassigned U+2E9A: one of them on a line would
shift the cursor of the snapshot by one column.

**PNG tiles are encoded in the session loop of the proxy.** A
complete picture of a large desktop in PNG mode holds that loop for
the time of the encoding. The two throttles bound how often.

**The proxy floor is 500 ms, the web default 1.5 s.** The original
design had one cooldown. The proxy got its own, shorter and not
configurable, so that it does not depend on `vauban-web` being
correct.

**Lock-out after failed second factors.** The lock-out path deletes
the login sessions of an account without telling the hub. A view
opened from such a login is cut by the next re-check, within 30
seconds, and not at once as on a logout. The same holds for a
password reset from the command line: it reaches `vauban-web` through
the supervisor, on a path that does not know the hub.

**An end can be missing from the journal.** The closing event is
written when the view closes, without a retry. If `vauban-web` stops
abruptly, or if `vauban-audit` is down at that moment, the journal
keeps a `Started` with no end. The view itself is over: it does not
outlive the process, and never lasts longer than
`max_duration_seconds` after its `Started`.

**The remote host can make its own session unwatchable.** By printing
enough costly sequences (§6.1), it makes the terminal state lost for
the rest of the session. This does not hide the session: the owner's
page, the recording and the views already open go on, and
`vauban-web` logs a warning that names the session.

**Two parsers.** The terminal state is rebuilt by one emulator and
shown to the owner by another. Their character widths are pinned to
each other (§6.1), and the one escape sequence found to be read
differently, `ESC k`, is rewritten before it reaches the server
emulator: it opens a title string there and means nothing to
xterm.js, so a session that emitted it would have shown its output to
its owner and hidden it from an operator arriving afterwards
(`attack_title_escape_does_not_hide_output_from_a_late_operator`).
The other late-join tests compare the server emulator with itself.
There is no automated differential test against xterm.js: another
sequence of the same kind would not be caught by the suites. An
operator who is already watching is not concerned: after the first
picture, the page receives the bytes the owner receives.

**Large terminals can make later SSH sessions unwatchable.** The pool
of terminal states (§8) is half of `max_memory_bytes`: 32 MiB by
default, about 58 terminals of 200 x 60, or 4 of the largest size. A
user who opens very large terminals, or simply a busy bastion, fills
it; SSH sessions attached afterwards have no state and cannot be
watched until room is freed (`screen_unavailable`, with a warning in
the log of `vauban-web`). Views already open and RDP sessions are not
affected. Size `max_memory_bytes` for the number of SSH sessions
connected at the same time.

**A ticket holds a place without a trace in the journal.** A ticket
reserves a place on its session for 30 seconds and its issue is not
an audit event. An operator who asks for tickets without using them
can keep colleagues off one session; the requests are in the log of
`vauban-web` only.

**No hierarchy between operator and owner.** The decision of §9.2
does not look at who is asking beyond the permission. With the
shipped policy, any staff account can watch the session of a
superuser, with what is on its screen. Restrict `sessions:observe` to
the roles entitled to that.

**Custom policies with `sessions:supervise` alone.** The permission
does not open the live view: the button is hidden, and the page, the
start and the socket refuse
(`attack_supervisor_without_observe_is_rejected`, run against the
shipped policy minus the `sessions:observe` line). A site that wrote
its own policy before this release is in that situation until it adds
the line (§9.1).

### 13.4 Not in This Release

- Live view of SFTP, SQL, MCP and IACS sessions.
- Taking over, or typing into, a session being watched.
- Watching without telling the owner.
- Naming the operators to the owner.
- A live view of a session whose owner is not connected.

---

## 14. Test Pyramid

Tests that play an attacker are named `attack_*` or `forged_*`,
refusals `*_is_rejected`, bounds `limit_*`, nominal stories `gwt_*`.
Each security statement of this document names the test that carries
it.

| Layer | What it covers | Where |
|---|---|---|
| Unit | Ticket states, quotas, notice generations, causes and their codes and sentences, reason validation, verdict of the re-check, audit event bodies, terminal snapshot against known screens, width tables, tile cutting, pacing | `vauban-web` (`services/live_observation`), `vauban-proxy-rdp` (`display_sync`), `vauban-access` |
| Invariants | IPC and audit variants appended and pinned; passivity of the operator's task; order notice, journal, first picture in the source; one closing event; gates of the handlers; what the pages do in the browser; width tables equal to the bundled xterm.js | `shared/tests`, source tests in `vauban-web`, `live_observation_source_invariants_test`, `check_*.sh` |
| Property | Any sequence of arrivals, departures, acknowledgements and cuts keeps the hub consistent; any byte stream, cut anywhere, gives a late operator the owner's screen; any framebuffer is rebuilt from its tiles; pictures are never closer than the cooldown | `proptest` in `vauban-web` and `vauban-proxy-rdp` |
| Battle | Simultaneous operators, an operator that stops reading while the owner prints 28 MiB, a view opening while the session closes, a burst of arrivals on RDP, forty views in a row with descriptors, places and memory counted | `live_observation_battle_test`, under `ulimit -n 256` |
| End to end | Real router, real sockets, real Casbin, seam and database; mock audit service that acknowledges, refuses or stays silent, and writes what it acknowledges with the WORM writer of `vauban-audit`; mock proxies. Nominal SSH and RDP, every refusal of §4.1, passivity, the cuts of §5, the disconnection from the viewer, two policies with a permission withdrawn, a change of RDP mode during a view, the journal replayed by `verify_reader` against a pinned key | `live_observation_e2e_test` |
| Browser | Server snapshots replayed in the bundled xterm.js against the same bytes fed directly: 18 screens (shell prompt, vim, top, tab stops, scroll region, repeat, both alternate screens, CJK, emoji) | Performed by hand for this revision; described in the runbook |
| Viewer | The operator's SSH viewer, as shipped, run on the bundled xterm.js: high output, order of output and resizes, hidden tab, late picture, bounded backlog, blank screen at the end | `live_ssh_viewer_runtime_test`; needs Node.js, and says that it is skipped without it |
| Runbook | Acceptance on a live FreeBSD instance with real targets and several browsers | [Smoke test](../runbooks/live_session_monitoring_smoke_test.md). Passed with 0.9.67, recorded on 22 December 2026 |

---

## 15. Diagnosis

Every line of the operator's socket carries `channel =
session-observe:<session uuid>`. The closing line carries `cause` (the
canonical close cause of every Vauban WebSocket) and `end_cause` (the
cause of §12.3).

| Symptom | Look at |
|---|---|
| The button is absent | `enabled`; the permissions of the user; the protocol of the session |
| "The session owner's page could not display the observation notice" | The owner's page predates the upgrade or was kept open across it: the owner reloads it |
| "The audit journal is unavailable" | `vauban-audit` is not running, or does not answer within 6 seconds; its own log says why |
| The view opens then ends with `sync_timeout` | RDP: the proxy did not answer `RdpRequestDisplaySync`; look for the request in the log of `vauban-proxy-rdp` |
| The view ends with `slow_observer` | The operator's link or browser cannot follow the session; the owner was not affected |
| The badge says **Behind the session** | The operator's browser draws more slowly than the session prints; it catches up when the output slows down |
| "This page is too slow to follow the output of this session live" | 32 MiB of output were waiting in the operator's page; the journal says `operator_disconnected` |
| The view ends with `revalidation_unavailable` | The database or `vauban-access` did not answer a re-check; the owner's session went on |
| Views are refused with a `quota_*` cause | The bounds of §12.1; a ticket never used holds its place for 30 seconds |
| A `Denied` event is missing for a refused attempt | Within 10 seconds, at most one is written per operator and session, and eight per operator; the refusal itself is in the log of `vauban-web` |
