# ADR 014: A live view of a session is announced, passive and rebuilt on the server

**Status:** Accepted (qualified on FreeBSD, 2026-12-22)  
**Date:** 2026-12-21  
**Crate:** 0.9.67  
**Related:**
[Live Session Monitoring Architecture 1.0](../technical/Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md),
[IAM Architecture 1.2](../technical/Vauban_IAM_Architecture_EN(1.2).md),
[ADR 004](004-flat-message-enum.md),
[Authorization gaps, §1.3](../remediation/authz_shadowing_and_api_gaps.md)

## Context

A security team that receives an alert about a server wants to see
what an administrator is doing on it now. Vauban records SSH and RDP
sessions, but a recording is read afterwards.

Until 0.9.53, a supervisor who opened the terminal page of somebody
else's session did not watch it: the page connected to the owner's
socket and took the stream over. That was closed as an authorization
gap, and the note that closed it left a decision open: remove the
page for supervisors, or build a real read-only view.

A real view raises four questions. May the person being watched not
know? Can the watcher act? Where does the first picture come from,
for somebody who arrives in the middle of `vim` or in front of a
still desktop? And what happens to a view when a right is withdrawn
or cannot be checked?

## Decision

1. **Announced, always.** The owner's page shows how many operators
   are watching for as long as they do. Nothing is sent to an
   operator before the owner's page acknowledged the notice. There is
   no configuration key, permission or role that hides it. The
   banner gives a count: no name, no reason.

2. **A reason, and a durable trace before the first picture.** The
   operator states why. `SessionObservationStarted` must be
   acknowledged as written by `vauban-audit` before anything is
   shown, in every environment: an instance without an audit client
   refuses the view.

3. **Passive by construction.** The view travels on a socket of its
   own, whose task holds no client of a proxy. Nothing the operator's
   page sends is forwarded anywhere; there is no filter to get wrong.

4. **A permission of its own.** `sessions:observe`, required together
   with `admin:view`. Not implied by `sessions:supervise`. The
   decision for one session is taken by `vauban-access` (intent
   `Observe`), for SSH and RDP sessions that are active and
   connected.

5. **Fan-out in `vauban-web`.** The owner's socket loop stays the
   only consumer of the proxy stream and hands a copy to an in-memory
   hub. The owner's loop never waits for an operator: queues are
   bounded and an operator who does not read is dropped alone.

6. **The first picture is rebuilt on the server.** For SSH,
   `vauban-web` keeps the visible state of the terminal from the
   bytes the proxy sent. For RDP, it asks the proxy for a complete
   picture: a forced key frame in video mode, PNG tiles of at most
   128 KiB otherwise.

7. **Fail closed.** A view is re-checked every 30 seconds (login
   session, permissions of the account as it is now, decision of
   `vauban-access`). A question that cannot be answered ends the
   view. The owner's own sockets keep their fail-open behaviour on a
   database outage: the two cases are not symmetrical.

8. **Bounded.** Operators per session, views per operator, views on
   the bastion, duration, queue per operator, memory for the feature,
   and complete pictures per second, each with a limit.

9. **Delivered switched on.** `[live_observation] enabled = true` in
   every configuration file (`vauban.conf`, `default.toml`,
   `development.toml`, `testing.toml`), by decision of the product
   owner, before the acceptance run on FreeBSD. A configuration
   without the section keeps the feature off: it is never enabled by
   omission.

## Alternatives rejected

| Alternative | Why not |
|---|---|
| Covert watching, or a switch to hide the banner | A different product with a different legal ground in most jurisdictions. A switch that exists gets turned on. |
| Let supervisors open the owner's page read-only | The owner's socket is one stream with one consumer and an input direction. "Read-only" would be a filter on a channel built to act, and a second consumer steals the stream. |
| Ask the owner's browser for its screen (serialize xterm.js, capture the canvas) | Simpler, and closer to what the owner sees. But the content would come from the workstation being watched, which could forge it. |
| Fan-out in the proxies | Each proxy would learn about operators, tickets and notices, and the SSH and RDP proxies would each grow the same logic. The stream already passes through `vauban-web`. |
| A new service for the hub | One more process, pipe and sandbox profile for a component that needs no privilege `vauban-web` lacks and no isolation from it: it handles what `vauban-web` already relays. |
| Reuse `sessions:supervise` | Seeing that a session exists and seeing its screen are different privileges. Existing supervisors would have gained the view by upgrading. |
| Ticket or reason in the URL | Both would land in access logs, browser history and `Referer` headers. |
| Keep the view open when a check cannot be answered | Convenient during an outage, which is when rights are least certain. Losing a view costs a click. |
| Let the operator take over | A view that can act is an access. It needs the rule, the approval and the recording of one. Out of scope. |
| One cooldown for complete pictures, in `vauban-web` only | A faulty `vauban-web` could then ask the proxy for a key frame per request. The proxy has its own floor. |
| Unicode 11 widths in the terminal (addon) instead of adapting the server emulator | It would change how every existing terminal page lays out text, for the sake of one feature. |

## Consequences

- No process, pipe, port, table or file is added. Four IPC variants
  are appended to the flat enumeration (ADR 004): one intent value,
  four audit event types, two RDP messages.
- An owner's page loaded before the upgrade cannot acknowledge the
  notice. Views of that session are refused until the owner reloads.
  This is the intended failure: unannounced is worse than refused.
- A site that runs its own Casbin policy file does not gain
  `sessions:observe` by upgrading; an administrator adds the line.
- The acknowledgement proves that the page rendered the banner, not
  that a human read it. The owner's workstation is not trusted for
  more than that anywhere in Vauban.
- Two older behaviours of the owner's sockets bound the feature and
  are left as they are in this release: a lost owner socket marks the
  session as disconnected, so a view of it ends at once instead of
  pausing; a second tab on a session ends it. They are stated as
  limits in the architecture document, with the tests that pin them.
- `vauban-web` now holds an emulator state per connected SSH session,
  watched or not, and frames queued for operators, under a memory
  budget split in two pools so that terminal sizes, which owners
  choose, cannot end the views of other sessions.
- Two parsers read the same bytes. Where they differ, an operator who
  arrives late could see something else than the owner. Widths and
  `ESC k` are aligned and pinned; there is no automated differential
  test against xterm.js.
- The server emulator and the bundled xterm.js must agree on
  character widths. The width tables of xterm.js are transcribed and
  pinned to the bundled file; upgrading xterm.js fails a test until
  they are reviewed.

## Qualification

Automated tests cover every layer on the development platform. A
replay of server snapshots in the bundled xterm.js was done by hand
in a browser. The acceptance run on a FreeBSD instance
([smoke test](../runbooks/live_session_monitoring_smoke_test.md)) had
not been performed when this decision was taken. It has since
**passed** with 0.9.67, as has the full validation cycle
(`just validate`); both were recorded on 2026-12-22.
