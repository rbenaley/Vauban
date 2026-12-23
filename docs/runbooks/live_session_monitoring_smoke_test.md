# Runbook -- Live session monitoring smoke test

> Manual validation after shipping the **live view of SSH and RDP
> sessions** (crates **0.9.67+**): an announced, passive view fanned
> out inside `vauban-web`, a ticket and a reason, four audit events,
> and a complete picture on request in `vauban-proxy-rdp`. CI covers
> the router, the hub and both proxies' messages with mocks; staging
> proves real targets, real browsers, real sandboxing and the WORM
> journal.
>
> Audience: release / staging operators.
> Severity: **BLOCKING for relying on the feature in production.**
> 0.9.67 ships with `[live_observation] enabled = true` in every
> configuration file. Until A-K have passed on your platform, set
> `enabled = false` on production instances.
>
> Status at 0.9.67: **passed on FreeBSD**, recorded on 2026-12-22 (see
> [Result](#result)). The full validation cycle (`just validate`)
> passed as well. Record later runs the same way.

Related:

- [Live Session Monitoring Architecture 1.0](../technical/Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md)
- [ADR 014](../adr/014-live-session-monitoring.md)
- [Live Session Monitoring User Guide](../user/Vauban_Live_Session_Monitoring_User_Guide_EN.md)
- [Adversarial review](adversarial_review.md)
- Lints: `pkg/check-live-observation-docs.sh`, the `check_*.sh` of
  `vauban-web/scripts/`

## Automated prerequisites

The database-backed suites share one test database: run them in
series, and never two runs at once.

```bash
rtk cargo fmt --all -- --check
rtk cargo clippy --workspace --all-targets --all-features -- -D warnings
bash pkg/check-live-observation-docs.sh
rtk cargo test -p shared
rtk cargo test -p vauban-proxy-rdp display_sync
rtk cargo test --all-features -p vauban-access -- observe --test-threads=1
rtk cargo test --all-features -p vauban-web --lib -- live_observation handlers::websocket
( ulimit -n 256; rtk cargo test --all-features -p vauban-web --test integration_tests -- live_observation --test-threads=1 )
# hand-off:
just validate
```

The integration tests run under `ulimit -n 256` on purpose: a
descriptor leaked per view shows up there.

## Lab prerequisites

- Binaries **0.9.67+** coordinated, on FreeBSD (Capsicum), installed
  from the package built by `pkg/build-pkg.sh`.
- `vauban-audit` running, with a journal you can verify.
- `[live_observation] enabled = true`, other keys at their defaults
  unless a step says otherwise.
- One SSH asset with `vim`, `top` and `less`; one RDP asset.
- Accounts: U1 (plain user, owner of the sessions), O1 and O2
  (staff, operators), S1 (a role with `sessions:supervise` and
  without `sessions:observe`, from a custom policy), A1 (superuser).
- Two browsers on two workstations at least; one browser without
  H.264 WebCodecs support if available.
- Ability to read web, access, audit and proxy-rdp logs.

## A -- Switch and start-up

1. With `enabled = false`: no **View Session** button for anybody;
   `GET /sessions/{uuid}/live` answers 404 for A1; the socket
   `/ws/sessions/{uuid}/live` answers 404.
2. With `max_observers_per_session = 0`: expect `vauban-web` to stop
   at start-up with a message naming the key.
3. With `enabled = true`: `vauban-web` starts inside its sandbox
   (`procstat -C` shows capability mode). No new process, no new
   listening port (`sockstat -l` unchanged).

Pass: off means nothing exists; a bad value stops the boot; on adds
no process and no port.

## B -- Who sees the button

1. U1 opens an SSH session. As O1, open **Active Sessions**: **View
   Session** is left of **Disconnect** on that row.
2. As U1: no button on any row.
3. As S1: no button; the URL of the page typed by hand answers 403.
4. Open an SFTP, SQL, MCP or IACS session: no button on those rows
   for anybody, and the URL typed by hand does not render.

Pass: the button and the pages follow the two permissions and the
protocol.

## C -- SSH, the nominal view

1. As U1, in the SSH session, run `vim /etc/hosts` and leave it open.
2. As O1, click **View Session**. Submit an empty reason, then a
   three-letter one: both refused with a message. Type a real one.
3. Expect, in this order: the banner "An operator is watching this
   session" in U1's terminal; then **LIVE** on O1's page with
   the `vim` screen, colours and cursor in place.
4. As U1, type in `vim`, quit, run `top`, resize the browser window.
   Expect O1's view to follow each change, at U1's terminal size.
5. As O1, type on the keyboard, click, paste, press Ctrl-C in the
   view. Expect nothing in U1's session.
6. As U1, go fullscreen. Expect the banner still visible.
7. As O1, click **Fullscreen**. Expect the whole screen of U1,
   enlarged with its proportions kept, the state of the view in a
   corner, and no change of U1's terminal size. Leave with **Esc**.
8. As O1, compare the duration in the bar with **Connected At**:
   it advances every second and matches.
9. As O1, click **Stop Viewing**. Expect the banner to disappear and
   U1's session to go on.
10. Print a prompt with emoji and accented letters (`echo "🚀 déjà ✅"`)
    before O1 opens a new view. Expect O1's cursor at the same place
    as U1's after the next output.
11. As U1, run `du /` (or `find /`) for at least 30 seconds, then
    press Ctrl-C. Expect O1's view to scroll with U1's terminal, to
    show the prompt within a second of U1's, and to say **LIVE**.
12. Do it again with O1's tab in the background for 10 seconds. Back on
    the tab, expect the current output within a few seconds.

Pass: announced before shown; faithful; passive; the owner is not
disturbed.

## D -- RDP

Repeat C3 to C9 on the RDP asset for each of:

1. A still desktop (nothing moves): the view must show the desktop
   within a few seconds, not a blank canvas.
2. A moving desktop (a video, a dragged window).
3. The owner's browser in AVC420; then in AVC444
   (`[rdp] video_encoding = "avc444"`); then in PNG mode.
4. O1 in a browser without H.264 support while U1 uses video: expect
   an explicit message for O1, and no change of U1's mode.
5. As O1, move the mouse, click, type, turn the wheel over the view.
   Expect nothing in U1's desktop.

Pass: a complete picture arrives in every mode, including on a still
desktop; the view never acts.

## E -- Several operators

1. O1 and O2 watch the same session. Expect "2 operators are watching
   this session", then one operator when one leaves, then no banner.
2. With `max_observers_per_session = 1`: the second operator is
   refused with a message, before anything is shown.
3. Five operators arrive within a second on one RDP session. In the
   log of `vauban-proxy-rdp`, count the complete pictures: far fewer
   than five, never two within 500 ms.

Pass: the count is exact; the bounds hold; no encoding storm.

## F -- The owner's page

1. Keep a terminal page of U1 loaded from the previous version (or
   block the banner script in the developer tools). As O1, try to
   watch: refused with "could not display the observation notice";
   nothing shown; a `SessionObservationDenied` in the journal.
2. U1 reloads the page; O1 watches normally.
3. While O1 watches, cut U1's network. Expect O1's view to say
   paused, then to end with "The session has ended".
4. While O1 watches, U1 opens the same session in a second tab.
   Expect O1's view to end, and no output shown to O1 that U1's new
   page did not announce.

Pass: an old page blocks the view instead of leaving it unannounced;
3 and 4 behave as the limits of the architecture document say.

## G -- Cuts

While O1 watches, each in turn:

1. O1 logs out in another tab: the view ends at once ("login session
   has expired").
2. A1 removes O1's staff role: the view ends within 30 seconds
   ("no longer hold the right").
3. A1 disables the access rule under which U1 opened the session:
   U1's session is cut by AccessGuard, and O1's view ends.
4. A1 disconnects U1's session from Active Sessions: the view ends
   ("The session has ended").
5. O1 clicks **Disconnect Session** in the view. Cancel the confirmation: nothing happens.
   Confirm: U1's session closes and the view ends ("The session has
   ended"). With a custom policy that gives O1 `sessions:observe`
   without `sessions:write`, the button is absent.
6. With `max_duration_seconds = 60`: the view ends after a minute.
7. Stop PostgreSQL for 45 seconds: O1's view ends ("could not be
   re-checked"); U1's session goes on.
8. O1 is logged in from two browsers and watches from the first. From
   the second, O1 revokes the first in My Login Sessions: the view
   ends at once ("login session has expired").

Pass: every cut ends the view; a check that cannot be answered ends
it; the owner's session survives 7.

## H -- Journal

1. Stop `vauban-audit`. As O1, try to watch: refused with "audit
   journal is unavailable"; no banner ever shown to U1.
2. Start it again. Watch and stop.
3. Verify the journal cryptographically with the audit verifier.
   Expect one `SessionObservationStarted` and one
   `SessionObservationStopped` with the same `observation_id`, the
   reason typed, O1 as the user, U1 and the asset in the body; a
   `Revoked` for G1, G2 and G7; a `Denied` for F1. H1 leaves no
   event (the journal was down): its trace is the refusal in the log
   of `vauban-web`.
4. Search the access logs of the reverse proxy and of `vauban-web`
   for the ticket (64 hexadecimal digits after
   `vauban-live.ticket.`) and for the reason: neither appears in a
   URL.

Pass: no journal, no view; every view has its two events; no secret
and no reason in a URL.

## I -- Recordings

1. Watch a recorded SSH session and a recorded RDP session from
   start to end of the view, then let U1 close them.
2. Replay both recordings in full. Expect them complete and
   playable, including the RDP segments around each arrival of an
   operator (a forced key frame is written there).
3. Watch a session that is not recorded. Expect it to stay not
   recorded.

Pass: watching neither damages a recording nor creates one.

## J -- Load and resources

1. Note the resident memory and the open descriptors of `vauban-web`
   (`procstat -f`, `procstat -r`).
2. Open and close 200 views in a loop over ten minutes, on SSH and
   RDP, with up to the configured number at once.
3. In one view, let the owner run `yes` for a minute while the
   operator's browser is throttled to a slow link. Expect the
   operator to be dropped ("too slow"), and the owner's terminal to
   stay fluid.
4. Compare with step 1 a minute after the last view closed.

Pass: memory and descriptors are back; a slow operator never slows
the owner.

## K -- Review

Run the [adversarial review](adversarial_review.md) on the release,
with these targets: the socket of the operator as an input channel;
the ticket outside its page; the acknowledgement forged from another
socket; a view kept through a withdrawn right; the banner hidden; the
output of a hostile host as a load on `vauban-web`.

A source review was done on 2026-12-21, before the release. It found
six points: the memory and time a hostile output could cost, the
refusals journaled for random sessions, a re-check that never answers,
a logout while a view opens, a login replaced by a new one, and an end
missing from the journal after a crash. The first five are corrected
and tested, except the password reset from the command line; that and
the last one are limits stated in §13.3 of the architecture document.
Repeat the review on the packaged release.

## Result

| Section | Date | Platform | Result | By |
|---------|------|----------|--------|----|
| A | 2026-12-22 | FreeBSD | passed | |
| B | 2026-12-22 | FreeBSD | passed | |
| C | 2026-12-22 | FreeBSD | passed (steps 1 to 10; 11 and 12 added later, not run yet) | |
| D | 2026-12-22 | FreeBSD | passed | |
| E | 2026-12-22 | FreeBSD | passed | |
| F | 2026-12-22 | FreeBSD | passed | |
| G | 2026-12-22 | FreeBSD | passed (step 8 in a later run, after its fix) | |
| H | 2026-12-22 | FreeBSD | passed | |
| I | 2026-12-22 | FreeBSD | passed | |
| J | 2026-12-22 | FreeBSD | passed | |
| K | 2026-12-22 | FreeBSD | passed | |
