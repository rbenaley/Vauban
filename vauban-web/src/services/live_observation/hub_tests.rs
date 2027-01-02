//! Unit, property and concurrency tests of the hub.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use proptest::prelude::*;

fn config() -> LiveObservationConfig {
    LiveObservationConfig {
        enabled: true,
        ..LiveObservationConfig::default()
    }
}

fn hub() -> LiveObservationHub {
    LiveObservationHub::new(&config())
}

fn request(session: Uuid, operator: Uuid, auth_session: Uuid) -> TicketRequest {
    TicketRequest {
        session,
        operator,
        auth_session,
        reason: "Incident INC-4821".to_owned(),
    }
}

/// Ticket, redeem and join in one step.
fn join(hub: &LiveObservationHub, session: Uuid, operator: Uuid) -> ObserverHandle {
    try_join(hub, session, operator).expect("join")
}

fn try_join(
    hub: &LiveObservationHub,
    session: Uuid,
    operator: Uuid,
) -> Result<ObserverHandle, EndCause> {
    let auth = Uuid::new_v4();
    let ticket = hub.issue_ticket(request(session, operator, auth))?;
    let admission = hub.redeem_ticket(&ticket.token, session, operator, auth)?;
    hub.join(admission)
}

/// Join, have the owner acknowledge, and open the observer.
fn live(
    hub: &LiveObservationHub,
    owner: &OwnerHandle,
    session: Uuid,
    operator: Uuid,
) -> ObserverHandle {
    let mut observer = join(hub, session, operator);
    owner.ack(observer.required_generation());
    observer.go_live().expect("go live");
    observer
}

fn drain(observer: &mut ObserverHandle) -> Vec<ObserverEvent> {
    let mut events = Vec::new();
    while let Some(event) = observer.try_next_event() {
        let ended = matches!(event, ObserverEvent::Ended(_));
        events.push(event);
        if ended {
            break;
        }
    }
    events
}

struct Header {
    kind: u8,
    stream_generation: u32,
    seq: u64,
}

fn header(frame: &[u8]) -> Header {
    assert!(frame.len() >= FRAME_HEADER_LEN);
    Header {
        kind: frame[0],
        stream_generation: u32::from_le_bytes(frame[1..5].try_into().unwrap()),
        seq: u64::from_le_bytes(frame[5..13].try_into().unwrap()),
    }
}

fn frames(events: &[ObserverEvent]) -> Vec<&[u8]> {
    events
        .iter()
        .filter_map(|event| match event {
            ObserverEvent::Frame(bytes) => Some(bytes.as_ref()),
            _ => None,
        })
        .collect()
}

fn sync_json(event: &ObserverEvent) -> serde_json::Value {
    match event {
        ObserverEvent::Sync(json) => serde_json::from_str(json).unwrap(),
        other => panic!("expected a sync, got {other:?}"),
    }
}

fn notice(owner: &OwnerHandle) -> OwnerNotice {
    *owner.notice_rx.borrow()
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

#[test]
fn ticket_is_redeemed_once_by_its_operator() {
    let hub = hub();
    let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let ticket = hub.issue_ticket(request(session, operator, auth)).unwrap();
    assert_eq!(ticket.token.len(), 64);
    assert!(ticket.token.chars().all(|c| c.is_ascii_hexdigit()));

    let admission = hub
        .redeem_ticket(&ticket.token, session, operator, auth)
        .unwrap();
    assert_eq!(admission.observation_id(), ticket.observation_id);
    assert_eq!(admission.session(), session);
    assert_eq!(admission.reason(), "Incident INC-4821");
}

#[test]
fn attack_replayed_ticket_is_rejected() {
    let hub = hub();
    let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let ticket = hub.issue_ticket(request(session, operator, auth)).unwrap();
    let _first = hub
        .redeem_ticket(&ticket.token, session, operator, auth)
        .unwrap();
    assert_eq!(
        hub.redeem_ticket(&ticket.token, session, operator, auth)
            .err(),
        Some(EndCause::TicketInvalid)
    );
}

#[test]
fn attack_stolen_ticket_is_rejected_and_burned() {
    // Each case presents a genuine ticket with one field that is not the
    // one it was minted for.
    for wrong in 0..3 {
        let hub = hub();
        let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let ticket = hub.issue_ticket(request(session, operator, auth)).unwrap();
        let other = Uuid::new_v4();
        let stolen = match wrong {
            0 => hub.redeem_ticket(&ticket.token, other, operator, auth),
            1 => hub.redeem_ticket(&ticket.token, session, other, auth),
            _ => hub.redeem_ticket(&ticket.token, session, operator, other),
        };
        assert_eq!(stolen.err(), Some(EndCause::TicketInvalid), "case {wrong}");
        // Burned: the rightful operator cannot use it either, and the
        // slot it held is free again.
        assert_eq!(
            hub.redeem_ticket(&ticket.token, session, operator, auth)
                .err(),
            Some(EndCause::TicketInvalid)
        );
        assert_eq!(hub.stats(), HubStats::default(), "case {wrong}");
    }
}

#[test]
fn forged_ticket_is_rejected() {
    let hub = hub();
    let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let _real = hub.issue_ticket(request(session, operator, auth)).unwrap();
    for forged in ["", "0", &"0".repeat(64), &"f".repeat(64), "not-hex"] {
        assert_eq!(
            hub.redeem_ticket(forged, session, operator, auth).err(),
            Some(EndCause::TicketInvalid)
        );
    }
}

#[test]
fn limit_ticket_expires_after_its_ttl() {
    assert_eq!(TICKET_TTL, Duration::from_secs(30));
    let hub = hub();
    let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();

    let ticket = hub
        .issue_ticket_at(request(session, operator, auth), t0)
        .unwrap();
    assert!(
        hub.redeem_ticket_at(
            &ticket.token,
            session,
            operator,
            auth,
            t0 + TICKET_TTL - Duration::from_millis(1)
        )
        .is_ok()
    );

    let ticket = hub
        .issue_ticket_at(request(session, operator, auth), t0)
        .unwrap();
    assert_eq!(
        hub.redeem_ticket_at(&ticket.token, session, operator, auth, t0 + TICKET_TTL)
            .err(),
        Some(EndCause::TicketInvalid)
    );
    assert_eq!(hub.stats(), HubStats::default());
}

#[test]
fn expired_ticket_gives_its_slot_back() {
    let mut cfg = config();
    cfg.max_observations_per_operator = 1;
    let hub = LiveObservationHub::new(&cfg);
    let (session, operator, auth) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();
    let _abandoned = hub
        .issue_ticket_at(request(session, operator, auth), t0)
        .unwrap();
    assert_eq!(
        hub.issue_ticket_at(request(session, operator, auth), t0)
            .err(),
        Some(EndCause::QuotaOperator)
    );
    assert!(
        hub.issue_ticket_at(request(session, operator, auth), t0 + TICKET_TTL)
            .is_ok()
    );
    assert_eq!(hub.stats().tickets, 1);
    assert_eq!(hub.stats().reserved, 1);
}

#[test]
fn disabled_hub_issues_nothing_and_tracks_nothing() {
    let hub = LiveObservationHub::new(&LiveObservationConfig::default());
    assert!(!hub.enabled());
    assert_eq!(
        hub.issue_ticket(request(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()))
            .err(),
        Some(EndCause::Disabled)
    );
    assert!(hub.attach_owner(Uuid::new_v4(), Protocol::Ssh).is_none());
    assert_eq!(hub.stats(), HubStats::default());
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

#[test]
fn limit_observers_per_session() {
    let hub = hub();
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let held: Vec<ObserverHandle> = (0..3)
        .map(|_| join(&hub, session, Uuid::new_v4()))
        .collect();
    assert_eq!(
        try_join(&hub, session, Uuid::new_v4()).err(),
        Some(EndCause::QuotaSession)
    );
    drop(held);
    assert!(try_join(&hub, session, Uuid::new_v4()).is_ok());
}

#[test]
fn limit_observations_per_operator() {
    let hub = hub();
    let operator = Uuid::new_v4();
    let mut held = Vec::new();
    for _ in 0..3 {
        let session = Uuid::new_v4();
        held.push((
            hub.attach_owner(session, Protocol::Ssh).unwrap(),
            join(&hub, session, operator),
        ));
    }
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert_eq!(
        try_join(&hub, session, operator).err(),
        Some(EndCause::QuotaOperator)
    );
    // Another operator is not affected.
    assert!(try_join(&hub, session, Uuid::new_v4()).is_ok());
}

#[test]
fn limit_total_observations() {
    let mut cfg = config();
    cfg.max_total_observations = 4;
    let hub = LiveObservationHub::new(&cfg);
    let mut held = Vec::new();
    for _ in 0..4 {
        let session = Uuid::new_v4();
        held.push((
            hub.attach_owner(session, Protocol::Ssh).unwrap(),
            join(&hub, session, Uuid::new_v4()),
        ));
    }
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert_eq!(
        try_join(&hub, session, Uuid::new_v4()).err(),
        Some(EndCause::QuotaTotal)
    );
    held.pop();
    assert!(try_join(&hub, session, Uuid::new_v4()).is_ok());
}

#[test]
fn refused_join_gives_its_slot_back() {
    let hub = hub();
    // No owner socket: nobody to announce the observation to.
    assert_eq!(
        try_join(&hub, Uuid::new_v4(), Uuid::new_v4()).err(),
        Some(EndCause::OwnerAbsent)
    );
    assert_eq!(hub.stats(), HubStats::default());
}

// ---------------------------------------------------------------------------
// Owner notice and acknowledgement
// ---------------------------------------------------------------------------

#[test]
fn owner_notice_counts_observers_and_returns_to_zero() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert_eq!(notice(&owner), OwnerNotice::default());

    let first = join(&hub, session, Uuid::new_v4());
    assert_eq!(
        notice(&owner),
        OwnerNotice {
            generation: 1,
            observer_count: 1
        }
    );
    let second = join(&hub, session, Uuid::new_v4());
    assert_eq!(notice(&owner).observer_count, 2);
    assert_eq!(notice(&owner).generation, 2);

    drop(first);
    assert_eq!(notice(&owner).observer_count, 1);
    drop(second);
    assert_eq!(
        notice(&owner),
        OwnerNotice {
            generation: 4,
            observer_count: 0
        }
    );
}

#[test]
fn owner_notice_json_carries_only_a_count() {
    let json = OwnerNotice {
        generation: 7,
        observer_count: 2,
    }
    .to_json();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"type": "observation_notice", "generation": 7, "observer_count": 2})
    );
}

#[tokio::test]
async fn observer_waits_for_the_owner_acknowledgement() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = join(&hub, session, Uuid::new_v4());

    let waiting = observer.wait_owner_ack(Duration::from_millis(40)).await;
    assert_eq!(waiting, Err(EndCause::OwnerClientUnsupported));

    owner.ack(observer.required_generation());
    assert_eq!(
        observer.wait_owner_ack(Duration::from_millis(40)).await,
        Ok(())
    );
}

#[tokio::test]
async fn acknowledgement_of_a_later_notice_covers_an_earlier_one() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut first = join(&hub, session, Uuid::new_v4());
    let mut second = join(&hub, session, Uuid::new_v4());
    // The page only saw the latest notice, which counts both.
    owner.ack(second.required_generation());
    assert_eq!(
        first.wait_owner_ack(Duration::from_millis(40)).await,
        Ok(())
    );
    assert_eq!(
        second.wait_owner_ack(Duration::from_millis(40)).await,
        Ok(())
    );
}

#[tokio::test]
async fn attack_stale_or_forged_acknowledgement_is_ignored() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let earlier = join(&hub, session, Uuid::new_v4());
    owner.ack(earlier.required_generation());
    drop(earlier);

    let mut observer = join(&hub, session, Uuid::new_v4());
    // Generation 1 was acknowledged before this observer existed.
    owner.ack(1);
    // A generation that was never announced.
    owner.ack(u64::MAX);
    owner.ack(observer.required_generation() + 1);
    assert_eq!(
        observer.wait_owner_ack(Duration::from_millis(40)).await,
        Err(EndCause::OwnerClientUnsupported)
    );
}

#[tokio::test]
async fn waiting_observer_learns_that_the_owner_left() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = join(&hub, session, Uuid::new_v4());
    drop(owner);
    assert_eq!(
        observer.wait_owner_ack(Duration::from_secs(5)).await,
        Err(EndCause::OwnerAbsent)
    );
}

// ---------------------------------------------------------------------------
// SSH stream
// ---------------------------------------------------------------------------

#[test]
fn attack_observer_receives_nothing_before_it_is_opened() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = join(&hub, session, Uuid::new_v4());
    owner.publish_ssh_output(b"secret before the acknowledgement");
    owner.ack(observer.required_generation());
    owner.publish_ssh_output(b"secret before the audit");
    assert!(drain(&mut observer).is_empty());
}

#[test]
fn ssh_late_joiner_gets_the_screen_then_ordered_output() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    owner.ssh_resize(40, 10);
    owner.publish_ssh_output(b"before-1\r\nbefore-2\r\n");

    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    owner.publish_ssh_output(b"after-1\r\n");
    owner.publish_ssh_output(b"after-2");

    let events = drain(&mut observer);
    let sync = sync_json(&events[0]);
    assert_eq!(sync["protocol"], "ssh");
    assert_eq!(
        (sync["cols"].as_u64(), sync["rows"].as_u64()),
        (Some(40), Some(10))
    );

    let frames = frames(&events);
    assert_eq!(frames.len(), 3);
    let snapshot = header(frames[0]);
    assert_eq!(snapshot.kind, FRAME_SSH_SNAPSHOT);
    assert_eq!(Some(snapshot.seq), sync["seq"].as_u64());
    assert_eq!(header(frames[1]).kind, FRAME_SSH_OUTPUT);
    assert_eq!(header(frames[1]).seq, snapshot.seq + 1);
    assert_eq!(header(frames[2]).seq, snapshot.seq + 2);
    assert_eq!(&frames[1][FRAME_HEADER_LEN..], b"after-1\r\n");

    // Replaying what the observer received rebuilds the owner's screen.
    let mut replica = SshScreen::new(40, 10);
    for frame in &frames {
        replica.feed(&frame[FRAME_HEADER_LEN..]);
    }
    let mut reference = SshScreen::new(40, 10);
    reference.feed(b"before-1\r\nbefore-2\r\nafter-1\r\nafter-2");
    assert_eq!(replica.snapshot(), reference.snapshot());
}

#[test]
fn ssh_resize_reaches_the_observer_in_order() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    drain(&mut observer);

    owner.publish_ssh_output(b"a");
    owner.ssh_resize(132, 43);
    owner.publish_ssh_output(b"b");

    let events = drain(&mut observer);
    let frames = frames(&events);
    assert_eq!(
        frames.iter().map(|f| header(f).kind).collect::<Vec<_>>(),
        [FRAME_SSH_OUTPUT, FRAME_SSH_RESIZE, FRAME_SSH_OUTPUT]
    );
    assert_eq!(&frames[1][FRAME_HEADER_LEN..], [132, 0, 43, 0]);
}

#[test]
fn attack_slow_observer_is_dropped_alone() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut slow = live(&hub, &owner, session, Uuid::new_v4());
    let mut reader = live(&hub, &owner, session, Uuid::new_v4());
    drain(&mut reader);

    // The slow observer never reads. The owner keeps publishing: each
    // call returns at once, whatever the observers do.
    let started = Instant::now();
    for i in 0..(OBSERVER_QUEUE_FRAMES + 50) {
        owner.publish_ssh_output(format!("line {i}\r\n").as_bytes());
        // The reader keeps up.
        while reader.try_next_event().is_some() {}
    }
    assert!(started.elapsed() < Duration::from_secs(5));

    assert!(matches!(
        drain(&mut slow).last(),
        Some(ObserverEvent::Ended(EndCause::SlowObserver))
    ));
    owner.publish_ssh_output(b"still flowing");
    let events = drain(&mut reader);
    assert_eq!(frames(&events).len(), 1);
    // The owner's page now shows one observer.
    assert_eq!(notice(&owner).observer_count, 1);
}

#[test]
fn limit_observer_queue_bytes() {
    assert_eq!(OBSERVER_QUEUE_FRAMES, 512);
    assert_eq!(OBSERVER_QUEUE_MAX_BYTES, 8 * 1024 * 1024);
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    owner.rdp_mode(true, false);
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    let big = vec![0u8; 1024 * 1024];
    for _ in 0..9 {
        owner.publish_rdp_video(true, 1920, 1080, &big);
    }
    assert!(matches!(
        drain(&mut observer).last(),
        Some(ObserverEvent::Ended(EndCause::SlowObserver))
    ));
    drop(observer);
    assert_eq!(hub.stats().memory_bytes, 0);
}

#[test]
fn limit_memory_budget_drops_the_observer_not_the_owner() {
    let mut cfg = config();
    cfg.max_memory_bytes = 1024 * 1024;
    let hub = LiveObservationHub::new(&cfg);
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    owner.rdp_mode(true, false);
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    let frame = vec![0u8; 600 * 1024];
    owner.publish_rdp_video(true, 800, 600, &frame);
    owner.publish_rdp_video(false, 800, 600, &frame);
    assert!(matches!(
        drain(&mut observer).last(),
        Some(ObserverEvent::Ended(EndCause::MemoryLimit))
    ));
    assert!(hub.stats().memory_bytes <= 1024 * 1024);
    drop(observer);
    assert_eq!(hub.stats().memory_bytes, 0);
}

#[test]
fn ssh_screen_is_charged_to_the_memory_budget() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert_eq!(
        hub.stats().memory_bytes,
        ssh_screen::memory_estimate(ssh_screen::DEFAULT_COLS, ssh_screen::DEFAULT_ROWS)
    );
    owner.ssh_resize(200, 50);
    assert_eq!(
        hub.stats().memory_bytes,
        ssh_screen::memory_estimate(200, 50)
    );
    drop(owner);
    assert_eq!(hub.stats(), HubStats::default());
}

#[test]
fn attack_huge_terminals_cannot_end_the_views_of_other_sessions() {
    // The owner of a terminal chooses its size. A few very large ones
    // must not leave the observers of other sessions without room for
    // a frame.
    let mut cfg = config();
    cfg.max_memory_bytes = 16 * 1024 * 1024;
    let hub = LiveObservationHub::new(&cfg);
    let watched = Uuid::new_v4();
    let owner = hub.attach_owner(watched, Protocol::Rdp).unwrap();
    owner.rdp_mode(true, false);
    let mut observer = live(&hub, &owner, watched, Uuid::new_v4());

    let greedy: Vec<OwnerHandle> = (0..8)
        .map(|_| {
            let handle = hub.attach_owner(Uuid::new_v4(), Protocol::Ssh).unwrap();
            handle.ssh_resize(ssh_screen::MAX_COLS, ssh_screen::MAX_ROWS);
            handle
        })
        .collect();
    // The terminal states stay inside their half of the budget.
    assert!(hub.stats().memory_bytes <= 8 * 1024 * 1024);

    owner.publish_rdp_video(true, 800, 600, &vec![0u8; 512 * 1024]);
    let events = drain(&mut observer);
    assert_eq!(frames(&events).len(), 1);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, ObserverEvent::Ended(_)))
    );
    drop((greedy, observer, owner));
    assert_eq!(hub.stats(), HubStats::default());
}

#[test]
fn terminal_without_memory_is_rejected_not_shown_blank() {
    // One terminal fits in the pool, at its default size only.
    let mut cfg = config();
    cfg.max_memory_bytes = 1024 * 1024;
    let hub = LiveObservationHub::new(&cfg);
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    owner.publish_ssh_output(b"visible to the owner");
    owner.ssh_resize(ssh_screen::MAX_COLS, ssh_screen::MAX_ROWS);
    // The state is lost and its memory given back.
    assert_eq!(hub.stats().memory_bytes, 0);
    // A later, smaller size does not bring back a screen nobody kept.
    owner.ssh_resize(80, 24);
    owner.publish_ssh_output(b"more");
    assert_eq!(hub.stats().memory_bytes, 0);

    let mut observer = join(&hub, session, Uuid::new_v4());
    owner.ack(observer.required_generation());
    assert_eq!(observer.go_live(), Err(EndCause::ScreenUnavailable));
    assert!(frames(&drain(&mut observer)).is_empty());

    // A session attached when the pool is full is in the same case.
    let default_size =
        ssh_screen::memory_estimate(ssh_screen::DEFAULT_COLS, ssh_screen::DEFAULT_ROWS);
    let fitting: Vec<OwnerHandle> = (0..(512 * 1024 / default_size))
        .map(|_| hub.attach_owner(Uuid::new_v4(), Protocol::Ssh).unwrap())
        .collect();
    assert_eq!(hub.stats().memory_bytes, fitting.len() * default_size);
    let late = Uuid::new_v4();
    let late_owner = hub.attach_owner(late, Protocol::Ssh).unwrap();
    let mut late_observer = join(&hub, late, Uuid::new_v4());
    late_owner.ack(late_observer.required_generation());
    assert_eq!(late_observer.go_live(), Err(EndCause::ScreenUnavailable));
}

#[test]
fn attack_going_live_without_the_acknowledgement_is_rejected() {
    // The socket loop waits for the acknowledgement before it opens
    // the stream. The hub refuses on its own if it did not.
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    owner.publish_ssh_output(b"secret");
    let mut observer = join(&hub, session, Uuid::new_v4());
    assert_eq!(observer.go_live(), Err(EndCause::OwnerClientUnsupported));
    owner.publish_ssh_output(b"more");
    assert!(frames(&drain(&mut observer)).is_empty());
    // An acknowledgement of an older notice is not enough either.
    owner.ack(observer.required_generation() - 1);
    assert_eq!(observer.go_live(), Err(EndCause::OwnerClientUnsupported));
    owner.ack(observer.required_generation());
    assert_eq!(observer.go_live(), Ok(()));
}

// ---------------------------------------------------------------------------
// Owner detached, reattached, replaced
// ---------------------------------------------------------------------------

#[test]
fn owner_detached_pauses_then_reattach_needs_a_new_acknowledgement() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    owner.publish_ssh_output(b"one");
    let first_generation = header(frames(&drain(&mut observer))[0]).stream_generation;

    drop(owner);
    assert!(matches!(drain(&mut observer)[..], [ObserverEvent::Paused]));
    assert!(!observer.owner_attached());

    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert!(observer.owner_attached());
    let announced = notice(&owner);
    assert_eq!(announced.observer_count, 1);

    // The new page has not shown the notice yet: nothing is streamed.
    owner.publish_ssh_output(b"not yet");
    assert!(drain(&mut observer).is_empty());

    owner.ack(announced.generation);
    owner.publish_ssh_output(b"again");
    let events = drain(&mut observer);
    let sync = sync_json(&events[0]);
    assert_eq!(
        sync["stream_generation"].as_u64(),
        Some(u64::from(first_generation) + 1)
    );
    let frames = frames(&events);
    assert_eq!(header(frames[0]).kind, FRAME_SSH_SNAPSHOT);
    assert_eq!(&frames[1][FRAME_HEADER_LEN..], b"again");
}

#[test]
fn second_owner_socket_takes_over_and_the_first_is_ignored() {
    let hub = hub();
    let session = Uuid::new_v4();
    let first_tab = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut observer = live(&hub, &first_tab, session, Uuid::new_v4());
    drain(&mut observer);

    let second_tab = hub.attach_owner(session, Protocol::Ssh).unwrap();
    assert!(matches!(drain(&mut observer)[..], [ObserverEvent::Paused]));

    // The first tab no longer owns the stream: nothing it does counts.
    first_tab.publish_ssh_output(b"from the old tab");
    first_tab.ack(notice(&second_tab).generation);
    first_tab.session_ended();
    assert!(drain(&mut observer).is_empty());
    drop(first_tab);
    assert!(observer.owner_attached());

    second_tab.ack(notice(&second_tab).generation);
    second_tab.publish_ssh_output(b"from the new tab");
    let events = drain(&mut observer);
    assert_eq!(
        &frames(&events).last().unwrap()[FRAME_HEADER_LEN..],
        b"from the new tab"
    );
}

#[test]
fn session_end_stops_every_observer_and_clears_the_notice() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut live_one = live(&hub, &owner, session, Uuid::new_v4());
    let mut pending = join(&hub, session, Uuid::new_v4());

    owner.session_ended();
    assert!(matches!(
        drain(&mut live_one).last(),
        Some(ObserverEvent::Ended(EndCause::SessionEnded))
    ));
    assert!(matches!(
        drain(&mut pending).last(),
        Some(ObserverEvent::Ended(EndCause::SessionEnded))
    ));
    assert_eq!(notice(&owner).observer_count, 0);
    assert_eq!(pending.go_live(), Err(EndCause::SessionEnded));
    assert_eq!(
        try_join(&hub, session, Uuid::new_v4()).err(),
        Some(EndCause::SessionEnded)
    );

    drop((owner, live_one, pending));
    assert_eq!(hub.stats(), HubStats::default());
}

#[test]
fn hub_end_session_is_the_immediate_cut_for_a_terminated_session() {
    let hub = hub();
    let session = Uuid::new_v4();
    let other = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    let other_owner = hub.attach_owner(other, Protocol::Rdp).unwrap();
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    let mut untouched = live(&hub, &other_owner, other, Uuid::new_v4());

    hub.end_session(session, EndCause::SessionEnded);
    hub.end_session(Uuid::new_v4(), EndCause::SessionEnded);

    assert!(matches!(
        drain(&mut observer).last(),
        Some(ObserverEvent::Ended(EndCause::SessionEnded))
    ));
    assert!(
        !drain(&mut untouched)
            .iter()
            .any(|e| matches!(e, ObserverEvent::Ended(_)))
    );
}

#[test]
fn end_operator_stops_only_that_operator() {
    let hub = hub();
    let (revoked, kept) = (Uuid::new_v4(), Uuid::new_v4());
    let session_a = Uuid::new_v4();
    let session_b = Uuid::new_v4();
    let owner_a = hub.attach_owner(session_a, Protocol::Ssh).unwrap();
    let owner_b = hub.attach_owner(session_b, Protocol::Ssh).unwrap();
    let mut revoked_a = live(&hub, &owner_a, session_a, revoked);
    let mut revoked_b = live(&hub, &owner_b, session_b, revoked);
    let mut kept_a = live(&hub, &owner_a, session_a, kept);

    hub.end_operator(revoked, EndCause::PermissionRevoked);

    for observer in [&mut revoked_a, &mut revoked_b] {
        assert!(matches!(
            drain(observer).last(),
            Some(ObserverEvent::Ended(EndCause::PermissionRevoked))
        ));
    }
    owner_a.publish_ssh_output(b"x");
    assert!(
        !drain(&mut kept_a)
            .iter()
            .any(|e| matches!(e, ObserverEvent::Ended(_)))
    );
    assert_eq!(notice(&owner_a).observer_count, 1);
    assert_eq!(notice(&owner_b).observer_count, 0);
}

// ---------------------------------------------------------------------------
// RDP stream
// ---------------------------------------------------------------------------

#[test]
fn rdp_video_observer_starts_on_a_key_frame() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    owner.rdp_mode(true, true);
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    assert_eq!(*owner.sync_rx.borrow(), 1, "a complete picture was asked");

    // A decoder cannot start on a delta frame, nor on the chroma stream.
    owner.publish_rdp_video(false, 1280, 720, b"delta-1");
    owner.publish_rdp_aux(b"aux-1");
    owner.publish_rdp_video(true, 1280, 720, b"key");
    owner.publish_rdp_aux(b"aux-key");
    owner.publish_rdp_video(false, 1280, 720, b"delta-2");

    let events = drain(&mut observer);
    let sync = sync_json(&events[0]);
    assert_eq!(sync["protocol"], "rdp");
    assert_eq!(sync["video"], true);
    assert_eq!(sync["avc444"], true);
    let frames = frames(&events);
    assert_eq!(
        frames
            .iter()
            .map(|f| &f[FRAME_HEADER_LEN..])
            .collect::<Vec<_>>(),
        [&b"key"[..], b"aux-key", b"delta-2"]
    );
    assert_eq!(
        frames.iter().map(|f| header(f).kind).collect::<Vec<_>>(),
        [FRAME_RDP_VIDEO, FRAME_RDP_VIDEO_AUX, FRAME_RDP_VIDEO]
    );
    let first = header(frames[0]).seq;
    assert_eq!(header(frames[1]).seq, first + 1);
    assert_eq!(header(frames[2]).seq, first + 2);
}

#[test]
fn rdp_png_observer_starts_on_its_own_picture() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    // A picture asked earlier, for nobody still here.
    let earlier = live(&hub, &owner, session, Uuid::new_v4());
    drop(earlier);
    let stale_sync = *owner.sync_rx.borrow();

    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    let wanted_sync = *owner.sync_rx.borrow();
    assert_eq!(wanted_sync, stale_sync + 1);

    owner.publish_rdp_region(b"region before the picture");
    owner.publish_rdp_tile(stale_sync, true, b"tile of the earlier picture");
    owner.publish_rdp_tile(wanted_sync, false, b"tile-1");
    owner.publish_rdp_tile(wanted_sync, true, b"tile-2");
    owner.publish_rdp_region(b"region after");

    let events = drain(&mut observer);
    assert_eq!(sync_json(&events[0])["video"], false);
    let frames = frames(&events);
    assert_eq!(
        frames.iter().map(|f| header(f).kind).collect::<Vec<_>>(),
        [FRAME_RDP_TILE, FRAME_RDP_TILE, FRAME_RDP_REGION]
    );
    // Tile body: one flag byte (last), then the tile.
    assert_eq!(&frames[0][FRAME_HEADER_LEN..], b"\x00tile-1");
    assert_eq!(&frames[1][FRAME_HEADER_LEN..], b"\x01tile-2");
}

#[test]
fn rdp_mode_change_gives_every_observer_a_new_start() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    let sync_before = *owner.sync_rx.borrow();
    owner.publish_rdp_tile(sync_before, true, b"tile");
    let before = drain(&mut observer);
    let generation_before = sync_json(&before[0])["stream_generation"].as_u64().unwrap();

    // The owner's page negotiates video: PNG tiles mean nothing any more.
    owner.rdp_mode(true, false);
    owner.rdp_mode(true, false);
    assert_eq!(*owner.sync_rx.borrow(), sync_before + 1, "asked once");
    owner.publish_rdp_video(false, 800, 600, b"delta");
    owner.publish_rdp_video(true, 800, 600, b"key");

    let events = drain(&mut observer);
    let sync = sync_json(&events[0]);
    assert_eq!(sync["video"], true);
    assert_eq!(
        sync["stream_generation"].as_u64(),
        Some(generation_before + 1)
    );
    assert_eq!(frames(&events).len(), 1);
}

#[test]
fn rdp_desktop_resize_is_reported_and_resynchronised() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Rdp).unwrap();
    owner.rdp_mode(true, false);
    let mut observer = live(&hub, &owner, session, Uuid::new_v4());
    owner.publish_rdp_video(true, 800, 600, b"key");
    drain(&mut observer);

    owner.rdp_desktop_resize(1024, 768);
    let events = drain(&mut observer);
    let sync = sync_json(&events[0]);
    assert_eq!(
        (sync["width"].as_u64(), sync["height"].as_u64()),
        (Some(1024), Some(768))
    );
}

// ---------------------------------------------------------------------------
// Denied audit limiter
// ---------------------------------------------------------------------------

#[test]
fn limit_denied_audit_once_per_interval_per_operator() {
    assert_eq!(DENIED_AUDIT_MIN_INTERVAL, Duration::from_secs(10));
    let hub = hub();
    let (noisy, quiet, session) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();
    assert!(hub.allow_denied_audit_at(noisy, session, t0));
    for ms in [0, 1, 5_000, 9_999] {
        assert!(!hub.allow_denied_audit_at(noisy, session, t0 + Duration::from_millis(ms)));
    }
    assert!(hub.allow_denied_audit_at(quiet, session, t0));
    assert!(hub.allow_denied_audit_at(noisy, session, t0 + DENIED_AUDIT_MIN_INTERVAL));
}

#[test]
fn attack_refusal_on_one_session_does_not_hide_one_on_another() {
    // A harmless refusal must not buy ten seconds of unjournaled
    // attempts against another session.
    let hub = hub();
    let (operator, decoy, target) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();
    assert!(hub.allow_denied_audit_at(operator, decoy, t0));
    assert!(hub.allow_denied_audit_at(operator, target, t0));
    assert!(!hub.allow_denied_audit_at(operator, target, t0));
}

#[test]
fn attack_random_sessions_neither_flood_nor_silence_the_denied_journal() {
    let hub = hub();
    let (noisy, other) = (Uuid::new_v4(), Uuid::new_v4());
    let t0 = Instant::now();
    // One account names a new session at every attempt.
    let written = (0..10_000)
        .filter(|_| hub.allow_denied_audit_at(noisy, Uuid::new_v4(), t0))
        .count();
    assert_eq!(written, DENIED_AUDIT_MAX_PER_OPERATOR);
    assert_eq!(lock(&hub.inner.denied_audit).len(), 1);
    // The refusals of the others are journaled all the same.
    assert!(hub.allow_denied_audit_at(other, Uuid::new_v4(), t0));
    // And its own again once the interval is over.
    assert!(hub.allow_denied_audit_at(noisy, Uuid::new_v4(), t0 + DENIED_AUDIT_MIN_INTERVAL));
}

/// The remote host prints what costs the emulator most. The owner and
/// the operator already there lose nothing; nobody can join; the memory
/// charged for the screen is given back.
#[test]
fn attack_costly_output_ends_the_tracking_not_the_session() {
    let hub = hub();
    let session = Uuid::new_v4();
    let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let mut early = live(&hub, &owner, session, Uuid::new_v4());
    drain(&mut early);
    assert!(hub.inner.screens.used.load(Ordering::Acquire) > 0);

    let hostile = "x\x1b[65535b".repeat(4096);
    owner.publish_ssh_output(hostile.as_bytes());
    owner.publish_ssh_output(b"after");
    let events = drain(&mut early);
    assert_eq!(
        frames(&events).len(),
        2,
        "the bytes still reach the operator"
    );
    assert_eq!(hub.inner.screens.used.load(Ordering::Acquire), 0);

    let mut late = join(&hub, session, Uuid::new_v4());
    owner.ack(late.required_generation());
    assert_eq!(late.go_live(), Err(EndCause::ScreenUnavailable));
}

#[test]
fn limit_denied_audit_memory_is_bounded() {
    let hub = hub();
    let t0 = Instant::now();
    for _ in 0..(DENIED_AUDIT_MAX_ENTRIES * 2) {
        hub.allow_denied_audit_at(Uuid::new_v4(), Uuid::new_v4(), t0);
    }
    assert_eq!(
        lock(&hub.inner.denied_audit).len(),
        DENIED_AUDIT_MAX_ENTRIES
    );
    // Entries older than the interval are purged once the map is full.
    assert!(hub.allow_denied_audit_at(
        Uuid::new_v4(),
        Uuid::new_v4(),
        t0 + DENIED_AUDIT_MIN_INTERVAL
    ));
    assert!(lock(&hub.inner.denied_audit).len() <= DENIED_AUDIT_MAX_ENTRIES);
}

// ---------------------------------------------------------------------------
// Concurrency
// ---------------------------------------------------------------------------

/// Observers come and go from many tasks while the owner publishes. At
/// the end nothing is left: no slot, no ticket, no byte, and the owner's
/// page shows zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_concurrent_observers_leave_nothing_behind() {
    let mut cfg = config();
    cfg.max_observers_per_session = 16;
    cfg.max_observations_per_operator = 16;
    cfg.max_total_observations = 64;
    let hub = LiveObservationHub::new(&cfg);
    let session = Uuid::new_v4();
    let owner = Arc::new(hub.attach_owner(session, Protocol::Ssh).unwrap());

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let publisher = {
        let owner = Arc::clone(&owner);
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            let mut i = 0u64;
            while !stop.load(Ordering::Acquire) {
                owner.publish_ssh_output(format!("line {i}\r\n").as_bytes());
                // The owner's page acknowledges whatever was announced.
                let generation = owner.notice_rx.borrow().generation;
                owner.ack(generation);
                i += 1;
                if i.is_multiple_of(16) {
                    tokio::task::yield_now().await;
                }
            }
        })
    };

    let mut observers = Vec::new();
    for _ in 0..12 {
        let hub = hub.clone();
        observers.push(tokio::spawn(async move {
            for _ in 0..20 {
                let Ok(mut observer) = try_join(&hub, session, Uuid::new_v4()) else {
                    tokio::task::yield_now().await;
                    continue;
                };
                if observer
                    .wait_owner_ack(Duration::from_secs(5))
                    .await
                    .is_err()
                    || observer.go_live().is_err()
                {
                    continue;
                }
                let mut last: Option<(u32, u64)> = None;
                for _ in 0..30 {
                    let event =
                        tokio::time::timeout(Duration::from_millis(20), observer.next_event())
                            .await;
                    match event {
                        Ok(ObserverEvent::Frame(frame)) => {
                            let h = header(&frame);
                            if let Some((generation, seq)) = last
                                && generation == h.stream_generation
                                && h.kind != FRAME_SSH_SNAPSHOT
                            {
                                assert_eq!(h.seq, seq + 1, "gap in the stream");
                            }
                            last = Some((h.stream_generation, h.seq));
                        }
                        Ok(ObserverEvent::Ended(_)) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
        }));
    }
    for task in observers {
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("an observer task hung")
            .unwrap();
    }
    stop.store(true, Ordering::Release);
    publisher.await.unwrap();

    assert_eq!(owner.notice_rx.borrow().observer_count, 0);
    drop(owner);
    assert_eq!(hub.stats(), HubStats::default());
}

/// The session ends while observers are joining: each either never got
/// in or is told the session ended; none is left attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_session_end_races_with_joins() {
    for _ in 0..50 {
        let hub = hub();
        let session = Uuid::new_v4();
        let owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
        let joiners: Vec<_> = (0..3)
            .map(|_| {
                let hub = hub.clone();
                tokio::spawn(async move {
                    let Ok(mut observer) = try_join(&hub, session, Uuid::new_v4()) else {
                        return;
                    };
                    let _ = observer.wait_owner_ack(Duration::from_millis(200)).await;
                    if observer.go_live().is_ok() {
                        loop {
                            if let ObserverEvent::Ended(cause) = observer.next_event().await {
                                assert_eq!(cause, EndCause::SessionEnded);
                                break;
                            }
                        }
                    }
                })
            })
            .collect();
        tokio::task::yield_now().await;
        // Read first, then acknowledge: a borrow still held while `ack` waits
        // for the state blocks for ever against a join that announces itself.
        let generation = owner.notice_rx.borrow().generation;
        owner.ack(generation);
        owner.session_ended();
        drop(owner);
        for joiner in joiners {
            tokio::time::timeout(Duration::from_secs(5), joiner)
                .await
                .expect("an observer was left hanging")
                .unwrap();
        }
        assert_eq!(hub.stats(), HubStats::default());
    }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
    Join {
        session: usize,
        operator: usize,
    },
    Open {
        observer: usize,
    },
    Leave {
        observer: usize,
    },
    Ack {
        session: usize,
    },
    Publish {
        session: usize,
        len: usize,
    },
    Resize {
        session: usize,
        cols: u16,
        rows: u16,
    },
    Detach {
        session: usize,
    },
    Attach {
        session: usize,
    },
    End {
        session: usize,
    },
    EndOperator {
        operator: usize,
    },
    AbandonTicket {
        session: usize,
        operator: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0usize..3, 0usize..4).prop_map(|(session, operator)| Op::Join { session, operator }),
        4 => (0usize..16).prop_map(|observer| Op::Open { observer }),
        3 => (0usize..16).prop_map(|observer| Op::Leave { observer }),
        4 => (0usize..3).prop_map(|session| Op::Ack { session }),
        8 => (0usize..3, 0usize..200).prop_map(|(session, len)| Op::Publish { session, len }),
        1 => (0usize..3, any::<u16>(), any::<u16>())
            .prop_map(|(session, cols, rows)| Op::Resize { session, cols, rows }),
        2 => (0usize..3).prop_map(|session| Op::Detach { session }),
        2 => (0usize..3).prop_map(|session| Op::Attach { session }),
        1 => (0usize..3).prop_map(|session| Op::End { session }),
        1 => (0usize..4).prop_map(|operator| Op::EndOperator { operator }),
        1 => (0usize..3, 0usize..4)
            .prop_map(|(session, operator)| Op::AbandonTicket { session, operator }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Any sequence of arrivals, departures, acknowledgements, outputs,
    /// detachments and endings keeps the hub consistent:
    /// - the owner's notice counts exactly the observers of its session;
    /// - quotas are never exceeded;
    /// - an observer only ever receives bytes of its own session;
    /// - an observer receives nothing before it is opened;
    /// - frames of one stream generation are contiguous;
    /// - memory stays under the budget and returns to zero.
    #[test]
    fn prop_any_sequence_keeps_the_hub_consistent(ops in proptest::collection::vec(op(), 0..120)) {
        let cfg = config();
        let hub = LiveObservationHub::new(&cfg);
        let sessions: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
        let operators: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
        let mut owners: Vec<Option<OwnerHandle>> = sessions
            .iter()
            .map(|s| hub.attach_owner(*s, Protocol::Ssh))
            .collect();
        // (session index, handle, opened)
        let mut observers: Vec<(usize, ObserverHandle, bool)> = Vec::new();

        for op in ops {
            match op {
                Op::Join { session, operator } => {
                    if let Ok(handle) = try_join(&hub, sessions[session], operators[operator]) {
                        observers.push((session, handle, false));
                    }
                }
                Op::Open { observer } => {
                    if let Some((_, handle, opened)) = observers.get_mut(observer)
                        && !*opened
                        && handle.go_live().is_ok()
                    {
                        *opened = true;
                    }
                }
                Op::Leave { observer } => {
                    if observer < observers.len() {
                        observers.swap_remove(observer);
                    }
                }
                Op::Ack { session } => {
                    if let Some(owner) = &owners[session] {
                        // Copied first: `ack` waits for the state of the
                        // session, and must not hold the notice meanwhile.
                        let generation = owner.notice_rx.borrow().generation;
                        owner.ack(generation);
                    }
                }
                Op::Publish { session, len } => {
                    if let Some(owner) = &owners[session] {
                        // Every byte names its session.
                        owner.publish_ssh_output(&vec![b'0' + session as u8; len]);
                    }
                }
                Op::Resize { session, cols, rows } => {
                    if let Some(owner) = &owners[session] {
                        owner.ssh_resize(cols, rows);
                    }
                }
                Op::Detach { session } => owners[session] = None,
                Op::Attach { session } => {
                    owners[session] = hub.attach_owner(sessions[session], Protocol::Ssh);
                }
                Op::End { session } => hub.end_session(sessions[session], EndCause::SessionEnded),
                Op::EndOperator { operator } => {
                    hub.end_operator(operators[operator], EndCause::PermissionRevoked);
                }
                Op::AbandonTicket { session, operator } => {
                    let _ = hub.issue_ticket(request(
                        sessions[session],
                        operators[operator],
                        Uuid::new_v4(),
                    ));
                }
            }

            // Read what each observer received and check it.
            let mut still_here = Vec::new();
            for (session, mut handle, opened) in observers.drain(..) {
                let mut ended = false;
                let mut last: Option<(u32, u64)> = None;
                while let Some(event) = handle.try_next_event() {
                    match event {
                        ObserverEvent::Ended(_) => {
                            ended = true;
                            break;
                        }
                        ObserverEvent::Frame(frame) => {
                            prop_assert!(opened, "frame before the observer was opened");
                            let h = header(&frame);
                            if h.kind == FRAME_SSH_OUTPUT {
                                prop_assert!(
                                    frame[FRAME_HEADER_LEN..]
                                        .iter()
                                        .all(|b| *b == b'0' + session as u8),
                                    "bytes of another session"
                                );
                            }
                            if let Some((generation, seq)) = last
                                && generation == h.stream_generation
                                && h.kind != FRAME_SSH_SNAPSHOT
                            {
                                prop_assert_eq!(h.seq, seq + 1);
                            }
                            last = Some((h.stream_generation, h.seq));
                        }
                        ObserverEvent::Sync(_) | ObserverEvent::Paused => {
                            prop_assert!(opened, "event before the observer was opened");
                        }
                    }
                }
                if !ended {
                    still_here.push((session, handle, opened));
                }
            }
            observers = still_here;

            let stats = hub.stats();
            prop_assert_eq!(stats.observers, observers.len());
            prop_assert!(stats.reserved <= cfg.max_total_observations as usize);
            prop_assert_eq!(stats.reserved, stats.observers + stats.tickets);
            prop_assert!(stats.memory_bytes <= cfg.max_memory_bytes as usize);
            for (index, owner) in owners.iter().enumerate() {
                let on_session = observers.iter().filter(|(s, _, _)| *s == index).count();
                prop_assert!(on_session <= cfg.max_observers_per_session as usize);
                if let Some(owner) = owner {
                    prop_assert_eq!(
                        owner.notice_rx.borrow().observer_count as usize,
                        on_session
                    );
                }
            }
            for operator in &operators {
                let quota = lock(&hub.inner.quota);
                prop_assert!(
                    quota.per_operator.get(operator).copied().unwrap_or(0)
                        <= cfg.max_observations_per_operator as usize
                );
            }
        }

        drop(observers);
        drop(owners);
        let stats = hub.stats();
        prop_assert_eq!(stats.sessions, 0);
        prop_assert_eq!(stats.observers, 0);
        prop_assert_eq!(stats.memory_bytes, 0);
        prop_assert_eq!(stats.reserved, stats.tickets);
    }
}

// ---------------------------------------------------------------------------
// What the owner's loop is asked to do
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gwt_owner_loop_is_told_to_announce_then_to_fetch_a_picture() {
    // Given an RDP session in PNG mode, whose owner is attached.
    let hub = hub();
    let session = Uuid::new_v4();
    let mut owner = hub.attach_owner(session, Protocol::Rdp).unwrap();

    // When an operator starts watching.
    let mut observer = join(&hub, session, Uuid::new_v4());
    let event = tokio::time::timeout(Duration::from_secs(1), owner.next_event())
        .await
        .unwrap();

    // Then the loop is first told to announce it to the owner's page.
    let OwnerEvent::Notice(notice) = event else {
        panic!("expected a notice, got {event:?}");
    };
    assert_eq!(notice.observer_count, 1);
    assert_eq!(notice.generation, observer.required_generation());

    // And, once the page acknowledged and the observer opened, to ask
    // the proxy for a complete picture.
    owner.ack(notice.generation);
    observer.go_live().unwrap();
    let event = tokio::time::timeout(Duration::from_secs(1), owner.next_event())
        .await
        .unwrap();
    assert!(
        matches!(event, OwnerEvent::SyncRequested(id) if id > 0),
        "expected a picture request, got {event:?}"
    );
}

#[tokio::test]
async fn owner_loop_without_a_handle_is_never_woken() {
    // The feature is off: `attach_owner` gave nothing, and the arm of
    // the socket loop built on it must stay inert.
    let mut none: Option<OwnerHandle> = None;
    let woken = tokio::time::timeout(Duration::from_millis(50), next_owner_event(&mut none)).await;
    assert!(woken.is_err());
}

// ---------------------------------------------------------------------------
// Cuts scoped to a login session
// ---------------------------------------------------------------------------

/// Ticket, redeem and join with a known login session.
fn join_from(
    hub: &LiveObservationHub,
    session: Uuid,
    operator: Uuid,
    auth_session: Uuid,
) -> ObserverHandle {
    let ticket = hub
        .issue_ticket(request(session, operator, auth_session))
        .unwrap();
    let admission = hub
        .redeem_ticket(&ticket.token, session, operator, auth_session)
        .unwrap();
    hub.join(admission).unwrap()
}

fn ended_with(observer: &mut ObserverHandle) -> Option<EndCause> {
    drain(observer).into_iter().find_map(|event| match event {
        ObserverEvent::Ended(cause) => Some(cause),
        _ => None,
    })
}

#[test]
fn gwt_closing_a_login_session_ends_only_its_observations() {
    // Given one operator watching from two login sessions, and another
    // operator watching the same session.
    let hub = hub();
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let operator = Uuid::new_v4();
    let (closed, kept) = (Uuid::new_v4(), Uuid::new_v4());
    let mut from_closed = join_from(&hub, session, operator, closed);
    let mut from_kept = join_from(&hub, session, operator, kept);
    let mut other = join_from(&hub, session, Uuid::new_v4(), Uuid::new_v4());

    // When the first login session is closed.
    hub.end_auth_session(closed, EndCause::AuthExpired);

    // Then only the observation opened from it ends.
    assert_eq!(ended_with(&mut from_closed), Some(EndCause::AuthExpired));
    assert_eq!(ended_with(&mut from_kept), None);
    assert_eq!(ended_with(&mut other), None);
    assert_eq!(hub.stats().observers, 2);
}

#[test]
fn gwt_revoking_the_other_login_sessions_spares_the_kept_one() {
    let hub = hub();
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let operator = Uuid::new_v4();
    let kept = Uuid::new_v4();
    let mut from_kept = join_from(&hub, session, operator, kept);
    let mut from_other = join_from(&hub, session, operator, Uuid::new_v4());
    let mut someone_else = join_from(&hub, session, Uuid::new_v4(), Uuid::new_v4());

    hub.end_operator_except(operator, kept, EndCause::AuthExpired);

    assert_eq!(ended_with(&mut from_kept), None);
    assert_eq!(ended_with(&mut from_other), Some(EndCause::AuthExpired));
    assert_eq!(ended_with(&mut someone_else), None);
}

#[test]
fn attack_ticket_of_a_closed_login_session_is_rejected() {
    // A ticket issued just before the logout must not open a view after
    // it: the cut burns what was not redeemed yet.
    let hub = hub();
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let (operator, auth) = (Uuid::new_v4(), Uuid::new_v4());
    let ticket = hub.issue_ticket(request(session, operator, auth)).unwrap();

    hub.end_auth_session(auth, EndCause::AuthExpired);

    assert_eq!(
        hub.redeem_ticket(&ticket.token, session, operator, auth)
            .err(),
        Some(EndCause::TicketInvalid)
    );
    let stats = hub.stats();
    assert_eq!((stats.tickets, stats.reserved), (0, 0));
}

#[test]
fn attack_ticket_of_a_revoked_operator_is_rejected() {
    let hub = hub();
    let session = Uuid::new_v4();
    let _owner = hub.attach_owner(session, Protocol::Ssh).unwrap();
    let (operator, auth) = (Uuid::new_v4(), Uuid::new_v4());
    let ticket = hub.issue_ticket(request(session, operator, auth)).unwrap();

    hub.end_operator(operator, EndCause::PermissionRevoked);

    assert_eq!(
        hub.redeem_ticket(&ticket.token, session, operator, auth)
            .err(),
        Some(EndCause::TicketInvalid)
    );
    assert_eq!(hub.stats().reserved, 0);
}
