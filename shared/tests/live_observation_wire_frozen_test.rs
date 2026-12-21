//! WIRE COMPATIBILITY pins for live session monitoring (ADR 004, flat
//! append-only enums over bincode). A variant index that moves silently
//! breaks an appliance whose services are not all at the same version,
//! and re-labels the WORM records already on disk: append, never
//! insert, never reorder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::messages::{AccessRequest, AuditEventType, SessionAccessIntent};

fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(v, bincode::config::standard()).unwrap()
}

/// Encoded bytes start with the frozen variant index (single-byte varint
/// below 251) and survive a decode / re-encode round trip.
fn assert_frozen<T: Serialize + DeserializeOwned>(name: &str, v: &T, index: u8) {
    let bytes = encode(v);
    assert_eq!(bytes[0], index, "{name}: variant index moved");
    let (back, used): (T, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
    assert_eq!(used, bytes.len(), "{name}: trailing bytes");
    assert_eq!(encode(&back), bytes, "{name}: round trip changed the bytes");
}

#[test]
fn session_access_intent_indices_are_frozen() {
    assert_frozen("OpenViewer", &SessionAccessIntent::OpenViewer, 0);
    assert_frozen("ConsumeWs", &SessionAccessIntent::ConsumeWs, 1);
    assert_frozen("ReadMetadata", &SessionAccessIntent::ReadMetadata, 2);
    assert_frozen("Terminate", &SessionAccessIntent::Terminate, 3);
    assert_frozen("Observe", &SessionAccessIntent::Observe, 4);
}

/// The intent travels inside `VerifySessionAccess`: an old
/// vauban-access that receives `Observe` fails to decode the request
/// and answers nothing, which vauban-web reads as a refusal. Pin the
/// byte so that stays the only way the two can disagree.
#[test]
fn observe_is_the_last_byte_of_a_verify_session_access_request() {
    let bytes = encode(&AccessRequest::VerifySessionAccess {
        session_uuid: "s".into(),
        requesting_user_uuid: "u".into(),
        intent: SessionAccessIntent::Observe,
    });
    assert_eq!(bytes.last(), Some(&4));
}

#[test]
fn session_observation_audit_events_are_appended_after_db_mandate_revoked() {
    assert_frozen("DbMandateRevoked", &AuditEventType::DbMandateRevoked, 85);
    assert_frozen(
        "SessionObservationStarted",
        &AuditEventType::SessionObservationStarted,
        86,
    );
    assert_frozen(
        "SessionObservationStopped",
        &AuditEventType::SessionObservationStopped,
        87,
    );
    assert_frozen(
        "SessionObservationDenied",
        &AuditEventType::SessionObservationDenied,
        88,
    );
    assert_frozen(
        "SessionObservationRevoked",
        &AuditEventType::SessionObservationRevoked,
        89,
    );
}

#[test]
fn session_observation_audit_events_are_the_tail_of_the_catalogue() {
    assert_eq!(AuditEventType::COUNT, 90);
    let tail: Vec<String> = AuditEventType::ALL[86..]
        .iter()
        .map(|event| format!("{event:?}"))
        .collect();
    assert_eq!(
        tail,
        [
            "SessionObservationStarted",
            "SessionObservationStopped",
            "SessionObservationDenied",
            "SessionObservationRevoked",
        ]
    );
    for event in &AuditEventType::ALL[86..] {
        assert_eq!(event.category(), "session");
    }
}
