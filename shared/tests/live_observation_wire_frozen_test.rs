//! WIRE COMPATIBILITY pins for live session monitoring (ADR 004, flat
//! append-only enums over bincode). A variant index that moves silently
//! breaks an appliance whose services are not all at the same version,
//! and re-labels the WORM records already on disk: append, never
//! insert, never reorder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::messages::{
    AccessRequest, AuditEventType, Message, RDP_SNAPSHOT_TILE_MAX_BYTES, SessionAccessIntent,
};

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

/// By index, not as the tail: later releases append after them.
#[test]
fn session_observation_audit_events_keep_their_place_in_the_catalogue() {
    let events: Vec<String> = AuditEventType::ALL[86..90]
        .iter()
        .map(|event| format!("{event:?}"))
        .collect();
    assert_eq!(
        events,
        [
            "SessionObservationStarted",
            "SessionObservationStopped",
            "SessionObservationDenied",
            "SessionObservationRevoked",
        ]
    );
    for event in &AuditEventType::ALL[86..90] {
        assert_eq!(event.category(), "session");
    }
}

/// The provisioning events follow: a record sealed with one of these
/// bytes must keep its meaning.
#[test]
fn provisioning_audit_events_are_appended_after_the_observation_events() {
    assert_frozen("ApiKeyIssued", &AuditEventType::ApiKeyIssued, 90);
    assert_frozen("AssetAnchorPinned", &AuditEventType::AssetAnchorPinned, 91);
    assert_frozen(
        "AssetConnectionTested",
        &AuditEventType::AssetConnectionTested,
        92,
    );
    assert_eq!(AuditEventType::ApiKeyIssued.category(), "user");
    assert_eq!(AuditEventType::AssetAnchorPinned.category(), "asset");
    assert_eq!(AuditEventType::AssetConnectionTested.category(), "asset");
}

/// The two RDP messages follow `DbProbeResult` (145), the last variant
/// of 0.9.66.
#[test]
fn rdp_display_sync_message_indices_are_frozen() {
    assert_frozen(
        "DbProbeResult",
        &Message::DbProbeResult {
            request_id: 1,
            code: None,
        },
        145,
    );
    assert_frozen(
        "RdpRequestDisplaySync",
        &Message::RdpRequestDisplaySync {
            session_id: "s".into(),
            sync_id: 7,
        },
        146,
    );
    assert_frozen(
        "RdpSnapshotTile",
        &Message::RdpSnapshotTile {
            session_id: "s".into(),
            sync_id: 7,
            x: 1,
            y: 2,
            width: 3,
            height: 4,
            png_data: vec![0x89, b'P', b'N', b'G'],
            last: true,
        },
        147,
    );
}

/// `RdpDisplayUpdate` is not touched: adding a field to an existing
/// variant would change the bytes an older proxy sends. Its encoding is
/// pinned here byte for byte.
#[test]
fn rdp_display_update_encoding_is_unchanged() {
    let bytes = encode(&Message::RdpDisplayUpdate {
        session_id: "s".into(),
        x: 1,
        y: 2,
        width: 3,
        height: 4,
        png_data: vec![9, 8],
    });
    assert_eq!(&bytes[1..], [1, b's', 1, 2, 3, 4, 2, 9, 8]);
}

/// A tile filled to its limit, with the longest session id in use (a
/// UUID), fits in one IPC message with room to spare.
#[test]
fn limit_snapshot_tile_fits_in_one_ipc_message() {
    assert_eq!(RDP_SNAPSHOT_TILE_MAX_BYTES, 128 * 1024);
    let bytes = encode(&Message::RdpSnapshotTile {
        session_id: "0190f3c2-7b1e-7c3a-9d4e-2f6a8b0c1d2e".into(),
        sync_id: u64::MAX,
        x: u16::MAX,
        y: u16::MAX,
        width: u16::MAX,
        height: u16::MAX,
        png_data: vec![0xff; RDP_SNAPSHOT_TILE_MAX_BYTES],
        last: true,
    });
    assert!(bytes.len() <= RDP_SNAPSHOT_TILE_MAX_BYTES + 128);
    assert!(bytes.len() < shared::ipc::MAX_MESSAGE_SIZE / 2 + 128);
}
