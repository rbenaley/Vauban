//! WIRE COMPATIBILITY pins for the SFTP listener (ADR 004, flat
//! append-only enums over bincode). A variant index that moves silently
//! breaks an appliance whose services are not all at the same version:
//! append, never insert, never reorder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::messages::{
    AccessRequest, AccessResponse, AuditEventType, Message, SftpCloseCause, SftpIssuedFrom,
    SftpMandateAddress, SftpMandateDenial, SftpMandateResolution,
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

fn resolution() -> SftpMandateResolution {
    SftpMandateResolution {
        mandate_uuid: "m".into(),
        session_id: "s".into(),
        user_uuid: "u".into(),
        asset_uuid: "a".into(),
        asset_host: "srv01.contoso.com".into(),
        asset_port: 22,
        username: "jdoe".into(),
        auth_type: "ssh_key".into(),
        password_ciphertext: None,
        private_key_ciphertext: Some("v1:k".into()),
        passphrase_ciphertext: Some("v1:p".into()),
        expected_host_key: Some("ssh-ed25519 AAAA".into()),
        session_token: vec![7; 8],
        connection_deadline: None,
    }
}

#[test]
fn sftp_message_indices_are_frozen() {
    assert_frozen(
        "SftpMandateAnnounce",
        &Message::SftpMandateAnnounce {
            mandate_uuid: "m".into(),
            ip: "192.0.2.10".into(),
            window_ends_at: 1,
        },
        128,
    );
    assert_frozen(
        "SftpMandateRevoke",
        &Message::SftpMandateRevoke {
            mandate_uuid: "m".into(),
        },
        129,
    );
    assert_frozen(
        "SftpSessionClose",
        &Message::SftpSessionClose {
            session_id: "s".into(),
        },
        130,
    );
    assert_frozen(
        "SftpSessionOpened",
        &Message::SftpSessionOpened {
            session_id: "s".into(),
            mandate_uuid: "m".into(),
            peer_ip: "192.0.2.10".into(),
        },
        131,
    );
    assert_frozen(
        "SftpSessionClosed",
        &Message::SftpSessionClosed {
            session_id: "s".into(),
            cause: SftpCloseCause::Deadline,
            bytes_read: 1,
            bytes_written: 2,
            requests: 3,
            recording_dir: "2026/11/s/".into(),
        },
        132,
    );
    assert_frozen(
        "SftpRecordingEnd",
        &Message::SftpRecordingEnd {
            session_id: "s".into(),
            blake3_hex: "00".repeat(32),
            total_bytes: 1,
            total_events: 2,
            duration_ms: 3,
            partial: false,
            meta_json_relative_path: "2026/11/s/meta.json".into(),
        },
        133,
    );
}

#[test]
fn sftp_access_request_indices_are_frozen() {
    assert_frozen(
        "IssueSftpMandate",
        &AccessRequest::IssueSftpMandate {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            secret_hash: [9; 32],
            secret_prefix: "vbs_0000".into(),
            client_ip: "192.0.2.10".into(),
            issued_from: SftpIssuedFrom::Terminal,
            parent_session_id: Some("p".into()),
        },
        58,
    );
    assert_frozen(
        "ResolveSftpMandate",
        &AccessRequest::ResolveSftpMandate {
            secret_hash: [9; 32],
            peer_ip: "192.0.2.10".into(),
        },
        59,
    );
    assert_frozen(
        "RevokeSftpMandate",
        &AccessRequest::RevokeSftpMandate {
            mandate_uuid: "m".into(),
            revoked_by_uuid: "u".into(),
            reason: "user".into(),
        },
        60,
    );
    assert_frozen(
        "ListSftpMandateAddresses",
        &AccessRequest::ListSftpMandateAddresses,
        61,
    );
}

#[test]
fn sftp_access_response_indices_are_frozen() {
    assert_frozen(
        "SftpMandateIssued",
        &AccessResponse::SftpMandateIssued {
            mandate_uuid: "m".into(),
            window_ends_at: 1,
        },
        43,
    );
    assert_frozen(
        "SftpMandateDenied",
        &AccessResponse::SftpMandateDenied {
            reason: SftpMandateDenial::ApprovalRequired,
        },
        44,
    );
    assert_frozen(
        "SftpMandateResolved",
        &AccessResponse::SftpMandateResolved(Box::new(resolution())),
        45,
    );
    assert_frozen(
        "SftpMandateRefused",
        &AccessResponse::SftpMandateRefused,
        46,
    );
    assert_frozen(
        "SftpMandateRevoked",
        &AccessResponse::SftpMandateRevoked { revoked: true },
        47,
    );
    assert_frozen(
        "SftpMandateAddresses",
        &AccessResponse::SftpMandateAddresses {
            entries: vec![SftpMandateAddress {
                mandate_uuid: "m".into(),
                ip: "192.0.2.10".into(),
                window_ends_at: 1,
            }],
        },
        48,
    );
}

/// The closed sets are encoded by position: their order is frozen too.
#[test]
fn sftp_closed_set_encodings_are_frozen() {
    let causes: Vec<u8> = SftpCloseCause::ALL.iter().map(|c| encode(c)[0]).collect();
    assert_eq!(causes, (0u8..12).collect::<Vec<_>>());
    assert_eq!(SftpCloseCause::ALL[0], SftpCloseCause::ClientClosed);
    assert_eq!(SftpCloseCause::ALL[10], SftpCloseCause::Internal);
    assert_eq!(SftpCloseCause::ALL[11], SftpCloseCause::HostKeyMismatch);

    let denials: Vec<u8> = SftpMandateDenial::ALL
        .iter()
        .map(|c| encode(c)[0])
        .collect();
    assert_eq!(denials, (0u8..6).collect::<Vec<_>>());

    assert_eq!(encode(&SftpIssuedFrom::Terminal), vec![0]);
    assert_eq!(encode(&SftpIssuedFrom::AssetList), vec![1]);

    assert_eq!(encode(&AuditEventType::SftpMandateIssued), vec![82]);
    assert_eq!(encode(&AuditEventType::SftpMandateRevoked), vec![83]);
}

/// A refusal of a resolution is one byte: its tag. There is no room in
/// it for a reason.
#[test]
fn attack_refusal_of_a_resolution_is_a_bare_tag() {
    assert_eq!(encode(&AccessResponse::SftpMandateRefused), vec![46]);
}
