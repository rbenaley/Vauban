//! WIRE COMPATIBILITY pins for the SQL listener (ADR 004, flat
//! append-only enums over bincode). A variant index that moves silently
//! breaks an appliance whose services are not all at the same version:
//! append, never insert, never reorder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Serialize;
use serde::de::DeserializeOwned;
use shared::messages::{
    AccessRequest, AccessResponse, AuditEventType, DbChannelResolution, DbCloseCause,
    DbGatewayAccess, DbMandateAddress, DbMandateDenial, DbRouteMode, DbSessionEnd,
    DbTransportResolution, Message,
};

fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(v, bincode::config::standard()).unwrap()
}

fn index<T: Serialize>(v: &T) -> u8 {
    encode(v)[0]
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

fn transport() -> DbTransportResolution {
    DbTransportResolution {
        mandate_uuid: "m".into(),
        transport_id: "t".into(),
        user_uuid: "u".into(),
        asset_uuid: "a".into(),
        protocol: "postgres".into(),
        transport_deadline: Some(1),
    }
}

fn gateway() -> DbGatewayAccess {
    DbGatewayAccess {
        asset_uuid: "g".into(),
        username: "tunnel".into(),
        auth_type: "ssh_key".into(),
        password_ciphertext: None,
        private_key_ciphertext: Some("v1:k".into()),
        passphrase_ciphertext: None,
        expected_host_key: "ssh-ed25519 AAAA".into(),
    }
}

fn channel(route_mode: DbRouteMode) -> DbChannelResolution {
    let direct = route_mode == DbRouteMode::DirectTls;
    let loopback = route_mode == DbRouteMode::SshLoopback;
    DbChannelResolution {
        mandate_uuid: "m".into(),
        transport_id: "t".into(),
        session_id: "s".into(),
        user_uuid: "u".into(),
        asset_uuid: "a".into(),
        protocol: "postgres".into(),
        route_mode,
        route_revision: 3,
        broker_host: if direct {
            "db01.contoso.com"
        } else {
            "gw01.contoso.com"
        }
        .into(),
        broker_port: if direct { 5432 } else { 22 },
        sql_host: if loopback {
            "127.0.0.1"
        } else {
            "db01.contoso.com"
        }
        .into(),
        sql_port: 5432,
        tls_server_name: (!loopback).then(|| "db01.contoso.com".to_string()),
        tls_ca_pem: None,
        tls_cert_pin: None,
        sql_role: "app".into(),
        sql_database: Some("appdb".into()),
        sql_password_ciphertext: Some("v1:p".into()),
        gateway: (!direct).then(gateway),
        session_token: vec![7; 8],
        session_deadline: None,
    }
}

#[test]
fn db_access_request_indices_are_frozen() {
    assert_frozen(
        "IssueDbMandate",
        &AccessRequest::IssueDbMandate {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            secret_hash: [1; 32],
            secret_prefix: "vbd_0000".into(),
            client_ip: "192.0.2.10".into(),
        },
        REQ_ISSUE,
    );
    assert_frozen(
        "ResolveDbTransport",
        &AccessRequest::ResolveDbTransport {
            secret_hash: [1; 32],
            peer_ip: "192.0.2.10".into(),
        },
        REQ_ISSUE + 1,
    );
    assert_frozen(
        "AuthorizeDbChannel",
        &AccessRequest::AuthorizeDbChannel {
            transport_id: "t".into(),
        },
        REQ_ISSUE + 2,
    );
    assert_frozen(
        "RevokeDbMandate",
        &AccessRequest::RevokeDbMandate {
            mandate_uuid: "m".into(),
            revoked_by_uuid: "u".into(),
            reason: "owner".into(),
        },
        REQ_ISSUE + 3,
    );
    assert_frozen(
        "ListDbMandateAddresses",
        &AccessRequest::ListDbMandateAddresses,
        REQ_ISSUE + 4,
    );
    assert_frozen(
        "CloseDbTransport",
        &AccessRequest::CloseDbTransport {
            transport_id: "t".into(),
            cause: DbCloseCause::ClientClosed,
        },
        REQ_ISSUE + 5,
    );
    assert_frozen(
        "CloseOrphanDbTransports",
        &AccessRequest::CloseOrphanDbTransports,
        REQ_ISSUE + 6,
    );
    assert_frozen(
        "AuthorizeDbCancel",
        &AccessRequest::AuthorizeDbCancel {
            transport_id: "t".into(),
            session_id: "s".into(),
        },
        REQ_ISSUE + 7,
    );
    assert_frozen(
        "IssueDbProbe",
        &AccessRequest::IssueDbProbe {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
        },
        REQ_ISSUE + 8,
    );
    // Appended right after the SFTP verbs, which did not move.
    assert_eq!(
        index(&AccessRequest::ListSftpMandateAddresses),
        REQ_ISSUE - 1
    );
}

#[test]
fn db_access_response_indices_are_frozen() {
    assert_frozen(
        "DbMandateIssued",
        &AccessResponse::DbMandateIssued {
            mandate_uuid: "m".into(),
            window_ends_at: 1,
        },
        RESP_ISSUED,
    );
    assert_frozen(
        "DbMandateDenied",
        &AccessResponse::DbMandateDenied {
            reason: DbMandateDenial::RouteInvalid,
        },
        RESP_ISSUED + 1,
    );
    assert_frozen(
        "DbTransportResolved",
        &AccessResponse::DbTransportResolved(Box::new(transport())),
        RESP_ISSUED + 2,
    );
    assert_frozen(
        "DbTransportRefused",
        &AccessResponse::DbTransportRefused,
        RESP_ISSUED + 3,
    );
    for mode in DbRouteMode::ALL {
        assert_frozen(
            "DbChannelAuthorized",
            &AccessResponse::DbChannelAuthorized(Box::new(channel(mode))),
            RESP_ISSUED + 4,
        );
    }
    assert_frozen(
        "DbChannelRefused",
        &AccessResponse::DbChannelRefused,
        RESP_ISSUED + 5,
    );
    assert_frozen(
        "DbMandateRevoked",
        &AccessResponse::DbMandateRevoked { revoked: true },
        RESP_ISSUED + 6,
    );
    assert_frozen(
        "DbMandateAddresses",
        &AccessResponse::DbMandateAddresses {
            entries: vec![DbMandateAddress {
                mandate_uuid: "m".into(),
                ip: "192.0.2.10".into(),
                window_ends_at: 1,
            }],
        },
        RESP_ISSUED + 7,
    );
    assert_frozen(
        "DbTransportClosed",
        &AccessResponse::DbTransportClosed { closed: true },
        RESP_ISSUED + 8,
    );
    assert_frozen(
        "DbOrphanTransportsClosed",
        &AccessResponse::DbOrphanTransportsClosed { closed: 3 },
        RESP_ISSUED + 9,
    );
    assert_eq!(
        index(&AccessResponse::SftpMandateAddresses { entries: vec![] }),
        RESP_ISSUED - 1
    );
}

#[test]
fn db_message_indices_are_frozen() {
    assert_frozen(
        "DbMandateAnnounce",
        &Message::DbMandateAnnounce {
            mandate_uuid: "m".into(),
            ip: "192.0.2.10".into(),
            window_ends_at: 1,
        },
        MSG_ANNOUNCE,
    );
    assert_frozen(
        "DbMandateRevoke",
        &Message::DbMandateRevoke {
            mandate_uuid: "m".into(),
        },
        MSG_ANNOUNCE + 1,
    );
    assert_frozen(
        "DbSessionClose",
        &Message::DbSessionClose {
            session_id: "s".into(),
        },
        MSG_ANNOUNCE + 2,
    );
    assert_frozen(
        "DbProxyReady",
        &Message::DbProxyReady { ready: true },
        MSG_ANNOUNCE + 3,
    );
    assert_frozen(
        "DbTransportOpened",
        &Message::DbTransportOpened {
            transport_id: "t".into(),
            mandate_uuid: "m".into(),
        },
        MSG_ANNOUNCE + 4,
    );
    assert_frozen(
        "DbTransportClosed",
        &Message::DbTransportClosed {
            transport_id: "t".into(),
            mandate_uuid: "m".into(),
            cause: DbCloseCause::Idle,
        },
        MSG_ANNOUNCE + 5,
    );
    assert_frozen(
        "DbSessionOpened",
        &Message::DbSessionOpened {
            session_id: "s".into(),
            transport_id: "t".into(),
            mandate_uuid: "m".into(),
        },
        MSG_ANNOUNCE + 6,
    );
    assert_frozen(
        "DbSessionClosed",
        &Message::DbSessionClosed {
            session_id: "s".into(),
            mandate_uuid: "m".into(),
            end: DbSessionEnd::EngineClosed,
            bytes_to_engine: 1,
            bytes_to_client: 2,
        },
        MSG_ANNOUNCE + 7,
    );
    assert_frozen(
        "DbRecordingEnd",
        &Message::DbRecordingEnd {
            session_id: "s".into(),
            protocol: "postgres".into(),
            blake3_hex: "00".into(),
            total_bytes: 1,
            total_events: 2,
            duration_ms: 3,
            partial: false,
            meta_json_relative_path: "2026/12/s/meta.json".into(),
        },
        MSG_ANNOUNCE + 8,
    );
    assert_frozen(
        "DbSessionRecorded",
        &Message::DbSessionRecorded {
            session_id: "s".into(),
            recording_dir: "2026/12/s".into(),
        },
        MSG_ANNOUNCE + 9,
    );
    assert_frozen(
        "DbProbe",
        &Message::DbProbe {
            request_id: 1,
            resolution: Box::new(channel(DbRouteMode::DirectTls)),
        },
        MSG_ANNOUNCE + 10,
    );
    assert_frozen(
        "DbProbeResult",
        &Message::DbProbeResult {
            request_id: 1,
            code: Some("tls_name_mismatch".into()),
        },
        MSG_ANNOUNCE + 11,
    );
}

/// The closed sets are encoded by position: their order is frozen too.
#[test]
fn db_closed_set_encodings_are_frozen() {
    let modes: Vec<u8> = DbRouteMode::ALL.iter().map(index).collect();
    assert_eq!(modes, vec![0, 1, 2]);
    assert_eq!(DbRouteMode::ALL[0], DbRouteMode::DirectTls);
    assert_eq!(DbRouteMode::ALL[2], DbRouteMode::SshLoopback);
    let denials: Vec<u8> = DbMandateDenial::ALL.iter().map(index).collect();
    assert_eq!(denials, (0u8..6).collect::<Vec<_>>());
    assert_eq!(DbMandateDenial::ALL[3], DbMandateDenial::RouteInvalid);

    // The causes of a closure are stored by their code: eight of
    // them, each within the column, no two alike.
    let causes: Vec<u8> = DbCloseCause::ALL.iter().map(index).collect();
    assert_eq!(causes, (0u8..8).collect::<Vec<_>>());
    assert_eq!(DbCloseCause::ALL[3], DbCloseCause::MandateRevoked);
    let mut codes: Vec<&str> = DbCloseCause::ALL.iter().map(|c| c.as_str()).collect();
    assert!(codes.iter().all(|c| !c.is_empty() && c.len() <= 32));
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), DbCloseCause::ALL.len());

    // The ends of a SQL connection: eleven, in this order.
    let ends: Vec<u8> = DbSessionEnd::ALL.iter().map(index).collect();
    assert_eq!(ends, (0u8..11).collect::<Vec<_>>());
    assert_eq!(DbSessionEnd::ALL[2], DbSessionEnd::RouteRefused);
    assert_eq!(DbSessionEnd::ALL[8], DbSessionEnd::Internal);
    assert_eq!(DbSessionEnd::ALL[9], DbSessionEnd::GatewayIdentityRefused);
    assert_eq!(DbSessionEnd::ALL[10], DbSessionEnd::EngineIdentityRefused);
    let mut codes: Vec<&str> = DbSessionEnd::ALL.iter().map(|e| e.as_str()).collect();
    assert!(codes.iter().all(|c| !c.is_empty() && c.len() <= 32));
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), DbSessionEnd::ALL.len());
    let failures: Vec<&str> = DbSessionEnd::ALL
        .iter()
        .filter(|e| e.is_failure())
        .map(|e| e.as_str())
        .collect();
    assert_eq!(
        failures,
        vec![
            "route_refused",
            "engine_refused",
            "journal_lost",
            "internal",
            "gateway_identity_refused",
            "engine_identity_refused"
        ]
    );

    assert_eq!(encode(&AuditEventType::DbMandateIssued), vec![84]);
    assert_eq!(encode(&AuditEventType::DbMandateRevoked), vec![85]);
}

/// A refusal is one byte: its tag. There is no room in it for a reason,
/// so the proxy cannot tell an unknown secret from an expired mandate,
/// nor why a channel was refused.
#[test]
fn attack_refusals_are_bare_tags() {
    assert_eq!(
        encode(&AccessResponse::DbTransportRefused),
        vec![RESP_ISSUED + 3]
    );
    assert_eq!(
        encode(&AccessResponse::DbChannelRefused),
        vec![RESP_ISSUED + 5]
    );
}

/// A transport resolution names no destination and carries no
/// credential: there is no field to put one in.
#[test]
fn transport_resolution_carries_no_destination() {
    let text = format!("{:?}", transport());
    for absent in [
        "_host",
        "_port",
        "broker",
        "sql_",
        "tls_",
        "gateway",
        "ciphertext",
        "token",
        "password",
    ] {
        assert!(!text.contains(absent), "{absent} in {text}");
    }
}

#[test]
fn route_modes_are_a_closed_set() {
    for mode in DbRouteMode::ALL {
        assert_eq!(DbRouteMode::parse(mode.as_str()), Some(mode));
    }
    for other in [
        "",
        "tcp",
        "plain",
        "direct",
        "DIRECT_TLS",
        "ssh",
        "ssh_tls ",
        "ssh-loopback",
    ] {
        assert_eq!(DbRouteMode::parse(other), None, "{other:?}");
    }
    assert!(!DbRouteMode::DirectTls.uses_gateway());
    assert!(DbRouteMode::SshTls.uses_gateway() && DbRouteMode::SshLoopback.uses_gateway());
    assert!(DbRouteMode::DirectTls.uses_sql_tls() && DbRouteMode::SshTls.uses_sql_tls());
    assert!(!DbRouteMode::SshLoopback.uses_sql_tls());
}

#[test]
fn each_route_has_one_consistent_shape() {
    for mode in DbRouteMode::ALL {
        assert!(channel(mode).is_consistent(), "{mode:?}");
    }
}

/// A resolution whose fields do not match its route is refused by the
/// proxy: nothing is completed from a default.
#[test]
fn attack_inconsistent_channel_resolution_is_rejected() {
    // A direct route with a gateway, and a routed one without.
    let mut r = channel(DbRouteMode::DirectTls);
    r.gateway = Some(gateway());
    assert!(!r.is_consistent());
    let mut r = channel(DbRouteMode::SshTls);
    r.gateway = None;
    assert!(!r.is_consistent());
    // A direct route whose broker endpoint is not the engine.
    let mut r = channel(DbRouteMode::DirectTls);
    r.broker_host = "other.contoso.com".into();
    assert!(!r.is_consistent());
    let mut r = channel(DbRouteMode::DirectTls);
    r.broker_port = 5433;
    assert!(!r.is_consistent());
    // TLS routes without the name to verify.
    for mode in [DbRouteMode::DirectTls, DbRouteMode::SshTls] {
        let mut r = channel(mode);
        r.tls_server_name = None;
        assert!(!r.is_consistent(), "{mode:?}");
        r.tls_server_name = Some(String::new());
        assert!(!r.is_consistent(), "{mode:?}");
    }
    // The loopback route: literals only, and no TLS material at all.
    for host in [
        "localhost",
        "127.0.0.2",
        "db01.contoso.com",
        "0.0.0.0",
        "::",
        "",
    ] {
        let mut r = channel(DbRouteMode::SshLoopback);
        r.sql_host = host.into();
        assert!(!r.is_consistent(), "{host:?}");
    }
    let mut r = channel(DbRouteMode::SshLoopback);
    r.sql_host = "::1".into();
    assert!(r.is_consistent());
    for setter in [
        |r: &mut DbChannelResolution| r.tls_server_name = Some("db".into()),
        |r: &mut DbChannelResolution| r.tls_ca_pem = Some("pem".into()),
        |r: &mut DbChannelResolution| r.tls_cert_pin = Some("pin".into()),
    ] {
        let mut r = channel(DbRouteMode::SshLoopback);
        setter(&mut r);
        assert!(!r.is_consistent());
    }
}

/// Neither resolution prints a ciphertext or the session token.
#[test]
fn debug_output_redacts_credentials_and_token() {
    let mut r = channel(DbRouteMode::SshTls);
    r.sql_password_ciphertext = Some("v1:SQLSECRET".into());
    r.session_token = b"TOKENBYTES".to_vec();
    r.tls_ca_pem = Some("PEMBODY".into());
    if let Some(g) = r.gateway.as_mut() {
        g.private_key_ciphertext = Some("v1:GWSECRET".into());
        g.passphrase_ciphertext = Some("v1:GWPASS".into());
    }
    let text = format!("{r:?}");
    for secret in ["SQLSECRET", "GWSECRET", "GWPASS", "TOKENBYTES", "84, 79"] {
        assert!(!text.contains(secret), "{secret} leaked in {text}");
    }
    assert!(text.contains("[REDACTED]"));
    assert!(
        text.contains("gw01.contoso.com"),
        "the route stays readable"
    );
}

// The first index of each appended block. Everything before it belongs
// to earlier releases and did not move: the SFTP verbs end at 61, the
// SFTP answers at 48 and the SFTP messages at 133
// (`sftp_wire_frozen_test.rs`).
const REQ_ISSUE: u8 = 62;
const RESP_ISSUED: u8 = 49;
const MSG_ANNOUNCE: u8 = 134;
