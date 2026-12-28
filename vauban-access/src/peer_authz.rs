//! Per-peer authorization for vauban-access requests (component x operation).
//!
//! Same trust model as `vauban-vault/src/authz.rs`: each peer talks to
//! vauban-access on a dedicated pipe created by the supervisor at fork time,
//! labelled at init from the env-var suffix (`"web"`, `"proxy_mcp"`, …). The
//! label is supervisor-attested and cannot be forged on the wire, so the
//! decision is taken on `(peer, verb)` before any handler runs.
//!
//! A peer may only send the verbs its role needs: a compromised MCP proxy
//! must not ask `IssueDiagnosticToken { caller_has_assets_manage: true }`
//! or edit access rules.
//!
//! # Matrix (fail-closed)
//!
//! - `supervisor`: `Control` only.
//! - `web`: `RbacCheck` and every `AccessRequest` except the Mission Seal PEP
//!   verbs, which belong to the MCP proxy (so `PruneMcpRuleTools` is web-only).
//! - `proxy_ssh` / `proxy_rdp` / `proxy_iacs`: `CheckAccessByUuid` (AccessGuard).
//! - `proxy_mcp`: `CheckAccessByUuid` + Mission Seal PEP verbs
//!   (`SealMcpMandate`, `CheckStepAuthorized`, `CommitMcpMandateStep`,
//!   `RollbackMcpMandateStep`, `SettleMcpMandateStep`, `ClearMcpMandate`).
//! - `proxy_db`: `CheckAccessByUuid` + the verbs of the SQL listener
//!   (`ResolveDbTransport`, `AuthorizeDbChannel`,
//!   `ListDbMandateAddresses`). It issues and revokes nothing.
//! - `auth`: nothing.
//! - unknown label / anything else: nothing.

use shared::messages::{AccessRequest, AccessResponse, Message, RbacResult};

/// A vauban-access peer, identified by its supervisor-attested channel.
/// Matched exhaustively by [`is_authorized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessPeer {
    Supervisor,
    Web,
    ProxySsh,
    ProxyRdp,
    ProxyIacs,
    ProxyMcp,
    /// The SQL proxy. Appended: the order of the others is what tests
    /// and logs rely on.
    ProxyDb,
    Auth,
}

impl AccessPeer {
    pub const COUNT: usize = 8;

    pub const ALL: [AccessPeer; Self::COUNT] = [
        AccessPeer::Supervisor,
        AccessPeer::Web,
        AccessPeer::ProxySsh,
        AccessPeer::ProxyRdp,
        AccessPeer::ProxyIacs,
        AccessPeer::ProxyMcp,
        AccessPeer::ProxyDb,
        AccessPeer::Auth,
    ];

    /// Map a `peer_channels` label to a peer. `Supervisor` is never reachable
    /// from a label: it is minted only for the supervisor control channel.
    #[must_use]
    pub fn from_channel_label(label: &str) -> Option<Self> {
        match label {
            "web" => Some(AccessPeer::Web),
            "proxy_ssh" => Some(AccessPeer::ProxySsh),
            "proxy_rdp" => Some(AccessPeer::ProxyRdp),
            "proxy_iacs" => Some(AccessPeer::ProxyIacs),
            "proxy_mcp" => Some(AccessPeer::ProxyMcp),
            "proxy_db" => Some(AccessPeer::ProxyDb),
            "auth" => Some(AccessPeer::Auth),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessPeer::Supervisor => "supervisor",
            AccessPeer::Web => "web",
            AccessPeer::ProxySsh => "proxy_ssh",
            AccessPeer::ProxyRdp => "proxy_rdp",
            AccessPeer::ProxyIacs => "proxy_iacs",
            AccessPeer::ProxyMcp => "proxy_mcp",
            AccessPeer::ProxyDb => "proxy_db",
            AccessPeer::Auth => "auth",
        }
    }
}

/// Mission Seal PEP verbs: only the MCP proxy enforces a mandate.
fn is_mcp_pep_verb(req: &AccessRequest) -> bool {
    matches!(
        req,
        AccessRequest::SealMcpMandate { .. }
            | AccessRequest::CheckStepAuthorized { .. }
            | AccessRequest::CommitMcpMandateStep { .. }
            | AccessRequest::RollbackMcpMandateStep { .. }
            | AccessRequest::ClearMcpMandate { .. }
            | AccessRequest::SettleMcpMandateStep { .. }
    )
}

/// SFTP verbs of the listener: only the SSH proxy resolves the secret a
/// client presented and reads the address list. vauban-web issues and
/// revokes mandates; it never resolves one.
fn is_sftp_proxy_verb(req: &AccessRequest) -> bool {
    matches!(
        req,
        AccessRequest::ResolveSftpMandate { .. } | AccessRequest::ListSftpMandateAddresses
    )
}

/// Verbs of the SQL listener that only its proxy may send: it resolves
/// the secret a client presented, authorizes each channel and reads
/// the address list. vauban-web issues and revokes mandates; it never
/// resolves one and never obtains a destination or a credential.
fn is_db_proxy_verb(req: &AccessRequest) -> bool {
    matches!(
        req,
        AccessRequest::ResolveDbTransport { .. }
            | AccessRequest::AuthorizeDbChannel { .. }
            | AccessRequest::AuthorizeDbCancel { .. }
            | AccessRequest::ListDbMandateAddresses
            | AccessRequest::CloseDbTransport { .. }
            | AccessRequest::CloseOrphanDbTransports
    )
}

/// The authorization decision for a `(peer, message)` couple.
#[must_use]
pub fn is_authorized(peer: AccessPeer, msg: &Message) -> bool {
    match (peer, msg) {
        (AccessPeer::Supervisor, Message::Control(_)) => true,

        (AccessPeer::Web, Message::RbacCheck { .. }) => true,
        (AccessPeer::Web, Message::AccessRequest { request, .. }) => {
            !is_mcp_pep_verb(request) && !is_sftp_proxy_verb(request) && !is_db_proxy_verb(request)
        }

        (AccessPeer::ProxySsh, Message::AccessRequest { request, .. }) => {
            matches!(request, AccessRequest::CheckAccessByUuid { .. })
                || is_sftp_proxy_verb(request)
        }

        (
            AccessPeer::ProxyRdp | AccessPeer::ProxyIacs,
            Message::AccessRequest {
                request: AccessRequest::CheckAccessByUuid { .. },
                ..
            },
        ) => true,

        (AccessPeer::ProxyMcp, Message::AccessRequest { request, .. }) => {
            matches!(request, AccessRequest::CheckAccessByUuid { .. }) || is_mcp_pep_verb(request)
        }

        (AccessPeer::ProxyDb, Message::AccessRequest { request, .. }) => {
            matches!(request, AccessRequest::CheckAccessByUuid { .. }) || is_db_proxy_verb(request)
        }

        _ => false,
    }
}

/// Stable verb name for structured logging of a denied request.
#[must_use]
pub fn verb_name(msg: &Message) -> String {
    match msg {
        Message::Control(_) => "Control".to_string(),
        Message::RbacCheck { .. } => "RbacCheck".to_string(),
        Message::AccessRequest { request, .. } => {
            let dbg = format!("{request:?}");
            dbg.split([' ', '{', '(']).next().unwrap_or("").to_string()
        }
        _ => "other".to_string(),
    }
}

/// Typed refusal so the caller's pending request resolves instead of timing
/// out. Token verbs get `SessionTokenDenied` (what callers already map to a
/// deny); everything else an `Error`. `None` for messages with no reply.
#[must_use]
pub fn denied_response(msg: &Message) -> Option<Message> {
    const REASON: &str = "unauthorized: access verb denied for this peer";
    match msg {
        Message::RbacCheck { request_id, .. } => Some(Message::RbacResponse {
            request_id: *request_id,
            result: RbacResult {
                allowed: false,
                reason: Some(REASON.to_string()),
            },
        }),
        Message::AccessRequest {
            request_id,
            request,
        } => {
            let response = match request {
                AccessRequest::IssueSessionToken { .. }
                | AccessRequest::IssueDiagnosticToken { .. } => AccessResponse::SessionTokenDenied,
                // The proxy maps anything but a resolution to "refused";
                // answer the typed refusal so it does not wait for a
                // timeout.
                AccessRequest::ResolveSftpMandate { .. } => AccessResponse::SftpMandateRefused,
                AccessRequest::IssueSftpMandate { .. } => AccessResponse::SftpMandateDenied {
                    reason: shared::messages::SftpMandateDenial::Internal,
                },
                AccessRequest::ResolveDbTransport { .. } => AccessResponse::DbTransportRefused,
                AccessRequest::AuthorizeDbChannel { .. }
                | AccessRequest::AuthorizeDbCancel { .. }
                | AccessRequest::IssueDbProbe { .. } => AccessResponse::DbChannelRefused,
                AccessRequest::CloseDbTransport { .. } => {
                    AccessResponse::DbTransportClosed { closed: false }
                }
                AccessRequest::CloseOrphanDbTransports => {
                    AccessResponse::DbOrphanTransportsClosed { closed: 0 }
                }
                AccessRequest::IssueDbMandate { .. } => AccessResponse::DbMandateDenied {
                    reason: shared::messages::DbMandateDenial::Internal,
                },
                _ => AccessResponse::Error(REASON.to_string()),
            };
            Some(Message::AccessResponse {
                request_id: *request_id,
                response,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use shared::messages::{ControlMessage, IpcPageParams, Service};

    fn req(r: AccessRequest) -> Message {
        Message::AccessRequest {
            request_id: 9,
            request: r,
        }
    }
    fn by_uuid() -> Message {
        req(AccessRequest::CheckAccessByUuid {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            protocol: "mcp".into(),
        })
    }
    fn diag() -> Message {
        req(AccessRequest::IssueDiagnosticToken {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            protocol: "mcp".into(),
            host: "h".into(),
            port: 1,
            target_service: Service::ProxyMcp,
            session_id: "s".into(),
            caller_has_assets_manage: true,
        })
    }
    fn issue() -> Message {
        req(AccessRequest::IssueSessionToken {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            protocol: "mcp".into(),
            host: "h".into(),
            port: 1,
            target_service: Service::ProxyMcp,
            session_id: "s".into(),
        })
    }
    fn list_rules() -> Message {
        req(AccessRequest::ListAccessRules {
            page: IpcPageParams {
                limit: 1,
                offset: 0,
            },
        })
    }
    fn prune_rule_tools() -> Message {
        req(AccessRequest::PruneMcpRuleTools {
            asset_group_ids: Some(vec![1]),
        })
    }
    fn pep_verbs() -> Vec<Message> {
        vec![
            req(AccessRequest::SealMcpMandate {
                session_id: "s".into(),
                mandate_id: "m".into(),
                asset_id: "a".into(),
                contract_json: "{}".into(),
                now_unix: 1.0,
            }),
            req(AccessRequest::CheckStepAuthorized {
                session_id: "s".into(),
                tool: "t".into(),
                arguments_json: "{}".into(),
                now_unix: 1.0,
                mandate_id: "m".into(),
                run_id: "r".into(),
            }),
            req(AccessRequest::CommitMcpMandateStep {
                session_id: "s".into(),
                result_json: "{}".into(),
            }),
            req(AccessRequest::RollbackMcpMandateStep {
                session_id: "s".into(),
            }),
            req(AccessRequest::ClearMcpMandate {
                session_id: "s".into(),
            }),
            req(AccessRequest::SettleMcpMandateStep {
                session_id: "s".into(),
                call_digest: "d".into(),
                outcome: "committed".into(),
                result_json: "{}".into(),
                mandate_id: "m".into(),
                run_id: "r".into(),
            }),
        ]
    }
    fn rbac() -> Message {
        Message::RbacCheck {
            request_id: 3,
            subject: "u".into(),
            object: "o".into(),
            action: "a".into(),
        }
    }
    fn ping() -> Message {
        Message::Control(ControlMessage::Ping { seq: 1 })
    }

    /// Independent expectation table (one typo cannot pass both).
    fn expected(peer: AccessPeer, kind: &str) -> bool {
        matches!(
            (peer, kind),
            (AccessPeer::Supervisor, "control")
                | (
                    AccessPeer::Web,
                    "rbac" | "by_uuid" | "diag" | "issue" | "admin"
                )
                | (
                    AccessPeer::ProxySsh | AccessPeer::ProxyRdp | AccessPeer::ProxyIacs,
                    "by_uuid"
                )
                | (AccessPeer::ProxyMcp, "by_uuid" | "pep")
                | (AccessPeer::ProxyDb, "by_uuid")
        )
    }

    #[test]
    fn full_matrix_matches_expected() {
        let cases: Vec<(&str, Message)> = vec![
            ("control", ping()),
            ("rbac", rbac()),
            ("by_uuid", by_uuid()),
            ("diag", diag()),
            ("issue", issue()),
            ("admin", list_rules()),
            ("admin", prune_rule_tools()),
        ];
        for &peer in &AccessPeer::ALL {
            for (kind, msg) in &cases {
                assert_eq!(
                    is_authorized(peer, msg),
                    expected(peer, kind),
                    "peer={peer:?} kind={kind}"
                );
            }
            for msg in pep_verbs() {
                assert_eq!(
                    is_authorized(peer, &msg),
                    expected(peer, "pep"),
                    "peer={peer:?} pep"
                );
            }
        }
    }

    /// The MCP proxy cannot mint a diagnostic token by
    /// claiming `caller_has_assets_manage`, nor touch access rules.
    #[test]
    fn proxy_mcp_cannot_issue_diagnostic_token_or_admin() {
        assert!(!is_authorized(AccessPeer::ProxyMcp, &diag()));
        assert!(!is_authorized(AccessPeer::ProxyMcp, &issue()));
        assert!(!is_authorized(AccessPeer::ProxyMcp, &list_rules()));
        assert!(!is_authorized(AccessPeer::ProxyMcp, &rbac()));
        assert!(!is_authorized(AccessPeer::ProxyMcp, &ping()));
    }

    #[test]
    fn non_access_message_denied_for_everyone() {
        let other = Message::McpProxyReady;
        for &peer in &AccessPeer::ALL {
            assert!(!is_authorized(peer, &other));
        }
        assert!(denied_response(&other).is_none());
        assert!(denied_response(&ping()).is_none());
        assert_eq!(verb_name(&other), "other");
    }

    #[test]
    fn labels_round_trip_and_unknown_is_none() {
        for &peer in &AccessPeer::ALL {
            let back = AccessPeer::from_channel_label(peer.as_str());
            if peer == AccessPeer::Supervisor {
                assert_eq!(back, None);
            } else {
                assert_eq!(back, Some(peer));
            }
        }
        for label in ["", "vault", "audit", "WEB", "proxy_mcp "] {
            assert_eq!(AccessPeer::from_channel_label(label), None);
        }
        assert_eq!(AccessPeer::ALL.len(), AccessPeer::COUNT);
    }

    #[test]
    fn denied_responses_are_typed_and_carry_request_id() {
        match denied_response(&rbac()) {
            Some(Message::RbacResponse {
                request_id: 3,
                result,
            }) => {
                assert!(!result.allowed);
                assert!(result.reason.unwrap().contains("unauthorized"));
            }
            other => panic!("{other:?}"),
        }
        for m in [diag(), issue()] {
            match denied_response(&m) {
                Some(Message::AccessResponse {
                    request_id: 9,
                    response: AccessResponse::SessionTokenDenied,
                }) => {}
                other => panic!("{other:?}"),
            }
        }
        match denied_response(&list_rules()) {
            Some(Message::AccessResponse {
                request_id: 9,
                response: AccessResponse::Error(e),
            }) => assert!(e.contains("unauthorized")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn verb_names_for_logging() {
        assert_eq!(verb_name(&ping()), "Control");
        assert_eq!(verb_name(&rbac()), "RbacCheck");
        assert_eq!(verb_name(&diag()), "IssueDiagnosticToken");
        assert_eq!(verb_name(&by_uuid()), "CheckAccessByUuid");
    }

    // ------------------------------------------------------------------
    // SFTP mandates
    // ------------------------------------------------------------------

    fn sftp_issue() -> Message {
        req(AccessRequest::IssueSftpMandate {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            secret_hash: [0; 32],
            secret_prefix: "vbs_0000".into(),
            client_ip: "192.0.2.10".into(),
            issued_from: shared::messages::SftpIssuedFrom::Terminal,
            parent_session_id: None,
        })
    }
    fn sftp_resolve() -> Message {
        req(AccessRequest::ResolveSftpMandate {
            secret_hash: [0; 32],
            peer_ip: "192.0.2.10".into(),
        })
    }
    fn sftp_revoke() -> Message {
        req(AccessRequest::RevokeSftpMandate {
            mandate_uuid: "m".into(),
            revoked_by_uuid: "u".into(),
            reason: "user".into(),
        })
    }
    fn sftp_list() -> Message {
        req(AccessRequest::ListSftpMandateAddresses)
    }

    const ALL_PEERS: [AccessPeer; 8] = [
        AccessPeer::Supervisor,
        AccessPeer::Web,
        AccessPeer::ProxySsh,
        AccessPeer::ProxyRdp,
        AccessPeer::ProxyIacs,
        AccessPeer::ProxyMcp,
        AccessPeer::ProxyDb,
        AccessPeer::Auth,
    ];

    // ------------------------------------------------------------------
    // SQL mandates
    // ------------------------------------------------------------------

    fn db_issue() -> Message {
        req(AccessRequest::IssueDbMandate {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            secret_hash: [0; 32],
            secret_prefix: "vbd_0000".into(),
            client_ip: "192.0.2.10".into(),
        })
    }
    fn db_resolve() -> Message {
        req(AccessRequest::ResolveDbTransport {
            secret_hash: [0; 32],
            peer_ip: "192.0.2.10".into(),
        })
    }
    fn db_channel() -> Message {
        req(AccessRequest::AuthorizeDbChannel {
            transport_id: "t".into(),
        })
    }
    fn db_cancel() -> Message {
        req(AccessRequest::AuthorizeDbCancel {
            transport_id: "t".into(),
            session_id: "s".into(),
        })
    }
    fn db_probe() -> Message {
        req(AccessRequest::IssueDbProbe {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
        })
    }
    fn db_revoke() -> Message {
        req(AccessRequest::RevokeDbMandate {
            mandate_uuid: "m".into(),
            revoked_by_uuid: "u".into(),
            reason: "owner".into(),
        })
    }
    fn db_list() -> Message {
        req(AccessRequest::ListDbMandateAddresses)
    }
    fn db_orphans() -> Message {
        req(AccessRequest::CloseOrphanDbTransports)
    }
    fn db_close() -> Message {
        req(AccessRequest::CloseDbTransport {
            transport_id: "t".into(),
            cause: shared::messages::DbCloseCause::ClientClosed,
        })
    }

    /// Exactly one peer per verb: web issues and revokes, the SQL
    /// proxy resolves, authorizes and lists. Every other couple is
    /// refused.
    #[test]
    fn db_verbs_have_exactly_one_authorized_peer_each() {
        for peer in ALL_PEERS {
            for (msg, name) in [
                (db_issue(), "IssueDbMandate"),
                (db_revoke(), "RevokeDbMandate"),
                // The test of a route: the SQL proxy cannot ask for
                // one by itself.
                (db_probe(), "IssueDbProbe"),
            ] {
                assert_eq!(
                    is_authorized(peer, &msg),
                    peer == AccessPeer::Web,
                    "{name} from {}",
                    peer.as_str()
                );
            }
            for (msg, name) in [
                (db_resolve(), "ResolveDbTransport"),
                (db_channel(), "AuthorizeDbChannel"),
                (db_cancel(), "AuthorizeDbCancel"),
                (db_list(), "ListDbMandateAddresses"),
                (db_close(), "CloseDbTransport"),
                (db_orphans(), "CloseOrphanDbTransports"),
            ] {
                assert_eq!(
                    is_authorized(peer, &msg),
                    peer == AccessPeer::ProxyDb,
                    "{name} from {}",
                    peer.as_str()
                );
            }
        }
    }

    /// The SQL proxy has the verbs of its listener and the recheck,
    /// and nothing of anyone else: it issues and revokes no mandate,
    /// mints no token by the web verbs, resolves no SFTP secret, seals
    /// no MCP mandate and edits no rule.
    #[test]
    fn attack_sql_proxy_cannot_use_the_verbs_of_another_peer() {
        let peer = AccessPeer::ProxyDb;
        assert!(is_authorized(peer, &by_uuid()));
        for msg in [
            db_issue(),
            db_revoke(),
            sftp_issue(),
            sftp_resolve(),
            sftp_revoke(),
            sftp_list(),
            issue(),
            diag(),
            list_rules(),
            prune_rule_tools(),
            rbac(),
            ping(),
        ] {
            assert!(!is_authorized(peer, &msg), "{}", verb_name(&msg));
        }
    }

    /// vauban-web must not be able to turn a secret hash into a
    /// transport, nor a transport into a destination, credentials and
    /// a session token.
    #[test]
    fn attack_db_resolution_from_web_channel_is_rejected() {
        for msg in [
            db_resolve(),
            db_channel(),
            db_list(),
            db_close(),
            db_orphans(),
        ] {
            assert!(!is_authorized(AccessPeer::Web, &msg));
        }
        // A closure refused for the wrong peer answers "nothing was
        // closed", typed.
        match denied_response(&db_close()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(
                    response,
                    AccessResponse::DbTransportClosed { closed: false }
                ));
            }
            other => panic!("unexpected {other:?}"),
        }
        match denied_response(&db_orphans()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(
                    response,
                    AccessResponse::DbOrphanTransportsClosed { closed: 0 }
                ));
            }
            other => panic!("unexpected {other:?}"),
        }
        // The refusals are typed and carry no reason.
        match denied_response(&db_resolve()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(response, AccessResponse::DbTransportRefused));
            }
            other => panic!("unexpected {other:?}"),
        }
        match denied_response(&db_channel()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(response, AccessResponse::DbChannelRefused));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// No proxy can issue a SQL mandate for itself, nor revoke one;
    /// and the SSH proxy, which resolves SFTP secrets, resolves no SQL
    /// secret.
    #[test]
    fn attack_db_issue_from_proxy_channel_is_rejected() {
        for peer in [
            AccessPeer::ProxySsh,
            AccessPeer::ProxyRdp,
            AccessPeer::ProxyIacs,
            AccessPeer::ProxyMcp,
            AccessPeer::Auth,
        ] {
            for msg in [
                db_issue(),
                db_revoke(),
                db_resolve(),
                db_channel(),
                db_list(),
            ] {
                assert!(!is_authorized(peer, &msg), "{}", peer.as_str());
            }
        }
        match denied_response(&db_issue()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(
                    response,
                    AccessResponse::DbMandateDenied {
                        reason: shared::messages::DbMandateDenial::Internal
                    }
                ));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Exactly one peer per verb: web issues and revokes, the SSH proxy
    /// resolves and lists. Every other couple is refused.
    #[test]
    fn sftp_verbs_have_exactly_one_authorized_peer_each() {
        for peer in ALL_PEERS {
            assert_eq!(
                is_authorized(peer, &sftp_issue()),
                peer == AccessPeer::Web,
                "IssueSftpMandate from {}",
                peer.as_str()
            );
            assert_eq!(
                is_authorized(peer, &sftp_revoke()),
                peer == AccessPeer::Web,
                "RevokeSftpMandate from {}",
                peer.as_str()
            );
            assert_eq!(
                is_authorized(peer, &sftp_resolve()),
                peer == AccessPeer::ProxySsh,
                "ResolveSftpMandate from {}",
                peer.as_str()
            );
            assert_eq!(
                is_authorized(peer, &sftp_list()),
                peer == AccessPeer::ProxySsh,
                "ListSftpMandateAddresses from {}",
                peer.as_str()
            );
        }
    }

    /// vauban-web holds the database pool, but it must not be able to
    /// turn a secret hash into a target, credentials and a session token.
    #[test]
    fn attack_resolve_from_web_channel_is_rejected() {
        assert!(!is_authorized(AccessPeer::Web, &sftp_resolve()));
        assert!(!is_authorized(AccessPeer::Web, &sftp_list()));
        // The refusal is typed: no reason travels back.
        match denied_response(&sftp_resolve()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(response, AccessResponse::SftpMandateRefused));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A proxy must not be able to mint a mandate for itself, nor revoke
    /// the mandate of a user.
    #[test]
    fn attack_issue_from_proxy_channel_is_rejected() {
        for peer in [
            AccessPeer::ProxySsh,
            AccessPeer::ProxyRdp,
            AccessPeer::ProxyIacs,
            AccessPeer::ProxyMcp,
            AccessPeer::Auth,
        ] {
            assert!(!is_authorized(peer, &sftp_issue()), "{}", peer.as_str());
            assert!(!is_authorized(peer, &sftp_revoke()), "{}", peer.as_str());
        }
        match denied_response(&sftp_issue()) {
            Some(Message::AccessResponse { response, .. }) => {
                assert!(matches!(
                    response,
                    AccessResponse::SftpMandateDenied {
                        reason: shared::messages::SftpMandateDenial::Internal
                    }
                ));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// The other proxies keep their single verb: the SFTP verbs did not
    /// widen what the RDP, IACS and MCP proxies may ask.
    #[test]
    fn attack_other_proxies_cannot_resolve_an_sftp_mandate() {
        for peer in [
            AccessPeer::ProxyRdp,
            AccessPeer::ProxyIacs,
            AccessPeer::ProxyMcp,
        ] {
            assert!(!is_authorized(peer, &sftp_resolve()), "{}", peer.as_str());
            assert!(!is_authorized(peer, &sftp_list()), "{}", peer.as_str());
            assert!(is_authorized(peer, &by_uuid()), "{}", peer.as_str());
        }
        // The SSH proxy still has no access to the web verbs.
        assert!(!is_authorized(AccessPeer::ProxySsh, &issue()));
        assert!(!is_authorized(AccessPeer::ProxySsh, &diag()));
    }
}
