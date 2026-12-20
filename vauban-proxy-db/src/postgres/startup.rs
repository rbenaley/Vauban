//! The first packets of a PostgreSQL client, and what is accepted.
//!
//! The client of a tunnel is already authenticated: the tunnel is the
//! proof. Its SQL tab names the role of the asset, an empty password
//! and no TLS. This module reads what it sends first:
//!
//! - a request for TLS or for GSS encryption is answered "no", once
//!   each. The tunnel already encrypts; the TLS that matters is the
//!   one towards the engine, which is not the client's to choose;
//! - a cancel request names a session by a key this proxy issued;
//! - a startup message names a role, a database and a few settings.
//!
//! The role must be the role of the asset: the mandate gives access
//! to that role and to no other. The database must be the one of the
//! asset when the asset names one. The settings are a short list of
//! session parameters every client sends; `replication`, `options`
//! and anything else is refused by name, not dropped: a client that
//! asked for something is told it did not get it.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::wire::{self, WireError};

/// Session parameters a client may set at startup. Lower case; the
/// names are compared without their case.
pub const ALLOWED_PARAMETERS: [&str; 11] = [
    "application_name",
    "client_encoding",
    "datestyle",
    "timezone",
    "intervalstyle",
    "extra_float_digits",
    "search_path",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
    "bytea_output",
];

/// What a client sent first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum First {
    Startup(Startup),
    Cancel { process_id: i32, secret_key: i32 },
}

/// A startup message, as sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Startup {
    /// Minor version of protocol 3 the client asked for.
    pub minor: u32,
    pub user: Option<String>,
    pub database: Option<String>,
    /// Every other parameter, in order, as sent.
    pub parameters: Vec<(String, String)>,
    /// Protocol options (`_pq_.` names): none is served.
    pub protocol_options: Vec<String>,
}

/// Why a client is refused before anything is asked of the engine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("not a PostgreSQL client")]
    NotPostgres,
    #[error("unsupported protocol version")]
    Protocol,
    #[error("no role named")]
    NoRole,
    #[error("another role than the role of the asset")]
    Role,
    #[error("another database than the database of the asset")]
    Database,
    #[error("replication connection")]
    Replication,
    #[error("startup parameter not served")]
    Parameter(String),
}

impl Refusal {
    /// Stable code, for the logs.
    pub const fn code(&self) -> &'static str {
        match self {
            Refusal::NotPostgres => "pg_not_postgres",
            Refusal::Protocol => "pg_protocol_version",
            Refusal::NoRole => "pg_no_role",
            Refusal::Role => "pg_role_refused",
            Refusal::Database => "pg_database_refused",
            Refusal::Replication => "pg_replication_refused",
            Refusal::Parameter(_) => "pg_parameter_refused",
        }
    }

    /// The error sent to the client: SQLSTATE and the proxy's own
    /// sentence. A parameter name is the client's own word, bounded
    /// and stripped to what a name is made of.
    pub fn response(&self) -> Vec<u8> {
        let (state, message) = match self {
            Refusal::NotPostgres | Refusal::Protocol => (
                "0A000",
                "Vauban: this tunnel serves the PostgreSQL protocol, version 3".to_string(),
            ),
            Refusal::NoRole => ("28000", "Vauban: no role was named".to_string()),
            Refusal::Role => (
                "28000",
                "Vauban: this tunnel connects with the role of the asset only; use the role shown with the mandate".to_string(),
            ),
            Refusal::Database => (
                "3D000",
                "Vauban: this tunnel connects to the database of the asset only".to_string(),
            ),
            Refusal::Replication => (
                "0A000",
                "Vauban: replication connections are not served".to_string(),
            ),
            Refusal::Parameter(name) => {
                let name: String = name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                    .take(64)
                    .collect();
                (
                    "0A000",
                    format!("Vauban: the startup parameter \"{name}\" is not served"),
                )
            }
        };
        wire::error_response("FATAL", state, &message)
    }
}

/// Read the first packets of a client up to a startup message or a
/// cancel request, answering "no" to a request for encryption.
pub async fn read_first<S>(client: &mut S) -> Result<Result<First, Refusal>, WireError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Ok(read_first_raw(client).await?.map(|(first, _)| first))
}

/// As [`read_first`], with the bytes of the packet that decided: the
/// startup message or the cancel request, as sent. Whoever reads the
/// first packet to find out what a channel is gives these bytes back
/// to the adapter.
pub async fn read_first_raw<S>(
    client: &mut S,
) -> Result<Result<(First, Vec<u8>), Refusal>, WireError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut asked_tls, mut asked_gss) = (false, false);
    loop {
        let (code, rest) = match wire::read_first_packet(client).await {
            Ok(packet) => packet,
            Err(WireError::Length) => return Ok(Err(Refusal::NotPostgres)),
            Err(e) => return Err(e),
        };
        match code {
            wire::SSL_REQUEST if !asked_tls && rest.is_empty() => {
                asked_tls = true;
                client.write_all(b"N").await?;
                client.flush().await?;
            }
            wire::GSSENC_REQUEST if !asked_gss && rest.is_empty() => {
                asked_gss = true;
                client.write_all(b"N").await?;
                client.flush().await?;
            }
            wire::CANCEL_REQUEST => {
                let Ok(body) = <[u8; 8]>::try_from(rest.as_slice()) else {
                    return Ok(Err(Refusal::NotPostgres));
                };
                return Ok(Ok((
                    First::Cancel {
                        process_id: i32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                        secret_key: i32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                    },
                    raw_packet(code, &rest),
                )));
            }
            code if code >> 16 == 3 => {
                return Ok(parse_startup(code & 0xffff, &rest)
                    .map(|startup| (First::Startup(startup), raw_packet(code, &rest))));
            }
            _ => return Ok(Err(Refusal::Protocol)),
        }
    }
}

/// The bytes of a first packet as they were on the wire.
fn raw_packet(code: u32, rest: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rest.len() + 8);
    raw.extend_from_slice(&u32::try_from(rest.len() + 8).unwrap_or(8).to_be_bytes());
    raw.extend_from_slice(&code.to_be_bytes());
    raw.extend_from_slice(rest);
    raw
}

fn parse_startup(minor: u32, body: &[u8]) -> Result<Startup, Refusal> {
    // Name and value pairs, then one terminator.
    let body = body.strip_suffix(&[0]).ok_or(Refusal::NotPostgres)?;
    let strings = wire::cstrings(body).map_err(|_| Refusal::NotPostgres)?;
    if strings.len() % 2 != 0 {
        return Err(Refusal::NotPostgres);
    }
    let mut startup = Startup {
        minor,
        ..Startup::default()
    };
    for [name, value] in strings.as_chunks::<2>().0.iter().copied() {
        match name {
            "user" => startup.user = Some(value.to_string()),
            "database" => startup.database = Some(value.to_string()),
            _ if name.starts_with("_pq_.") => startup.protocol_options.push(name.to_string()),
            _ => startup
                .parameters
                .push((name.to_string(), value.to_string())),
        }
    }
    Ok(startup)
}

/// What is sent to the engine for an accepted client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// Database to open; `None` leaves the engine's default.
    pub database: Option<String>,
    /// Session parameters, from the allowed list.
    pub parameters: Vec<(String, String)>,
}

/// Decide what a startup message gets. `role` is the role of the
/// asset; `asset_database` the database the asset names, if any.
pub fn accept(
    startup: &Startup,
    role: &str,
    asset_database: Option<&str>,
) -> Result<Accepted, Refusal> {
    match startup.user.as_deref() {
        None | Some("") => return Err(Refusal::NoRole),
        Some(user) if user != role => return Err(Refusal::Role),
        Some(_) => {}
    }
    let database = match (asset_database, startup.database.as_deref()) {
        (Some(asset), None) => Some(asset.to_string()),
        (Some(asset), Some(asked)) if asked == asset => Some(asset.to_string()),
        (Some(_), Some(_)) => return Err(Refusal::Database),
        (None, asked) => asked.map(str::to_string),
    };
    let mut parameters = Vec::new();
    for (name, value) in &startup.parameters {
        let lower = name.to_ascii_lowercase();
        if lower == "replication" {
            return Err(Refusal::Replication);
        }
        if !ALLOWED_PARAMETERS.contains(&lower.as_str()) {
            return Err(Refusal::Parameter(name.clone()));
        }
        parameters.push((name.clone(), value.clone()));
    }
    Ok(Accepted {
        database,
        parameters,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    pub(crate) fn packet(code: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(u32::try_from(body.len() + 8).unwrap()).to_be_bytes());
        out.extend_from_slice(&code.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn startup_packet(minor: u32, pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, value) in pairs {
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(value.as_bytes());
            body.push(0);
        }
        body.push(0);
        packet(wire::PROTOCOL_3_0 | minor, &body)
    }

    /// Feed `bytes` as the client and return what was decided and
    /// what the client was answered.
    async fn first(bytes: Vec<u8>) -> (Result<Result<First, Refusal>, WireError>, Vec<u8>) {
        let (mut near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::io::AsyncWriteExt::write_all(&mut far, &bytes)
            .await
            .unwrap();
        // The client has nothing more to say: a packet cut short is
        // seen as the end of the stream, not waited for.
        tokio::io::AsyncWriteExt::shutdown(&mut far).await.unwrap();
        let outcome = read_first(&mut near).await;
        drop(near);
        let mut answered = Vec::new();
        far.read_to_end(&mut answered).await.unwrap();
        (outcome, answered)
    }

    fn startup(pairs: &[(&str, &str)]) -> Startup {
        parse_startup(0, &startup_packet(0, pairs)[8..]).unwrap()
    }

    #[tokio::test]
    async fn encryption_requests_are_answered_no_then_the_startup_is_read() {
        let mut bytes = packet(wire::SSL_REQUEST, b"");
        bytes.extend(packet(wire::GSSENC_REQUEST, b""));
        bytes.extend(startup_packet(
            0,
            &[
                ("user", "app_ro"),
                ("database", "appdb"),
                ("application_name", "psql"),
            ],
        ));
        let (outcome, answered) = first(bytes).await;
        assert_eq!(answered, b"NN");
        let First::Startup(startup) = outcome.unwrap().unwrap() else {
            panic!("startup expected");
        };
        assert_eq!(startup.user.as_deref(), Some("app_ro"));
        assert_eq!(startup.database.as_deref(), Some("appdb"));
        assert_eq!(
            startup.parameters,
            vec![("application_name".to_string(), "psql".to_string())]
        );
    }

    /// A client cannot ask for TLS twice to keep the proxy answering.
    #[tokio::test]
    async fn attack_repeated_encryption_requests_are_refused() {
        let mut bytes = packet(wire::SSL_REQUEST, b"");
        bytes.extend(packet(wire::SSL_REQUEST, b""));
        let (outcome, answered) = first(bytes).await;
        assert_eq!(answered, b"N");
        assert_eq!(outcome.unwrap(), Err(Refusal::Protocol));
    }

    /// The bytes given back are the packet that decided, as sent:
    /// read again, they are the same startup.
    #[tokio::test]
    async fn the_deciding_packet_is_given_back_as_it_was_sent() {
        let startup = startup_packet(0, &[("user", "app_ro"), ("database", "appdb")]);
        let mut bytes = packet(wire::SSL_REQUEST, b"");
        bytes.extend(startup.clone());
        let (mut near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::io::AsyncWriteExt::write_all(&mut far, &bytes)
            .await
            .unwrap();
        let (first, raw) = read_first_raw(&mut near).await.unwrap().unwrap();
        assert_eq!(raw, startup, "without the encryption request before it");
        // Read again, through a pipe of its own.
        let (mut near2, mut far2) = tokio::io::duplex(64 * 1024);
        tokio::io::AsyncWriteExt::write_all(&mut far2, &raw)
            .await
            .unwrap();
        assert_eq!(read_first(&mut near2).await.unwrap().unwrap(), first);
    }

    #[tokio::test]
    async fn a_cancel_request_is_read_with_its_key() {
        let mut body = 77i32.to_be_bytes().to_vec();
        body.extend_from_slice(&(-5i32).to_be_bytes());
        let (outcome, answered) = first(packet(wire::CANCEL_REQUEST, &body)).await;
        assert!(answered.is_empty());
        assert_eq!(
            outcome.unwrap(),
            Ok(First::Cancel {
                process_id: 77,
                secret_key: -5
            })
        );
        // A cancel of another size is not one.
        let (outcome, _) = first(packet(wire::CANCEL_REQUEST, &[0; 12])).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::NotPostgres));
    }

    #[tokio::test]
    async fn attack_what_is_not_a_startup_is_refused() {
        // Protocol 2, an HTTP request, a huge length, an odd body.
        let (outcome, _) = first(packet(2 << 16, b"")).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::Protocol));
        let (outcome, _) = first(b"GET / HTTP/1.1\r\nHost: db\r\n\r\n".to_vec()).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::NotPostgres));
        let (outcome, _) = first(vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::NotPostgres));
        let (outcome, _) = first(packet(wire::PROTOCOL_3_0, b"user\0app_ro")).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::NotPostgres));
        let (outcome, _) = first(packet(wire::PROTOCOL_3_0, b"user\0\0")).await;
        assert_eq!(outcome.unwrap(), Err(Refusal::NotPostgres));
        // Cut before the end.
        let (outcome, _) = first(vec![0, 0, 0, 50, 0, 3]).await;
        assert!(matches!(outcome, Err(WireError::Closed)));
    }

    #[test]
    fn the_role_of_the_asset_and_no_other() {
        let ok = startup(&[("user", "app_ro")]);
        assert!(accept(&ok, "app_ro", None).is_ok());
        for other in ["postgres", "APP_RO", "app_ro ", "app_ro\"; --"] {
            assert_eq!(
                accept(&startup(&[("user", other)]), "app_ro", None),
                Err(Refusal::Role),
                "{other}"
            );
        }
        assert_eq!(accept(&startup(&[]), "app_ro", None), Err(Refusal::NoRole));
        assert_eq!(
            accept(&startup(&[("user", "")]), "app_ro", None),
            Err(Refusal::NoRole)
        );
    }

    #[test]
    fn the_database_of_the_asset_when_it_names_one() {
        let named = |db: &str| startup(&[("user", "app_ro"), ("database", db)]);
        // The asset names one: it is used, asked or not.
        assert_eq!(
            accept(&startup(&[("user", "app_ro")]), "app_ro", Some("appdb"))
                .unwrap()
                .database
                .as_deref(),
            Some("appdb")
        );
        assert!(accept(&named("appdb"), "app_ro", Some("appdb")).is_ok());
        for other in ["postgres", "template1", "APPDB", ""] {
            assert_eq!(
                accept(&named(other), "app_ro", Some("appdb")),
                Err(Refusal::Database),
                "{other}"
            );
        }
        // The asset names none: the client's choice goes through.
        assert_eq!(
            accept(&named("reports"), "app_ro", None)
                .unwrap()
                .database
                .as_deref(),
            Some("reports")
        );
        assert_eq!(
            accept(&startup(&[("user", "app_ro")]), "app_ro", None)
                .unwrap()
                .database,
            None
        );
    }

    #[test]
    fn attack_parameters_outside_the_list_are_refused_by_name() {
        let with = |name: &str, value: &str| startup(&[("user", "app_ro"), (name, value)]);
        for name in ALLOWED_PARAMETERS {
            assert!(accept(&with(name, "x"), "app_ro", None).is_ok(), "{name}");
        }
        // As clients spell them.
        for name in ["DateStyle", "TimeZone", "IntervalStyle"] {
            let accepted = accept(&with(name, "x"), "app_ro", None).unwrap();
            assert_eq!(accepted.parameters[0].0, name);
        }
        assert_eq!(
            accept(&with("replication", "database"), "app_ro", None),
            Err(Refusal::Replication)
        );
        assert_eq!(
            accept(&with("Replication", "true"), "app_ro", None),
            Err(Refusal::Replication)
        );
        for name in [
            "options",
            "session_authorization",
            "role",
            "is_superuser",
            "x",
        ] {
            assert_eq!(
                accept(&with(name, "v"), "app_ro", None),
                Err(Refusal::Parameter(name.to_string())),
                "{name}"
            );
        }
    }

    #[test]
    fn protocol_options_are_set_aside_not_forwarded() {
        let s = parse_startup(
            2,
            &startup_packet(2, &[("user", "app_ro"), ("_pq_.something", "1")])[8..],
        )
        .unwrap();
        assert_eq!(s.minor, 2);
        assert_eq!(s.protocol_options, vec!["_pq_.something".to_string()]);
        assert!(s.parameters.is_empty());
        assert!(accept(&s, "app_ro", None).is_ok());
    }

    #[test]
    fn refusals_answer_with_the_proxy_own_words() {
        let all = [
            Refusal::NotPostgres,
            Refusal::Protocol,
            Refusal::NoRole,
            Refusal::Role,
            Refusal::Database,
            Refusal::Replication,
            Refusal::Parameter("opt\"ions\n\0<script>".repeat(20)),
        ];
        for refusal in &all {
            let response = refusal.response();
            assert_eq!(response[0], b'E');
            let text = String::from_utf8_lossy(&response);
            assert!(
                text.contains("FATAL") && text.contains("Vauban:"),
                "{refusal:?}"
            );
            assert!(refusal.code().starts_with("pg_"));
            assert!(response.len() < 400, "{refusal:?}");
            assert!(!text.contains('<') && !text.contains('\n'));
        }
    }
}
