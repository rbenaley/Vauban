//! Who a SQL engine must prove to be before it is sent anything.
//!
//! MySQL and PostgreSQL switch to TLS in the middle of their protocol.
//! The engines negotiate that switch; this module is what happens at
//! the switch: the stream is upgraded, and the upgrade succeeds only
//! if the server proved three things, in this order:
//!
//! 1. its certificate chains to a trust anchor of the asset;
//! 2. the certificate is valid for the name the asset states, which
//!    need not be the address the socket goes to;
//! 3. when the asset has a pin, the leaf certificate is that one.
//!
//! The pin is an extra condition. It never stands in for the chain or
//! for the name: a pinned certificate from an unknown issuer, or for
//! another name, is refused.
//!
//! Trust anchors, one rule:
//!
//! - an asset with its own CA trusts that CA **alone**: neither the
//!   operator bundle nor the public roots can vouch for its server;
//! - otherwise the public roots, plus the operator bundle when one is
//!   configured.
//!
//! There is no mode without verification and no retry in clear: a
//! failed upgrade is an error, and the caller has sent the server
//! nothing that matters, because the credential goes after it.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{self, CertificateDer};

/// How long the TLS handshake with an engine may take.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a TLS session with an engine was not established. A closed
/// set: the journal and the logs carry the code, never the text of a
/// library error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    #[error("the TLS server name of the asset is not a DNS name or an address")]
    InvalidServerName,
    #[error("the CA of the asset is not a usable PEM bundle")]
    InvalidAssetCa,
    #[error("the operator CA bundle is not a usable PEM bundle")]
    InvalidOperatorBundle,
    #[error("the certificate pin of the asset is not 64 hexadecimal digits")]
    InvalidPin,
    #[error("the TLS configuration could not be built")]
    Configuration,
    #[error("the certificate of the server does not chain to a trust anchor of the asset")]
    UnknownIssuer,
    #[error("the certificate of the server is not valid for the name of the asset")]
    NameMismatch,
    #[error("the certificate of the server is not the pinned one")]
    PinMismatch,
    #[error("the certificate of the server is expired or not yet valid")]
    NotValidNow,
    #[error("the certificate of the server was refused")]
    CertificateRefused,
    #[error("the TLS handshake failed")]
    Handshake,
    #[error("the TLS handshake timed out")]
    Timeout,
}

impl TlsError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            TlsError::InvalidServerName => "tls_invalid_server_name",
            TlsError::InvalidAssetCa => "tls_invalid_asset_ca",
            TlsError::InvalidOperatorBundle => "tls_invalid_operator_bundle",
            TlsError::InvalidPin => "tls_invalid_pin",
            TlsError::Configuration => "tls_configuration",
            TlsError::UnknownIssuer => "tls_unknown_issuer",
            TlsError::NameMismatch => "tls_name_mismatch",
            TlsError::PinMismatch => "tls_pin_mismatch",
            TlsError::NotValidNow => "tls_not_valid_now",
            TlsError::CertificateRefused => "tls_certificate_refused",
            TlsError::Handshake => "tls_handshake",
            TlsError::Timeout => "tls_timeout",
        }
    }
}

impl TlsError {
    /// How a connection ends when its engine is refused. A certificate that
    /// is not the one the asset expects is told apart: the asset is marked.
    pub const fn end(self) -> shared::messages::DbSessionEnd {
        use shared::messages::DbSessionEnd;
        match self {
            TlsError::UnknownIssuer
            | TlsError::NameMismatch
            | TlsError::PinMismatch
            | TlsError::CertificateRefused => DbSessionEnd::EngineIdentityRefused,
            TlsError::InvalidServerName
            | TlsError::InvalidAssetCa
            | TlsError::InvalidOperatorBundle
            | TlsError::InvalidPin
            | TlsError::Configuration
            | TlsError::NotValidNow
            | TlsError::Handshake
            | TlsError::Timeout => DbSessionEnd::RouteRefused,
        }
    }
}

/// What the route of an asset says about the TLS of its engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expectation<'a> {
    /// Name the certificate must be valid for.
    pub server_name: &'a str,
    /// CA of the asset, PEM. When present it is the only trust root.
    pub asset_ca_pem: Option<&'a str>,
    /// Operator bundle, PEM: extra CAs next to the public roots, for
    /// the assets that have no CA of their own.
    pub operator_bundle_pem: Option<&'a str>,
    /// SHA-256 of the leaf certificate, 64 hexadecimal digits.
    pub cert_pin: Option<&'a str>,
}

fn parse_pem(pem: &str) -> Option<Vec<CertificateDer<'static>>> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    let certs = certs.ok()?;
    (!certs.is_empty()).then_some(certs)
}

fn parse_pin(pin: &str) -> Option<[u8; 32]> {
    let pin = pin.trim();
    if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&pin[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The trust anchors of an expectation, by the one rule of the module.
fn roots(expectation: &Expectation<'_>) -> Result<rustls::RootCertStore, TlsError> {
    let mut store = rustls::RootCertStore::empty();
    match expectation.asset_ca_pem {
        // The CA of the asset, alone.
        Some(pem) => {
            let certs = parse_pem(pem).ok_or(TlsError::InvalidAssetCa)?;
            for cert in certs {
                store.add(cert).map_err(|_| TlsError::InvalidAssetCa)?;
            }
        }
        None => {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(pem) = expectation.operator_bundle_pem {
                let certs = parse_pem(pem).ok_or(TlsError::InvalidOperatorBundle)?;
                for cert in certs {
                    store
                        .add(cert)
                        .map_err(|_| TlsError::InvalidOperatorBundle)?;
                }
            }
        }
    }
    Ok(store)
}

/// Build the client configuration for one connection to an engine.
pub fn client_config(expectation: &Expectation<'_>) -> Result<Arc<rustls::ClientConfig>, TlsError> {
    let pin = match expectation.cert_pin {
        Some(pin) => Some(parse_pin(pin).ok_or(TlsError::InvalidPin)?),
        None => None,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain_and_name = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots(expectation)?),
        provider.clone(),
    )
    .build()
    .map_err(|_| TlsError::Configuration)?;
    let verifier = Arc::new(PinnedVerifier {
        chain_and_name,
        pin,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TlsError::Configuration)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // One connection, one handshake: nothing of a previous session is
    // resumed under a verification that did not run.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// The standard verification of the chain and of the name, then the
/// pin when there is one. The pin is looked at only after the standard
/// verification accepted the certificate.
#[derive(Debug)]
struct PinnedVerifier {
    chain_and_name: Arc<WebPkiServerVerifier>,
    pin: Option<[u8; 32]>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.chain_and_name.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if let Some(expected) = self.pin {
            let presented: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if presented != expected {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain_and_name
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain_and_name
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.chain_and_name.supported_verify_schemes()
    }
}

/// The code of a failed handshake. The text of the library error is
/// not kept.
fn classify(error: &std::io::Error) -> TlsError {
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return TlsError::Handshake;
    };
    match tls {
        rustls::Error::InvalidCertificate(cert) => match cert {
            // An issuer nobody trusts, or one that bears the name of a
            // trusted CA without its key: in both cases the chain does
            // not reach a trust anchor of the asset.
            rustls::CertificateError::UnknownIssuer | rustls::CertificateError::BadSignature => {
                TlsError::UnknownIssuer
            }
            rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. } => TlsError::NameMismatch,
            rustls::CertificateError::ApplicationVerificationFailure => TlsError::PinMismatch,
            rustls::CertificateError::Expired
            | rustls::CertificateError::ExpiredContext { .. }
            | rustls::CertificateError::NotValidYet
            | rustls::CertificateError::NotValidYetContext { .. } => TlsError::NotValidNow,
            _ => TlsError::CertificateRefused,
        },
        _ => TlsError::Handshake,
    }
}

/// Upgrade `stream` to TLS and verify the server against
/// `expectation`.
///
/// On an error the stream is gone and nothing was sent over it beyond
/// the handshake itself. There is no second attempt, in TLS or in
/// clear: the caller ends the connection.
pub async fn upgrade<S>(
    stream: S,
    expectation: &Expectation<'_>,
) -> Result<tokio_rustls::client::TlsStream<S>, TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name: pki_types::ServerName<'static> = expectation
        .server_name
        .trim()
        .to_string()
        .try_into()
        .map_err(|_| TlsError::InvalidServerName)?;
    let connector = TlsConnector::from(client_config(expectation)?);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(error)) => Err(classify(&error)),
        Err(_) => Err(TlsError::Timeout),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    /// A private CA that signs leaves.
    pub(crate) struct Ca {
        params: CertificateParams,
        key: KeyPair,
        pub(crate) pem: String,
    }

    impl Ca {
        pub(crate) fn new(name: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            let pem = params.self_signed(&key).unwrap().pem();
            Self { params, key, pem }
        }

        /// A leaf for `names`, with its key: (certificate DER, key DER).
        pub(crate) fn leaf(
            &self,
            names: &[&str],
        ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            let key = KeyPair::generate().unwrap();
            let params =
                CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                    .unwrap();
            let issuer = Issuer::from_params(&self.params, &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                cert.der().clone(),
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
        }
    }

    pub(crate) type Leaf = (CertificateDer<'static>, PrivateKeyDer<'static>);

    fn copy(leaf: &Leaf) -> Leaf {
        (leaf.0.clone(), leaf.1.clone_key())
    }

    pub(crate) fn pin_of(cert: &CertificateDer<'_>) -> String {
        Sha256::digest(cert.as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A raw TLS server with `leaf` on `server_io`: it writes `ready`
    /// once the session is up, then closes.
    pub(crate) fn serve_tls<S>(leaf: Leaf, server_io: S) -> tokio::task::JoinHandle<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.0], leaf.1)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(server_io).await {
                let _ = tls.write_all(b"ready").await;
                let _ = tls.shutdown().await;
            }
        })
    }

    /// Run a raw TLS server with `leaf` on one end of a pipe and the
    /// client under test on the other. On success the client reads
    /// what the server wrote, which proves the session carries data.
    async fn handshake(
        leaf: (CertificateDer<'static>, PrivateKeyDer<'static>),
        expectation: Expectation<'_>,
    ) -> Result<String, TlsError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = serve_tls(leaf, server_io);
        let outcome = match upgrade(client_io, &expectation).await {
            Ok(mut tls) => {
                let mut text = String::new();
                tls.read_to_string(&mut text).await.unwrap();
                Ok(text)
            }
            Err(e) => Err(e),
        };
        let _ = server.await;
        outcome
    }

    fn expect<'a>(name: &'a str, ca: Option<&'a str>) -> Expectation<'a> {
        Expectation {
            server_name: name,
            asset_ca_pem: ca,
            operator_bundle_pem: None,
            cert_pin: None,
        }
    }

    /// A private CA, and a certificate name that is not the address
    /// the socket goes to: accepted on the name of the asset.
    #[tokio::test]
    async fn private_ca_and_the_name_of_the_asset_are_accepted() {
        let ca = Ca::new("Contoso SQL CA");
        let leaf = ca.leaf(&["db01.contoso.com"]);
        assert_eq!(
            handshake(leaf, expect("db01.contoso.com", Some(&ca.pem))).await,
            Ok("ready".to_string())
        );
    }

    #[tokio::test]
    async fn tls_name_mismatch_is_rejected() {
        let ca = Ca::new("Contoso SQL CA");
        for asked in [
            "db02.contoso.com",
            "contoso.com",
            "db01.contoso.com.example.com",
        ] {
            let leaf = ca.leaf(&["db01.contoso.com"]);
            assert_eq!(
                handshake(leaf, expect(asked, Some(&ca.pem))).await,
                Err(TlsError::NameMismatch),
                "{asked}"
            );
        }
    }

    #[tokio::test]
    async fn attack_certificate_from_another_issuer_is_rejected() {
        let trusted = Ca::new("Contoso SQL CA");
        let rogue = Ca::new("Contoso SQL CA");
        // Same subject, another key: not the CA of the asset.
        let leaf = rogue.leaf(&["db01.contoso.com"]);
        assert_eq!(
            handshake(leaf, expect("db01.contoso.com", Some(&trusted.pem))).await,
            Err(TlsError::UnknownIssuer)
        );
        // And the public roots do not know a private CA.
        let leaf = trusted.leaf(&["db01.contoso.com"]);
        assert_eq!(
            handshake(leaf, expect("db01.contoso.com", None)).await,
            Err(TlsError::UnknownIssuer)
        );
    }

    /// An asset with its own CA trusts that CA alone: a server vouched
    /// for by the operator bundle is not its server.
    #[tokio::test]
    async fn attack_asset_ca_is_exclusive_of_the_operator_bundle() {
        let asset_ca = Ca::new("Asset CA");
        let bundle_ca = Ca::new("Operator CA");
        let leaf = bundle_ca.leaf(&["db01.contoso.com"]);
        let expectation = Expectation {
            server_name: "db01.contoso.com",
            asset_ca_pem: Some(&asset_ca.pem),
            operator_bundle_pem: Some(&bundle_ca.pem),
            cert_pin: None,
        };
        assert_eq!(
            handshake(leaf, expectation).await,
            Err(TlsError::UnknownIssuer)
        );
    }

    /// Without a CA of its own, an asset is vouched for by the public
    /// roots and by the operator bundle.
    #[tokio::test]
    async fn operator_bundle_vouches_for_an_asset_without_its_own_ca() {
        let bundle_ca = Ca::new("Operator CA");
        let other = Ca::new("Another operator CA");
        let leaf = bundle_ca.leaf(&["db01.contoso.com"]);
        let bundle = format!("{}{}", other.pem, bundle_ca.pem);
        let expectation = Expectation {
            server_name: "db01.contoso.com",
            asset_ca_pem: None,
            operator_bundle_pem: Some(&bundle),
            cert_pin: None,
        };
        assert_eq!(handshake(leaf, expectation).await, Ok("ready".to_string()));
    }

    #[tokio::test]
    async fn tls_pin_mismatch_is_rejected() {
        use shared::messages::DbSessionEnd;
        for refused in [
            TlsError::PinMismatch,
            TlsError::NameMismatch,
            TlsError::UnknownIssuer,
        ] {
            assert_eq!(refused.end(), DbSessionEnd::EngineIdentityRefused);
        }
        for failed in [
            TlsError::Handshake,
            TlsError::Timeout,
            TlsError::NotValidNow,
        ] {
            assert_eq!(failed.end(), DbSessionEnd::RouteRefused);
        }
        let ca = Ca::new("Contoso SQL CA");
        let leaf = ca.leaf(&["db01.contoso.com"]);
        let other = ca.leaf(&["db01.contoso.com"]);
        let right = pin_of(&leaf.0);
        let wrong = pin_of(&other.0);
        let upper = right.to_uppercase();
        let with_pin = |pin| Expectation {
            server_name: "db01.contoso.com",
            asset_ca_pem: Some(ca.pem.as_str()),
            operator_bundle_pem: None,
            cert_pin: Some(pin),
        };
        assert_eq!(
            handshake(copy(&leaf), with_pin(&right)).await,
            Ok("ready".to_string())
        );
        // Upper case is the same pin.
        assert_eq!(
            handshake(copy(&leaf), with_pin(&upper)).await,
            Ok("ready".to_string())
        );
        // Same CA, same name, another certificate: not the pinned one.
        assert_eq!(
            handshake(leaf, with_pin(&wrong)).await,
            Err(TlsError::PinMismatch)
        );
    }

    /// The pin never stands in for the chain or for the name.
    #[tokio::test]
    async fn attack_pin_does_not_replace_the_chain_or_the_name() {
        let trusted = Ca::new("Contoso SQL CA");
        let rogue = Ca::new("Rogue CA");
        let leaf = rogue.leaf(&["db01.contoso.com"]);
        let pin = pin_of(&leaf.0);
        // The pinned certificate, from an issuer the asset does not
        // trust.
        let expectation = Expectation {
            server_name: "db01.contoso.com",
            asset_ca_pem: Some(&trusted.pem),
            operator_bundle_pem: None,
            cert_pin: Some(&pin),
        };
        assert_eq!(
            handshake(leaf, expectation).await,
            Err(TlsError::UnknownIssuer)
        );
        // The pinned certificate, for another name.
        let leaf = trusted.leaf(&["db01.contoso.com"]);
        let pin = pin_of(&leaf.0);
        let expectation = Expectation {
            server_name: "db02.contoso.com",
            asset_ca_pem: Some(&trusted.pem),
            operator_bundle_pem: None,
            cert_pin: Some(&pin),
        };
        assert_eq!(
            handshake(leaf, expectation).await,
            Err(TlsError::NameMismatch)
        );
    }

    /// A certificate renewed under the same CA is accepted without a
    /// pin, and refused with the pin of the previous one: a pinned
    /// asset must be re-pinned at a rotation.
    #[tokio::test]
    async fn certificate_rotation_under_the_same_ca() {
        let ca = Ca::new("Contoso SQL CA");
        let old = ca.leaf(&["db01.contoso.com"]);
        let old_pin = pin_of(&old.0);
        let renewed = ca.leaf(&["db01.contoso.com"]);
        assert_eq!(
            handshake(copy(&renewed), expect("db01.contoso.com", Some(&ca.pem))).await,
            Ok("ready".to_string())
        );
        let expectation = Expectation {
            server_name: "db01.contoso.com",
            asset_ca_pem: Some(&ca.pem),
            operator_bundle_pem: None,
            cert_pin: Some(&old_pin),
        };
        assert_eq!(
            handshake(renewed, expectation).await,
            Err(TlsError::PinMismatch)
        );
    }

    /// What cannot be a configuration is refused before any byte is
    /// exchanged, each with its own code.
    #[tokio::test]
    async fn unusable_expectations_are_refused_before_the_handshake() {
        let ca = Ca::new("Contoso SQL CA");
        let cases: Vec<(Expectation<'_>, TlsError)> = vec![
            (expect("", Some(&ca.pem)), TlsError::InvalidServerName),
            (expect("db 01", Some(&ca.pem)), TlsError::InvalidServerName),
            (
                expect("db01.contoso.com", Some("not a certificate")),
                TlsError::InvalidAssetCa,
            ),
            (
                expect("db01.contoso.com", Some("")),
                TlsError::InvalidAssetCa,
            ),
            (
                Expectation {
                    server_name: "db01.contoso.com",
                    asset_ca_pem: None,
                    operator_bundle_pem: Some("-----BEGIN CERTIFICATE-----\nAAAA\n"),
                    cert_pin: None,
                },
                TlsError::InvalidOperatorBundle,
            ),
            (
                Expectation {
                    server_name: "db01.contoso.com",
                    asset_ca_pem: Some(&ca.pem),
                    operator_bundle_pem: None,
                    cert_pin: Some("abc"),
                },
                TlsError::InvalidPin,
            ),
        ];
        for (expectation, expected) in cases {
            let (client_io, _server_io) = tokio::io::duplex(1024);
            let outcome = upgrade(client_io, &expectation).await.map(|_| ());
            assert_eq!(outcome, Err(expected), "{expectation:?}");
        }
    }

    /// A peer that speaks no TLS is a failed handshake, not a session
    /// in clear.
    #[tokio::test]
    async fn attack_peer_that_speaks_no_tls_is_not_downgraded() {
        let ca = Ca::new("Contoso SQL CA");
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let mut hello = [0u8; 16];
            let _ = server_io.read(&mut hello).await;
            // An engine that refuses TLS and answers in clear.
            let _ = server_io
                .write_all(b"N welcome, send your password\n")
                .await;
        });
        let outcome = upgrade(client_io, &expect("db01.contoso.com", Some(&ca.pem)))
            .await
            .map(|_| ());
        assert_eq!(outcome, Err(TlsError::Handshake));
        let _ = server.await;
    }

    #[test]
    fn every_error_has_its_own_code() {
        let all = [
            TlsError::InvalidServerName,
            TlsError::InvalidAssetCa,
            TlsError::InvalidOperatorBundle,
            TlsError::InvalidPin,
            TlsError::Configuration,
            TlsError::UnknownIssuer,
            TlsError::NameMismatch,
            TlsError::PinMismatch,
            TlsError::NotValidNow,
            TlsError::CertificateRefused,
            TlsError::Handshake,
            TlsError::Timeout,
        ];
        let mut codes: Vec<&str> = all.iter().map(|e| e.code()).collect();
        assert!(codes.iter().all(|c| c.starts_with("tls_")));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
    }

    /// The module has no way to skip the verification.
    #[test]
    fn there_is_no_unverified_mode() {
        let src = include_str!("tls.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(
            shipped.matches("with_custom_certificate_verifier(").count(),
            1,
            "one verifier, the pinned one"
        );
        assert_eq!(
            shipped.matches("ServerCertVerified::assertion()").count(),
            0
        );
        let verify = shipped
            .split("fn verify_server_cert(")
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .expect("verify body");
        let standard = verify
            .find("self.chain_and_name.verify_server_cert(")
            .unwrap();
        let pin = verify.find("if let Some(expected) = self.pin").unwrap();
        assert!(
            standard < pin,
            "the pin is looked at after the chain and the name"
        );
    }
}
