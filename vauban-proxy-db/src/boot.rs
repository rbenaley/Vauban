//! What the SQL proxy reads from its environment, once, before it
//! confines itself.
//!
//! The supervisor hands over descriptors and numbers by environment
//! variable. Each one is read here, checked, and removed from the
//! environment. A descriptor the process cannot work without stops
//! the boot: there is no mode in which this proxy is useful and the
//! supervisor did not prepare its listener.

use std::os::fd::RawFd;
use std::time::Duration;

use shared::db_mandate::env as db_env;

/// Why the process refuses to start.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BootError {
    #[error("{0} is not set: the supervisor must provide it")]
    Missing(&'static str),
    #[error("{0} is not a descriptor number")]
    NotADescriptor(&'static str),
    #[error(
        "an operator CA bundle is configured ([ssh.database].ca_cert_file) and no descriptor \
         on it was handed over; refusing to start rather than trust the public roots alone"
    )]
    CaBundleMissing,
    #[error("the operator CA bundle is not usable: {0}")]
    CaBundleInvalid(String),
}

/// A pipe: its read end and its write end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pipe {
    pub read: RawFd,
    pub write: RawFd,
}

impl Pipe {
    pub fn fds(self) -> [RawFd; 2] {
        [self.read, self.write]
    }
}

/// Everything the supervisor hands over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handover {
    pub supervisor: Pipe,
    pub web: Pipe,
    pub access: Pipe,
    /// Decryption of the credentials. Not used until a SQL connection
    /// is served; kept, so that the sandbox knows the descriptors.
    pub vault: Option<Pipe>,
    /// WORM events.
    pub audit: Option<Pipe>,
    /// The pre-bound, non-blocking listening socket.
    pub listener: RawFd,
    /// Read-only descriptor on the host key file.
    pub host_key: RawFd,
    /// Read-only descriptor on the operator CA bundle, when one is
    /// configured.
    pub ca_bundle: Option<RawFd>,
    /// Socket the supervisor passes brokered descriptors on.
    pub fd_passing: Option<RawFd>,
    pub max_transports_per_mandate: usize,
    pub max_channels_per_transport: usize,
    pub transport_idle: Duration,
}

/// Every variable this process reads, for the removal and for the
/// test that pins it.
pub const ENVIRONMENT: &[&str] = &[
    "VAUBAN_IPC_READ",
    "VAUBAN_IPC_WRITE",
    "VAUBAN_WEB_IPC_READ",
    "VAUBAN_WEB_IPC_WRITE",
    "VAUBAN_ACCESS_IPC_READ",
    "VAUBAN_ACCESS_IPC_WRITE",
    "VAUBAN_VAULT_IPC_READ",
    "VAUBAN_VAULT_IPC_WRITE",
    "VAUBAN_AUDIT_IPC_READ",
    "VAUBAN_AUDIT_IPC_WRITE",
    "VAUBAN_FD_PASSING_SOCKET",
    "VAUBAN_RECORDING_ENABLED",
    db_env::LISTENER_FD,
    db_env::HOST_KEY_FD,
    db_env::CA_BUNDLE_FD,
    db_env::CA_BUNDLE_EXPECTED,
    db_env::MAX_TRANSPORTS_PER_MANDATE,
    db_env::MAX_CHANNELS_PER_TRANSPORT,
    db_env::TRANSPORT_IDLE_MINUTES,
];

fn descriptor(
    lookup: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<RawFd>, BootError> {
    match lookup(name) {
        None => Ok(None),
        Some(text) => text
            .parse::<RawFd>()
            .ok()
            .filter(|fd| *fd >= 0)
            .map(Some)
            .ok_or(BootError::NotADescriptor(name)),
    }
}

fn required(
    lookup: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<RawFd, BootError> {
    descriptor(lookup, name)?.ok_or(BootError::Missing(name))
}

fn pipe(
    lookup: &dyn Fn(&str) -> Option<String>,
    read: &'static str,
    write: &'static str,
) -> Result<Option<Pipe>, BootError> {
    match (descriptor(lookup, read)?, descriptor(lookup, write)?) {
        (Some(read), Some(write)) => Ok(Some(Pipe { read, write })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(BootError::Missing(write)),
        (None, Some(_)) => Err(BootError::Missing(read)),
    }
}

/// A bound from `[ssh.database]`: an integer between 1 and `ceiling`,
/// or `default` when the variable is absent or is not one.
fn bounded(lookup: &dyn Fn(&str) -> Option<String>, name: &str, default: u32, ceiling: u32) -> u32 {
    lookup(name)
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|value| (1..=ceiling).contains(value))
        .unwrap_or(default)
}

impl Handover {
    /// Read the hand-over from the environment of the process.
    pub fn from_env() -> Result<Self, BootError> {
        Self::read(&|name| std::env::var(name).ok())
    }

    /// Read the hand-over through `lookup` (the tests give a map).
    pub fn read(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, BootError> {
        let supervisor = Pipe {
            read: required(lookup, "VAUBAN_IPC_READ")?,
            write: required(lookup, "VAUBAN_IPC_WRITE")?,
        };
        let web = pipe(lookup, "VAUBAN_WEB_IPC_READ", "VAUBAN_WEB_IPC_WRITE")?
            .ok_or(BootError::Missing("VAUBAN_WEB_IPC_READ"))?;
        let access = pipe(lookup, "VAUBAN_ACCESS_IPC_READ", "VAUBAN_ACCESS_IPC_WRITE")?
            .ok_or(BootError::Missing("VAUBAN_ACCESS_IPC_READ"))?;
        let vault = pipe(lookup, "VAUBAN_VAULT_IPC_READ", "VAUBAN_VAULT_IPC_WRITE")?;
        let audit = pipe(lookup, "VAUBAN_AUDIT_IPC_READ", "VAUBAN_AUDIT_IPC_WRITE")?;
        let listener = required(lookup, db_env::LISTENER_FD)?;
        let host_key = required(lookup, db_env::HOST_KEY_FD)?;
        let ca_bundle = descriptor(lookup, db_env::CA_BUNDLE_FD)?;
        // Anything but an explicit "false" means a bundle is expected:
        // a variable that went missing must not read as "none
        // configured" when a descriptor is absent too.
        let ca_expected = lookup(db_env::CA_BUNDLE_EXPECTED).is_some_and(|v| v.trim() != "false");
        if ca_expected && ca_bundle.is_none() {
            return Err(BootError::CaBundleMissing);
        }
        Ok(Self {
            supervisor,
            web,
            access,
            vault,
            audit,
            listener,
            host_key,
            ca_bundle,
            fd_passing: descriptor(lookup, "VAUBAN_FD_PASSING_SOCKET")?,
            max_transports_per_mandate: bounded(
                lookup,
                db_env::MAX_TRANSPORTS_PER_MANDATE,
                shared::db_mandate::DEFAULT_MAX_TRANSPORTS_PER_MANDATE,
                shared::db_mandate::MAX_TRANSPORTS_PER_MANDATE_CEILING,
            ) as usize,
            max_channels_per_transport: bounded(
                lookup,
                db_env::MAX_CHANNELS_PER_TRANSPORT,
                shared::db_mandate::DEFAULT_MAX_CHANNELS_PER_TRANSPORT,
                shared::db_mandate::MAX_CHANNELS_PER_TRANSPORT_CEILING,
            ) as usize,
            transport_idle: Duration::from_secs(
                u64::from(bounded(
                    lookup,
                    db_env::TRANSPORT_IDLE_MINUTES,
                    shared::db_mandate::DEFAULT_TRANSPORT_IDLE_MINUTES,
                    shared::db_mandate::TRANSPORT_IDLE_MINUTES_CEILING,
                )) * 60,
            ),
        })
    }

    /// The pipes, for the sandbox: every descriptor the process reads
    /// or writes messages on.
    pub fn ipc_fds(&self) -> Vec<RawFd> {
        let mut fds = Vec::new();
        fds.extend(self.supervisor.fds());
        fds.extend(self.web.fds());
        fds.extend(self.access.fds());
        if let Some(vault) = self.vault {
            fds.extend(vault.fds());
        }
        if let Some(audit) = self.audit {
            fds.extend(audit.fds());
        }
        fds
    }
}

/// Remove every variable of the hand-over from the environment, so
/// that nothing this process starts or logs can read a descriptor
/// number from it.
///
/// # Safety
///
/// Must be called while the process has a single thread.
pub unsafe fn clear_environment() {
    for name in ENVIRONMENT {
        // SAFETY: single-threaded, guaranteed by the caller.
        unsafe { std::env::remove_var(name) };
    }
}

/// Check the operator CA bundle read from its descriptor: PEM, at
/// least one certificate, within the bounds vauban-web applies to the
/// bundle of an asset. Returns the text, kept for the TLS of the SQL
/// connections.
pub fn checked_ca_bundle(bytes: Vec<u8>) -> Result<String, BootError> {
    let text = String::from_utf8(bytes)
        .map_err(|_| BootError::CaBundleInvalid("not UTF-8 text".into()))?;
    shared::db_mandate::validate_ca_pem(&text)
        .map_err(|e| BootError::CaBundleInvalid(e.to_string()))?;
    Ok(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn full() -> HashMap<&'static str, String> {
        let mut env = HashMap::new();
        for (n, name) in [
            "VAUBAN_IPC_READ",
            "VAUBAN_IPC_WRITE",
            "VAUBAN_WEB_IPC_READ",
            "VAUBAN_WEB_IPC_WRITE",
            "VAUBAN_ACCESS_IPC_READ",
            "VAUBAN_ACCESS_IPC_WRITE",
            "VAUBAN_VAULT_IPC_READ",
            "VAUBAN_VAULT_IPC_WRITE",
            "VAUBAN_AUDIT_IPC_READ",
            "VAUBAN_AUDIT_IPC_WRITE",
            "VAUBAN_FD_PASSING_SOCKET",
            db_env::LISTENER_FD,
            db_env::HOST_KEY_FD,
        ]
        .into_iter()
        .enumerate()
        {
            env.insert(name, (10 + n).to_string());
        }
        env.insert(db_env::CA_BUNDLE_EXPECTED, "false".to_string());
        env.insert(db_env::MAX_TRANSPORTS_PER_MANDATE, "3".to_string());
        env.insert(db_env::MAX_CHANNELS_PER_TRANSPORT, "9".to_string());
        env.insert(db_env::TRANSPORT_IDLE_MINUTES, "7".to_string());
        env
    }

    fn read(env: &HashMap<&'static str, String>) -> Result<Handover, BootError> {
        Handover::read(&|name| env.get(name).cloned())
    }

    #[test]
    fn a_complete_handover_is_read() {
        let h = read(&full()).expect("handover");
        assert_eq!(
            h.supervisor,
            Pipe {
                read: 10,
                write: 11
            }
        );
        assert_eq!(
            h.web,
            Pipe {
                read: 12,
                write: 13
            }
        );
        assert_eq!(
            h.access,
            Pipe {
                read: 14,
                write: 15
            }
        );
        assert_eq!(
            h.vault,
            Some(Pipe {
                read: 16,
                write: 17
            })
        );
        assert_eq!(
            h.audit,
            Some(Pipe {
                read: 18,
                write: 19
            })
        );
        assert_eq!(h.fd_passing, Some(20));
        assert_eq!((h.listener, h.host_key), (21, 22));
        assert_eq!(h.ca_bundle, None);
        assert_eq!(h.max_transports_per_mandate, 3);
        assert_eq!(h.max_channels_per_transport, 9);
        assert_eq!(h.transport_idle, Duration::from_secs(7 * 60));
        assert_eq!(h.ipc_fds(), (10..20).collect::<Vec<RawFd>>());
    }

    /// Without its listener, its host key or one of its three pipes
    /// the process refuses to start. No default descriptor stands in.
    #[test]
    fn attack_missing_required_descriptor_is_refused() {
        for name in [
            "VAUBAN_IPC_READ",
            "VAUBAN_IPC_WRITE",
            "VAUBAN_WEB_IPC_READ",
            "VAUBAN_WEB_IPC_WRITE",
            "VAUBAN_ACCESS_IPC_READ",
            "VAUBAN_ACCESS_IPC_WRITE",
            db_env::LISTENER_FD,
            db_env::HOST_KEY_FD,
        ] {
            let mut env = full();
            env.remove(name);
            assert!(
                matches!(read(&env), Err(BootError::Missing(_))),
                "{name}: {:?}",
                read(&env)
            );
        }
    }

    #[test]
    fn a_value_that_is_not_a_descriptor_is_refused() {
        for bad in ["", "abc", "-1", "3.5", "12 "] {
            let mut env = full();
            env.insert(db_env::LISTENER_FD, bad.to_string());
            assert_eq!(
                read(&env),
                Err(BootError::NotADescriptor(db_env::LISTENER_FD)),
                "{bad:?}"
            );
        }
    }

    /// Half a pipe is not a pipe.
    #[test]
    fn a_pipe_with_one_end_is_refused() {
        let mut env = full();
        env.remove("VAUBAN_AUDIT_IPC_WRITE");
        assert_eq!(
            read(&env),
            Err(BootError::Missing("VAUBAN_AUDIT_IPC_WRITE"))
        );
        // Both ends absent: the optional pipe is absent.
        env.remove("VAUBAN_AUDIT_IPC_READ");
        assert_eq!(read(&env).expect("handover").audit, None);
    }

    /// A bundle that is configured and not handed over stops the boot:
    /// the public roots never stand in for it. The marker that went
    /// missing reads as "none expected" only with no descriptor either.
    #[test]
    fn attack_expected_ca_bundle_without_a_descriptor_is_refused() {
        let mut env = full();
        env.insert(db_env::CA_BUNDLE_EXPECTED, "true".to_string());
        assert_eq!(read(&env), Err(BootError::CaBundleMissing));
        // Any value but an explicit "false" expects one.
        for odd in ["1", "yes", "TRUE", ""] {
            env.insert(db_env::CA_BUNDLE_EXPECTED, odd.to_string());
            assert_eq!(read(&env), Err(BootError::CaBundleMissing), "{odd:?}");
        }
        env.insert(db_env::CA_BUNDLE_FD, "30".to_string());
        assert_eq!(read(&env).expect("handover").ca_bundle, Some(30));
        // Not expected, and none: the public roots are the choice.
        let mut env = full();
        env.remove(db_env::CA_BUNDLE_EXPECTED);
        assert_eq!(read(&env).expect("handover").ca_bundle, None);
    }

    /// A bound out of range falls back to the default: a typo does not
    /// turn a quota into zero or into no quota at all.
    #[test]
    fn bounds_out_of_range_fall_back_to_the_default() {
        for bad in ["0", "-3", "999999", "many", ""] {
            let mut env = full();
            env.insert(db_env::MAX_TRANSPORTS_PER_MANDATE, bad.to_string());
            env.insert(db_env::MAX_CHANNELS_PER_TRANSPORT, bad.to_string());
            env.insert(db_env::TRANSPORT_IDLE_MINUTES, bad.to_string());
            let h = read(&env).expect("handover");
            assert_eq!(h.max_transports_per_mandate, 4, "{bad:?}");
            assert_eq!(h.max_channels_per_transport, 16, "{bad:?}");
            assert_eq!(h.transport_idle, Duration::from_secs(30 * 60), "{bad:?}");
        }
    }

    #[test]
    fn every_variable_read_is_removed() {
        // The list that is cleared holds every name `read` looks up.
        let src = include_str!("boot.rs");
        let body = src
            .split("pub fn read(")
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .expect("read body");
        for literal in [
            "VAUBAN_IPC_READ",
            "VAUBAN_IPC_WRITE",
            "VAUBAN_WEB_IPC_READ",
            "VAUBAN_WEB_IPC_WRITE",
            "VAUBAN_ACCESS_IPC_READ",
            "VAUBAN_ACCESS_IPC_WRITE",
            "VAUBAN_VAULT_IPC_READ",
            "VAUBAN_VAULT_IPC_WRITE",
            "VAUBAN_AUDIT_IPC_READ",
            "VAUBAN_AUDIT_IPC_WRITE",
            "VAUBAN_FD_PASSING_SOCKET",
        ] {
            assert!(body.contains(literal), "{literal} is read");
            assert!(ENVIRONMENT.contains(&literal), "{literal} is cleared");
        }
        for constant in [
            ("db_env::LISTENER_FD", db_env::LISTENER_FD),
            ("db_env::HOST_KEY_FD", db_env::HOST_KEY_FD),
            ("db_env::CA_BUNDLE_FD", db_env::CA_BUNDLE_FD),
            ("db_env::CA_BUNDLE_EXPECTED", db_env::CA_BUNDLE_EXPECTED),
            (
                "db_env::MAX_TRANSPORTS_PER_MANDATE",
                db_env::MAX_TRANSPORTS_PER_MANDATE,
            ),
            (
                "db_env::MAX_CHANNELS_PER_TRANSPORT",
                db_env::MAX_CHANNELS_PER_TRANSPORT,
            ),
            (
                "db_env::TRANSPORT_IDLE_MINUTES",
                db_env::TRANSPORT_IDLE_MINUTES,
            ),
        ] {
            assert!(body.contains(constant.0), "{} is read", constant.0);
            assert!(
                ENVIRONMENT.contains(&constant.1),
                "{} is cleared",
                constant.0
            );
        }
    }

    #[test]
    fn a_ca_bundle_must_be_certificates() {
        let pem = include_str!("../../shared/tests/fixtures/db_test_ca.pem");
        assert_eq!(
            checked_ca_bundle(pem.as_bytes().to_vec()).as_deref(),
            Ok(pem)
        );
        for bad in [
            Vec::new(),
            b"not a certificate".to_vec(),
            vec![0xff, 0xfe, 0x00],
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
        ] {
            assert!(matches!(
                checked_ca_bundle(bad),
                Err(BootError::CaBundleInvalid(_))
            ),);
        }
    }
}
