//! Live SFTP connections, by session and by mandate.
//!
//! Used for three things: the bound on connections per mandate, the
//! close pushed by vauban-web for one session (`SftpSessionClose`), and
//! the close of every connection of a revoked mandate
//! (`SftpMandateRevoke`).
//!
//! The registry knows session identifiers and mandate identifiers. It
//! holds no secret and no hash of one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shared::messages::SftpCloseCause;
use tokio::sync::Notify;

/// Asks one connection to close, with a cause. The first cause wins.
#[derive(Debug, Clone, Default)]
pub struct Closer {
    inner: Arc<CloserInner>,
}

#[derive(Debug, Default)]
struct CloserInner {
    cause: Mutex<Option<SftpCloseCause>>,
    notify: Notify,
}

impl Closer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the connection to close. `false` when it was already asked.
    pub fn close(&self, cause: SftpCloseCause) -> bool {
        let mut slot = self.inner.cause.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return false;
        }
        *slot = Some(cause);
        drop(slot);
        self.inner.notify.notify_waiters();
        true
    }

    /// The cause, once a close was asked.
    pub fn cause(&self) -> Option<SftpCloseCause> {
        *self.inner.cause.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until a close is asked and return its cause.
    pub async fn closed(&self) -> SftpCloseCause {
        loop {
            let notified = self.inner.notify.notified();
            if let Some(cause) = self.cause() {
                return cause;
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
struct Entry {
    mandate_uuid: String,
    closer: Closer,
}

/// Revoked mandates remembered at most. Past it the oldest is dropped.
pub const MAX_REVOKED: usize = 16_384;

/// How long a revocation is remembered: the longest opening window a
/// mandate can have. After it, vauban-access refuses the secret on its
/// own and no connection of the mandate can still be opening.
pub const REVOKED_TTL: Duration =
    Duration::from_secs(shared::sftp_mandate::MAX_MANDATE_MINUTES_CEILING as u64 * 60);

/// The live connections of the listener.
#[derive(Debug, Default)]
pub struct Registry {
    by_session: Mutex<HashMap<String, Entry>>,
    /// Mandates revoked recently, with the instant of the revocation.
    ///
    /// A connection is registered after vauban-access answered its
    /// resolution. A revocation handled in between finds nothing to
    /// close; without this memory the connection would then register
    /// and live on. Lock order: `by_session`, then `revoked`.
    revoked: Mutex<HashMap<String, Instant>>,
}

/// The mandate may not hold this connection: it already holds as many
/// as it may, or it was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MandateFull;

impl Registry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.by_session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a connection, unless its mandate already holds
    /// `max_per_mandate` of them. The registration removes itself when
    /// dropped.
    pub fn register(
        self: &Arc<Self>,
        session_id: &str,
        mandate_uuid: &str,
        closer: Closer,
        max_per_mandate: usize,
    ) -> Result<Registration, MandateFull> {
        let mut sessions = self.lock();
        if self.is_revoked(mandate_uuid, Instant::now()) {
            return Err(MandateFull);
        }
        let held = sessions
            .values()
            .filter(|entry| entry.mandate_uuid == mandate_uuid)
            .count();
        if held >= max_per_mandate {
            return Err(MandateFull);
        }
        sessions.insert(
            session_id.to_string(),
            Entry {
                mandate_uuid: mandate_uuid.to_string(),
                closer,
            },
        );
        Ok(Registration {
            registry: Arc::clone(self),
            session_id: session_id.to_string(),
        })
    }

    /// Ask one session to close. `false` when it is not live.
    pub fn close_session(&self, session_id: &str, cause: SftpCloseCause) -> bool {
        match self.lock().get(session_id) {
            Some(entry) => {
                entry.closer.close(cause);
                true
            }
            None => false,
        }
    }

    fn is_revoked(&self, mandate_uuid: &str, now: Instant) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(mandate_uuid)
            .is_some_and(|at| now.duration_since(*at) < REVOKED_TTL)
    }

    fn remember_revoked(&self, mandate_uuid: &str, now: Instant) {
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        if revoked.len() >= MAX_REVOKED && !revoked.contains_key(mandate_uuid) {
            revoked.retain(|_, at| now.duration_since(*at) < REVOKED_TTL);
            if revoked.len() >= MAX_REVOKED
                && let Some(oldest) = revoked
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(uuid, _)| uuid.clone())
            {
                revoked.remove(&oldest);
            }
        }
        revoked.insert(mandate_uuid.to_string(), now);
    }

    /// Mandates currently remembered as revoked.
    pub fn revoked_len(&self) -> usize {
        self.revoked.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Ask every connection of a mandate to close. Returns how many.
    ///
    /// With the cause `MandateRevoked` the mandate is also remembered:
    /// a connection of it that is still opening will not register.
    pub fn close_mandate(&self, mandate_uuid: &str, cause: SftpCloseCause) -> usize {
        let sessions = self.lock();
        if cause == SftpCloseCause::MandateRevoked {
            self.remember_revoked(mandate_uuid, Instant::now());
        }
        let mut closed = 0;
        for entry in sessions.values() {
            if entry.mandate_uuid == mandate_uuid {
                entry.closer.close(cause);
                closed += 1;
            }
        }
        closed
    }

    /// Ask every connection to close.
    pub fn close_all(&self, cause: SftpCloseCause) -> usize {
        let sessions = self.lock();
        for entry in sessions.values() {
            entry.closer.close(cause);
        }
        sessions.len()
    }

    /// Live connections.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Live connections of a mandate.
    pub fn connections_of(&self, mandate_uuid: &str) -> usize {
        self.lock()
            .values()
            .filter(|entry| entry.mandate_uuid == mandate_uuid)
            .count()
    }
}

/// The entry of one connection in the registry.
#[derive(Debug)]
pub struct Registration {
    registry: Arc<Registry>,
    session_id: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_cause_wins() {
        let closer = Closer::new();
        assert_eq!(closer.cause(), None);
        assert!(closer.close(SftpCloseCause::MandateRevoked));
        assert!(!closer.close(SftpCloseCause::Deadline));
        assert_eq!(closer.cause(), Some(SftpCloseCause::MandateRevoked));
    }

    #[tokio::test]
    async fn closed_returns_at_once_when_already_asked() {
        let closer = Closer::new();
        closer.close(SftpCloseCause::Terminated);
        assert_eq!(closer.closed().await, SftpCloseCause::Terminated);
    }

    #[tokio::test]
    async fn closed_wakes_every_waiter() {
        let closer = Closer::new();
        let waiters: Vec<_> = (0..4)
            .map(|_| {
                let closer = closer.clone();
                tokio::spawn(async move { closer.closed().await })
            })
            .collect();
        tokio::task::yield_now().await;
        closer.close(SftpCloseCause::Deadline);
        for waiter in waiters {
            assert_eq!(waiter.await.unwrap(), SftpCloseCause::Deadline);
        }
    }

    #[test]
    fn attack_third_connection_of_a_mandate_is_rejected() {
        let registry = Registry::new();
        let first = registry.register("s1", "m1", Closer::new(), 2).unwrap();
        let _second = registry.register("s2", "m1", Closer::new(), 2).unwrap();
        assert_eq!(
            registry.register("s3", "m1", Closer::new(), 2).unwrap_err(),
            MandateFull
        );
        assert_eq!(registry.connections_of("m1"), 2);
        // Another mandate has its own count.
        let _other = registry.register("s4", "m2", Closer::new(), 2).unwrap();
        // A place freed can be taken again.
        drop(first);
        assert!(registry.register("s5", "m1", Closer::new(), 2).is_ok());
    }

    /// The revocation arrives while the connection is still opening
    /// (resolved by vauban-access, not registered yet): it must not
    /// register afterwards.
    #[test]
    fn attack_connection_opening_during_a_revocation_is_rejected() {
        let registry = Registry::new();
        assert_eq!(
            registry.close_mandate("m1", SftpCloseCause::MandateRevoked),
            0,
            "nothing is live yet"
        );
        assert!(registry.register("s1", "m1", Closer::new(), 2).is_err());
        // Another mandate is not concerned.
        assert!(registry.register("s2", "m2", Closer::new(), 2).is_ok());
    }

    #[test]
    fn a_close_for_another_cause_is_not_remembered() {
        let registry = Registry::new();
        registry.close_mandate("m1", SftpCloseCause::Terminated);
        assert_eq!(registry.revoked_len(), 0);
        assert!(registry.register("s1", "m1", Closer::new(), 2).is_ok());
    }

    #[test]
    fn revoked_memory_is_bounded() {
        let registry = Registry::new();
        for n in 0..MAX_REVOKED + 10 {
            registry.close_mandate(&format!("m{n}"), SftpCloseCause::MandateRevoked);
        }
        assert_eq!(registry.revoked_len(), MAX_REVOKED);
        // The most recent ones are kept.
        let last = format!("m{}", MAX_REVOKED + 9);
        assert!(registry.register("s", &last, Closer::new(), 2).is_err());
    }

    #[test]
    fn a_bound_of_zero_admits_nothing() {
        let registry = Registry::new();
        assert!(registry.register("s1", "m1", Closer::new(), 0).is_err());
        assert!(registry.is_empty());
    }

    #[test]
    fn close_session_reaches_that_session_only() {
        let registry = Registry::new();
        let (a, b) = (Closer::new(), Closer::new());
        let _ra = registry.register("s1", "m1", a.clone(), 2).unwrap();
        let _rb = registry.register("s2", "m1", b.clone(), 2).unwrap();
        assert!(registry.close_session("s1", SftpCloseCause::Terminated));
        assert_eq!(a.cause(), Some(SftpCloseCause::Terminated));
        assert_eq!(b.cause(), None);
        assert!(!registry.close_session("unknown", SftpCloseCause::Terminated));
    }

    #[test]
    fn close_mandate_reaches_every_connection_of_it() {
        let registry = Registry::new();
        let (a, b, c) = (Closer::new(), Closer::new(), Closer::new());
        let _ra = registry.register("s1", "m1", a.clone(), 2).unwrap();
        let _rb = registry.register("s2", "m1", b.clone(), 2).unwrap();
        let _rc = registry.register("s3", "m2", c.clone(), 2).unwrap();
        assert_eq!(
            registry.close_mandate("m1", SftpCloseCause::MandateRevoked),
            2
        );
        assert_eq!(a.cause(), Some(SftpCloseCause::MandateRevoked));
        assert_eq!(b.cause(), Some(SftpCloseCause::MandateRevoked));
        assert_eq!(c.cause(), None);
        assert_eq!(
            registry.close_mandate("m9", SftpCloseCause::MandateRevoked),
            0
        );
    }

    #[test]
    fn close_all_reaches_everyone() {
        let registry = Registry::new();
        let closers: Vec<Closer> = (0..5).map(|_| Closer::new()).collect();
        let _held: Vec<Registration> = closers
            .iter()
            .enumerate()
            .map(|(n, c)| {
                registry
                    .register(&format!("s{n}"), &format!("m{n}"), c.clone(), 2)
                    .unwrap()
            })
            .collect();
        assert_eq!(registry.close_all(SftpCloseCause::ProxyShutdown), 5);
        assert!(
            closers
                .iter()
                .all(|c| c.cause() == Some(SftpCloseCause::ProxyShutdown))
        );
    }

    #[test]
    fn a_dropped_registration_leaves_nothing() {
        let registry = Registry::new();
        let held = registry.register("s1", "m1", Closer::new(), 2).unwrap();
        assert_eq!(registry.len(), 1);
        drop(held);
        assert!(registry.is_empty());
        assert_eq!(registry.connections_of("m1"), 0);
    }

    #[test]
    fn registry_keeps_no_secret_and_no_hash() {
        let src = include_str!("registry.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        for def in ["struct Entry {", "pub struct Registration {"] {
            let body = prod
                .split(def)
                .nth(1)
                .and_then(|rest| rest.split("\n}\n").next())
                .unwrap_or_else(|| panic!("{def}"));
            for forbidden in ["hash", "secret", "token", "password"] {
                assert!(!body.contains(forbidden), "`{forbidden}` in `{def}`");
            }
        }
    }

    #[test]
    fn battle_concurrent_registrations_respect_the_bound_per_mandate() {
        let registry = Registry::new();
        let accepted = std::sync::atomic::AtomicUsize::new(0);
        let held = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for t in 0..32 {
                let registry = &registry;
                let accepted = &accepted;
                let held = &held;
                scope.spawn(move || {
                    if let Ok(registration) =
                        registry.register(&format!("s{t}"), "m1", Closer::new(), 2)
                    {
                        accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        held.lock().unwrap().push(registration);
                    }
                });
            }
        });
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(registry.connections_of("m1"), 2);
    }
}
