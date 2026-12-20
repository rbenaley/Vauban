//! Live transports, by identifier and by mandate.
//!
//! Used for three things: the bound on transports per mandate, the
//! close of every transport of a revoked mandate, and the close of all
//! of them when the proxy stops.
//!
//! The registry knows transport identifiers and mandate identifiers.
//! It holds no secret and no hash of one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shared::db_mandate::limits;
use shared::messages::DbCloseCause;
use tokio::sync::Notify;

/// Asks one transport to close, with a cause. The first cause wins.
#[derive(Debug, Clone, Default)]
pub struct Closer {
    inner: Arc<CloserInner>,
}

#[derive(Debug, Default)]
struct CloserInner {
    cause: Mutex<Option<DbCloseCause>>,
    notify: Notify,
}

impl Closer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the transport to close. `false` when it was already asked.
    pub fn close(&self, cause: DbCloseCause) -> bool {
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
    pub fn cause(&self) -> Option<DbCloseCause> {
        *self.inner.cause.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until a close is asked and return its cause.
    pub async fn closed(&self) -> DbCloseCause {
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
pub const MAX_REVOKED: usize = limits::MAX_REVOKED_REMEMBERED;

/// How long a revocation is remembered: the longest opening window a
/// mandate can have. After it, vauban-access refuses the secret on its
/// own and no transport of the mandate can still be opening.
pub const REVOKED_TTL: Duration =
    Duration::from_secs(shared::db_mandate::MAX_MANDATE_MINUTES_CEILING as u64 * 60);

/// The live transports of the listener.
#[derive(Debug, Default)]
pub struct Registry {
    by_transport: Mutex<HashMap<String, Entry>>,
    /// Mandates revoked recently, with the instant of the revocation.
    ///
    /// A transport is registered after vauban-access answered its
    /// resolution. A revocation handled in between finds nothing to
    /// close; without this memory the transport would then register
    /// and live on. Lock order: `by_transport`, then `revoked`.
    revoked: Mutex<HashMap<String, Instant>>,
}

/// Why a transport was not registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The mandate was revoked while the transport was opening.
    Revoked,
    /// The mandate already holds as many transports as it may, or the
    /// listener holds as many as it may.
    Full,
}

impl Registry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.by_transport.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a transport, unless its mandate was revoked, already
    /// holds `max_per_mandate` of them, or the listener is full. The
    /// registration removes itself when dropped.
    ///
    /// vauban-access counts the transports of a mandate too, under a
    /// lock, and is the one that decides. This count is the proxy's
    /// own: a transport it holds and vauban-access no longer knows
    /// still takes a place here.
    pub fn register(
        self: &Arc<Self>,
        transport_id: &str,
        mandate_uuid: &str,
        closer: Closer,
        max_per_mandate: usize,
    ) -> Result<Registration, Refusal> {
        let mut transports = self.lock();
        if self.is_revoked(mandate_uuid, Instant::now()) {
            return Err(Refusal::Revoked);
        }
        if transports.len() >= limits::MAX_TRANSPORTS {
            return Err(Refusal::Full);
        }
        let held = transports
            .values()
            .filter(|entry| entry.mandate_uuid == mandate_uuid)
            .count();
        if held >= max_per_mandate {
            return Err(Refusal::Full);
        }
        transports.insert(
            transport_id.to_string(),
            Entry {
                mandate_uuid: mandate_uuid.to_string(),
                closer,
            },
        );
        Ok(Registration {
            registry: Arc::clone(self),
            transport_id: transport_id.to_string(),
        })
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

    /// A mandate was revoked: remember it, and ask every transport it
    /// opened to close. Returns how many were asked.
    pub fn revoke_mandate(&self, mandate_uuid: &str) -> usize {
        let transports = self.lock();
        self.remember_revoked(mandate_uuid, Instant::now());
        let mut closed = 0;
        for entry in transports.values() {
            if entry.mandate_uuid == mandate_uuid {
                entry.closer.close(DbCloseCause::MandateRevoked);
                closed += 1;
            }
        }
        closed
    }

    /// Ask every transport to close.
    pub fn close_all(&self, cause: DbCloseCause) -> usize {
        let transports = self.lock();
        for entry in transports.values() {
            entry.closer.close(cause);
        }
        transports.len()
    }

    /// Live transports.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Live transports of a mandate.
    pub fn transports_of(&self, mandate_uuid: &str) -> usize {
        self.lock()
            .values()
            .filter(|entry| entry.mandate_uuid == mandate_uuid)
            .count()
    }
}

/// The entry of one transport in the registry.
#[derive(Debug)]
pub struct Registration {
    registry: Arc<Registry>,
    transport_id: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.transport_id);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn first_cause_wins() {
        let closer = Closer::new();
        assert_eq!(closer.cause(), None);
        assert!(closer.close(DbCloseCause::MandateRevoked));
        assert!(!closer.close(DbCloseCause::Deadline));
        assert_eq!(closer.cause(), Some(DbCloseCause::MandateRevoked));
    }

    #[tokio::test]
    async fn a_waiter_sees_a_close_asked_before_or_after_it_waits() {
        let before = Closer::new();
        before.close(DbCloseCause::Idle);
        assert_eq!(before.closed().await, DbCloseCause::Idle);

        let after = Closer::new();
        let waiter = {
            let after = after.clone();
            tokio::spawn(async move { after.closed().await })
        };
        tokio::task::yield_now().await;
        after.close(DbCloseCause::ProxyShutdown);
        assert_eq!(waiter.await.unwrap(), DbCloseCause::ProxyShutdown);
    }

    #[test]
    fn a_mandate_holds_at_most_its_quota_of_transports() {
        let registry = Registry::new();
        let held: Vec<Registration> = (0..2)
            .map(|n| {
                registry
                    .register(&format!("t{n}"), "m1", Closer::new(), 2)
                    .expect("under the quota")
            })
            .collect();
        assert_eq!(
            registry.register("t2", "m1", Closer::new(), 2).unwrap_err(),
            Refusal::Full
        );
        // Another mandate has its own quota.
        let other = registry.register("t3", "m2", Closer::new(), 2);
        assert!(other.is_ok());
        assert_eq!(registry.transports_of("m1"), 2);
        // A transport that ends gives its place back.
        drop(held);
        assert_eq!(registry.transports_of("m1"), 0);
        assert!(registry.register("t4", "m1", Closer::new(), 2).is_ok());
    }

    #[test]
    fn revoking_a_mandate_closes_its_transports_and_no_other() {
        let registry = Registry::new();
        let (a, b, c) = (Closer::new(), Closer::new(), Closer::new());
        let _ra = registry.register("ta", "m1", a.clone(), 4).unwrap();
        let _rb = registry.register("tb", "m1", b.clone(), 4).unwrap();
        let _rc = registry.register("tc", "m2", c.clone(), 4).unwrap();
        assert_eq!(registry.revoke_mandate("m1"), 2);
        assert_eq!(a.cause(), Some(DbCloseCause::MandateRevoked));
        assert_eq!(b.cause(), Some(DbCloseCause::MandateRevoked));
        assert_eq!(c.cause(), None);
        // Revoking a mandate with no transport closes none and is
        // remembered all the same.
        assert_eq!(registry.revoke_mandate("m9"), 0);
        assert_eq!(registry.revoked_len(), 2);
    }

    /// The revocation arrived between the answer of vauban-access and
    /// the registration: the transport does not register.
    #[test]
    fn attack_transport_of_a_mandate_revoked_while_opening_is_not_registered() {
        let registry = Registry::new();
        assert_eq!(registry.revoke_mandate("m1"), 0);
        assert_eq!(
            registry.register("t1", "m1", Closer::new(), 4).unwrap_err(),
            Refusal::Revoked
        );
        assert!(registry.is_empty());
        // Another mandate is not affected.
        assert!(registry.register("t2", "m2", Closer::new(), 4).is_ok());
    }

    #[test]
    fn the_listener_holds_at_most_its_total_of_transports() {
        let registry = Registry::new();
        let held: Vec<Registration> = (0..limits::MAX_TRANSPORTS)
            .map(|n| {
                registry
                    .register(&format!("t{n}"), &format!("m{n}"), Closer::new(), 4)
                    .expect("under the total")
            })
            .collect();
        assert_eq!(
            registry
                .register("one-more", "fresh", Closer::new(), 4)
                .unwrap_err(),
            Refusal::Full
        );
        drop(held);
        assert!(registry.is_empty());
    }

    #[test]
    fn the_memory_of_revocations_is_bounded() {
        let registry = Registry::new();
        for n in 0..MAX_REVOKED + 50 {
            registry.revoke_mandate(&format!("m{n}"));
        }
        assert_eq!(registry.revoked_len(), MAX_REVOKED);
        // The most recent ones are the ones kept.
        assert!(registry.is_revoked(&format!("m{}", MAX_REVOKED + 49), Instant::now()));
    }

    #[test]
    fn a_revocation_is_remembered_for_the_longest_window_and_no_longer() {
        let registry = Registry::new();
        registry.revoke_mandate("m1");
        let now = Instant::now();
        assert!(registry.is_revoked("m1", now));
        assert!(registry.is_revoked("m1", now + REVOKED_TTL - Duration::from_secs(1)));
        assert!(!registry.is_revoked("m1", now + REVOKED_TTL + Duration::from_secs(1)));
        assert_eq!(REVOKED_TTL, Duration::from_secs(24 * 3600));
    }

    #[test]
    fn close_all_asks_every_transport() {
        let registry = Registry::new();
        let (a, b) = (Closer::new(), Closer::new());
        let _ra = registry.register("ta", "m1", a.clone(), 4).unwrap();
        let _rb = registry.register("tb", "m2", b.clone(), 4).unwrap();
        assert_eq!(registry.close_all(DbCloseCause::ProxyShutdown), 2);
        assert_eq!(a.cause(), Some(DbCloseCause::ProxyShutdown));
        assert_eq!(b.cause(), Some(DbCloseCause::ProxyShutdown));
    }

    #[test]
    fn registry_holds_identifiers_and_nothing_about_a_secret() {
        let src = include_str!("registry.rs");
        let def = src
            .split("struct Entry {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("Entry definition");
        for forbidden in ["hash", "secret", "token", "password"] {
            assert!(!def.contains(forbidden), "`{forbidden}` in the entry");
        }
    }
}
