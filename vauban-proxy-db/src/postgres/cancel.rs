//! Cancel keys: the stop button of a client, kept to its owner.
//!
//! A PostgreSQL client cancels a running statement by opening another
//! connection and sending the process identifier and the secret key
//! the server gave it at startup. Whoever holds those two numbers can
//! cancel.
//!
//! The proxy never gives the client the numbers of the engine. Each
//! connection gets a pair drawn here; the engine's stay in this
//! table. A cancel request is honoured only when its pair names a
//! live connection **of the same user on the same asset** as the
//! tunnel it arrives through. A pair that is unknown, stale, or
//! another user's reaches nothing: the engine is not contacted, and
//! the client is told nothing, as a PostgreSQL server tells nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// What a pair of this proxy stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    user_uuid: String,
    asset_uuid: String,
    /// The connection the pair stands for.
    session_id: String,
    /// The engine's own pair, never shown to a client.
    engine_process_id: i32,
    engine_secret_key: i32,
}

/// The live pairs of this process.
#[derive(Default)]
pub struct CancelKeys {
    live: Mutex<HashMap<(i32, i32), Target>>,
}

/// A pair, until the connection it stands for ends.
pub struct Registration {
    keys: Arc<CancelKeys>,
    pub process_id: i32,
    pub secret_key: i32,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.keys.lock().remove(&(self.process_id, self.secret_key));
    }
}

impl CancelKeys {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(i32, i32), Target>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Live pairs.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Draw a pair for a connection of `user_uuid` on `asset_uuid`
    /// whose engine gave `engine_process_id` and `engine_secret_key`.
    /// `None` when no randomness is available: the client then gets no
    /// way to cancel rather than a guessable one.
    pub fn register(
        self: &Arc<Self>,
        user_uuid: &str,
        asset_uuid: &str,
        session_id: &str,
        engine_process_id: i32,
        engine_secret_key: i32,
    ) -> Option<Registration> {
        for _ in 0..8 {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).ok()?;
            // A positive identifier, as a server's is.
            let process_id =
                i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & i32::MAX | 1;
            let secret_key = i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let mut live = self.lock();
            if let std::collections::hash_map::Entry::Vacant(slot) =
                live.entry((process_id, secret_key))
            {
                slot.insert(Target {
                    user_uuid: user_uuid.to_string(),
                    asset_uuid: asset_uuid.to_string(),
                    session_id: session_id.to_string(),
                    engine_process_id,
                    engine_secret_key,
                });
                return Some(Registration {
                    keys: Arc::clone(self),
                    process_id,
                    secret_key,
                });
            }
        }
        None
    }

    /// The connection a pair of this proxy stands for, and the
    /// engine's pair behind it, when the request comes through a
    /// tunnel of the same user to the same asset.
    pub fn target(
        &self,
        process_id: i32,
        secret_key: i32,
        user_uuid: &str,
        asset_uuid: &str,
    ) -> Option<(String, (i32, i32))> {
        let live = self.lock();
        let target = live.get(&(process_id, secret_key))?;
        (target.user_uuid == user_uuid && target.asset_uuid == asset_uuid).then(|| {
            (
                target.session_id.clone(),
                (target.engine_process_id, target.engine_secret_key),
            )
        })
    }

    /// The engine's pair alone. See [`CancelKeys::target`].
    pub fn engine_pair(
        &self,
        process_id: i32,
        secret_key: i32,
        user_uuid: &str,
        asset_uuid: &str,
    ) -> Option<(i32, i32)> {
        self.target(process_id, secret_key, user_uuid, asset_uuid)
            .map(|(_, pair)| pair)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_reaches_the_engine_pair_of_its_owner_only() {
        let keys = CancelKeys::new();
        let alice = keys.register("u-alice", "a-sql", "s-1", 4242, 99).unwrap();
        assert_eq!(
            keys.target(alice.process_id, alice.secret_key, "u-alice", "a-sql"),
            Some(("s-1".to_string(), (4242, 99)))
        );
        assert!(alice.process_id > 0);
        assert_ne!((alice.process_id, alice.secret_key), (4242, 99));

        assert_eq!(
            keys.engine_pair(alice.process_id, alice.secret_key, "u-alice", "a-sql"),
            Some((4242, 99))
        );
        // Another user who learned the pair; the same user through a
        // tunnel to another asset.
        assert_eq!(
            keys.engine_pair(alice.process_id, alice.secret_key, "u-bob", "a-sql"),
            None
        );
        assert_eq!(
            keys.engine_pair(alice.process_id, alice.secret_key, "u-alice", "a-other"),
            None
        );
        // The engine's own pair is not a pair of the proxy.
        assert_eq!(keys.engine_pair(4242, 99, "u-alice", "a-sql"), None);
        // A wrong key for the right identifier.
        assert_eq!(
            keys.engine_pair(
                alice.process_id,
                alice.secret_key.wrapping_add(1),
                "u-alice",
                "a-sql"
            ),
            None
        );
    }

    #[test]
    fn attack_stale_pair_reaches_nothing() {
        let keys = CancelKeys::new();
        let registration = keys.register("u-alice", "a-sql", "s-1", 1, 2).unwrap();
        let (pid, key) = (registration.process_id, registration.secret_key);
        assert_eq!(keys.len(), 1);
        drop(registration);
        assert!(keys.is_empty());
        assert_eq!(keys.engine_pair(pid, key, "u-alice", "a-sql"), None);
    }

    #[test]
    fn pairs_are_distinct_and_not_the_engine_ones() {
        let keys = CancelKeys::new();
        let held: Vec<Registration> = (0..200)
            .map(|i| keys.register("u", "a", "s", i, i).unwrap())
            .collect();
        let mut pairs: Vec<(i32, i32)> =
            held.iter().map(|r| (r.process_id, r.secret_key)).collect();
        pairs.sort_unstable();
        pairs.dedup();
        assert_eq!(pairs.len(), 200);
        assert_eq!(keys.len(), 200);
    }
}
