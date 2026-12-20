//! Connection identifiers: the stop button of a client, kept to its
//! owner.
//!
//! A MySQL or MariaDB client stops a statement by opening another
//! connection and sending `KILL QUERY <id>`, with the identifier the
//! server gave it at the handshake. Under a shared role the engine
//! would run that statement for any identifier.
//!
//! The proxy never gives a client the identifier of the engine. Each
//! connection gets one drawn here, and `KILL` with a literal
//! identifier is rewritten to the engine's only when that identifier
//! names a live connection **of the same user on the same asset**. An
//! identifier that is unknown, stale, or another user's is answered
//! "unknown thread" by the proxy and never reaches the engine.
//!
//! The identifiers drawn here have their highest bit set: the engines
//! count theirs up from one, so the two do not meet.
//!
//! A `KILL` whose target is not a literal (an expression, a
//! statement built by a routine) is ordinary SQL: the engine runs it
//! with the rights of the role. That is the limit ADR 012 states.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    user_uuid: String,
    asset_uuid: String,
    engine_id: u32,
}

/// The live identifiers of this process.
#[derive(Default)]
pub struct ConnectionIds {
    live: Mutex<HashMap<u32, Target>>,
}

/// An identifier, until the connection it stands for ends.
pub struct Registration {
    ids: Arc<ConnectionIds>,
    pub id: u32,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.ids.lock().remove(&self.id);
    }
}

impl ConnectionIds {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Target>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Draw an identifier for a connection of `user_uuid` on
    /// `asset_uuid` whose engine gave `engine_id`. `None` without
    /// randomness: the connection is then not served, rather than
    /// given an identifier that could be another's.
    pub fn register(
        self: &Arc<Self>,
        user_uuid: &str,
        asset_uuid: &str,
        engine_id: u32,
    ) -> Option<Registration> {
        for _ in 0..8 {
            let mut bytes = [0u8; 4];
            getrandom::fill(&mut bytes).ok()?;
            let id = u32::from_le_bytes(bytes) | 0x8000_0000;
            let mut live = self.lock();
            if let std::collections::hash_map::Entry::Vacant(slot) = live.entry(id) {
                slot.insert(Target {
                    user_uuid: user_uuid.to_string(),
                    asset_uuid: asset_uuid.to_string(),
                    engine_id,
                });
                return Some(Registration {
                    ids: Arc::clone(self),
                    id,
                });
            }
        }
        None
    }

    /// The engine's identifier behind one of this proxy, when the
    /// statement comes from the same user on the same asset.
    pub fn engine_id(&self, id: u32, user_uuid: &str, asset_uuid: &str) -> Option<u32> {
        let live = self.lock();
        let target = live.get(&id)?;
        (target.user_uuid == user_uuid && target.asset_uuid == asset_uuid)
            .then_some(target.engine_id)
    }
}

/// A `KILL` statement whose target is a literal identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kill {
    /// `KILL QUERY`: stop the statement, keep the connection.
    pub query_only: bool,
    pub id: u64,
}

/// Recognise `KILL [CONNECTION | QUERY] <digits>` and nothing else:
/// keywords in any case, blanks around, an optional `;` at the end.
/// Anything more (a comment, an expression, a second statement, the
/// MariaDB forms with a user or a query id) is not this statement and
/// is ordinary SQL.
pub fn parse_kill(sql: &str) -> Option<Kill> {
    let sql = sql.trim().trim_end_matches(';').trim_end();
    let mut words = sql.split_ascii_whitespace();
    if !words.next()?.eq_ignore_ascii_case("kill") {
        return None;
    }
    let mut word = words.next()?;
    let mut query_only = false;
    if word.eq_ignore_ascii_case("query") {
        query_only = true;
        word = words.next()?;
    } else if word.eq_ignore_ascii_case("connection") {
        word = words.next()?;
    }
    if words.next().is_some() || word.is_empty() || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Kill {
        query_only,
        id: word.parse().ok()?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// Connections open and close from many tasks at once. No two
    /// live connections ever share an identifier, an identifier
    /// resolves to its own connection only, and none is left behind.
    #[test]
    fn battle_concurrent_registrations_are_unique_and_leave_nothing() {
        const TASKS: u32 = 16;
        const ROUNDS: u32 = 400;
        let ids = ConnectionIds::new();
        let barrier = Arc::new(std::sync::Barrier::new(TASKS as usize));
        let live = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let tasks: Vec<_> = (0..TASKS)
            .map(|task| {
                let (ids, barrier, live) =
                    (Arc::clone(&ids), Arc::clone(&barrier), Arc::clone(&live));
                std::thread::spawn(move || {
                    let user = format!("u-{task}");
                    barrier.wait();
                    for round in 0..ROUNDS {
                        let engine_id = task * ROUNDS + round;
                        let held = ids.register(&user, "a-sql", engine_id).unwrap();
                        assert_ne!(held.id & 0x8000_0000, 0);
                        assert!(
                            live.lock().unwrap().insert(held.id),
                            "an identifier was given to two live connections"
                        );
                        // Its owner reaches its own connection...
                        assert_eq!(ids.engine_id(held.id, &user, "a-sql"), Some(engine_id));
                        // ... and nobody else does.
                        assert_eq!(ids.engine_id(held.id, "u-other", "a-sql"), None);
                        assert_eq!(ids.engine_id(held.id, &user, "a-other"), None);
                        live.lock().unwrap().remove(&held.id);
                        drop(held);
                    }
                })
            })
            .collect();
        for task in tasks {
            task.join().unwrap();
        }
        assert!(ids.is_empty(), "an identifier outlived its connection");
    }

    #[test]
    fn an_identifier_reaches_the_engine_one_of_its_owner_only() {
        let ids = ConnectionIds::new();
        let alice = ids.register("u-alice", "a-sql", 77).unwrap();
        assert_ne!(
            alice.id & 0x8000_0000,
            0,
            "never an identifier an engine counts"
        );
        assert_eq!(ids.engine_id(alice.id, "u-alice", "a-sql"), Some(77));
        assert_eq!(ids.engine_id(alice.id, "u-bob", "a-sql"), None);
        assert_eq!(ids.engine_id(alice.id, "u-alice", "a-other"), None);
        // The engine's own identifier is not one of the proxy.
        assert_eq!(ids.engine_id(77, "u-alice", "a-sql"), None);
        let id = alice.id;
        drop(alice);
        assert!(ids.is_empty());
        assert_eq!(ids.engine_id(id, "u-alice", "a-sql"), None, "stale");
    }

    #[test]
    fn identifiers_are_distinct() {
        let ids = ConnectionIds::new();
        let held: Vec<Registration> = (0..200)
            .map(|i| ids.register("u", "a", i).unwrap())
            .collect();
        let mut seen: Vec<u32> = held.iter().map(|r| r.id).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 200);
    }

    #[test]
    fn kill_with_a_literal_identifier_is_recognised_and_nothing_else() {
        let kill = |query_only, id| Some(Kill { query_only, id });
        assert_eq!(parse_kill("KILL QUERY 42"), kill(true, 42));
        assert_eq!(parse_kill("  kill   query\t42 ; "), kill(true, 42));
        assert_eq!(parse_kill("KILL 42"), kill(false, 42));
        assert_eq!(parse_kill("Kill Connection 42;"), kill(false, 42));
        assert_eq!(
            parse_kill("KILL QUERY 2147483655"),
            kill(true, 2_147_483_655)
        );
        for other in [
            "",
            "KILL",
            "KILL QUERY",
            "KILL QUERY CONNECTION_ID()",
            "KILL QUERY 42 + 1",
            "KILL QUERY -42",
            "KILL QUERY 42; SELECT 1",
            "KILL QUERY /* x */ 42",
            "KILL USER app",
            "KILL QUERY ID 42",
            "KILL HARD QUERY 42",
            "SELECT 'KILL QUERY 42'",
            "KILLQUERY 42",
            "KILL QUERY 99999999999999999999999999",
        ] {
            assert_eq!(parse_kill(other), None, "{other:?}");
        }
    }
}
