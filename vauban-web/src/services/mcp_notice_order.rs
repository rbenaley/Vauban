//! The proxy pauses and resumes a visit, and tells web of each. Every notice
//! is written by a task of its own, so that a slow database holds up no other
//! visit; the row must still end with what was said last.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// The visits with a notice under way: how many came, and the last written.
static UNDER_WAY: Mutex<Option<HashMap<String, Visit>>> = Mutex::new(None);

#[derive(Default)]
struct Visit {
    came: u64,
    pending: usize,
    written: Arc<tokio::sync::Mutex<u64>>,
}

fn under_way() -> MutexGuard<'static, Option<HashMap<String, Visit>>> {
    UNDER_WAY.lock().unwrap_or_else(|e| e.into_inner())
}

/// The place of one notice among those of its visit. Taken where the notices
/// are read, one after the other.
pub struct Turn {
    visit: String,
    number: u64,
    written: Arc<tokio::sync::Mutex<u64>>,
}

impl Turn {
    #[must_use]
    pub fn take(visit: &str) -> Self {
        let mut all = under_way();
        let known = all
            .get_or_insert_default()
            .entry(visit.to_string())
            .or_default();
        known.came += 1;
        known.pending += 1;
        Self {
            visit: visit.to_string(),
            number: known.came,
            written: Arc::clone(&known.written),
        }
    }

    /// Run `write`, one at a time for a visit; `None`: a later notice was
    /// written first, and this one says nothing any more.
    pub async fn write<T>(self, write: impl Future<Output = T>) -> Option<T> {
        let mut written = self.written.lock().await;
        if self.number < *written {
            return None;
        }
        *written = self.number;
        Some(write.await)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut all = under_way();
        let Some(all) = all.as_mut() else { return };
        if let Some(known) = all.get_mut(&self.visit) {
            known.pending -= 1;
            if known.pending == 0 {
                all.remove(&self.visit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use proptest::prelude::*;

    fn known(visit: &str) -> bool {
        under_way().as_ref().is_some_and(|a| a.contains_key(visit))
    }

    #[tokio::test]
    async fn a_notice_overtaken_by_a_later_one_is_not_written() {
        let (first, second) = (Turn::take("order-a"), Turn::take("order-a"));
        let other = Turn::take("order-b");
        assert_eq!(second.write(async { "active" }).await, Some("active"));
        assert_eq!(first.write(async { "suspended" }).await, None);
        assert_eq!(other.write(async { 1 }).await, Some(1));
        assert!(!known("order-a") && !known("order-b"), "nothing is kept");
    }

    /// Dropped before it wrote, a notice leaves nothing behind.
    #[test]
    fn a_notice_given_up_is_forgotten() {
        let turn = Turn::take("order-c");
        assert!(known("order-c"));
        drop(turn);
        assert!(!known("order-c"));
    }

    proptest! {
        /// Whatever the order of the writes, the row ends with the last one.
        #[test]
        fn prop_the_last_notice_has_the_last_word(order in Just((0..6usize).collect::<Vec<_>>()).prop_shuffle()) {
            let visit = format!("order-{}", uuid::Uuid::new_v4());
            let mut turns: Vec<_> = (0..6).map(|_| Some(Turn::take(&visit))).collect();
            let row = Mutex::new(None);
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            for n in order {
                let turn = turns[n].take().unwrap();
                rt.block_on(turn.write(async { *row.lock().unwrap() = Some(n) }));
            }
            prop_assert_eq!(*row.lock().unwrap(), Some(5));
            prop_assert!(!known(&visit));
        }
    }
}
