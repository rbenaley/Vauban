//! What the proxy refuses on a server, beyond each visit's own copy.
//!
//! A comparison that finds a changed card quarantines the tool in the
//! visits open at that moment. Visits opened later carry what web sent at
//! open: until web has applied the change, that is still the old approval.
//! So the proxy keeps, per server (asset), the approvals it found stale:
//! a visit whose approval of `tool` has a stale fingerprint is refused the
//! tool, whenever it opened. A new approval (another fingerprint) is not
//! affected; a later comparison that finds the approval matching again
//! (the server went back) lifts it.
//!
//! A server whose tools cannot be compared (list too large, endless,
//! repeated errors) is **unverifiable**: every tool of it is refused until
//! a comparison succeeds (fail-closed).
//!
//! Kept in memory: a restarted proxy has no visit left, and the first
//! visit of each server compares again at its first `initialize`.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

/// `data.message` of `-32002` while the server cannot be verified (wire).
pub const UNVERIFIABLE_MESSAGE: &str = "Vauban cannot verify this server's tools right now: they are refused until a comparison succeeds.";

#[derive(Debug, Default)]
struct Holds {
    /// tool -> approved fingerprints found stale on the server.
    stale: HashMap<String, HashSet<String>>,
    /// Why the server cannot be verified, while it cannot.
    unverifiable: Option<String>,
}

#[derive(Debug, Default)]
pub struct AssetHolds {
    servers: Mutex<HashMap<String, Holds>>,
}

/// What a visit of a server must refuse right now.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Refused {
    /// Tools whose approval in this visit is stale.
    pub tools: HashSet<String>,
    /// Every tool: the server cannot be verified.
    pub all: bool,
}

impl AssetHolds {
    fn with<R>(&self, asset: &str, f: impl FnOnce(&mut Holds) -> R) -> R {
        let mut g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let holds = g.entry(asset.to_string()).or_default();
        let out = f(holds);
        if holds.stale.is_empty() && holds.unverifiable.is_none() {
            g.remove(asset);
        }
        out
    }

    /// The approval of `tool` with `approved_fp` is stale on `asset`.
    /// `true` the first time.
    pub fn hold(&self, asset: &str, tool: &str, approved_fp: &str) -> bool {
        self.with(asset, |h| {
            h.stale
                .entry(tool.to_string())
                .or_default()
                .insert(approved_fp.to_string())
        })
    }

    /// A comparison found the approval of `tool` with `approved_fp`
    /// matching the server again.
    pub fn release(&self, asset: &str, tool: &str, approved_fp: &str) {
        self.with(asset, |h| {
            if let Some(fps) = h.stale.get_mut(tool) {
                fps.remove(approved_fp);
                if fps.is_empty() {
                    h.stale.remove(tool);
                }
            }
        });
    }

    /// The server cannot be verified. `true` on the transition.
    pub fn mark_unverifiable(&self, asset: &str, why: &str) -> bool {
        self.with(asset, |h| h.unverifiable.replace(why.to_string()).is_none())
    }

    /// A comparison succeeded. `true` if the server was unverifiable.
    pub fn verified(&self, asset: &str) -> bool {
        self.with(asset, |h| h.unverifiable.take().is_some())
    }

    /// What a visit of `asset` must refuse, given its approved
    /// fingerprint of each tool.
    pub fn refused<'a>(
        &self,
        asset: &str,
        approvals: impl Iterator<Item = (&'a str, Option<String>)>,
    ) -> Refused {
        let g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(h) = g.get(asset) else {
            return Refused::default();
        };
        let tools = approvals
            .filter(|(tool, fp)| {
                fp.as_ref()
                    .is_some_and(|fp| h.stale.get(*tool).is_some_and(|s| s.contains(fp)))
            })
            .map(|(tool, _)| tool.to_string())
            .collect();
        Refused {
            tools,
            all: h.unverifiable.is_some(),
        }
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn approvals<'a>(
        v: &'a [(&'a str, Option<&'a str>)],
    ) -> impl Iterator<Item = (&'a str, Option<String>)> {
        v.iter().map(|(t, f)| (*t, f.map(String::from)))
    }

    #[test]
    fn a_stale_approval_is_refused_in_every_visit_that_carries_it() {
        let h = AssetHolds::default();
        assert!(h.hold("a", "echo", "fp-old"));
        assert!(!h.hold("a", "echo", "fp-old"));
        let old = h.refused(
            "a",
            approvals(&[("echo", Some("fp-old")), ("list", Some("x"))]),
        );
        assert_eq!(old.tools, HashSet::from(["echo".to_string()]));
        assert!(!old.all);
        let renewed = h.refused(
            "a",
            approvals(&[("echo", Some("fp-new")), ("legacy", None)]),
        );
        assert!(renewed.tools.is_empty());
        assert_eq!(
            h.refused("b", approvals(&[("echo", Some("fp-old"))])),
            Refused::default()
        );
        h.release("a", "echo", "fp-other");
        assert_eq!(
            h.refused("a", approvals(&[("echo", Some("fp-old"))]))
                .tools
                .len(),
            1
        );
        h.release("a", "echo", "fp-old");
        h.release("a", "gone", "fp");
        assert!(
            h.refused("a", approvals(&[("echo", Some("fp-old"))]))
                .tools
                .is_empty()
        );
        assert_eq!(h.tracked(), 0, "an empty server is forgotten");
    }

    #[test]
    fn an_unverifiable_server_refuses_everything_until_verified() {
        let h = AssetHolds::default();
        assert!(h.mark_unverifiable("a", "list too large"));
        assert!(!h.mark_unverifiable("a", "still"));
        assert!(h.refused("a", approvals(&[])).all);
        assert!(h.verified("a"));
        assert!(!h.verified("a"));
        assert!(!h.refused("a", approvals(&[])).all);
        assert_eq!(h.tracked(), 0);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 256, failure_persistence: None, ..Default::default() })]

        /// Random holds, releases and verdicts on two servers: a visit is
        /// refused exactly the approvals found stale and not released, and
        /// everything while its server is unverifiable.
        #[test]
        fn holds_follow_a_simple_model(ops in proptest::collection::vec((0u8..4, 0u8..2, 0u8..3, 0u8..3), 0..40)) {
            let h = AssetHolds::default();
            let mut stale: HashSet<(String, String, String)> = HashSet::new();
            let mut unverifiable: HashSet<String> = HashSet::new();
            for (op, a, t, f) in ops {
                let (a, t, f) = (format!("a{a}"), format!("t{t}"), format!("f{f}"));
                match op {
                    0 => { h.hold(&a, &t, &f); stale.insert((a, t, f)); }
                    1 => { h.release(&a, &t, &f); stale.remove(&(a, t, f)); }
                    2 => { h.mark_unverifiable(&a, "x"); unverifiable.insert(a); }
                    _ => { h.verified(&a); unverifiable.remove(&a); }
                }
                for a in ["a0", "a1"] {
                    for f in ["f0", "f1", "f2"] {
                        let visit = [("t0", Some(f.to_string())), ("t1", Some(f.to_string())), ("t2", None)];
                        let r = h.refused(a, visit.iter().map(|(t, f)| (*t, f.clone())));
                        let want: HashSet<String> = ["t0", "t1"]
                            .iter()
                            .filter(|t| stale.contains(&(a.to_string(), t.to_string(), f.to_string())))
                            .map(|t| t.to_string())
                            .collect();
                        proptest::prop_assert_eq!(r.tools, want);
                        proptest::prop_assert_eq!(r.all, unverifiable.contains(a));
                    }
                }
            }
        }
    }
}
