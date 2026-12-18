//! The MCP protocol version of a visit.
//!
//! Vauban speaks [`PROTOCOL_VERSIONS`]. An agent asking for another
//! version gets the latest of them, as the MCP lifecycle asks of a server
//! ("respond with another protocol version it supports"): the agent then
//! decides whether it goes on. The server is always asked for a version
//! Vauban speaks, and the agent is only ever told one.

use serde_json::Value;

/// What Vauban speaks, oldest first.
pub const PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26"];

/// The version Vauban offers when the agent asks for one it does not speak.
pub const LATEST: &str = "2025-03-26";

/// The version sent to the server for the agent's `initialize`.
///
/// No version: the latest. A version Vauban speaks: that one. Any other
/// well-formed version (`YYYY-MM-DD`): the latest. Anything else is not a
/// protocol version and is refused.
pub fn negotiate(requested: Option<&Value>) -> Result<&'static str, ()> {
    match requested {
        None => Ok(LATEST),
        Some(Value::String(v)) => match PROTOCOL_VERSIONS.iter().find(|k| **k == v) {
            Some(known) => Ok(known),
            None if is_version_date(v) => Ok(LATEST),
            None => Err(()),
        },
        Some(_) => Err(()),
    }
}

/// The version the agent is told: the server's when Vauban speaks it,
/// the one Vauban asked for when the server names none. A server naming
/// a version Vauban does not speak is refused: the visit would run in a
/// dialect Vauban does not check.
pub fn answered(server: Option<&Value>, sent: &'static str) -> Result<&'static str, ()> {
    match server {
        None => Ok(sent),
        Some(Value::String(v)) => PROTOCOL_VERSIONS
            .iter()
            .find(|k| **k == v)
            .copied()
            .ok_or(()),
        Some(_) => Err(()),
    }
}

fn is_version_date(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn a_version_vauban_speaks_is_kept() {
        for v in PROTOCOL_VERSIONS {
            assert_eq!(negotiate(Some(&json!(v))), Ok(*v));
        }
    }

    #[test]
    fn no_version_is_the_latest() {
        assert_eq!(negotiate(None), Ok(LATEST));
    }

    #[test]
    fn a_newer_or_older_version_gets_the_latest() {
        for v in ["2025-06-18", "2099-12-31", "1999-01-01"] {
            assert_eq!(negotiate(Some(&json!(v))), Ok(LATEST), "{v}");
        }
    }

    #[test]
    fn what_is_not_a_version_is_refused() {
        for v in [
            json!("latest"),
            json!("2025-6-18"),
            json!("2025-06-18 "),
            json!("2025/06/18"),
            json!("２025-06-18"),
            json!(""),
            json!(20250618),
            json!(null),
            json!(["2025-03-26"]),
        ] {
            assert_eq!(negotiate(Some(&v)), Err(()), "{v}");
        }
    }

    #[test]
    fn the_agent_is_told_the_server_version_when_vauban_speaks_it() {
        assert_eq!(
            answered(Some(&json!("2024-11-05")), LATEST),
            Ok("2024-11-05")
        );
        assert_eq!(
            answered(Some(&json!("2025-03-26")), LATEST),
            Ok("2025-03-26")
        );
    }

    #[test]
    fn a_server_naming_no_version_is_taken_at_what_was_asked() {
        assert_eq!(answered(None, "2024-11-05"), Ok("2024-11-05"));
    }

    #[test]
    fn a_server_naming_another_version_is_refused() {
        for v in [json!("2025-06-18"), json!(""), json!(1), json!(null)] {
            assert_eq!(answered(Some(&v), LATEST), Err(()), "{v}");
        }
    }

    #[test]
    fn the_latest_is_the_last_version_vauban_speaks() {
        assert_eq!(PROTOCOL_VERSIONS.last(), Some(&LATEST));
        assert!(PROTOCOL_VERSIONS.windows(2).all(|w| w[0] < w[1]));
    }

    proptest! {
        /// Whatever the agent sends, the server is asked a version Vauban
        /// speaks, or nothing is sent.
        #[test]
        fn negotiation_never_leaves_what_vauban_speaks(v in ".{0,16}") {
            if let Ok(sent) = negotiate(Some(&json!(v))) {
                prop_assert!(PROTOCOL_VERSIONS.contains(&sent));
            }
        }

        #[test]
        fn a_dated_version_is_never_refused(y in 0u32..10000, m in 0u32..100, d in 0u32..100) {
            let v = format!("{y:04}-{m:02}-{d:02}");
            let sent = negotiate(Some(&json!(v))).unwrap();
            prop_assert!(PROTOCOL_VERSIONS.contains(&sent));
            prop_assert!(sent == v || sent == LATEST);
        }

        /// Whatever the server answers, the agent is told a version Vauban
        /// speaks, or the answer is refused.
        #[test]
        fn the_agent_is_never_told_another_version(v in ".{0,16}") {
            if let Ok(told) = answered(Some(&json!(v)), LATEST) {
                prop_assert!(PROTOCOL_VERSIONS.contains(&told));
                prop_assert_eq!(told, v.as_str());
            }
        }
    }
}
