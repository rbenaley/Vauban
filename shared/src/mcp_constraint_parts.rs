//! A visit's tool constraints split over several IPC messages.
//!
//! The approved tool cards web sends at open can exceed one IPC message
//! (`ipc::MAX_MESSAGE_SIZE`). Web then sends the JSON in
//! `McpSessionCards` parts first, and the open (or update) carries only a
//! marker `{"__vauban_constraints_parts": {"parts": N, "digest": "…"}}`.
//! The proxy keeps the parts per visit and rebuilds the JSON; a missing
//! part or a wrong digest refuses the open, never opens with fewer cards.

use crate::mcp_tool_fingerprint::CONSTRAINTS_PARTS_KEY;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Largest chunk carried by one `McpSessionCards` (well below the IPC cap).
pub const CHUNK_BYTES: usize = 128 * 1024;
/// Longest constraints JSON an open or update carries itself.
pub const INLINE_BYTES: usize = 160 * 1024;
/// Most parts for one visit (16 MiB of constraints).
pub const MAX_PARTS: u32 = 128;

/// Fingerprint of the whole constraints JSON.
pub fn digest(json: &str) -> String {
    blake3::hash(json.as_bytes()).to_hex().to_string()
}

/// `json` in chunks of at most `max` bytes, cut on character boundaries.
pub fn split(json: &str, max: usize) -> Vec<String> {
    let max = max.max(4);
    let mut out = Vec::new();
    let mut rest = json;
    while !rest.is_empty() {
        let mut end = rest.len().min(max);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        out.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    out
}

/// The marker an open carries in place of constraints sent in parts.
pub fn marker(parts: u32, digest: &str) -> String {
    json!({ CONSTRAINTS_PARTS_KEY: { "parts": parts, "digest": digest } }).to_string()
}

/// `(parts, digest)` when `raw` is a parts marker.
pub fn parse_marker(raw: &str) -> Option<(u32, String)> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let m = obj.get(CONSTRAINTS_PARTS_KEY)?;
    let parts = u32::try_from(m.get("parts")?.as_u64()?).ok()?;
    let digest = m.get("digest")?.as_str()?.to_string();
    Some((parts, digest))
}

/// What web sends: the parts (empty when the JSON fits in one message)
/// and the constraints text for the open itself.
pub fn plan(json: &str, inline_max: usize) -> (Vec<String>, String) {
    if json.len() <= inline_max {
        return (Vec::new(), json.to_string());
    }
    let parts = split(json, CHUNK_BYTES);
    let n = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    (parts, marker(n, &digest(json)))
}

/// Parts received for one visit.
#[derive(Debug, Default, Clone)]
pub struct Assembler {
    parts: Option<u32>,
    chunks: BTreeMap<u32, String>,
    spoiled: bool,
}

impl Assembler {
    /// Keep part `part` of `parts`. Refuses a count above [`MAX_PARTS`],
    /// a count that changes, an index out of range or a chunk too large.
    pub fn add(&mut self, part: u32, parts: u32, chunk: String) -> Result<(), String> {
        if parts == 0 || parts > MAX_PARTS {
            return Err(format!("{parts} parts is outside 1..={MAX_PARTS}"));
        }
        if self.parts.is_some_and(|p| p != parts) {
            return Err("the part count changed".into());
        }
        if part >= parts {
            return Err(format!("part {part} of {parts}"));
        }
        if chunk.len() > CHUNK_BYTES {
            return Err("a part is larger than allowed".into());
        }
        self.parts = Some(parts);
        self.chunks.insert(part, chunk);
        Ok(())
    }

    /// A part was refused: this set can never finish.
    pub fn spoil(&mut self) {
        self.spoiled = true;
        self.chunks.clear();
    }

    /// The whole JSON, if every part arrived and it matches `digest`.
    pub fn finish(self, parts: u32, expected: &str) -> Result<String, String> {
        if self.spoiled {
            return Err("a constraint part was refused".into());
        }
        if self.parts != Some(parts) || self.chunks.len() != parts as usize {
            return Err(format!(
                "{} of {parts} constraint parts arrived",
                self.chunks.len()
            ));
        }
        let json: String = self.chunks.into_values().collect();
        if digest(&json) != expected {
            return Err("the constraint parts do not match their digest".into());
        }
        Ok(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_constraints_travel_inline() {
        let (parts, inline) = plan("{\"a\":1}", 100);
        assert!(parts.is_empty());
        assert_eq!(inline, "{\"a\":1}");
        assert_eq!(parse_marker(&inline), None);
    }

    #[test]
    fn large_constraints_travel_in_parts_and_come_back_whole() {
        let json = format!("{{\"d\":\"{}é\"}}", "x".repeat(CHUNK_BYTES * 2));
        let (parts, inline) = plan(&json, 1000);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| p.len() <= CHUNK_BYTES));
        let (n, d) = parse_marker(&inline).unwrap();
        assert_eq!(n, 3);
        let mut a = Assembler::default();
        for (i, p) in parts.into_iter().enumerate().rev() {
            a.add(i as u32, n, p).unwrap();
        }
        assert_eq!(a.finish(n, &d).unwrap(), json);
    }

    #[test]
    fn split_never_cuts_a_character() {
        let s = "éé€€".repeat(10);
        for max in 1..10 {
            let parts = split(&s, max);
            assert_eq!(parts.concat(), s);
        }
        assert!(split("", 8).is_empty());
    }

    #[test]
    fn incomplete_or_altered_parts_are_refused() {
        let json = "abcdefgh";
        let parts = split(json, 4);
        let d = digest(json);
        let mut a = Assembler::default();
        a.add(0, 2, parts[0].clone()).unwrap();
        assert!(a.clone().finish(2, &d).unwrap_err().contains("1 of 2"));
        a.add(1, 2, "XXXX".into()).unwrap();
        assert!(a.clone().finish(2, &d).unwrap_err().contains("digest"));
        assert!(a.clone().finish(3, &d).is_err(), "other count");
        assert!(a.add(0, 3, "x".into()).unwrap_err().contains("changed"));
        assert!(a.add(2, 2, "x".into()).is_err());
        assert!(a.add(0, 0, "x".into()).is_err());
        assert!(a.add(0, MAX_PARTS + 1, "x".into()).is_err());
        assert!(a.add(0, 2, "x".repeat(CHUNK_BYTES + 1)).is_err());
        let mut whole = Assembler::default();
        for (i, p) in parts.iter().enumerate() {
            whole.add(i as u32, 2, p.clone()).unwrap();
        }
        whole.spoil();
        assert!(whole.finish(2, &d).unwrap_err().contains("refused"));
    }

    #[test]
    fn markers_are_strict() {
        assert_eq!(parse_marker(&marker(2, "d")), Some((2, "d".into())));
        assert_eq!(parse_marker("not json"), None);
        assert_eq!(parse_marker("[]"), None);
        let extra = json!({CONSTRAINTS_PARTS_KEY: {"parts": 2, "digest": "d"}, "echo": {}});
        assert_eq!(parse_marker(&extra.to_string()), None);
        let bad = json!({CONSTRAINTS_PARTS_KEY: {"parts": -1, "digest": "d"}});
        assert_eq!(parse_marker(&bad.to_string()), None);
        let big = json!({CONSTRAINTS_PARTS_KEY: {"parts": u64::MAX, "digest": "d"}});
        assert_eq!(parse_marker(&big.to_string()), None);
        let nodigest = json!({CONSTRAINTS_PARTS_KEY: {"parts": 2}});
        assert_eq!(parse_marker(&nodigest.to_string()), None);
    }
}
