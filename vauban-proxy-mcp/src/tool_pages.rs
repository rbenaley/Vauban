//! The agent's `tools/list`, in pages.
//!
//! One answer over 1 MiB passes neither the direct relay nor the clients:
//! a visit granted hundreds of tools would read no list at all. The list is
//! cut in pages of [`PAGE_BYTES`], each naming the next one with
//! `nextCursor` (MCP "Pagination"). The cursor holds the name of the last
//! tool given: a tool taken away between two pages shifts nothing.

use serde_json::{Value, json};

use crate::server_compare::json_bytes;

/// Most bytes of cards in one page. A card over it goes alone.
pub const PAGE_BYTES: usize = 512 * 1024;

/// `data.reason` of a cursor Vauban did not give, or whose tool is gone
/// (wire, frozen).
pub const UNKNOWN_CURSOR: &str =
    "unknown cursor: the list changed, ask tools/list again without a cursor";

const PREFIX: &str = "after:";

/// The page of `list` (`{"tools": […]}`) that follows `cursor`; the first
/// without one.
pub fn page(list: Value, cursor: Option<&Value>) -> Result<Value, &'static str> {
    pages_of(list, cursor, PAGE_BYTES)
}

fn pages_of(mut list: Value, cursor: Option<&Value>, most: usize) -> Result<Value, &'static str> {
    let tools = match list["tools"].take() {
        Value::Array(tools) => tools,
        _ => Vec::new(),
    };
    let name = |t: &Value| t["name"].as_str().map(str::to_string);
    let start = match cursor.filter(|c| !c.is_null()) {
        None => 0,
        Some(c) => {
            let last = c.as_str().and_then(|c| c.strip_prefix(PREFIX));
            let at = tools
                .iter()
                .position(|t| last.is_some() && t["name"].as_str() == last);
            at.ok_or(UNKNOWN_CURSOR)? + 1
        }
    };
    let mut bytes = 0usize;
    let mut left = tools.into_iter().skip(start).peekable();
    let mut given: Vec<Value> = Vec::new();
    while let Some(t) = left.next_if(|t| {
        bytes = bytes.saturating_add(json_bytes(t) + 1);
        given.is_empty() || bytes <= most
    }) {
        given.push(t);
    }
    let next = left.peek().and(given.last()).and_then(name);
    list["tools"] = Value::Array(given);
    if let Some(last) = next {
        list["nextCursor"] = json!(format!("{PREFIX}{last}"));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    fn list(sizes: &[usize]) -> Value {
        let tools: Vec<Value> = sizes
            .iter()
            .enumerate()
            .map(|(i, n)| json!({"name": format!("t{i}"), "description": "x".repeat(*n)}))
            .collect();
        json!({ "tools": tools })
    }

    /// A list with no `tools` is an empty one, never an error of its own.
    #[test]
    fn a_list_without_tools_is_an_empty_page() {
        for list in [json!({}), json!({"tools": null}), json!({"tools": "x"})] {
            assert_eq!(page(list, None), Ok(json!({"tools": []})));
        }
    }

    #[test]
    fn a_short_list_is_one_page_without_a_cursor() {
        let all = list(&[3, 4]);
        assert_eq!(page(all.clone(), None).unwrap(), all);
        assert_eq!(page(all.clone(), Some(&Value::Null)).unwrap(), all);
        assert_eq!(page(list(&[]), None).unwrap(), json!({"tools": []}));
    }

    #[test]
    fn limit_a_page_is_cut_at_its_bytes() {
        let one = json_bytes(&list(&[10])["tools"][0]) + 1;
        let pages = |most: usize| pages_of(list(&[10, 10, 10]), None, most).unwrap();
        assert_eq!(pages(3 * one)["tools"].as_array().unwrap().len(), 3);
        let cut = pages(3 * one - 1);
        assert_eq!(cut["tools"].as_array().unwrap().len(), 2);
        assert_eq!(cut["nextCursor"], "after:t1");
        // A card over the limit goes alone: the list always moves on.
        assert_eq!(pages(1)["tools"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn attack_a_forged_or_stale_cursor_is_refused() {
        for bad in [
            json!("after:gone"),
            json!("t0"),
            json!("after:"),
            json!(1),
            json!({}),
            json!(""),
        ] {
            assert_eq!(
                page(list(&[1, 1]), Some(&bad)),
                Err(UNKNOWN_CURSOR),
                "{bad}"
            );
        }
        // The last tool has nothing after it.
        let end = page(list(&[1, 1]), Some(&json!("after:t1"))).unwrap();
        assert_eq!(end, json!({"tools": []}));
    }

    proptest! {
        /// Property: whatever the sizes, the pages give every tool once, in
        /// order, and end.
        #[test]
        fn prop_the_pages_are_the_list(sizes in proptest::collection::vec(0usize..200, 0..30), most in 1usize..600) {
            let all = list(&sizes);
            let (mut got, mut cursor) = (Vec::new(), None);
            for _ in 0..=sizes.len() {
                let p = pages_of(all.clone(), cursor.as_ref(), most).unwrap();
                got.extend(p["tools"].as_array().unwrap().iter().cloned());
                cursor = p.get("nextCursor").cloned();
                if cursor.is_none() { break; }
            }
            prop_assert!(cursor.is_none());
            prop_assert_eq!(&Value::Array(got), &all["tools"]);
        }
    }
}
