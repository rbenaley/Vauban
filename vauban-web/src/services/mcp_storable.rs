//! What an MCP server sends, made fit for the catalogue.
//!
//! PostgreSQL holds no U+0000, in a text or in a JSONB: a server that puts
//! one in a card would have every write of its catalogue refused, and the
//! quarantine of a changed tool with it. The text is kept with U+FFFD in its
//! place, and a tool that had one can never be approved.

use serde_json::Value;
use std::borrow::Cow;

/// Why a tool whose definition holds U+0000 cannot be approved.
pub const NUL_SENTENCE: &str = "Its definition holds a NUL character.";

/// Whether a string or a key of `v` holds U+0000.
pub fn has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(o) => o.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// `s` with U+FFFD in place of each U+0000.
pub fn text(s: &str) -> Cow<'_, str> {
    if s.contains('\0') {
        Cow::Owned(s.replace('\0', "\u{fffd}"))
    } else {
        Cow::Borrowed(s)
    }
}

/// [`text`] for every string and key of `v`.
pub fn value(v: &Value) -> Cow<'_, Value> {
    fn clean(v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(text(s).into_owned()),
            Value::Array(a) => a.iter().map(clean).collect(),
            Value::Object(o) => o
                .iter()
                .map(|(k, v)| (text(k).into_owned(), clean(v)))
                .collect::<serde_json::Map<_, _>>()
                .into(),
            other => other.clone(),
        }
    }
    if has_nul(v) {
        Cow::Owned(clean(v))
    } else {
        Cow::Borrowed(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn a_nul_is_replaced_wherever_it_stands() {
        let v = json!({"a\0": ["x\0y", {"b": "\0"}], "n": 1, "z": null, "t": true});
        assert!(has_nul(&v));
        assert_eq!(
            *value(&v),
            json!({"a\u{fffd}": ["x\u{fffd}y", {"b": "\u{fffd}"}], "n": 1, "z": null, "t": true})
        );
        let clean = json!({"a": ["x", {"b": ""}]});
        assert!(matches!(value(&clean), Cow::Borrowed(v) if *v == clean));
        assert!(matches!(text("x"), Cow::Borrowed("x")));
    }

    fn any_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<i64>().prop_map(Value::from),
            "[a\0]{0,3}".prop_map(Value::from),
        ];
        leaf.prop_recursive(4, 32, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                proptest::collection::vec(("[a\0]{0,3}", inner), 0..4)
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn prop_nothing_kept_holds_a_nul(v in any_json()) {
            let kept = value(&v);
            prop_assert!(!has_nul(&kept));
            prop_assert!(!kept.to_string().contains("\\u0000"));
            prop_assert!(has_nul(&v) || *kept == v);
        }
    }
}
