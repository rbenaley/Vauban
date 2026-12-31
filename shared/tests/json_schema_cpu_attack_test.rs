//! `shared::json_schema` CPU bound: any arguments of at most 1 MiB, checked
//! against any schema `compile` accepts, are answered (accepted or refused)
//! within the step and pattern budgets, every place visited paid for. The
//! step budget prices every visit at a bounded cost: keys, paths and string
//! lengths included. A release build also keeps the wall-clock promise:
//! well under 100 ms.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use serde_json::{Map, Value, json};
use shared::json_schema::{MAX_MATCH_WORK, MAX_STEPS, compile};
use std::time::{Duration, Instant};

/// The wall-clock bound promised in a release build. A debug build is
/// held to the deterministic budget alone: a time it cannot keep on a
/// loaded machine would fail for nothing and catch nothing.
const RELEASE_LIMIT: Duration = Duration::from_millis(100);

/// The refusal of a check that ran out of budget.
const TOO_MUCH_WORK: &str = "the arguments take more work to check than Vauban allows";

const MIB: usize = 1 << 20;

/// Check `instance` (at most 1 MiB) against `schema`, within the bound:
/// every place recorded was charged a step, an answer other than the
/// budget refusal stayed within both budgets, the same check does the
/// same work twice, and a release build answers within [`RELEASE_LIMIT`].
fn answered_fast(schema: &Value, instance: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(instance).unwrap().len();
    assert!(bytes <= MIB, "the instance is {bytes} bytes");
    let c = compile(schema).unwrap();
    let shown = &schema.to_string()[..schema.to_string().len().min(200)];
    let started = Instant::now();
    let (got, work) = c.validate_metered(instance);
    let took = started.elapsed();
    assert!(
        work.places <= work.steps + 1,
        "{work:?}: places visited unpaid, {bytes} bytes against {shown}"
    );
    let got = got.map_err(|e| e.0);
    if got.as_ref().err().map(String::as_str) != Some(TOO_MUCH_WORK) {
        assert!(
            work.steps <= MAX_STEPS && work.match_work <= MAX_MATCH_WORK,
            "{work:?} past the budget yet answered {got:?}: {shown}"
        );
    }
    assert_eq!(c.validate_metered(instance).1, work, "deterministic work");
    if !cfg!(debug_assertions) {
        assert!(
            took < RELEASE_LIMIT,
            "{took:?} for {bytes} bytes against {shown}"
        );
    }
    got
}

/// Objects nested `depth` deep, each holding one child under a key of
/// `len` bytes (starting with `prefix`) and the members of `extra`.
fn nested(depth: usize, len: usize, prefix: &str, extra: &Map<String, Value>) -> Value {
    let mut v = Value::Object(extra.clone());
    for i in 0..depth {
        let mut m = extra.clone();
        let key = format!("{prefix}{i}{}", "k".repeat(len));
        m.insert(key, v);
        v = Value::Object(m);
    }
    v
}

/// A recursive `oneOf` expression tree, and children under 40–60 KB keys
/// nested 16–25 deep: each visit used to copy the whole path (9 s).
#[test]
fn a_recursive_one_of_tree_with_long_keys_is_answered_fast() {
    let schema: Value = serde_json::from_str(
        r##"{"$ref":"#/$defs/node","$defs":{"node":{"oneOf":[
          {"type":"object","properties":{"kind":{"const":"and"}},"required":["kind"],"additionalProperties":{"$ref":"#/$defs/node"}},
          {"type":"object","properties":{"kind":{"const":"or"}},"required":["kind"],"additionalProperties":{"$ref":"#/$defs/node"}}]}}}"##,
    )
    .unwrap();
    let mut kind = Map::new();
    kind.insert("kind".into(), json!("and"));
    for (depth, len) in [(16, 60_000), (20, 50_000), (25, 40_000)] {
        let v = nested(depth, len, "a", &kind);
        let _ = answered_fast(&schema, &v);
    }
    // The rule itself still holds on a small tree.
    let small = nested(3, 4, "a", &kind);
    assert_eq!(answered_fast(&schema, &small), Ok(()));
    let mut bad = Map::new();
    bad.insert("kind".into(), json!("xor"));
    let wrong = nested(3, 4, "a", &bad);
    assert!(answered_fast(&schema, &wrong).is_err());
}

/// Two `anyOf` branches recursing through `additionalProperties`, the first
/// always failing (`not: {}`): every level doubles the work (9.5–11 s).
#[test]
fn a_doubling_any_of_with_long_keys_is_answered_fast() {
    let schema = json!({"anyOf": [
        {"additionalProperties": {"$ref": "#"}, "not": {}},
        {"additionalProperties": {"$ref": "#"}}
    ]});
    for (depth, len) in [(20, 50_000), (40, 25_000), (100, 10_000), (128, 8_000)] {
        let v = nested(depth, len, "", &Map::new());
        let _ = answered_fast(&schema, &v);
    }
}

/// 1 500 `{"type": "string"}` branches against a deep path of long keys:
/// each failed branch used to copy the path into its message (3.7 s).
#[test]
fn many_failing_branches_on_a_long_path_are_answered_fast() {
    let mut any: Vec<Value> = (0..1500).map(|_| json!({"type": "string"})).collect();
    any.push(json!(true));
    let schema = json!({"additionalProperties": {"$ref": "#"}, "anyOf": any});
    for (depth, len) in [(20, 50_000), (60, 16_000), (120, 8_000)] {
        let v = nested(depth, len, "", &Map::new());
        let _ = answered_fast(&schema, &v);
    }
}

/// A long string under `maxLength`, read by doubling branches: its length
/// used to be counted at every visit (2.7 s).
#[test]
fn a_long_string_under_max_length_is_counted_fast() {
    let schema = json!({"maxLength": 2_000_000, "anyOf": [
        {"items": {"$ref": "#"}, "not": {}},
        {"items": {"$ref": "#"}}
    ]});
    for depth in [8, 12, 16, 20] {
        let mut v = json!("x".repeat(MIB - 1024));
        for _ in 0..depth {
            v = json!([v]);
        }
        let _ = answered_fast(&schema, &v);
    }
    // And many branches over one long string.
    let branches: Vec<Value> = (0..1500)
        .map(|i| json!({"minLength": 2_000_000 + i}))
        .collect();
    let many = json!({"anyOf": branches});
    let _ = answered_fast(&many, &json!("\u{e9}".repeat(MIB / 2 - 64)));
}

/// Wide objects: every key of every visit is work, as are `required` and
/// `propertyNames`, which reads each key as a string.
#[test]
fn wide_objects_and_long_keys_are_answered_fast() {
    let wide: Map<String, Value> = (0..80_000).map(|i| (format!("{i}"), json!(1))).collect();
    let wide = Value::Object(wide);
    let branches: Vec<Value> = (0..1000)
        .map(|i| json!({"properties": {"x": true}, "additionalProperties": {"const": i}}))
        .collect();
    let _ = answered_fast(&json!({"anyOf": branches}), &wide);
    let names: Vec<Value> = (0..1000)
        .map(|i| json!({"propertyNames": {"maxLength": i}}))
        .collect();
    let _ = answered_fast(&json!({"anyOf": names}), &wide);
    let mut long = Map::new();
    long.insert("a".repeat(MIB - 64), json!(1));
    let long = Value::Object(long);
    let _ = answered_fast(&json!({"anyOf": names}), &long);
    // `required` names from the schema, compared with a long key.
    let req: Vec<String> = (0..16)
        .map(|i| format!("{i}{}", "a".repeat(1500)))
        .collect();
    let branches: Vec<Value> = (0..1500).map(|_| json!({"$ref": "#/$defs/r"})).collect();
    let schema = json!({"$defs": {"r": {"required": req}}, "anyOf": branches});
    let _ = answered_fast(&schema, &long);
}

/// A long `$ref` is resolved at every hop: priced by its length.
#[test]
fn long_refs_are_answered_fast() {
    let name = "d".repeat(14_000);
    let schema = json!({"$defs": {name.clone(): {"anyOf": [
        {"items": {"$ref": format!("#/$defs/{name}")}, "not": {}},
        {"items": {"$ref": format!("#/$defs/{name}")}}
    ]}}, "$ref": format!("#/$defs/{name}")});
    let mut v = json!(1);
    for _ in 0..100 {
        v = json!([v]);
    }
    let _ = answered_fast(&schema, &v);
}

/// Pattern passes are each a step, however short the text.
#[test]
fn many_short_pattern_passes_are_answered_fast() {
    let pats: Map<String, Value> = (0..32).map(|i| (format!("^{i}x"), json!(true))).collect();
    let wide: Map<String, Value> = (0..100_000).map(|i| (format!("{i}"), json!(1))).collect();
    let schema = json!({"anyOf": [
        {"patternProperties": pats, "not": {}},
        {"patternProperties": pats}
    ]});
    let _ = answered_fast(&schema, &Value::Object(wide));
}

/// Each visit reads every keyword of its schema: a schema object holding
/// all of them, and hundreds of annotations, over many small items.
#[test]
fn heavy_schema_objects_over_many_items_are_answered_fast() {
    let mut heavy = json!({
        "type": ["number", "integer", "string", "array", "object", "boolean", "null"],
        "minimum": 0, "maximum": 1e300, "exclusiveMinimum": -1, "exclusiveMaximum": 1e301,
        "minLength": 0, "maxLength": 10, "minItems": 0, "maxItems": 10,
        "minProperties": 0, "maxProperties": 10, "pattern": "^", "required": [],
        "dependentRequired": {}, "dependentSchemas": {}, "properties": {},
        "patternProperties": {}, "contains": true, "minContains": 0, "allOf": [true],
        "anyOf": [true], "oneOf": [true], "not": false, "if": true, "then": true,
    });
    for i in 0..2000 {
        heavy[format!("x-{i}")] = json!(i);
    }
    let schema = json!({"$defs": {"h": heavy}, "items": {"$ref": "#/$defs/h"}});
    let items = Value::Array((0..200_000).map(|i| json!(i % 7)).collect());
    let _ = answered_fast(&schema, &items);
}

/// A tiny fractional `multipleOf` against many large integers: the decimal
/// check is in constant time, not in proportion to the exponent.
#[test]
fn tiny_fractional_multiples_are_answered_fast() {
    for m in [json!(3e-300), json!(7e-17), json!(0.3)] {
        let schema = json!({"contains": {"multipleOf": m}});
        let items = Value::Array((0..45_000u64).map(|i| json!(u64::MAX - i)).collect());
        let _ = answered_fast(&schema, &items);
    }
}
