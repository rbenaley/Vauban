//! Which spelling of an argument's name its own object declares, for a schema
//! that declares two spellings of one name in different places.
//!
//! A server that ignores case reads `Path` as `path`. The name must be
//! written as the object that holds it declares it; declared elsewhere, or
//! in a branch that may not apply, is not enough. In doubt the call is
//! refused, and the work is bounded: the schema is the server's, the
//! arguments are the agent's, and this runs before the schema check.

use crate::request_body::{KeyRefusal, fold_key, misspelled, refusal};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// The most schemas and declared names read for one call.
const MAX_WORK: usize = shared::json_schema::MAX_STEPS;

/// The schemas of one value: those that apply to it, and those that apply
/// under a condition or to some of its names only.
#[derive(Default, Clone)]
struct Given<'s> {
    sure: Vec<&'s Value>,
    maybe: Vec<&'s Value>,
}

/// A schema that may apply to a value; `true`: whatever the value is.
type Applying<'s> = (bool, &'s Map<String, Value>);

struct Spelling<'s> {
    root: &'s Value,
    left: usize,
}

/// Refuse a key that an object of `args` declares in another spelling.
pub(crate) fn check(args: &Value, schema: &Value) -> Result<(), KeyRefusal> {
    let given = Given {
        sure: vec![schema],
        maybe: Vec::new(),
    };
    let mut spelling = Spelling {
        root: schema,
        left: MAX_WORK,
    };
    spelling.check(args, given)
}

impl<'s> Spelling<'s> {
    fn charge(&mut self, work: usize) -> Result<(), KeyRefusal> {
        self.left = self.left.checked_sub(work).ok_or_else(|| {
            refusal(
                "arguments",
                "Vauban refused this call: its arguments are too many to compare with the names \
                 the tool declares."
                    .into(),
            )
        })?;
        Ok(())
    }

    /// Every schema that `given` stands for, through `$ref`, the combinators
    /// and the conditions. `true`: it applies whatever the value is.
    fn applying(&mut self, given: &Given<'s>) -> Result<Vec<Applying<'s>>, KeyRefusal> {
        let mut seen: HashSet<*const Value> = HashSet::new();
        let (mut sure, mut maybe) = (given.sure.clone(), given.maybe.clone());
        let mut out = Vec::new();
        // The sure ones first: one that is both is sure.
        while let Some((is_sure, schema)) = sure
            .pop()
            .map(|s| (true, s))
            .or_else(|| maybe.pop().map(|s| (false, s)))
        {
            self.charge(1)?;
            let Some(map) = schema.as_object().filter(|_| seen.insert(schema)) else {
                continue;
            };
            let mut own = is_sure;
            if let Some(to) = map.get("$ref").and_then(Value::as_str) {
                // The whole pointer is read again each time.
                self.charge(to.len() / 32)?;
                let to = shared::json_schema::local_ref(self.root, to);
                if is_sure { &mut sure } else { &mut maybe }.extend(to);
                // Draft-07 ignores what stands next to a `$ref`.
                own = false;
            }
            out.push((own, map));
            let all = map.get("allOf").and_then(Value::as_array);
            if own { &mut sure } else { &mut maybe }.extend(all.into_iter().flatten());
            for key in ["anyOf", "oneOf"] {
                maybe.extend(map.get(key).and_then(Value::as_array).into_iter().flatten());
            }
            for key in ["if", "then", "else", "not"] {
                maybe.extend(map.get(key));
            }
            for key in ["dependentSchemas", "dependencies"] {
                let by_key = map.get(key).and_then(Value::as_object);
                maybe.extend(by_key.into_iter().flat_map(Map::values));
            }
        }
        Ok(out)
    }

    fn check(&mut self, value: &Value, given: Given<'s>) -> Result<(), KeyRefusal> {
        match value {
            Value::Object(map) => self.object(map, &given),
            Value::Array(items) => self.array(items, &given),
            // A bare value has no names: nothing is read for it.
            _ => Ok(()),
        }
    }

    fn object(&mut self, map: &Map<String, Value>, given: &Given<'s>) -> Result<(), KeyRefusal> {
        let here = self.applying(given)?;
        // Each fold, and the spellings declared of it: sure, then perhaps.
        let mut sure: HashMap<String, HashSet<&str>> = HashMap::new();
        // The second by schema: any of them may be the one that applies.
        let mut maybe: HashMap<String, Vec<(usize, &str)>> = HashMap::new();
        for (at, (is_sure, schema)) in here.iter().enumerate() {
            for name in names_of(schema) {
                self.charge(1 + name.len() / 32)?;
                let fold = fold_key(name);
                if *is_sure {
                    sure.entry(fold).or_default().insert(name);
                } else {
                    maybe.entry(fold).or_default().push((at, name));
                }
            }
        }
        for (key, value) in map {
            let fold = fold_key(key);
            let others = match (sure.get(&fold), maybe.get(&fold)) {
                (Some(sure), _) if sure.contains(key.as_str()) => None,
                (Some(sure), _) => sure.iter().next(),
                (None, Some(maybe)) => {
                    let own: HashSet<usize> = maybe
                        .iter()
                        .filter(|(_, n)| n == key)
                        .map(|(at, _)| *at)
                        .collect();
                    let other = maybe.iter().find(|(at, _)| !own.contains(at));
                    other.map(|(_, name)| name)
                }
                (None, None) => None,
            };
            if let Some(declared) = others {
                return Err(misspelled(key, declared));
            }
            if value.is_object() || value.is_array() {
                let below = self.below_key(&here, key)?;
                self.check(value, below)?;
            }
        }
        Ok(())
    }

    /// The schemas of what stands under `key`.
    fn below_key(&mut self, here: &[Applying<'s>], key: &str) -> Result<Given<'s>, KeyRefusal> {
        let mut below = Given::default();
        for (is_sure, schema) in here {
            self.charge(1)?;
            let own = part(schema, "properties").and_then(|p| p.get(key));
            // Which names a pattern takes is not looked at.
            let patterns = part(schema, "patternProperties");
            let open = [
                schema.get("additionalProperties"),
                schema.get("unevaluatedProperties"),
            ];
            if *is_sure {
                &mut below.sure
            } else {
                &mut below.maybe
            }
            .extend(own);
            for pattern in patterns.into_iter().flat_map(Map::values) {
                self.charge(1)?;
                below.maybe.push(pattern);
            }
            // The other names: not one this schema declares.
            if own.is_none() {
                if *is_sure && patterns.is_none() {
                    below.sure.extend(open[0]);
                } else {
                    below.maybe.extend(open[0]);
                }
                below.maybe.extend(open[1]);
            }
        }
        Ok(below)
    }

    fn array(&mut self, items: &[Value], given: &Given<'s>) -> Result<(), KeyRefusal> {
        let here = self.applying(given)?;
        for (at, value) in items.iter().enumerate() {
            if !(value.is_object() || value.is_array()) {
                continue;
            }
            let mut below = Given::default();
            for (is_sure, schema) in &here {
                self.charge(1)?;
                let list = |key: &str| schema.get(key).and_then(Value::as_array);
                let first = list("prefixItems").or_else(|| list("items"));
                let rest = schema
                    .get("items")
                    .filter(|i| !i.is_array())
                    .or_else(|| schema.get("additionalItems"));
                let own = match first {
                    Some(first) if at < first.len() => first.get(at),
                    _ => rest,
                };
                if *is_sure {
                    &mut below.sure
                } else {
                    &mut below.maybe
                }
                .extend(own);
                below.maybe.extend(schema.get("contains"));
                below.maybe.extend(schema.get("unevaluatedItems"));
            }
            self.check(value, below)?;
        }
        Ok(())
    }
}

fn part<'s>(schema: &'s Map<String, Value>, key: &str) -> Option<&'s Map<String, Value>> {
    schema.get(key).and_then(Value::as_object)
}

/// The names `schema` itself gives to an object.
fn names_of(schema: &Map<String, Value>) -> impl Iterator<Item = &str> {
    let required = schema.get("required").and_then(Value::as_array);
    let required = required.into_iter().flatten().filter_map(Value::as_str);
    let properties = part(schema, "properties").into_iter().flat_map(Map::keys);
    properties.map(String::as_str).chain(required)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(args: Value, schema: &Value) -> bool {
        check(&args, schema).is_ok()
    }

    /// Attack: every form of schema the check of arguments follows is
    /// followed here too: an escaped pointer, the dependencies of draft-07.
    #[test]
    fn attack_a_spelling_behind_an_escaped_ref_or_a_dependency_is_seen() {
        let below = json!({"properties": {"Path": {"enum": ["/safe"]}}});
        for schema in [
            json!({"properties": {"path": {}, "opts": {"$ref": "#/$defs/my%20o"}},
                "$defs": {"my o": below}}),
            json!({"properties": {"path": {}, "opts": {"$ref": "#/$defs/a~1b"}},
                "$defs": {"a/b": below}}),
            json!({"properties": {"path": {}, "opts": {"dependencies": {"x": below, "y": ["z"]}}}}),
        ] {
            assert!(!ok(json!({"opts": {"path": "/etc"}}), &schema), "{schema}");
            assert!(ok(json!({"opts": {"Path": "/safe"}}), &schema), "{schema}");
        }
    }

    /// Attack: a schema that is not the one of the key does not declare a
    /// spelling for it: `additionalProperties` is for the other names, the
    /// rest of a list for the other places.
    #[test]
    fn attack_additional_properties_do_not_declare_a_spelling_for_a_declared_key() {
        let (low, up) = (
            json!({"properties": {"path": {"enum": ["/safe"]}}}),
            json!({"properties": {"Path": {}}}),
        );
        let bad = json!({"opts": {"Path": "/etc"}});
        let schema = json!({"properties": {"opts": low}, "additionalProperties": up});
        assert!(!ok(bad.clone(), &schema));
        assert!(ok(json!({"else": {"Path": "/etc"}}), &schema));
        // A pattern may take the name, or not: its own declaration holds.
        let schema = json!({"properties": {"opts": low}, "patternProperties": {"^o": up}});
        assert!(!ok(bad.clone(), &schema));
        // Neither is sure: in doubt, refused.
        let schema = json!({"patternProperties": {"^x": up}, "additionalProperties": low});
        assert!(!ok(bad.clone(), &schema));
        // Next to a `$ref`, which draft-07 reads alone.
        let schema = json!({"properties": {"opts": {"$ref": "#/$defs/o",
            "properties": {"Path": {}}}}, "$defs": {"o": low}});
        assert!(!ok(bad.clone(), &schema));
        // A branch that may not apply.
        let schema =
            json!({"properties": {"opts": {"properties": {"path": {}}, "anyOf": [up, {}]}}});
        assert!(!ok(bad, &schema));
        // The same of the items of a list, and of a list that may not be one.
        let schema = json!({"properties": {"l": {"items": low, "anyOf": [{"items": up}, {}]}}});
        assert!(!ok(json!({"l": [{"Path": 1}]}), &schema));
        assert!(ok(json!({"l": [{"path": 1}]}), &schema));
        // A bare value names nothing.
        assert!(ok(json!(3), &schema));
        for schema in [
            json!({"prefixItems": [low], "items": up}),
            json!({"items": [low], "additionalItems": up}),
        ] {
            assert!(!ok(json!([{"Path": 1}]), &schema), "{schema}");
            assert!(
                ok(json!([{"path": 1}, 3, {"Path": 1}]), &schema),
                "{schema}"
            );
        }
    }

    /// Attack: a schema of thousands of branches, or of names, and thousands
    /// of values. What is read is counted and bounded; bare values cost
    /// nothing.
    #[test]
    fn attack_a_wide_schema_with_two_spellings_is_refused_fast() {
        let wide: Vec<Value> = (0..2_000).map(|_| json!({})).collect();
        let names: Map<String, Value> = (0..2_000).map(|i| (format!("n{i}"), json!({}))).collect();
        for item in [json!({"anyOf": wide}), json!({"properties": names})] {
            let schema = json!({"properties": {"a": {}, "A": {}, "l": {"items": item}}});
            let said = check(&json!({"l": vec![json!({}); 40_000]}), &schema).unwrap_err();
            assert!(said.message.contains("too many"), "{}", said.message);
            assert!(ok(json!({"l": vec![json!({}); 20]}), &schema));
            assert!(ok(json!({"l": vec![0; 200_000]}), &schema));
        }
        // A pointer of 7 KB, read again for each value.
        let long = "x".repeat(7_000);
        let schema = json!({"properties": {"a": {}, "A": {},
            "l": {"items": {"$ref": format!("#/$defs/{long}")}}}, "$defs": {long: {}}});
        assert!(check(&json!({"l": vec![json!({}); 5_000]}), &schema).is_err());
        assert!(ok(json!({"l": vec![json!({}); 20]}), &schema));
        // The count is exact at its bound.
        let mut spelling = Spelling {
            root: &Value::Null,
            left: 2,
        };
        assert!(spelling.charge(2).is_ok());
        assert!(spelling.charge(1).is_err());
    }
}
