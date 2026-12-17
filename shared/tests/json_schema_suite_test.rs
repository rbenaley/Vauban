//! The official JSON Schema test suite against `shared::json_schema`.
//!
//! Every case whose schema compiles must give the suite's answer for every
//! instance. Every case refused as unverifiable must be listed, with its
//! reason, in `data/json_schema_suite/refused.txt`: a refusal is a
//! decision, written down and reviewed, never a test quietly skipped.
//!
//! `VAUBAN_SUITE_PRINT_REFUSED=1` prints the list the run found.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use serde_json::Value;
use shared::json_schema::{Dialect, compile_as};
use std::collections::BTreeSet;
use std::path::Path;

const DIRS: &[(&str, Dialect)] = &[
    ("draft2020-12", Dialect::Draft2020),
    ("draft7", Dialect::Draft7),
];

fn suite_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/json_schema_suite")
}

#[test]
fn official_suite_passes_or_is_refused_on_purpose() {
    let mut refused = BTreeSet::new();
    let mut wrong = Vec::new();
    let mut checked = 0usize;
    for (dir, dialect) in DIRS {
        let mut files: Vec<_> = std::fs::read_dir(suite_dir().join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        for path in files {
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            let cases: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            for case in cases.as_array().unwrap() {
                let what = case["description"].as_str().unwrap();
                match compile_as(&case["schema"], *dialect) {
                    Err(why) => {
                        refused.insert(format!("{dir}/{file}: {what} -- {}", why.0));
                    }
                    Ok(c) => {
                        for t in case["tests"].as_array().unwrap() {
                            checked += 1;
                            let expected = t["valid"].as_bool().unwrap();
                            if c.validate(&t["data"]).is_ok() != expected {
                                wrong.push(format!(
                                    "{dir}/{file}: {what} / {} (expected valid={expected})",
                                    t["description"].as_str().unwrap()
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    if std::env::var_os("VAUBAN_SUITE_PRINT_REFUSED").is_some() {
        for r in &refused {
            println!("{r}");
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong answers:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    let listed: BTreeSet<String> = std::fs::read_to_string(suite_dir().join("refused.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    let new: Vec<_> = refused.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&refused).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "refusals differ from refused.txt\nnew: {new:#?}\nno longer refused: {gone:#?}"
    );
    assert!(checked > 1500, "only {checked} instances checked");
}

/// No case is refused for a keyword Vauban says it checks: a refusal names
/// a keyword of the refused list, an outside reference, an inner `$id` /
/// `$schema`, or an unknown keyword.
#[test]
fn refusals_name_only_unverifiable_features() {
    let listed = std::fs::read_to_string(suite_dir().join("refused.txt")).unwrap();
    for line in listed
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let why = line.rsplit(" -- ").next().unwrap();
        let named_refused = shared::json_schema::UNVERIFIABLE
            .iter()
            .any(|k| why == format!("it uses {k}, which Vauban does not check"));
        let allowed = named_refused
            || why.starts_with("a $ref points outside the schema or to an anchor")
            || why.starts_with("it uses $id inside the schema")
            || why.starts_with("it uses $schema inside the schema")
            || why.starts_with("its $schema ")
            || why.starts_with("it uses the unknown keyword ");
        assert!(allowed, "refused for a reason Vauban should check: {line}");
    }
}
