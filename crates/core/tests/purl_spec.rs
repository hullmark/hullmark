//! Runs the official purl-spec test data (`tests/fixtures/purl-spec/`)
//! against our parser. Every case must pass or be listed in
//! [`KNOWN_DEVIATIONS`] with a reason; a listed case that starts passing
//! fails the test too, so the list stays accurate.
//!
//! A case that expects a failure passes if we return an error or if
//! [`Purl::type_warnings`] is not empty: per-type rules (namespace, required
//! qualifiers, name and version form) are warnings for us, because we read
//! SBOMs written by others.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use hullmark_core::purl::Purl;
use serde_json::Value;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/purl-spec"
);

/// Cases we knowingly fail, with the reason. Keep in sync with
/// `tests/fixtures/purl-spec/README.md`.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[
    // Strict parse tests that expect qualifier keys in uppercase to be
    // rejected. We read SBOMs written by others and lowercase the keys, as
    // the `validate` tests of the same suite expect.
    (
        "gem-002",
        "uppercase qualifier key is lowercased, not rejected",
    ),
    (
        "rpm-002",
        "uppercase qualifier key is lowercased, not rejected",
    ),
    // The `git` definition says the namespace and name are case-sensitive;
    // this test lowercases them. We follow the definition.
    ("git-001", "case is kept, as the git type definition says"),
    // mlflow names are case-insensitive only on Databricks, which these
    // tests derive from `repository_url`. We keep the name as given.
    (
        "mlflow-001",
        "name case depends on the server; kept as given",
    ),
    (
        "mlflow-002",
        "name case depends on the server; kept as given",
    ),
];

/// How a case passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Pass {
    /// The expected output.
    Matched,
    /// An expected failure that we report as an error.
    Rejected,
    /// An expected failure that we report as a type warning.
    Warned,
}

/// Outcome of one case: how it passed, otherwise what we produced.
fn run_case(case: &Value) -> Result<Pass, String> {
    let input = &case["input"];
    let expected = &case["expected_output"];
    let expect_failure = case["expected_failure"].as_bool().unwrap_or(false);
    let result = match case["test_type"].as_str() {
        Some("parse" | "validate") => match input.as_str() {
            Some(s) => Purl::parse(s),
            None => return Err("input is not a string".into()),
        },
        Some("build") => build(input),
        other => return Err(format!("unknown test type {other:?}")),
    };
    match (result, expect_failure) {
        (Err(_), true) => Ok(Pass::Rejected),
        (Ok(p), true) if !p.type_warnings().is_empty() => Ok(Pass::Warned),
        (Ok(p), true) => Err(format!("accepted as {p} without warnings")),
        (Err(e), false) => Err(format!("rejected: {e}")),
        (Ok(p), false) if !p.type_warnings().is_empty() => {
            Err(format!("unexpected warnings {:?}", p.type_warnings()))
        }
        (Ok(p), false) => {
            let got = match case["test_type"].as_str() {
                Some("parse") => components(&p),
                _ => Value::String(p.to_string()),
            };
            if &got == expected {
                Ok(Pass::Matched)
            } else {
                Err(format!("got {got}"))
            }
        }
    }
}

fn build(input: &Value) -> Result<Purl, hullmark_core::purl::PurlError> {
    let field = |key: &str| input[key].as_str();
    let qualifiers = input["qualifiers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()));
    Purl::new(
        field("type").unwrap_or_default(),
        field("namespace"),
        field("name").unwrap_or_default(),
        field("version"),
        qualifiers,
        field("subpath"),
    )
}

/// The components in the shape of `expected_output` of parse tests.
fn components(p: &Purl) -> Value {
    let opt = |s: Option<&str>| s.map_or(Value::Null, |s| Value::String(s.to_owned()));
    let qualifiers = if p.qualifiers().is_empty() {
        Value::Null
    } else {
        let map = p.qualifiers().iter();
        Value::Object(
            map.map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect(),
        )
    };
    serde_json::json!({
        "type": p.ty(),
        "namespace": opt(p.namespace()),
        "name": p.name(),
        "version": opt(p.version()),
        "qualifiers": qualifiers,
        "subpath": opt(p.subpath()),
    })
}

#[allow(clippy::unwrap_used)] // Test helper: the vendored fixtures must load.
fn load_cases() -> Vec<Value> {
    let mut files = Vec::new();
    for dir in ["spec", "types"] {
        let entries = fs::read_dir(Path::new(FIXTURES).join(dir)).unwrap();
        files.extend(entries.map(|e| e.unwrap().path()));
    }
    files.sort();
    let mut cases = Vec::new();
    for file in files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "json"))
    {
        let doc: Value = serde_json::from_str(&fs::read_to_string(file).unwrap()).unwrap();
        cases.extend(doc["tests"].as_array().unwrap().iter().cloned());
    }
    cases
}

#[test]
fn official_test_suite() {
    let cases = load_cases();
    assert!(cases.len() > 500, "only {} cases found", cases.len());
    let known: BTreeMap<&str, &str> = KNOWN_DEVIATIONS.iter().copied().collect();
    assert_eq!(known.len(), KNOWN_DEVIATIONS.len(), "duplicate IDs");
    let mut ids = BTreeSet::new();
    let mut unexpected = Vec::new();
    let mut fixed = Vec::new();
    let mut passed = BTreeMap::<Pass, usize>::new();
    for case in &cases {
        let id = case["test_case_id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate test case {id}");
        match (run_case(case), known.contains_key(id)) {
            (Ok(how), false) => *passed.entry(how).or_default() += 1,
            (Ok(_), true) => fixed.push(id),
            (Err(_), true) => {}
            (Err(got), false) => unexpected.push(format!(
                "{id} ({} {}): {} -> {got}",
                case["test_group"], case["test_type"], case["input"]
            )),
        }
    }
    let missing: Vec<_> = known.keys().filter(|id| !ids.contains(*id)).collect();
    assert!(missing.is_empty(), "unknown IDs in the list: {missing:?}");
    assert!(
        unexpected.is_empty(),
        "{} new failures:\n{}",
        unexpected.len(),
        unexpected.join("\n")
    );
    assert!(
        fixed.is_empty(),
        "now passing, remove from the list: {fixed:?}"
    );
    // Shown with `--nocapture`.
    println!(
        "{} cases: {passed:?}, known deviations: {}",
        cases.len(),
        known.len()
    );
    assert_eq!(passed.values().sum::<usize>() + known.len(), cases.len());
}
