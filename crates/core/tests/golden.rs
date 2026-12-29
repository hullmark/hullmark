//! Golden comparison with osv-scanner (see `tests/golden/README.md`).
//!
//! For each golden project, the syft SBOM from `tests/fixtures/sbom` is
//! looked up with [`osv::query`] over a fake transport that serves the OSV
//! responses recorded in `tests/fixtures/http/osv/golden`. The
//! vulnerabilities found are compared with the result osv-scanner gave
//! for the project's lockfile, saved in `tests/golden/<project>.osv-scanner.json`.
//! Every difference must be listed in `tests/golden/known-differences.json`
//! and explained in the README; a listed difference that no longer occurs
//! fails the test too, so the list stays current.
//!
//! osv-scanner itself never runs here: `tests/golden/update.py` refreshes
//! the saved result and the recorded responses by hand.
//!
//! `golden_projects_match_the_lookup` in `crates/cli/src/vulns/tests.rs`
//! runs `hullmark vulns --format json` on the same SBOMs and recorded
//! responses and checks that it lists the same records as `osv::query`.
#![cfg(feature = "net")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hullmark_core::net::{Client, Method, Request, Response, Transport, TransportError};
use hullmark_core::osv::{self, Options, QUERYBATCH_URL, VULNS_URL};
use hullmark_core::purl::Purl;
use hullmark_core::sbom::{Ecosystem, Sbom};
use serde_json::{Value, json};

const PROJECTS: [&str; 6] = [
    "golden-cargo",
    "golden-go",
    "golden-gradle",
    "golden-npm",
    "golden-pypi",
    "golden-swift",
];

/// A vulnerability ID found for a package: ecosystem, name and version as
/// osv-scanner prints them, then the ID.
type Match = (String, String, String, String);

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

// Test helper: a missing or broken fixture must fail the calling test.
#[allow(clippy::panic)]
fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

// Test helper: a missing or broken fixture must fail the calling test.
#[allow(clippy::unwrap_used)]
fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&read(path)).unwrap()
}

/// The purl a query of a `querybatch` request asks about, in canonical form.
/// Go modules are asked for by name; the recording may have their purls, for
/// which OSV gives the same answer if the name has no capitals.
// Test helper: an unexpected query must fail the calling test.
#[allow(clippy::unwrap_used)]
fn purl_of(query: &Value) -> String {
    let package = &query["package"];
    if let Some(purl) = package["purl"].as_str() {
        return Purl::parse(purl).unwrap().to_string();
    }
    assert_eq!(package["ecosystem"], "Go");
    let name = package["name"].as_str().unwrap();
    assert_eq!(name, name.to_lowercase());
    let (namespace, name) = name.rsplit_once('/').unwrap();
    let version = query["version"].as_str();
    let purl = Purl::new("golang", Some(namespace), name, version, [], None);
    purl.unwrap().to_string()
}

/// Serves `querybatch` from the recorded results per purl, whatever the
/// order and batching of the queries, and records from the `vulns`
/// directory (404 for unknown IDs).
struct Recorded {
    results: BTreeMap<String, Value>,
    vulns: PathBuf,
    queried: Arc<Mutex<BTreeSet<String>>>,
}

impl Recorded {
    // Test helper: a broken recording must fail the calling test.
    #[allow(clippy::unwrap_used)]
    fn load(project: &str, queried: Arc<Mutex<BTreeSet<String>>>) -> Self {
        let dir = root().join("tests/fixtures/http/osv/golden");
        let request = read_json(&dir.join(format!("{project}.querybatch.request.json")));
        let response = read_json(&dir.join(format!("{project}.querybatch.response.json")));
        let queries = request["queries"].as_array().unwrap();
        let results = response["results"].as_array().unwrap();
        assert_eq!(queries.len(), results.len(), "{project}: recording");
        let results = (queries.iter().zip(results))
            .map(|(q, r)| (purl_of(q), r.clone()))
            .collect();
        Self {
            results,
            vulns: dir.join("vulns"),
            queried,
        }
    }

    fn recorded_purls(&self) -> BTreeSet<String> {
        self.results.keys().cloned().collect()
    }
}

fn ok(body: Vec<u8>) -> Result<Response, TransportError> {
    Ok(Response {
        status: 200,
        headers: Vec::new(),
        body,
    })
}

// Test helper: a request that was not recorded must fail the test.
#[allow(clippy::unwrap_used, clippy::panic)]
impl Transport for Recorded {
    fn send(&self, request: &Request, _: Duration) -> Result<Response, TransportError> {
        if request.url == QUERYBATCH_URL && request.method == Method::Post {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let mut results = Vec::new();
            for query in body["queries"].as_array().unwrap() {
                assert!(query.get("page_token").is_none(), "no paged recordings");
                let purl = purl_of(query);
                self.queried.lock().unwrap().insert(purl.clone());
                let result = (self.results.get(&purl)).unwrap_or_else(|| {
                    panic!("{purl} was not recorded; run tests/golden/update.py")
                });
                results.push(result.clone());
            }
            return ok(json!({ "results": results }).to_string().into_bytes());
        }
        if let Some(id) = request.url.strip_prefix(VULNS_URL) {
            assert!(
                (id.chars()).all(|c| c.is_ascii_alphanumeric() || "-._:".contains(c)),
                "unexpected ID {id}"
            );
            return match std::fs::read(self.vulns.join(format!("{id}.json"))) {
                Ok(body) => ok(body),
                Err(_) => Ok(Response {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                }),
            };
        }
        panic!("unexpected request to {}", request.url)
    }
}

/// The package name and version as osv-scanner prints them.
fn scanner_name(purl: &Purl) -> (String, String, String) {
    let ecosystem = Ecosystem::from_purl_type(purl.ty());
    let osv = ecosystem.osv_name().unwrap_or_default().to_owned();
    let name = purl.name();
    let joined = |sep: &str| match purl.namespace() {
        Some(ns) => format!("{ns}{sep}{name}"),
        None => name.to_owned(),
    };
    let name = match ecosystem {
        Ecosystem::Maven => joined(":"),
        Ecosystem::PyPI => name.to_ascii_lowercase().replace(['_', '.'], "-"),
        _ => joined("/"),
    };
    let version = purl.version().unwrap_or_default();
    let version = match ecosystem {
        Ecosystem::Go => version.strip_prefix('v').unwrap_or(version),
        _ => version,
    };
    (osv, name, version.to_owned())
}

/// What hullmark finds for `project`, and the purls it sent.
// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn hullmark(project: &str) -> (BTreeSet<Match>, BTreeSet<String>, BTreeSet<String>) {
    let sbom_path = root().join(format!("tests/fixtures/sbom/{project}.cdx-1.6.json"));
    let (sbom, _) = Sbom::from_json_bytes(&read(&sbom_path)).unwrap();
    let queried = Arc::new(Mutex::new(BTreeSet::new()));
    let transport = Recorded::load(project, Arc::clone(&queried));
    let recorded = transport.recorded_purls();
    let client = Client::with_transport(Box::new(transport), false).with_sleep(|_| {});
    let report = osv::query(&client, &sbom, &Options::default()).unwrap();
    let mut found = BTreeSet::new();
    for finding in &report.findings {
        for &package in &finding.packages {
            let purl = Purl::parse(&report.packages[package].purl).unwrap();
            let (ecosystem, name, version) = scanner_name(&purl);
            found.insert((ecosystem, name, version, finding.vulnerability.id.clone()));
        }
    }
    let queried = queried.lock().unwrap().clone();
    (found, queried, recorded)
}

/// What osv-scanner found for `project`.
// Test helper: a broken reference file must fail the calling test.
#[allow(clippy::unwrap_used)]
fn osv_scanner(project: &str) -> BTreeSet<Match> {
    let golden = read_json(&root().join(format!("tests/golden/{project}.osv-scanner.json")));
    assert_eq!(golden["project"], project);
    let mut found = BTreeSet::new();
    for package in golden["packages"].as_array().unwrap() {
        let field = |key: &str| package[key].as_str().unwrap().to_owned();
        let (ecosystem, mut name) = (field("ecosystem"), field("name"));
        if ecosystem == "PyPI" {
            name = name.to_ascii_lowercase().replace(['_', '.'], "-");
        }
        for id in package["ids"].as_array().unwrap() {
            let id = id.as_str().unwrap().to_owned();
            found.insert((ecosystem.clone(), name.clone(), field("version"), id));
        }
    }
    found
}

/// The differences listed in `known-differences.json` for `project`, as
/// (side, match): side is `only-osv-scanner` or `only-hullmark`.
// Test helper: a broken list must fail the calling test.
#[allow(clippy::unwrap_used)]
fn known(project: &str) -> BTreeSet<(String, Match)> {
    let list = read_json(&root().join("tests/golden/known-differences.json"));
    let mut known = BTreeSet::new();
    for entry in list["differences"].as_array().unwrap() {
        let field = |key: &str| entry[key].as_str().unwrap().to_owned();
        assert!(
            !field("reason").is_empty(),
            "every known difference has a reason"
        );
        if field("project") == project {
            known.insert((
                field("side"),
                (
                    field("ecosystem"),
                    field("name"),
                    field("version"),
                    field("id"),
                ),
            ));
        }
    }
    known
}

#[test]
fn matches_osv_scanner_except_known_differences() {
    let mut report = String::new();
    for project in PROJECTS {
        let (ours, queried, recorded) = hullmark(project);
        assert_eq!(
            queried, recorded,
            "{project}: the purls sent differ from the recording; run tests/golden/update.py"
        );
        let theirs = osv_scanner(project);
        assert!(!theirs.is_empty(), "{project}: the reference finds nothing");
        let actual: BTreeSet<(String, Match)> = (theirs.difference(&ours))
            .map(|m| ("only-osv-scanner".to_owned(), m.clone()))
            .chain((ours.difference(&theirs)).map(|m| ("only-hullmark".to_owned(), m.clone())))
            .collect();
        let expected = known(project);
        for (side, m) in actual.difference(&expected) {
            report.push_str(&format!("{project}: unexplained {side} {m:?}\n"));
        }
        for (side, m) in expected.difference(&actual) {
            report.push_str(&format!(
                "{project}: listed {side} {m:?} no longer occurs\n"
            ));
        }
    }
    assert!(report.is_empty(), "{report}");
}

#[test]
fn hullmark_finds_vulnerabilities_in_every_project() {
    // Guards against a fixture that silently stops producing packages (a
    // syft format change); the comparison test checks the reference side.
    for project in PROJECTS {
        let (ours, _, _) = hullmark(project);
        assert!(!ours.is_empty(), "{project}: hullmark finds nothing");
    }
}
