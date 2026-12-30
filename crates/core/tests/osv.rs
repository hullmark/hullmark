//! `osv::query` over a fake transport that serves recorded responses.
#![cfg(feature = "net")]

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use hullmark_core::net::{
    Cache, CacheLocation, Client, Method, OfflineSource, Request, Response, Transport,
    TransportError,
};
use hullmark_core::osv::{
    self, Event, Finding, MAX_BATCH_QUERIES, MAX_MATCHES, MAX_PAGES, MAX_REJECTED, Options,
    QUERYBATCH_URL, Report, SkipReason, VULNS_URL, Vulnerability,
};
use hullmark_core::purl::Purl;
use hullmark_core::sbom::{Component, Product, Sbom};
use hullmark_core::vulns::{Kev, Level, VulnReport};
use hullmark_core::{Error, shown_name};
use serde_json::Value;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/http/osv");
const INJECTION: &str = "GHSA-35jh-r3h4-6jhm";
const REDOS: &str = "GHSA-29mw-wpgm-hmr9";

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(FIXTURES).join(name)).unwrap()
}

/// Indices of the components `finding` affects, sorted, without duplicates.
fn affected_components(report: &Report, finding: &Finding) -> Vec<usize> {
    let mut components: Vec<usize> = (finding.packages.iter())
        .flat_map(|p| report.packages[*p].components.iter().copied())
        .collect();
    components.sort_unstable();
    components.dedup();
    components
}

/// Whether a range of `vuln` names `version` as fixed.
fn has_fix(vuln: &Vulnerability, version: &str) -> bool {
    (vuln.affected.iter())
        .flat_map(|a| &a.ranges)
        .flat_map(|r| &r.events)
        .any(|e| matches!(e, Event::Fixed(v) if v == version))
}

type Reply = Result<Response, TransportError>;

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Ok(Response {
        status,
        headers: Vec::new(),
        body: body.into(),
    })
}

/// Serves queued replies to `querybatch` and records from a map to
/// `GET /v1/vulns/{id}` (404 for unknown IDs), and records every request.
#[derive(Default)]
struct Osv {
    batches: Mutex<VecDeque<Reply>>,
    records: Mutex<BTreeMap<String, Reply>>,
    sent: Mutex<Vec<Request>>,
    /// How long each request takes, in milliseconds.
    delay: AtomicU64,
    in_flight: AtomicUsize,
    most_in_flight: AtomicUsize,
}

#[derive(Clone, Default)]
struct Fake(Arc<Osv>);

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl Fake {
    fn slow(milliseconds: u64) -> Self {
        let fake = Self::default();
        fake.0.delay.store(milliseconds, Ordering::SeqCst);
        fake
    }

    fn batch(&self, reply: Reply) -> &Self {
        self.0.batches.lock().unwrap().push_back(reply);
        self
    }

    fn record(&self, id: &str, reply: Reply) -> &Self {
        self.0.records.lock().unwrap().insert(id.to_owned(), reply);
        self
    }

    /// A minimal record for each of `ids`.
    fn minimal_records<'a>(&self, ids: impl IntoIterator<Item = &'a String>) -> &Self {
        for id in ids {
            self.record(id, reply(200, format!(r#"{{"id":"{id}"}}"#)));
        }
        self
    }

    fn lodash_records(&self) -> &Self {
        self.record(INJECTION, reply(200, fixture(&format!("{INJECTION}.json"))))
            .record(REDOS, reply(200, fixture(&format!("{REDOS}.json"))))
    }

    fn lodash(&self) -> &Self {
        self.batch(reply(200, fixture("querybatch.json")))
            .lodash_records()
    }

    fn sent(&self) -> Vec<Request> {
        self.0.sent.lock().unwrap().clone()
    }

    fn gets(&self) -> usize {
        (self.sent().iter())
            .filter(|r| r.method == Method::Get)
            .count()
    }

    fn batch_bodies(&self) -> Vec<String> {
        (self.sent().into_iter())
            .filter(|r| r.method == Method::Post)
            .map(|r| String::from_utf8(r.body).unwrap())
            .collect()
    }

    fn client(&self, offline: bool) -> Client {
        Client::with_transport(Box::new(self.clone()), offline).with_sleep(|_| {})
    }
}

// Test helper: a request without a reply must fail the calling test.
#[allow(clippy::panic, clippy::unwrap_used)]
impl Transport for Fake {
    fn send(&self, request: &Request, _: Duration) -> Reply {
        let osv = &self.0;
        osv.sent.lock().unwrap().push(request.clone());
        let now = osv.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        osv.most_in_flight.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(osv.delay.load(Ordering::SeqCst)));
        let reply = if request.url == QUERYBATCH_URL && request.method == Method::Post {
            osv.batches.lock().unwrap().pop_front()
        } else if let Some(id) = request.url.strip_prefix(VULNS_URL) {
            let records = osv.records.lock().unwrap();
            Some(records.get(id).cloned().unwrap_or_else(|| reply(404, "")))
        } else {
            None
        };
        osv.in_flight.fetch_sub(1, Ordering::SeqCst);
        reply.unwrap_or_else(|| panic!("unexpected request to {}", request.url))
    }
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn component(purl: &str) -> Component {
    Component::from_purl(Purl::parse(purl).unwrap())
}

fn sbom(components: Vec<Component>) -> Sbom {
    Sbom {
        components,
        ..Sbom::default()
    }
}

/// Looks up `components` with the default options.
fn run(client: &Client, components: Vec<Component>) -> Result<Report, Error> {
    osv::query(client, &sbom(components), &Options::default())
}

/// `{"results":[...]}` with one result per entry of `results`: the IDs
/// and, if given, a page token.
fn batch_json(results: &[(&[String], Option<&str>)]) -> String {
    let results: Vec<String> = (results.iter())
        .map(|(ids, token)| {
            let ids: Vec<String> = ids.iter().map(|id| format!(r#"{{"id":"{id}"}}"#)).collect();
            let token = token.map_or(String::new(), |t| format!(r#","next_page_token":"{t}""#));
            format!(r#"{{"vulns":[{}]{token}}}"#, ids.join(","))
        })
        .collect();
    format!(r#"{{"results":[{}]}}"#, results.join(","))
}

fn ids(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}-{i:05}")).collect()
}

/// Two lodash versions affected by the same two vulnerabilities, a crate
/// without known vulnerabilities, and components that are not looked up.
fn components() -> Vec<Component> {
    vec![
        component("pkg:npm/lodash@4.17.20"),
        Component::new("no purl"),
        component("pkg:cargo/serde@1.0.0"),
        component("pkg:npm/lodash@4.17.19"),
        component("pkg:npm/lodash"),
        component("pkg:deb/debian/curl@7.88.1?distro=debian-12"),
        // The same package again, with qualifiers that are not sent.
        component("pkg:npm/lodash@4.17.20?repository_url=https://registry.example"),
        component("pkg:github/lodash/lodash@4.17.20"),
    ]
}

fn check_lodash_report(report: &Report) {
    let ids: Vec<&str> = (report.findings.iter())
        .map(|f| f.vulnerability.id.as_str())
        .collect();
    assert_eq!(ids, [REDOS, INJECTION]);
    let purls: Vec<&str> = report.packages.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        purls,
        [
            "pkg:cargo/serde@1.0.0",
            "pkg:npm/lodash@4.17.19",
            "pkg:npm/lodash@4.17.20"
        ]
    );
    assert_eq!(report.packages[2].components, [0, 6]);
    assert_eq!(report.checked, 4);
    for finding in &report.findings {
        // One finding per vulnerability, listing every affected package.
        assert_eq!(finding.packages, [1, 2], "{}", finding.vulnerability.id);
        assert_eq!(affected_components(report, finding), [0, 3, 6]);
    }
    let injection = &report.findings[1].vulnerability;
    assert_eq!(injection.aliases, ["CVE-2021-23337"]);
    assert!(has_fix(injection, "4.17.21"));
    let skipped: Vec<(usize, SkipReason)> = (report.skipped.iter())
        .map(|s| (s.component, s.reason))
        .collect();
    assert_eq!(
        skipped,
        [
            (1, SkipReason::NoPurl),
            (4, SkipReason::NoVersion),
            (5, SkipReason::DistroNotSupportedYet),
            (7, SkipReason::TypeNotSupportedYet)
        ]
    );
}

#[test]
fn finds_and_deduplicates_vulnerabilities() {
    let fake = Fake::default();
    fake.lodash();
    let report = run(&fake.client(false), components()).unwrap();
    check_lodash_report(&report);
    assert!(report.warnings.is_empty());
    // Only purls, sorted, one per package version, without qualifiers.
    assert_eq!(
        fake.batch_bodies(),
        [concat!(
            r#"{"queries":[{"package":{"purl":"pkg:cargo/serde@1.0.0"}},"#,
            r#"{"package":{"purl":"pkg:npm/lodash@4.17.19"}},"#,
            r#"{"package":{"purl":"pkg:npm/lodash@4.17.20"}}]}"#
        )]
    );
    // One request per vulnerability, however many components it affects.
    assert_eq!(fake.gets(), 2);
}

/// Looks up `components` of an SBOM about `product`; the fake answers
/// with no vulnerabilities for `sent` queries.
// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn run_with_product(product: Product, components: Vec<Component>, sent: usize) -> (Report, Fake) {
    let fake = Fake::default();
    let results = vec!["{}"; sent].join(",");
    fake.batch(reply(200, format!(r#"{{"results":[{results}]}}"#)));
    let mut sbom = sbom(components);
    sbom.product = Some(product);
    let report = osv::query(&fake.client(false), &sbom, &Options::default()).unwrap();
    (report, fake)
}

fn skipped_as_product(report: &Report) -> Vec<usize> {
    (report.skipped.iter())
        .filter(|s| s.reason == SkipReason::Product)
        .map(|s| s.component)
        .collect()
}

#[test]
fn the_product_itself_is_not_sent() {
    let product = Product {
        purl: Some(Purl::parse("pkg:cargo/my-app@0.3.0").unwrap()),
        ..Product::default()
    };
    let components = vec![
        component("pkg:cargo/my-app@0.3.0"),
        component("pkg:cargo/my-app@0.2.0"),
        component("pkg:cargo/serde@1.0.0"),
    ];
    let (report, fake) = run_with_product(product, components, 2);
    assert_eq!(skipped_as_product(&report), [0]);
    assert_eq!(report.checked, 2);
    assert!(!fake.batch_bodies()[0].contains("my-app@0.3.0"));
    assert!(report.warnings.is_empty());
}

#[test]
fn a_product_without_a_version_hides_nothing() {
    // The cases of the audit: none of them may suppress a lookup.
    let lodash = || {
        vec![
            component("pkg:npm/lodash@4.17.20"),
            component("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
        ]
    };
    let purl = |p: &str| Some(Purl::parse(p).unwrap());
    for product in [
        Product {
            purl: purl("pkg:npm/lodash"),
            ..Product::default()
        },
        Product {
            purl: purl("pkg:npm/lodash"),
            version: Some("1.0.0".to_owned()),
            ..Product::default()
        },
        Product {
            name: Some("lodash".to_owned()),
            version: Some("4.17.20".to_owned()),
            ..Product::default()
        },
        Product {
            name: Some("org.apache.logging.log4j/log4j-core".to_owned()),
            version: Some("2.14.1".to_owned()),
            ..Product::default()
        },
        Product {
            name: Some("lodash".to_owned()),
            version: Some("4.17.20".to_owned()),
            invalid_purl: true,
            ..Product::default()
        },
    ] {
        let (report, _) = run_with_product(product.clone(), lodash(), 2);
        assert!(report.skipped.is_empty(), "{product:?}");
        assert_eq!(report.checked, 2, "{product:?}");
    }
}

#[test]
fn several_product_matches_are_a_warning() {
    let mut first = component("pkg:npm/app@1.0.0");
    first.is_product = true;
    let mut second = component("pkg:npm/app@2.0.0");
    second.is_product = true;
    let components = vec![first, second, component("pkg:npm/lodash@4.17.21")];
    let product = Product {
        purl: Some(Purl::parse("pkg:npm/app").unwrap()),
        ..Product::default()
    };
    let (report, _) = run_with_product(product, components, 1);
    assert_eq!(skipped_as_product(&report), [0, 1]);
    assert_eq!(
        report.warnings,
        ["2 components match the product the SBOM describes and were not checked"]
    );
}

#[test]
fn the_product_of_a_cyclonedx_sbom_is_not_sent() {
    let json = r#"{
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "my-app",
            "version": "0.3.0", "purl": "pkg:npm/my-app@0.3.0", "bom-ref": "root"}},
        "components": [
            {"type": "library", "name": "my-app", "version": "0.3.0", "purl": "pkg:npm/my-app@0.3.0"},
            {"type": "library", "name": "my-app", "version": "0.2.0", "purl": "pkg:npm/my-app@0.2.0"},
            {"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}
        ]}"#;
    let (sbom, _) = Sbom::from_json_bytes(json.as_bytes()).unwrap();
    let product = sbom.product.clone().unwrap();
    assert_eq!(product.name.as_deref(), Some("my-app"));
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{},{}]}"#));
    let report = osv::query(&fake.client(false), &sbom, &Options::default()).unwrap();
    let skipped: Vec<&str> = (report.skipped.iter())
        .map(|s| sbom.components[s.component].version.as_deref().unwrap())
        .collect();
    // Another version of the same package is a dependency, not the product.
    assert_eq!(skipped, ["0.3.0"]);
    assert_eq!(
        fake.batch_bodies(),
        [concat!(
            r#"{"queries":[{"package":{"purl":"pkg:npm/lodash@4.17.21"}},"#,
            r#"{"package":{"purl":"pkg:npm/my-app@0.2.0"}}]}"#
        )]
    );
}

/// Reads `json`, looks it up with a fake that answers with no
/// vulnerabilities, and returns the reading warnings, the report, and the
/// package URLs sent.
// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn run_document(json: &str) -> (Vec<String>, Report, String) {
    let (sbom, warnings) = Sbom::from_json_bytes(json.as_bytes()).unwrap();
    let fake = Fake::default();
    let purls = (sbom.components.iter())
        .filter(|c| c.purl.is_some() && !c.is_product)
        .count();
    fake.batch(reply(
        200,
        format!(r#"{{"results":[{}]}}"#, vec!["{}"; purls].join(",")),
    ));
    let report = osv::query(&fake.client(false), &sbom, &Options::default()).unwrap();
    let bodies = fake.batch_bodies();
    let warnings = warnings.iter().map(|w| w.message().to_owned()).collect();
    (warnings, report, bodies.concat())
}

/// A CycloneDX 1.6 document about `pkg:npm/my-app@0.3.0` (`bom-ref`
/// `root`) with `components`.
fn cyclonedx_about_my_app(components: &str) -> String {
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6",
        "metadata":{{"component":{{"type":"application","name":"my-app","version":"0.3.0",
            "purl":"pkg:npm/my-app@0.3.0","bom-ref":"root"}}}},
        "components":[{components}]}}"#
    )
}

#[test]
fn another_package_with_the_product_bom_ref_is_a_warning() {
    for purl in [
        "pkg:npm/other-lib@0.3.0",
        "pkg:npm/%40scope/my-app@0.3.0",
        "pkg:cargo/my-app@0.3.0",
    ] {
        let json = cyclonedx_about_my_app(&format!(
            r#"{{"type":"library","name":"x","version":"0.3.0","purl":"{purl}","bom-ref":"root"}},
            {{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}}"#
        ));
        let (_, report, sent) = run_document(&json);
        // Still skipped as the product, but no longer silently.
        assert_eq!(
            (skipped_as_product(&report).len(), report.checked),
            (1, 1),
            "{purl}"
        );
        assert!(!sent.contains(purl), "{purl}: {sent}");
        assert_eq!(
            report.warnings,
            [format!(
                "component `{purl}` has the product's bom-ref but a different package URL; not checked"
            )]
        );
    }
    // The same package in another version: no warning.
    let json = cyclonedx_about_my_app(
        r#"{"type":"library","name":"my-app","version":"0.2.0","purl":"pkg:npm/my-app@0.2.0","bom-ref":"root"}"#,
    );
    let (_, report, _) = run_document(&json);
    assert_eq!(skipped_as_product(&report), [0]);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn a_product_bom_ref_without_a_product_purl_is_a_warning() {
    for purl in ["", r#","purl":"not a purl""#, r#","purl":"pkg:npm/lodash""#] {
        let json = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6",
            "metadata":{{"component":{{"type":"application","name":"my-app","bom-ref":"root"{purl}}}}},
            "components":[
                {{"type":"library","name":"x","version":"1.0.0","purl":"pkg:npm/other-lib@1.0.0","bom-ref":"root"}},
                {{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}}]}}"#
        );
        let (_, report, sent) = run_document(&json);
        assert_eq!(
            (skipped_as_product(&report).len(), report.checked),
            (1, 1),
            "{purl}"
        );
        assert!(!sent.contains("other-lib"), "{sent}");
        let expected = if purl.contains("lodash") {
            // A valid purl without a version: compared by type, namespace and name.
            "component `pkg:npm/other-lib@1.0.0` has the product's bom-ref but a different package URL; not checked"
        } else {
            "component `pkg:npm/other-lib@1.0.0` has the product's bom-ref; the product has no package URL; not checked"
        };
        assert_eq!(report.warnings, [expected], "{purl}");
    }
}

#[test]
fn an_empty_product_bom_ref_marks_nothing() {
    let json = r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
        "metadata":{"component":{"type":"application","name":"my-app","bom-ref":""}},
        "components":[
            {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","bom-ref":""},
            {"type":"library","name":"zod","version":"3.0.0","purl":"pkg:npm/zod@3.0.0","bom-ref":""}]}"#;
    let (warnings, report, sent) = run_document(json);
    assert!(skipped_as_product(&report).is_empty());
    assert_eq!(report.checked, 2);
    assert!(sent.contains("lodash") && sent.contains("zod"), "{sent}");
    assert!(
        !warnings.iter().any(|w| w.contains("bom-ref")),
        "{warnings:?}"
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn only_the_first_component_with_the_product_id_is_skipped() {
    // CycloneDX: components with the product's `bom-ref`.
    let json = cyclonedx_about_my_app(
        r#"{"type":"library","name":"my-app","version":"0.3.0","purl":"pkg:npm/my-app@0.3.0","bom-ref":"root"},
        {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","bom-ref":"root"},
        {"type":"library","name":"zod","version":"3.0.0","purl":"pkg:npm/zod@3.0.0","bom-ref":"root"}"#,
    );
    let (warnings, report, sent) = run_document(&json);
    assert_eq!(
        warnings,
        ["2 components share the bom-ref of the product; this does not exclude them from checks"]
    );
    assert_eq!(report.checked, 2);
    assert!(sent.contains("pkg:npm/lodash@4.17.21") && sent.contains("pkg:npm/zod@3.0.0"));
    assert!(!sent.contains("my-app"), "{sent}");

    // SPDX: packages with the product's SPDXID.
    let package = |name: &str, version: &str| {
        format!(
            r#"{{"SPDXID":"SPDXRef-app","name":"{name}","versionInfo":"{version}",
            "externalRefs":[{{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl",
                "referenceLocator":"pkg:npm/{name}@{version}"}}]}}"#
        )
    };
    let json = format!(
        r#"{{"spdxVersion":"SPDX-2.3","documentDescribes":["SPDXRef-app"],"packages":[{},{},{}]}}"#,
        package("my-app", "0.3.0"),
        package("lodash", "4.17.21"),
        package("zod", "3.0.0"),
    );
    let (warnings, report, sent) = run_document(&json);
    assert_eq!(
        warnings,
        ["2 other packages share the SPDXID of the product; they are not treated as the product"]
    );
    assert_eq!(report.checked, 2);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].reason, SkipReason::Product);
    // The package describes the product: no doubt that it is the product.
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(sent.contains("pkg:npm/lodash@4.17.21") && sent.contains("pkg:npm/zod@3.0.0"));
    assert!(!sent.contains("my-app"), "{sent}");
}

#[test]
fn npm_names_keep_their_case() {
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{}]}"#));
    run(
        &fake.client(false),
        vec![component("pkg:npm/%40Angular/Core@1.0.0")],
    )
    .unwrap();
    assert!(fake.batch_bodies()[0].contains(r#""pkg:npm/%40Angular/Core@1.0.0""#));
}

/// The reasons for `purls`, none of which is looked up.
#[allow(clippy::unwrap_used)] // test helper
fn skip_reasons(purls: &[&str]) -> Vec<SkipReason> {
    let fake = Fake::default();
    let components: Vec<Component> = purls.iter().map(|p| component(p)).collect();
    assert_eq!(osv::count_lookups(&sbom(components.clone())), 0);
    let report = run(&fake.client(false), components).unwrap();
    assert_eq!((report.checked, fake.sent().len()), (0, 0));
    report.skipped.iter().map(|s| s.reason).collect()
}

#[test]
fn only_types_known_to_be_missing_from_osv_say_so() {
    let reasons = skip_reasons(&[
        "pkg:github/actions/checkout@v7",
        "pkg:conan/zlib@1.3.1",
        "pkg:generic/tool@1.0.0",
        "pkg:cocoapods/Alamofire@5.0.0",
        "pkg:cocoapods/AFNetworking%2FNSURLSession@4.0.1",
    ]);
    let (not_yet, unsupported) = (
        SkipReason::TypeNotSupportedYet,
        SkipReason::UnsupportedEcosystem,
    );
    assert_eq!(
        reasons,
        [not_yet, not_yet, not_yet, unsupported, unsupported]
    );
}

#[test]
fn local_yarn_packages_are_not_sent() {
    let reasons = skip_reasons(&[
        "pkg:npm/%40acme/ui@0.0.0-use.local",
        "pkg:npm/app@0.0.0-use.local?arch=x",
    ]);
    assert_eq!(reasons, [SkipReason::LocalPackage; 2]);

    // Only this npm version: others are looked up.
    let fake = Fake::default();
    fake.batch(reply(200, batch_json(&[(&[], None), (&[], None)])));
    let others = vec![
        component("pkg:cargo/app@0.0.0-use.local"),
        component("pkg:npm/app@0.0.0"),
    ];
    assert_eq!(osv::count_lookups(&sbom(others.clone())), 2);
    let report = run(&fake.client(false), others).unwrap();
    assert_eq!((report.checked, report.skipped.len()), (2, 0));
}

#[test]
fn unknown_is_not_a_version() {
    let reasons = skip_reasons(&["pkg:npm/a@UNKNOWN", "pkg:pypi/b@UNKNOWN"]);
    assert_eq!(reasons, [SkipReason::NoVersion; 2]);
}

#[test]
fn nothing_to_look_up_sends_nothing() {
    let fake = Fake::default();
    let report = run(&fake.client(false), Vec::new()).unwrap();
    assert_eq!(report, Report::default());
    let report = run(&fake.client(false), vec![Component::new("x")]).unwrap();
    assert!(report.findings.is_empty());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.checked, 0);
    assert!(fake.sent().is_empty());
}

#[test]
fn no_vulnerabilities_means_no_record_requests() {
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{},{"vulns":[]}]}"#));
    let components = vec![
        component("pkg:cargo/serde@1.0.0"),
        component("pkg:pypi/requests@2.32.3"),
    ];
    let report = run(&fake.client(false), components).unwrap();
    assert!(report.findings.is_empty() && report.skipped.is_empty());
    assert_eq!(report.checked, 2);
    assert_eq!(fake.sent().len(), 1);
}

#[test]
fn follows_page_tokens() {
    let fake = Fake::default();
    let (redos, injection) = ([REDOS.to_owned()], [INJECTION.to_owned()]);
    fake.batch(reply(
        200,
        batch_json(&[(&redos, Some("page-2")), (&[], None)]),
    ))
    .batch(reply(200, batch_json(&[(&injection, None)])))
    .lodash_records();
    let components = vec![
        component("pkg:npm/lodash@4.17.20"),
        component("pkg:npm/underscore@1.13.7"),
    ];
    let report = run(&fake.client(false), components).unwrap();
    let bodies = fake.batch_bodies();
    // Only the query with a token is sent again, with the token.
    assert_eq!(
        bodies[1],
        r#"{"queries":[{"package":{"purl":"pkg:npm/lodash@4.17.20"},"page_token":"page-2"}]}"#
    );
    assert_eq!(report.findings.len(), 2);
    assert!(report.findings.iter().all(|f| f.packages == [0]));
}

#[test]
fn the_same_id_on_several_pages_and_packages_is_one_finding() {
    let fake = Fake::default();
    let both = [REDOS.to_owned(), INJECTION.to_owned()];
    let redos = [REDOS.to_owned()];
    fake.batch(reply(
        200,
        batch_json(&[(&redos, Some("a2")), (&redos, Some("b2"))]),
    ))
    .batch(reply(
        200,
        batch_json(&[(&both, Some("a3")), (&both, None)]),
    ))
    .batch(reply(200, batch_json(&[(&redos, None)])))
    .lodash_records();
    let components = vec![
        component("pkg:npm/lodash@4.17.19"),
        component("pkg:npm/lodash@4.17.20"),
    ];
    let report = run(&fake.client(false), components).unwrap();
    assert_eq!(fake.batch_bodies().len(), 3);
    assert_eq!(fake.gets(), 2);
    assert_eq!(report.findings.len(), 2);
    for finding in &report.findings {
        assert_eq!(finding.packages, [0, 1], "{}", finding.vulnerability.id);
    }
}

#[test]
fn too_many_pages_are_an_error() {
    let fake = Fake::default();
    for _ in 0..MAX_PAGES {
        fake.batch(reply(200, r#"{"results":[{"next_page_token":"again"}]}"#));
    }
    let err = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap_err();
    assert!(matches!(err, Error::OsvLimit { .. }), "{err}");
    assert!(err.to_string().contains("more than 10 pages"), "{err}");
    assert_eq!(fake.sent().len(), MAX_PAGES);
}

#[test]
fn large_lookups_are_split_into_batches() {
    let fake = Fake::default();
    let results = |n| format!(r#"{{"results":[{}]}}"#, vec!["{}"; n].join(","));
    fake.batch(reply(200, results(MAX_BATCH_QUERIES)))
        .batch(reply(200, results(1)));
    let components: Vec<Component> = (0..=MAX_BATCH_QUERIES)
        .map(|n| component(&format!("pkg:npm/p{n:04}@1.0.0")))
        .collect();
    run(&fake.client(false), components).unwrap();
    let bodies = fake.batch_bodies();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0].matches("purl").count(), MAX_BATCH_QUERIES);
    assert_eq!(bodies[1].matches("purl").count(), 1);
}

/// 200 packages with 5000 IDs each on two pages: exactly [`MAX_MATCHES`]
/// pairs, then `extra` more IDs on a third page for the first package.
fn many_matches(extra: usize) -> (Fake, Vec<Component>) {
    assert_eq!(MAX_MATCHES, 200 * 5000 * 2);
    let fake = Fake::default();
    // Short IDs keep a page under the 16 MiB response limit.
    let ids: Vec<String> = (0..5000).map(|i| format!("M{i:04}")).collect();
    let page = |token| batch_json(&vec![(ids.as_slice(), token); 200]);
    let extra_ids = &ids[..extra];
    fake.batch(reply(200, page(Some("p2"))))
        .batch(reply(200, {
            let mut results = vec![(ids.as_slice(), None); 200];
            results[0].1 = Some("p3");
            batch_json(&results)
        }))
        .batch(reply(200, batch_json(&[(extra_ids, None)])))
        .minimal_records(&ids);
    let components = (0..200)
        .map(|n| component(&format!("pkg:npm/m{n:03}@1.0.0")))
        .collect();
    (fake, components)
}

#[test]
fn matches_are_limited() {
    let (fake, components) = many_matches(0);
    let report = run(&fake.client(false), components).unwrap();
    assert_eq!(report.findings.len(), 5000);
    assert!(report.findings.iter().all(|f| f.packages.len() == 200));

    let (fake, components) = many_matches(1);
    let err = run(&fake.client(false), components).unwrap_err();
    assert!(matches!(err, Error::OsvLimit { .. }), "{err}");
    assert!(
        err.to_string().contains("more than 2000000 matches"),
        "{err}"
    );
    assert_eq!(fake.gets(), 0);
}

#[test]
fn records_are_fetched_in_parallel_within_the_limit() {
    let fake = Fake::slow(2);
    let ids = ids("TEST", 40);
    fake.batch(reply(200, batch_json(&[(&ids, None)])))
        .minimal_records(&ids);
    let report = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap();
    let found: Vec<&str> = (report.findings.iter())
        .map(|f| f.vulnerability.id.as_str())
        .collect();
    assert_eq!(found, ids);
    let most = fake.0.most_in_flight.load(Ordering::SeqCst);
    assert!((2..=osv::MAX_PARALLEL).contains(&most), "{most}");
}

#[test]
fn no_new_record_request_starts_after_an_error() {
    // The error comes in the first round of requests. Reaching the limit
    // below takes a quarter of a second more, so that a busy machine does not
    // fail the test.
    let fake = Fake::slow(20);
    let ids = ids("TEST", 200);
    fake.batch(reply(200, batch_json(&[(&ids, None)])))
        .minimal_records(&ids[1..]);
    // The first ID has no record: 404.
    let err = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 404, .. }),
        "{err}"
    );
    let gets = fake.gets();
    assert!(gets < ids.len() / 2, "{gets} requests");
}

#[test]
fn the_deadline_stops_the_lookup() {
    let fake = Fake::default();
    let options = Options {
        deadline: Duration::ZERO,
        ..Options::default()
    };
    let one = sbom(vec![component("pkg:npm/a@1.0.0")]);
    let err = osv::query(&fake.client(false), &one, &options).unwrap_err();
    assert!(matches!(err, Error::OsvLimit { .. }), "{err}");
    assert!(err.to_string().contains("did not finish within 0 seconds"));
    assert!(fake.sent().is_empty());
}

#[test]
fn http_errors_are_reported() {
    let fake = Fake::default();
    fake.batch(reply(400, r#"{"code":3,"message":"Invalid query."}"#));
    let err = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 400, .. }),
        "{err}"
    );
}

#[test]
fn dropped_values_are_warnings() {
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{"vulns":[{"id":"X-1"}]}]}"#))
        .record(
            "X-1",
            reply(
                200,
                r#"{"id":"X-1","aliases":["CVE-1","bad alias"],
                    "severity":[{"type":"CVSS_V3","score":"<svg/onload=alert(1)>"}]}"#,
            ),
        );
    let report = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap();
    assert_eq!(report.findings[0].vulnerability.cvss(), None);
    assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
}

#[test]
fn hostile_responses_are_errors() {
    let one = || vec![component("pkg:npm/a@1.0.0")];
    for (batch, expected) in [
        (
            r#"{"results":[]}"#.to_owned(),
            "returned 0 results for 1 queries",
        ),
        (
            r#"{"results":[{"vulns":[{"id":"../x"}]}]}"#.to_owned(),
            "invalid vulnerability ID",
        ),
        // Deep nesting in an ignored field: skipped without recursion.
        (
            format!(r#"{{"results":[{{"x":{}"#, "[".repeat(100_000)),
            "invalid querybatch",
        ),
        // Deep nesting in a known field hits serde_json's recursion limit.
        (
            format!(r#"{{"results":{}"#, "[".repeat(100_000)),
            "invalid querybatch",
        ),
    ] {
        let fake = Fake::default();
        fake.batch(reply(200, batch));
        let err = run(&fake.client(false), one()).unwrap_err();
        assert!(matches!(err, Error::OsvResponse { .. }), "{err}");
        assert!(err.to_string().contains(expected), "{err}");
    }

    // A record over 4 MiB is refused by the network layer.
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{"vulns":[{"id":"BIG-1"}]}]}"#))
        .record("BIG-1", reply(200, vec![b' '; 4 * 1024 * 1024 + 1]));
    let err = run(&fake.client(false), one()).unwrap_err();
    assert!(matches!(err, Error::ResponseTooLarge { .. }), "{err}");

    // A record for another ID is not used.
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{"vulns":[{"id":"A-1"}]}]}"#))
        .record("A-1", reply(200, r#"{"id":"B-1"}"#));
    let err = run(&fake.client(false), one()).unwrap_err();
    assert!(
        err.to_string().contains("asked for `A-1` and got `B-1`"),
        "{err}"
    );
}

/// A fresh directory under Cargo's per-target temp directory, removed on
/// drop.
struct TestDir(PathBuf);

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-osv-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn offline_mode_uses_the_cache() {
    let dir = TestDir::new();
    let cache = || Cache::new(CacheLocation::Flag(dir.0.join("cache")));
    let online = Fake::default();
    online.lodash();
    let first = run(&online.client(false).with_cache(cache()), components()).unwrap();
    assert_eq!(online.sent().len(), 3);

    // The fake has no replies left: any request would fail the test.
    let offline = Fake::default();
    let client = offline.client(true).with_cache(cache());
    let options = Options {
        offline: Some(OfflineSource::Flag),
        ..Options::default()
    };
    let second = osv::query(&client, &sbom(components()), &options).unwrap();
    assert!(offline.sent().is_empty());
    check_lodash_report(&second);
    assert_eq!(first.findings, second.findings);
    assert_eq!(second.warnings.len(), 1, "{:?}", second.warnings);
    assert!(
        second.warnings[0].contains("offline mode from --offline"),
        "{:?}",
        second.warnings
    );

    // Another set of purls is another batch, which is not cached.
    let err = osv::query(
        &client,
        &sbom(vec![component("pkg:npm/lodash@4.17.21")]),
        &options,
    )
    .unwrap_err();
    assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
}

#[test]
fn offline_go_lookup_keeps_the_v_and_the_case() {
    let dir = TestDir::new();
    let cache = || Cache::new(CacheLocation::Flag(dir.0.join("cache")));
    let go = || {
        vec![component(
            "pkg:golang/github.com/Masterminds/goutils@v1.1.0",
        )]
    };
    let online = Fake::default();
    let id = ["GHSA-xg2h-wx96-xgxr".to_owned()];
    online
        .batch(reply(200, batch_json(&[(&id, None), (&[], None)])))
        .minimal_records(&id);
    run(&online.client(false).with_cache(cache()), go()).unwrap();
    let asked = r#"{"package":{"ecosystem":"Go","name":"github.com/Masterminds/goutils"},"version":"v1.1.0"}"#;
    assert!(online.batch_bodies()[0].contains(asked));

    let offline = Fake::default();
    let report = run(&offline.client(true).with_cache(cache()), go()).unwrap();
    assert!(offline.sent().is_empty());
    assert_eq!(report.findings[0].vulnerability.id, id[0]);
}

/// OSV finds a Go module whose name has capitals only by name, not by package
/// URL. The answers were recorded from the live service.
#[test]
fn go_modules_with_capitals_are_found() {
    let ids = ["GHSA-6635-c626-vj4r", "GO-2022-0414"];
    let recorded = |name: &str| fixture(&format!("go-capitals/{name}.json"));
    let fake = Fake::default();
    fake.batch(reply(200, recorded("querybatch")));
    for id in ids {
        fake.record(id, reply(200, recorded(id)));
    }
    let purl = "pkg:golang/github.com/Masterminds/vcs@v1.13.1";
    let sbom = sbom(vec![component(purl)]);
    let report = osv::query(&fake.client(false), &sbom, &Options::default()).unwrap();
    let request = String::from_utf8(recorded("querybatch.request")).unwrap();
    assert_eq!(fake.batch_bodies(), [request.trim_end()]);

    let report = VulnReport::build(&sbom, &report, Kev::Unavailable("not used")).unwrap();
    let shown: Vec<_> = (report.findings.iter())
        .map(|f| {
            (
                f.id.as_str(),
                f.purl.as_str(),
                f.severity.level,
                f.fixed_versions.concat(),
            )
        })
        .collect();
    let row = |id, level, fixed: &str| (id, purl, level, fixed.to_owned());
    assert_eq!(
        shown,
        [
            row(ids[0], Level::Critical, "1.13.2"),
            row(ids[1], Level::Unknown, "1.13.3")
        ]
    );
}

#[test]
fn offline_without_cache_is_a_miss() {
    let fake = Fake::default();
    let err = run(&fake.client(true), vec![component("pkg:npm/a@1.0.0")]).unwrap_err();
    assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
}

#[test]
fn the_client_can_be_shared_between_threads() {
    fn shared<T: Sync + Send>() {}
    shared::<Client>();
}

/// What OSV answers if it rejects the query with this index.
fn rejection(index: usize) -> Reply {
    let text = String::from_utf8_lossy(&fixture("querybatch-rejected.json")).into_owned();
    reply(400, text.replace("index 1:", &format!("index {index}:")))
}

fn skipped(report: &Report) -> Vec<(usize, SkipReason)> {
    (report.skipped.iter())
        .map(|s| (s.component, s.reason))
        .collect()
}

#[test]
fn local_paths_and_addresses_are_never_sent() {
    // Most are what Syft 1.57 writes for local dependencies, repository
    // addresses and workspaces.
    let not_published = [
        "pkg:swift/Users/someone/foo@1.0.0",
        "pkg:swift/file%3A/Users/someone/foo@1.0.0",
        "pkg:swift/C%3A%5CUsers%5Csomeone%5Cfoo/foo@1.0.0",
        "pkg:swift/git%40github.com%3AAcme/ssh@1.0.0",
        "pkg:swift/git%40github.com/Acme/ssh@1.0.0",
        "pkg:swift/user%3Apw%40git.example.com/acme/foo@1.0.0",
        "pkg:swift/.build/someone/foo@1.0.0",
        "pkg:swift/github.com/acme/.git@1.0.0",
        "pkg:golang/opt/someone/foo@v1.0.0",
        "pkg:golang/C%3A/Users/someone/foo@v1.0.0",
        "pkg:golang/mytool@v1.0.0",
        "pkg:golang/Opt/Someone/Foo@v1.0.0",
        "pkg:golang/github.com/A%22%7D/Lib@v1.0.0",
        "pkg:golang/github.com/A/Lib@v1.0.0%22%2C%22commit%22%3A%22abc",
        "pkg:golang/stdlib@%2Fopt%2Fsomeone",
        "pkg:golang/example.com/a@..%2Fsomeone",
        "pkg:npm/abs@file%3A%2Fopt%2Fsomeone%2Fabs",
        "pkg:npm/rel@..%2Fsomeone%2Frel",
        "pkg:npm/tar@https%3A%2F%2Fuser%3Apw%40npm.example.com%2Ftar.tgz",
        "pkg:npm/git@git%2Bssh%3A%2F%2Fgit%40github.com%2Facme%2Fgit.git%23aaaa",
        "pkg:npm/packages/someone@1.0.0",
        "pkg:npm/%40acme/packages/someone@1.0.0",
        "pkg:npm/file%3A..@someone",
        "pkg:pypi/opt/someone/foo@1.0.0",
        "pkg:pypi/foo@file%3A%2F%2F%2Fopt%2Fsomeone",
        "pkg:cargo/opt/someone/foo@1.0.0",
        "pkg:gem/opt/someone/foo@1.0.0",
        "pkg:nuget/C%3A%5CUsers%5Csomeone@1.0.0",
        "pkg:pub/opt/someone/foo@1.0.0",
        "pkg:hex/opt/someone/foo@1.0.0",
        "pkg:maven/opt/someone/foo@1.0.0",
        "pkg:composer/opt/someone/foo@1.0.0",
        "pkg:composer/acme/foo@dev-feature%2Fsomeone",
        // Characters that no published package has, also encoded twice or
        // as look-alikes.
        "pkg:npm/lib@git%252Bssh%253A%252F%252Fsomeone%253Apw%2540h.example",
        "pkg:npm/%252Fhome%252Fsomeone%252Flib@1.0.0",
        "pkg:npm/lib@someone%40h.example",
        "pkg:npm/lib%40someone@1.0.0",
        "pkg:npm/lib@https%EF%BC%9A%E2%88%95%E2%88%95someone",
        "pkg:npm/%40home%20someone/lib@1.0.0",
        "pkg:npm/%40/lib@1.0.0",
        "pkg:maven/someone/lib@%24%7Buser.home%7D",
        "pkg:maven/someone/lib@~someone",
        "pkg:cargo/lib@0.1.0%20(path%2Bfile%3A%2F%2F%2Fhome%2Fsomeone)",
        "pkg:nuget/https%EF%BC%9A%E2%88%95%E2%88%95someone@1.0.0",
        "pkg:npm/lod%D0%B0sh@1.0.0",
        "pkg:golang/git.example.com/someone%40b/c@v1.0.0",
        "pkg:gem/lib@..",
        // Hosts without a domain.
        "pkg:swift/192.168.1.5/someone/lib@1.0.0",
        "pkg:golang/10.0.0.5/someone/lib@v1.0.0",
        "pkg:swift/localhost/someone/lib@1.0.0",
    ];
    let reasons = skip_reasons(&not_published);
    for (purl, reason) in not_published.iter().zip(reasons) {
        assert_eq!(reason, SkipReason::NotPublished, "{purl}");
    }
    // Versions that packages of these types do not have, such as a token.
    let invalid_version = [
        "pkg:npm/lib@ghp_s3cretpw",
        "pkg:npm/%40acme/lib@npm_s3cretpw",
        "pkg:npm/lib@latest",
        "pkg:npm/lib@v1.s3cretpw",
        "pkg:npm/lib@v1.2.s3cretpw",
        "pkg:npm/lib@v1.2.3s3cretpw",
        "pkg:npm/lib@v1.2.3.4",
        "pkg:npm/lib@v1.2",
        "pkg:npm/lib@vv1.2.3",
        "pkg:cargo/lib@ghp_s3cretpw",
        "pkg:cargo/lib@v1.s3cretpw",
        "pkg:nuget/lib@s3cretpw",
        "pkg:nuget/lib@v1",
        "pkg:nuget/lib@v1.2.s3cretpw",
        "pkg:gem/lib@s3cretpw",
        "pkg:gem/lib@v1.s3cretpw",
        "pkg:pub/lib@s3cretpw",
        "pkg:hex/lib@s3cretpw",
        "pkg:swift/github.com/acme/lib@ghp_s3cretpw",
        "pkg:composer/acme/lib@ghp_s3cretpw",
        "pkg:composer/acme/lib@vs3cretpw",
    ];
    // `v9adbeef...` is a token of hexadecimal digits.
    let hex: Vec<String> = ["npm", "cargo", "nuget", "gem", "pub", "hex"]
        .map(|ty| format!("pkg:{ty}/lib@v9adbeef01234567"))
        .into();
    let hex: Vec<&str> = hex.iter().map(String::as_str).collect();
    assert_eq!(skip_reasons(&hex), [SkipReason::InvalidVersion; 6]);
    let reasons = skip_reasons(&invalid_version);
    for (purl, reason) in invalid_version.iter().zip(reasons) {
        assert_eq!(reason, SkipReason::InvalidVersion, "{purl}");
    }
    // Tokens in a known form, for every type, and long words without a `.`.
    let ghp = format!("ghp_{}", "a1B2".repeat(9));
    let aws = format!("AKIA{}", "A1B2".repeat(4));
    let sha = "9eadbeef".repeat(5);
    let types = [
        "npm",
        "cargo",
        "nuget",
        "gem",
        "pub",
        "hex",
        "pypi",
        "maven/a",
        "composer/a",
        "swift/github.com/a",
        "golang/github.com/a",
    ];
    for ty in types {
        for token in [&ghp, &aws] {
            let in_name = format!("pkg:{ty}/{token}@1.0.0");
            assert_eq!(
                skip_reasons(&[&in_name]),
                [SkipReason::NotPublished],
                "{ty}"
            );
        }
        let versions = [
            ghp.clone(),
            aws.clone(),
            format!("1{ghp}"),
            format!("dev-{ghp}"),
            sha.clone(),
            format!("v{sha}"),
        ];
        for version in versions {
            let purl = format!("pkg:{ty}/lib@{version}");
            let long = version.ends_with(&sha);
            if long && ["pypi", "maven/a"].contains(&ty) {
                assert_eq!(sent_for(&purl), [purl]);
                continue;
            }
            // Go versions without a number have a reason of their own.
            let go = ty.starts_with("golang")
                && version.starts_with(|c: char| c.is_ascii_alphabetic() && c != 'v');
            let expected = if go {
                SkipReason::NoVersion
            } else {
                SkipReason::InvalidVersion
            };
            assert_eq!(skip_reasons(&[&purl]), [expected], "{ty} {version}");
        }
    }
    assert_eq!(
        skip_reasons(&[&format!("pkg:npm/%40{ghp}/lib@1.0.0")]),
        [SkipReason::NotPublished]
    );
    // Types that OSV is not asked about at all.
    let reasons = skip_reasons(&["pkg:generic/opt/someone/foo@1.0.0"]);
    assert_eq!(reasons, [SkipReason::TypeNotSupportedYet]);
    assert_eq!(
        skip_reasons(&["pkg:swift/mona.linkedlist@1.2.0"]),
        [SkipReason::NoNamespace]
    );

    // Built from a working copy: no version, as for the package itself.
    assert_eq!(
        skip_reasons(&[
            "pkg:golang/example.com/a@devel",
            "pkg:golang/std@(devel)",
            "pkg:golang/std@devel%20go1.23-abc",
            "pkg:golang/example.com/a@devel%20%2B1a2b",
            "pkg:golang/example.com/a@master"
        ]),
        [SkipReason::NoVersion; 5]
    );

    // The rest of the SBOM is still checked, and nothing else is sent.
    let fake = Fake::default();
    fake.batch(reply(200, r#"{"results":[{}]}"#));
    let mut all: Vec<Component> = (not_published.iter().chain(&invalid_version))
        .map(|p| component(p))
        .collect();
    all.push(component("pkg:npm/lodash@4.17.21"));
    let report = run(&fake.client(false), all).unwrap();
    assert_eq!(report.checked, 1);
    assert_eq!(
        fake.batch_bodies(),
        [r#"{"queries":[{"package":{"purl":"pkg:npm/lodash@4.17.21"}}]}"#]
    );
}

/// What the request for `purl` asks about, which the report shows as it is:
/// purls, or `<ecosystem> <name> <version>`.
#[allow(clippy::unwrap_used)] // test helper
fn sent_for(purl: &str) -> Vec<String> {
    let one = sbom(vec![component(purl)]);
    for n in [1, 2] {
        // The answer must have one result per query: one or two.
        let fake = Fake::default();
        let results = vec!["{}"; n].join(",");
        fake.batch(reply(200, format!(r#"{{"results":[{results}]}}"#)));
        if let Ok(report) = osv::query(&fake.client(false), &one, &Options::default()) {
            let shown = &report.packages[0].purl;
            // Text after a Go version that can be an address is left out.
            if purl.contains("X:") || purl.contains("%2Fopt") {
                assert_eq!(*shown, report.packages[0].queries[0]);
            } else {
                assert_eq!(shown, purl);
            }
            let body: Value = serde_json::from_str(&fake.batch_bodies().concat()).unwrap();
            return (body["queries"].as_array().unwrap().iter())
                .map(|query| {
                    let package = &query["package"];
                    if let Some(purl) = package["purl"].as_str() {
                        return purl.to_owned();
                    }
                    [&package["ecosystem"], &package["name"], &query["version"]]
                        .map(|field| field.as_str().unwrap())
                        .join(" ")
                })
                .collect();
        }
    }
    Vec::new()
}

#[test]
fn names_are_sent_the_way_osv_has_them() {
    for (purl, expected) in [
        ("pkg:golang/std@1.20.1", &["Go stdlib 1.20.1"][..]),
        ("pkg:golang/std@go1.20.1", &["Go stdlib 1.20.1"]),
        ("pkg:golang/stdlib@v1.20.1", &["Go stdlib 1.20.1"]),
        (
            "pkg:golang/stdlib@1.22.5%20X:boringcrypto",
            &["Go stdlib 1.22.5"],
        ),
        (
            "pkg:golang/std@1.22%20%2Fopt%2Fsomeone",
            &["Go stdlib 1.22"],
        ),
        (
            "pkg:golang/stdlib@1.21.13%20%28Red%20Hat%201.21.13-4.el9_4%29",
            &["Go stdlib 1.21.13"],
        ),
        (
            "pkg:golang/stdlib@1.22.0-google-v5",
            &["Go stdlib 1.22.0-google-v5"],
        ),
        (
            "pkg:golang/stdlib@go1.21.0-goexp",
            &["Go stdlib 1.21.0-goexp"],
        ),
        (
            "pkg:golang/toolchain@go1.21.3-X:a",
            &["Go toolchain 1.21.3"],
        ),
        (
            "pkg:golang/toolchain@v0.0.1-go1.21.0.linux-amd64",
            &["Go toolchain 1.21.0"],
        ),
        (
            "pkg:golang/toolchain@v0.0.1-go1.21rc2.linux-amd64",
            &["Go toolchain 1.21rc2"],
        ),
        ("pkg:golang/gioui.org@v0.1.0", &["Go gioui.org v0.1.0"]),
        (
            "pkg:swift/github.com/apple/swift-nio.git@2.29.0",
            &["pkg:swift/github.com/apple/swift-nio@2.29.0"],
        ),
        // OSV compares with case, and has records in either spelling.
        (
            "pkg:golang/github.com/Sirupsen/logrus@v1.4.0",
            &[
                "Go github.com/Sirupsen/logrus v1.4.0",
                "Go github.com/sirupsen/logrus v1.4.0",
            ],
        ),
        (
            "pkg:swift/github.com/weichsel/ZIPFoundation@0.9.16",
            &[
                "pkg:swift/github.com/weichsel/ZIPFoundation@0.9.16",
                "pkg:swift/github.com/weichsel/zipfoundation@0.9.16",
            ],
        ),
        // Other hosts can tell names apart by case.
        (
            "pkg:swift/git.example.com/Acme/Kit.git@1.0.0",
            &["pkg:swift/git.example.com/Acme/Kit@1.0.0"],
        ),
        (
            "pkg:maven/org.example/app@1.0.0",
            &["pkg:maven/org.example/app@1.0.0"],
        ),
    ] {
        assert_eq!(sent_for(purl), expected, "{purl}");
    }
}

#[test]
fn published_names_are_sent_as_they_are() {
    for purl in [
        "pkg:npm/%40babel/core@7.0.0-beta.1%2Bbuild.5",
        "pkg:npm/lodash.merge@4.6.2",
        "pkg:npm/_@1.0.0",
        "pkg:composer/symfony/http-kernel@dev-main",
        "pkg:composer/symfony/http-kernel@4.4.x-dev",
        "pkg:composer/symfony/http-kernel@v5.4.20",
        "pkg:composer/symfony/http-kernel@DEV-main",
        "pkg:composer/symfony/http-kernel@dev-a-branch-with-quite-a-long-name-of-its-own",
        "pkg:pypi/torch@bc2caa7fdf006894eff7af936babde69ab5a40f8-huydhn-debug",
        // OSV ignores the `v`.
        "pkg:npm/lodash@v4.17.20",
        "pkg:npm/lodash@V4.17.20",
        "pkg:npm/%40babel/core@v7.0.0-beta.1%2Bbuild.5",
        "pkg:cargo/time@v0.1.40",
        "pkg:pub/http@v0.13.0%2B1",
        "pkg:hex/phoenix@v1.6.0-rc.1",
        "pkg:nuget/Newtonsoft.Json@v12.0",
        "pkg:nuget/Newtonsoft.Json@v12.0.1.5-beta",
        "pkg:gem/nokogiri@v1.13.0",
        "pkg:gem/rails@v7.1.0.rc1",
        "pkg:gem/nokogiri@v1.16-x86_64-linux",
        "pkg:swift/github.com/apple/swift-nio@v2.29.0",
        "pkg:pypi/pytz@2004b",
        // These start with a letter in OSV: PYSEC-2012-19, GHSA-3w73-fmf3-hg5c.
        "pkg:pypi/keystone@folsom-1",
        "pkg:maven/com.googlecode.owasp-java-html-sanitizer/owasp-java-html-sanitizer@r239",
        "pkg:pypi/epoch@1%212.0%2Blocal.1",
        "pkg:maven/org.apache.spark/spark-core_2.12@3.5.0",
        "pkg:maven/com.example/app@1.0-SNAPSHOT",
        "pkg:gem/nokogiri@1.16.0-x86_64-linux",
        "pkg:hex/plug@1.0.0",
        "pkg:hex/acme/plug@1.0.0-rc.1",
        "pkg:pub/flutter_lints@3.0.1",
        "pkg:nuget/System.Text.Json@8.0.0",
        // MAL-2024-11508: the second `a` is Cyrillic.
        "pkg:nuget/Gun%D0%B0.Forms.Net@1.0.0",
        "pkg:maven/com.example/app@.1",
        "pkg:maven/com.example/app@-SNAPSHOT",
        "pkg:cargo/time@0.1.43%2Bzstd.1.5.5",
        "pkg:swift/gitlab.com/group/sub-group/lib@1.0.0",
        "pkg:swift/git.corp.example/team/lib@1.0.0",
    ] {
        assert_eq!(sent_for(purl), [purl]);
    }
}

#[test]
fn go_modules_are_asked_for_by_name() {
    for (name, version) in [
        ("k8s.io/api", "v0.29.0"),
        ("gopkg.in/yaml.v3", "v3.0.1"),
        ("git.sr.ht/~sircmpwn/getopt", "v1.0.0"),
        ("github.com/docker/docker", "v24.0.7+incompatible"),
        ("golang.org/x/net", "v0.0.0-20210226172049-e18ecbb05110"),
        ("github.com/golang-jwt/jwt/v4", "v4.4.1"),
        ("github.com/golang-jwt/jwt/v4", "4.4.1"),
    ] {
        let purl = format!("pkg:golang/{name}@{}", version.replace('+', "%2B"));
        assert_eq!(sent_for(&purl), [format!("Go {name} {version}")]);
    }
}

/// Every package URL of the SBOM fixtures made by Syft that was sent before
/// names were checked is still sent.
#[test]
fn names_in_real_sboms_are_accepted() {
    let dir = Path::new(FIXTURES).join("../../sbom");
    let (mut checked, mut names) = (0, 0);
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let (sbom, _) = Sbom::from_json_bytes(&std::fs::read(&path).unwrap()).unwrap();
        for component in &sbom.components {
            // Names of Syft are shown as they are, except paths of files.
            if !component.name.starts_with('/') {
                assert_eq!(shown_name(&component.name), component.name);
                names += 1;
            }
            let Some(purl) = &component.purl else {
                continue;
            };
            let one = Sbom {
                components: vec![Component::from_purl(purl.clone())],
                ..Sbom::default()
            };
            let looked_up = purl.version().is_some() && component.ecosystem.osv_name().is_some();
            let expected = usize::from(looked_up && purl.version() != Some("UNKNOWN"));
            assert_eq!(osv::count_lookups(&one), expected, "{purl}");
            checked += expected;
        }
    }
    assert!(checked > 50 && names > 50, "{checked} {names}");
}

#[test]
fn names_longer_than_any_registry_allows_are_not_sent() {
    let long = "a".repeat(1001);
    for purl in [
        format!("pkg:npm/{long}@1.0.0"),
        format!("pkg:npm/%40{long}/a@1.0.0"),
        format!("pkg:npm/a@{long}"),
    ] {
        assert_eq!(skip_reasons(&[&purl]), [SkipReason::NotPublished]);
    }
    let longest = format!("pkg:npm/{}@1.0.0", &long[1..]);
    assert_eq!(sent_for(&longest), [longest]);
}

#[test]
fn a_package_with_one_accepted_spelling_was_checked() {
    let components = || vec![component("pkg:swift/github.com/Apple/Swift-NIO@2.29.0")];
    let fake = Fake::default();
    let id = ["SWIFT-1".to_owned()];
    fake.batch(rejection(0))
        .batch(reply(200, batch_json(&[(&id, None)])))
        .minimal_records(&id);
    let report = run(&fake.client(false), components()).unwrap();
    assert_eq!((report.checked, report.skipped.len()), (1, 0));
    assert_eq!(report.findings.len(), 1);

    let fake = Fake::default();
    fake.batch(rejection(1)).batch(rejection(0));
    let report = run(&fake.client(false), components()).unwrap();
    assert_eq!(report.checked, 0);
    assert_eq!(skipped(&report), [(0, SkipReason::Rejected)]);
}

#[test]
fn a_package_is_found_once_by_either_spelling() {
    let purls = [
        "pkg:swift/github.com/Apple/Swift-NIO@2.29.0",
        "pkg:golang/github.com/Masterminds/vcs@v1.13.1",
    ];
    for purl in purls {
        for vulnerable in [&[0][..], &[1], &[0, 1]] {
            let fake = Fake::default();
            let id = ["X-1".to_owned()];
            let mut results = [(&[][..], None), (&[][..], None)];
            for i in vulnerable {
                results[*i].0 = &id;
            }
            fake.batch(reply(200, batch_json(&results)))
                .minimal_records(&id);
            let report = run(&fake.client(false), vec![component(purl)]).unwrap();
            assert_eq!(report.findings.len(), 1, "{purl}");
            assert_eq!((report.checked, report.packages.len()), (1, 1));
            assert_eq!(report.findings[0].packages, [0]);
        }
    }
}

#[test]
fn a_purl_that_osv_rejects_is_left_out() {
    let dir = TestDir::new();
    let cache = || Cache::new(CacheLocation::Flag(dir.0.join("cache")));
    let components = || {
        vec![
            component("pkg:npm/lodash@4.17.20"),
            component("pkg:npm/b-odd@1.0.0"),
            Component::new("no purl"),
            component("pkg:npm/b-odd@1.0.0?arch=x"),
            component("pkg:npm/a-odd@1.0.0"),
        ]
    };
    let check = |report: &Report| {
        let no_purl = (2, SkipReason::NoPurl);
        let rejected = |i| (i, SkipReason::Rejected);
        assert_eq!(
            skipped(report),
            [rejected(1), no_purl, rejected(3), rejected(4)]
        );
        assert_eq!(report.checked, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(affected_components(report, &report.findings[0]), [0]);
    };
    let fake = Fake::default();
    let id = [INJECTION.to_owned()];
    fake.batch(rejection(1))
        .batch(rejection(0))
        .batch(reply(200, batch_json(&[(&id, None)])))
        .lodash_records();
    let report = run(&fake.client(false).with_cache(cache()), components()).unwrap();
    check(&report);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let sent: Vec<usize> = (fake.batch_bodies().iter())
        .map(|b| b.matches("purl").count())
        .collect();
    assert_eq!(sent, [3, 2, 1]);

    // Offline, the rejections are known too.
    let offline = Fake::default();
    let client = offline.client(true).with_cache(cache());
    let report = run(&client, components()).unwrap();
    assert!(offline.sent().is_empty());
    check(&report);
}

/// OSV can reject a purl that it accepted before, and accept it again.
#[test]
fn offline_mode_uses_the_newest_answer() {
    let hours = |n: u64| Duration::from_secs(n * 3600);
    let dir = TestDir::new();
    let components = || {
        vec![
            component("pkg:npm/lodash@4.17.20"),
            component("pkg:npm/odd@1.0.0"),
        ]
    };
    let id = [INJECTION.to_owned()];
    let accepted = |hour| {
        let fake = Fake::default();
        fake.batch(reply(200, batch_json(&[(&[], None), (&id, None)])))
            .lodash_records();
        run(&client_after(&fake, &dir, hours(hour), false), components()).unwrap()
    };
    let offline = |hour| {
        let client = client_after(&Fake::default(), &dir, hours(hour), true);
        run(&client, components()).unwrap()
    };
    let old = accepted(0);
    assert_eq!(offline(1).findings, old.findings);

    let fake = Fake::default();
    fake.batch(rejection(1))
        .batch(reply(200, batch_json(&[(&id, None)])))
        .lodash_records();
    let rejected = run(&client_after(&fake, &dir, hours(25), false), components()).unwrap();
    assert_eq!(skipped(&rejected), [(1, SkipReason::Rejected)]);
    let report = offline(26);
    assert_eq!(skipped(&report), skipped(&rejected));
    assert_eq!(report.findings, rejected.findings);

    let new = accepted(50);
    let report = offline(51);
    assert_eq!((report.checked, report.skipped.len()), (2, 0));
    assert_eq!(report.findings, new.findings);
}

/// The run that stored the rejections ended before OSV answered the shorter
/// request.
#[test]
fn offline_mode_falls_back_to_the_older_answer() {
    let hours = |n: u64| Duration::from_secs(n * 3600);
    let dir = TestDir::new();
    let components = || {
        vec![
            component("pkg:npm/lodash@4.17.20"),
            component("pkg:npm/odd@1.0.0"),
            component("pkg:npm/odd2@1.0.0"),
        ]
    };
    let id = [INJECTION.to_owned()];
    let fake = Fake::default();
    let results = [(&id[..], None), (&[], None), (&[], None)];
    fake.batch(reply(200, batch_json(&results)))
        .lodash_records();
    let old = client_after(&fake, &dir, Duration::ZERO, false);
    let old = run(&old, components()).unwrap();

    let fake = Fake::default();
    (fake.batch(rejection(1)).batch(rejection(1))).batch(reply(404, ""));
    assert!(run(&client_after(&fake, &dir, hours(30), false), components()).is_err());

    let client = client_after(&Fake::default(), &dir, hours(31), true);
    let options = Options {
        offline: Some(OfflineSource::Flag),
        ..Options::default()
    };
    let report = osv::query(&client, &sbom(components()), &options).unwrap();
    assert_eq!((report.checked, report.skipped.len()), (3, 0));
    assert_eq!(report.findings, old.findings);
    assert!(
        report.warnings[0].contains("31 hours old"),
        "{:?}",
        report.warnings
    );
}

#[test]
fn a_rejection_that_names_no_query_is_an_error() {
    let two = || vec![component("pkg:npm/a@1.0.0"), component("pkg:npm/b@1.0.0")];
    for body in [
        "",
        "<html>Bad Request</html>",
        "query at index ",
        "query at index : x",
        "query at index -1: x",
        "query at index +1: x",
        "query at index 1",
        "query at index 2: x",
        "query at index 99999999999999999999999999: x",
    ] {
        let fake = Fake::default();
        fake.batch(reply(400, body));
        let err = run(&fake.client(false), two()).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 400, .. }),
            "{body}: {err}"
        );
        assert_eq!(fake.sent().len(), 1, "{body}");
    }
    // A later page of a query that was accepted before.
    let fake = Fake::default();
    fake.batch(reply(200, batch_json(&[(&[], Some("p2")), (&[], None)])))
        .batch(rejection(0));
    assert!(run(&fake.client(false), two()).is_err());
}

#[test]
fn rejections_are_limited() {
    let components = |n: usize| -> Vec<Component> {
        (0..n)
            .map(|i| component(&format!("pkg:npm/p{i:03}@1.0.0")))
            .collect()
    };
    let fake = Fake::default();
    for _ in 0..=MAX_REJECTED {
        fake.batch(rejection(0));
    }
    let err = run(&fake.client(false), components(MAX_REJECTED + 5)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 400, .. }),
        "{err}"
    );
    assert_eq!(fake.sent().len(), MAX_REJECTED + 1);

    // Two spellings of a name count once.
    let capitals = |n: usize| -> Vec<Component> {
        (0..n)
            .map(|i| component(&format!("pkg:swift/github.com/Acme/P{i:03}@1.0.0")))
            .collect()
    };
    let fake = Fake::default();
    for _ in 0..2 * MAX_REJECTED {
        fake.batch(rejection(0));
    }
    let report = run(&fake.client(false), capitals(MAX_REJECTED)).unwrap();
    assert_eq!(
        (report.checked, report.skipped.len()),
        (0, MAX_REJECTED),
        "{:?}",
        report.skipped
    );
    let fake = Fake::default();
    for _ in 0..=2 * MAX_REJECTED {
        fake.batch(rejection(0));
    }
    let err = run(&fake.client(false), capitals(MAX_REJECTED + 1)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 400, .. }),
        "{err}"
    );

    // Many spellings of one name do not allow any number of requests.
    let spellings = (0..64u32).map(|bits| {
        let name: String = ("abcdef".char_indices())
            .map(|(i, c)| {
                if bits >> i & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        component(&format!("pkg:swift/github.com/acme/{name}@1.0.0"))
    });
    let fake = Fake::default();
    for _ in 0..=2 * MAX_REJECTED {
        fake.batch(rejection(0));
    }
    assert!(run(&fake.client(false), spellings.collect()).is_err());
    assert_eq!(fake.sent().len(), 2 * MAX_REJECTED + 1);

    // All rejected: nothing was checked, and no empty request is sent.
    let fake = Fake::default();
    fake.batch(rejection(1)).batch(rejection(0));
    let report = run(&fake.client(false), components(2)).unwrap();
    assert_eq!((report.checked, report.skipped.len()), (0, 2));
}

/// Unusable answers with status 200, for a batch and for a record.
const UNUSABLE: [&str; 2] = ["<html>Sign in to continue</html>", r#"{"results":[{"vul"#];

/// A client of `fake` with a cache in `dir` that thinks `age` has passed.
fn client_after(fake: &Fake, dir: &TestDir, age: Duration, offline: bool) -> Client {
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let cache = Cache::new(CacheLocation::Flag(dir.0.join("cache")));
    let cache = cache.with_clock(move || start + age);
    fake.client(offline).with_cache(cache)
}

#[test]
fn an_unusable_answer_does_not_replace_the_cached_one() {
    let day = Duration::from_secs(25 * 3600);
    for unusable in UNUSABLE {
        for batch_is_bad in [true, false] {
            let dir = TestDir::new();
            let good = Fake::default();
            good.lodash();
            run(
                &client_after(&good, &dir, Duration::ZERO, false),
                components(),
            )
            .unwrap();

            // A day later, the entries have expired and the answer is bad.
            let bad = Fake::default();
            if batch_is_bad {
                bad.batch(reply(200, unusable)).lodash_records();
            } else {
                bad.lodash()
                    .record(INJECTION, reply(200, unusable))
                    .record(REDOS, reply(200, unusable));
            }
            let err = run(&client_after(&bad, &dir, day, false), components()).unwrap_err();
            assert!(matches!(err, Error::OsvResponse { .. }), "{err}");

            // The good answers are still there for offline mode.
            let none = Fake::default();
            let report = run(&client_after(&none, &dir, day, true), components()).unwrap();
            check_lodash_report(&report);
            // And the next check online asks again.
            let next = Fake::default();
            next.lodash();
            let report = run(&client_after(&next, &dir, day, false), components()).unwrap();
            check_lodash_report(&report);
            assert!(!next.sent().is_empty());
        }
    }
}

#[test]
fn an_unusable_cached_answer_is_fetched_again() {
    // `Client::get` stores answers without checking them.
    let dir = TestDir::new();
    let first = Fake::default();
    first.lodash();
    run(
        &client_after(&first, &dir, Duration::ZERO, false),
        components(),
    )
    .unwrap();
    let requests = first.sent();
    let bad = Fake::default();
    bad.batch(reply(200, UNUSABLE[0]))
        .record(INJECTION, reply(200, UNUSABLE[1]))
        .record(REDOS, reply(200, UNUSABLE[1]));
    let day = Duration::from_secs(25 * 3600);
    for request in &requests {
        client_after(&bad, &dir, day, false).get(request).unwrap();
    }

    // Fresh, but unusable: asked again, and stored.
    let good = Fake::default();
    good.lodash();
    let report = run(&client_after(&good, &dir, day, false), components()).unwrap();
    check_lodash_report(&report);
    assert_eq!(good.sent().len(), 3);
    let none = Fake::default();
    let report = run(&client_after(&none, &dir, day, false), components()).unwrap();
    check_lodash_report(&report);
}

#[cfg(unix)]
#[test]
fn a_cache_problem_is_one_warning() {
    // The directory cannot be used at all, or its files cannot be replaced.
    let dir = TestDir::new();
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&dir.0, &link).unwrap();
    let fake = Fake::default();
    fake.lodash();
    let client = (fake.client(false)).with_cache(Cache::new(CacheLocation::Flag(link)));
    let report = run(&client, components()).unwrap();
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);

    let first = Fake::default();
    first.lodash();
    run(
        &client_after(&first, &dir, Duration::ZERO, false),
        components(),
    )
    .unwrap();
    // A directory in place of each file: every store fails with its path.
    let cache = dir.0.join("cache");
    for entry in std::fs::read_dir(&cache).unwrap() {
        let path = entry.unwrap().path();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("x")).unwrap();
    }
    let fake = Fake::default();
    fake.lodash();
    let client = client_after(&fake, &dir, Duration::ZERO, false);
    let report = run(&client, components()).unwrap();
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
}

#[test]
fn a_product_warning_holds_no_path_or_password() {
    for (purl, shown) in [
        ("pkg:swift/Users/someone/lib@1.0.0", "lib"),
        (
            "pkg:npm/lib@https:%2F%2Fsomeone:s3cretpw%40h.example",
            "pkg:npm/lib",
        ),
    ] {
        let mut lib = component(purl);
        lib.name = "lib@https://someone:s3cretpw".to_owned();
        lib.is_product = true;
        let report = run(&Fake::default().client(false), vec![lib]).unwrap();
        assert_eq!(
            report.warnings,
            [format!(
                "component `{shown}` has the product's bom-ref; the product has no package URL; not checked"
            )]
        );
    }
}

/// Peak memory of this process (`VmHWM`) in MiB, on Linux.
fn peak_mib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

/// The worst number of matches: run alone, in release, to measure memory:
/// `cargo test --release -p hullmark-core --test osv memory_matches -- --ignored --nocapture`.
#[test]
#[ignore = "measures memory; run alone"]
fn memory_matches() {
    let (fake, components) = many_matches(1);
    let before = peak_mib();
    let err = run(&fake.client(false), components).unwrap_err();
    println!(
        "limit+1 matches: {err}; VmHWM before {before:?} MiB, after {:?} MiB",
        peak_mib()
    );
}

/// Records of almost 4 MiB that are all kept, up to the retained limit.
#[test]
#[ignore = "measures memory; run alone"]
fn memory_large_records() {
    let fake = Fake::default();
    let ids = ids("BIG", 64);
    let url = format!("https://example.com/{}", "a".repeat(4000));
    let references = vec![format!(r#"{{"type":"WEB","url":"{url}"}}"#); osv::MAX_REFERENCES];
    for id in &ids {
        let body = format!(r#"{{"id":"{id}","references":[{}]}}"#, references.join(","));
        fake.record(id, reply(200, body));
    }
    fake.batch(reply(200, batch_json(&[(&ids, None)])));
    let before = peak_mib();
    let err = run(&fake.client(false), vec![component("pkg:npm/a@1.0.0")]).unwrap_err();
    println!(
        "large records: {err}; VmHWM before {before:?} MiB, after {:?} MiB",
        peak_mib()
    );
}

/// Asks the real OSV API; run with `cargo test -- --ignored`.
#[test]
#[ignore = "needs network access to api.osv.dev"]
fn live_lodash_lookup() {
    let report = run(
        &Client::new(false),
        vec![component("pkg:npm/lodash@4.17.20")],
    )
    .unwrap();
    let finding = (report.findings.iter())
        .find(|f| f.vulnerability.id == INJECTION)
        .unwrap();
    assert!(
        finding
            .vulnerability
            .aliases
            .iter()
            .any(|a| a == "CVE-2021-23337")
    );
    assert!(finding.vulnerability.cvss().is_some());
    assert!(has_fix(&finding.vulnerability, "4.17.21"));
}

/// Every purl type with an OSV ecosystem is accepted in one batch, and
/// known vulnerable versions are found, including Go versions with `v` and
/// Go names with capitals.
#[test]
#[ignore = "needs network access to api.osv.dev"]
fn live_ecosystems() {
    let purls = [
        "pkg:cargo/time@0.1.43",
        "pkg:composer/symfony/http-kernel@4.0.0",
        "pkg:gem/rack@2.0.0",
        "pkg:golang/github.com/gin-gonic/gin@v1.6.0",
        "pkg:golang/github.com/Masterminds/vcs@v1.13.1",
        // The record has the name in lowercase.
        "pkg:golang/github.com/Sirupsen/logrus@v1.4.0",
        "pkg:golang/stdlib@go1.20.1",
        "pkg:hex/plug@1.0.0",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
        "pkg:npm/%40babel/traverse@7.22.0",
        "pkg:nuget/Newtonsoft.Json@12.0.1",
        "pkg:pub/http@0.12.0",
        "pkg:pypi/Jinja2@2.4.1",
        "pkg:swift/github.com/vapor/vapor@4.0.0",
    ];
    let components: Vec<Component> = purls.iter().map(|p| component(p)).collect();
    let report = run(&Client::new(false), components).unwrap();
    assert!(report.skipped.is_empty());
    assert_eq!(report.checked, purls.len());
    let mut affected: Vec<usize> = (report.findings.iter())
        .flat_map(|f| affected_components(&report, f))
        .collect();
    affected.sort_unstable();
    affected.dedup();
    let missing: Vec<&str> = (0..purls.len())
        .filter(|i| !affected.contains(i))
        .map(|i| purls[i])
        .collect();
    assert!(
        missing.is_empty(),
        "no vulnerabilities found for {missing:?}"
    );
}
