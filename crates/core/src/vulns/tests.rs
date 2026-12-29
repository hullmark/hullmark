use super::*;
use crate::osv::{Finding, LookedUp, Skipped, parse_vulnerability};
use crate::purl::Purl;
use crate::sbom::Component;

const KEV: &str = include_str!("../../../../tests/fixtures/http/kev/catalog.json");

fn record(json: &str) -> Vulnerability {
    let id = serde_json::from_str::<serde_json::Value>(json).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    parse_vulnerability(json.as_bytes(), &id)
        .unwrap()
        .vulnerability
}

fn component(purl: &str) -> Component {
    Component::from_purl(Purl::parse(purl).unwrap())
}

/// Components: 0 log4j, 1 lodash 4.17.20, 2 lodash again, 3 the product,
/// 4 a deb package, 5 without purl, 6 jinja2.
fn sbom() -> Sbom {
    let mut product = component("pkg:npm/app@1.0.0");
    product.is_product = true;
    Sbom {
        components: vec![
            component("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
            component("pkg:npm/lodash@4.17.20"),
            component("pkg:npm/lodash@4.17.20?repository_url=https://r.example"),
            product,
            component("pkg:deb/debian/curl@7.88.1"),
            Component::new("vendored"),
            component("pkg:pypi/jinja2@2.11.2"),
        ],
        ..Sbom::default()
    }
}

fn report() -> osv::Report {
    let log4j = record(
        r#"{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],
        "summary":"Remote code injection in Log4j",
        "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
        "affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core",
          "purl":"pkg:maven/org.apache.logging.log4j/log4j-core"},
          "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]},
          {"package":{"ecosystem":"Maven","name":"other","purl":"pkg:maven/x/other"},
          "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.9"}]}]}]}"#,
    );
    let lodash = record(
        r#"{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],
        "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
        "affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"#,
    );
    let v4 = record(
        r#"{"id":"PYSEC-2021-66","upstream":["CVE-2021-45046"],
        "severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
          {"type":"Ubuntu","score":"high"}],
        "affected":[{"package":{"ecosystem":"PyPI","name":"Jinja2"},
          "ranges":[{"type":"GIT","repo":"https://github.com/pallets/jinja",
            "events":[{"introduced":"0"},{"fixed":"91a404073ba1c8a4a3e2ec4a1a4dc1e2d2b1c7d0"}]},
            {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.11.3"},
            {"introduced":"3.0.0"},{"fixed":"3.0.1"},{"fixed":"2.11.3"}]}]},
          {"package":{"ecosystem":"PyPI","name":"other"},
          "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9"}]}]}]}"#,
    );
    let withdrawn = record(
        r#"{"id":"GHSA-wwww-wwww-wwww","withdrawn":"2024-01-01T00:00:00Z",
        "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}]}"#,
    );
    let finding = |vulnerability, packages: Vec<usize>| Finding {
        vulnerability,
        packages,
    };
    osv::Report {
        packages: vec![
            LookedUp {
                purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_owned(),
                queries: vec!["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_owned()],
                components: vec![0],
            },
            LookedUp {
                purl: "pkg:npm/lodash@4.17.20".to_owned(),
                queries: vec!["pkg:npm/lodash@4.17.20".to_owned()],
                components: vec![1, 2],
            },
            LookedUp {
                purl: "pkg:pypi/jinja2@2.11.2".to_owned(),
                queries: vec!["pkg:pypi/jinja2@2.11.2".to_owned()],
                components: vec![6],
            },
        ],
        findings: vec![
            finding(lodash, vec![1]),
            finding(withdrawn, vec![1]),
            finding(v4, vec![2]),
            finding(log4j, vec![0]),
        ],
        skipped: vec![
            Skipped {
                component: 3,
                reason: SkipReason::Product,
            },
            Skipped {
                component: 4,
                reason: SkipReason::DistroNotSupportedYet,
            },
            Skipped {
                component: 5,
                reason: SkipReason::NoPurl,
            },
        ],
        checked: 4,
        warnings: vec!["a warning".to_owned()],
    }
}

fn catalog() -> KevCatalog {
    KevCatalog::from_json_bytes(KEV.as_bytes()).unwrap()
}

#[test]
fn rows_are_sorted_and_flagged() {
    let catalog = catalog();
    let r = VulnReport::build(&sbom(), &report(), Kev::Catalog(&catalog)).unwrap();
    let rows: Vec<(&str, Level, KevState)> = (r.findings.iter())
        .map(|m| (m.id.as_str(), m.severity.level, m.known_exploited.status))
        .collect();
    assert_eq!(
        rows,
        [
            ("GHSA-jfh8-c2jp-5v3q", Level::Critical, KevState::Listed),
            ("GHSA-wwww-wwww-wwww", Level::Critical, KevState::NotListed),
            ("GHSA-35jh-r3h4-6jhm", Level::High, KevState::NotListed),
            // Upstream IDs are matched too.
            ("PYSEC-2021-66", Level::Unknown, KevState::Listed),
        ]
    );
    let log4j = &r.findings[0];
    assert_eq!(log4j.severity.score_text().as_deref(), Some("10.0"));
    assert_eq!(log4j.known_exploited.cve_ids, ["CVE-2021-44228"]);
    // Only the range of this package.
    assert_eq!(log4j.fixed_versions, ["2.15.0"]);
    // No range names the package: none.
    assert!(r.findings[2].fixed_versions.is_empty());
    // Matched by ecosystem and normalised name; GIT commits are left out;
    // the record's order, without duplicates.
    assert_eq!(r.findings[3].fixed_versions, ["2.11.3", "3.0.1"]);
    assert_eq!(r.findings[2].components.len(), 2);
    let v4 = &r.findings[3].severity;
    assert_eq!((v4.cvss_version, v4.score), (Some("4.0"), None));
    assert!(v4.vector.as_deref().unwrap().starts_with("CVSS:4.0/"));
}

#[test]
fn totals_count_records_and_skip_withdrawn() {
    let catalog = catalog();
    let r = VulnReport::build(&sbom(), &report(), Kev::Catalog(&catalog)).unwrap();
    let t = &r.summary;
    assert_eq!((t.components, t.checked, t.not_checked), (7, 4, 3));
    assert_eq!((t.records, t.withdrawn, t.affected_components), (3, 1, 4));
    assert_eq!((t.critical, t.high, t.unknown), (1, 1, 1));
    assert_eq!(t.known_exploited, Some(2));
    assert_eq!(
        r.summary_line(),
        "3 OSV records (aliases not merged) affect 4 of 4 checked components: 1 critical, 1 high, 0 medium, 0 low, 0 none, 1 unknown severity; 2 known exploited (CISA KEV). 3 components not checked. 1 withdrawn record shown but not counted."
    );
    let reasons: Vec<(String, &str)> = (r.not_checked.iter())
        .map(|n| (n.label(), n.message))
        .collect();
    assert_eq!(
        reasons,
        [
            (
                "pkg:npm/app@1.0.0".to_owned(),
                "the product this SBOM describes"
            ),
            (
                "pkg:deb/debian/curl@7.88.1".to_owned(),
                "distribution packages are not checked yet"
            ),
            ("vendored".to_owned(), "no package URL"),
        ]
    );
}

#[test]
fn verdicts() {
    let catalog = catalog();
    let r = VulnReport::build(&sbom(), &report(), Kev::Catalog(&catalog)).unwrap();
    assert_eq!(r.verdict(&[]), Verdict::Pass);
    assert_eq!(r.verdict(&[FailOn::Critical]), Verdict::Fail);
    assert_eq!(r.verdict(&[FailOn::Kev]), Verdict::Fail);

    // Without log4j: the critical record left is withdrawn, the unknown
    // one counts for no level.
    let mut osv = report();
    osv.findings.pop();
    let r = VulnReport::build(&sbom(), &osv, Kev::Catalog(&catalog)).unwrap();
    assert_eq!(r.verdict(&[FailOn::Critical]), Verdict::Pass);
    assert_eq!(r.verdict(&[FailOn::High]), Verdict::Fail);
    // PYSEC is listed through its upstream CVE.
    assert_eq!(r.verdict(&[FailOn::Kev]), Verdict::Fail);
    osv.findings
        .retain(|f| f.vulnerability.id != "PYSEC-2021-66");
    let r = VulnReport::build(&sbom(), &osv, Kev::Catalog(&catalog)).unwrap();
    assert_eq!(r.verdict(&[FailOn::Kev]), Verdict::Pass);
    assert_eq!(r.verdict(&[FailOn::Medium, FailOn::Kev]), Verdict::Fail);
}

#[test]
fn kev_unavailable_keeps_the_osv_results() {
    let r = VulnReport::build(&sbom(), &report(), Kev::Unavailable("offline")).unwrap();
    assert_eq!(r.findings.len(), 4);
    assert!((r.findings.iter()).all(|m| m.known_exploited.status == KevState::Unknown));
    assert_eq!(r.summary.known_exploited, None);
    assert_eq!(r.kev.error.as_deref(), Some("offline"));
    assert!(r.summary_line().contains("CISA KEV unavailable"));
    assert_eq!(r.verdict(&[FailOn::Kev]), Verdict::KevUnavailable);
    assert_eq!(
        r.verdict(&[FailOn::Critical, FailOn::Kev]),
        Verdict::Fail,
        "another threshold is reached"
    );
    assert_eq!(r.verdict(&[FailOn::Critical]), Verdict::Fail);
}

#[test]
fn nothing_checked_is_not_no_vulnerabilities() {
    let osv = osv::Report {
        skipped: vec![Skipped {
            component: 5,
            reason: SkipReason::NoPurl,
        }],
        ..osv::Report::default()
    };
    let r = VulnReport::build(&sbom(), &osv, Kev::Unavailable("x")).unwrap();
    assert!(
        r.summary_line().starts_with("0 of 7 components checked"),
        "{}",
        r.summary_line()
    );
}

#[test]
fn json_has_a_schema_version_and_escapes_text() {
    let mut osv = report();
    osv.findings[0].vulnerability.summary = Some("x\u{1b}[2J ##[error]y".to_owned());
    let catalog = catalog();
    let r = VulnReport::build(&sbom(), &osv, Kev::Catalog(&catalog)).unwrap();
    let json = r.to_json();
    assert!(!json.contains('\u{1b}') && !json.contains("##["), "{json}");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["findings"][0]["severity"]["score"], 10.0);
    assert_eq!(value["findings"][0]["known_exploited"]["status"], "listed");
    assert_eq!(value["not_checked"][0]["reason"], "product");
    let lodash = &value["findings"][2];
    assert_eq!(lodash["summary"], "x\u{1b}[2J ##[error]y");
}

#[test]
fn several_v3_vectors_take_the_highest_score() {
    let v = record(
        r#"{"id":"X-1","severity":[
        {"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"},
        {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
        {"type":"CVSS_V3","score":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}"#,
    );
    let s = Severity::of(&v);
    assert_eq!(
        (s.level, s.score, s.cvss_version),
        (Level::Critical, Some(98), Some("3.0"))
    );
}

/// The report on `record`s that each affect all `purls`.
fn report_on(records: &[&str], purls: &[&str], kev: Kev<'_>) -> VulnReport {
    let sbom = Sbom {
        components: purls.iter().map(|p| component(p)).collect(),
        ..Sbom::default()
    };
    let osv = osv::Report {
        packages: (purls.iter().enumerate())
            .map(|(i, purl)| LookedUp {
                purl: (*purl).to_owned(),
                queries: vec![(*purl).to_owned()],
                components: vec![i],
            })
            .collect(),
        findings: (records.iter())
            .map(|json| Finding {
                vulnerability: record(json),
                packages: (0..purls.len()).collect(),
            })
            .collect(),
        checked: purls.len(),
        ..osv::Report::default()
    };
    VulnReport::build(&sbom, &osv, kev).unwrap()
}

#[test]
fn malicious_packages_are_critical() {
    let catalog = catalog();
    for json in [
        r#"{"id":"MAL-2024-1"}"#,
        r#"{"id":"GHSA-aaaa-bbbb-cccc","aliases":["MAL-2024-1"],"severity":[
            {"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}]}"#,
    ] {
        let r = report_on(&[json], &["pkg:npm/bad@1.0.0"], Kev::Catalog(&catalog));
        let severity = &r.findings[0].severity;
        assert_eq!(severity.level, Level::Critical);
        assert_eq!(severity.source, Some(SeveritySource::MaliciousPackage));
        assert_eq!((severity.score, &severity.vector), (None, &None));
        assert_eq!(r.summary.critical, 1);
        assert_eq!(r.verdict(&[FailOn::Critical]), Verdict::Fail);
        assert_eq!(r.verdict(&[FailOn::Unknown]), Verdict::Pass);
        assert!(r.to_json().contains(r#""source": "malicious_package""#));
        let log: serde_json::Value = serde_json::from_str(&r.to_sarif("a.json")).unwrap();
        let rule = &log["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(rule["properties"]["security-severity"], "10.0");
        let help = rule["help"]["text"].as_str().unwrap();
        assert!(help.ends_with("critical, because the package is malicious."));
        let result = &log["runs"][0]["results"][0];
        assert_eq!(result["level"], "error");
        let text = result["message"]["text"].as_str().unwrap();
        assert!(text.ends_with(". Malicious package"), "{text}");
    }
    // A withdrawn report is not counted, and `MAL` alone is no such ID.
    let withdrawn = r#"{"id":"MAL-2024-1","withdrawn":"2024-02-01T00:00:00Z"}"#;
    let other = r#"{"id":"MALWARE-1"}"#;
    let purls = ["pkg:npm/bad@1.0.0"];
    let r = report_on(&[withdrawn, other], &purls, Kev::Catalog(&catalog));
    assert_eq!((r.summary.critical, r.summary.unknown), (0, 1));
}

#[test]
fn fail_on_unknown() {
    let catalog = catalog();
    let v4 = r#"{"id":"X-4","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}"#;
    let high = r#"{"id":"X-3","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}]}"#;
    let withdrawn = r#"{"id":"X-0","withdrawn":"2024-01-01T00:00:00Z"}"#;
    let verdict = |records: &[&str], fail_on: &[FailOn]| {
        report_on(records, &["pkg:npm/a@1.0.0"], Kev::Catalog(&catalog)).verdict(fail_on)
    };
    assert_eq!(
        verdict(&[r#"{"id":"GO-1"}"#], &[FailOn::Unknown]),
        Verdict::Fail
    );
    assert_eq!(verdict(&[v4], &[FailOn::Unknown]), Verdict::Fail);
    assert_eq!(verdict(&[v4], &[FailOn::Medium]), Verdict::Pass);
    assert_eq!(
        verdict(&[v4], &[FailOn::High, FailOn::Unknown]),
        Verdict::Fail
    );
    assert_eq!(
        verdict(&[high, withdrawn], &[FailOn::Unknown]),
        Verdict::Pass
    );
}

#[test]
fn kev_unavailable_matters_only_with_records() {
    let purls = ["pkg:npm/a@1.0.0"];
    let withdrawn = r#"{"id":"X-0","withdrawn":"2024-01-01T00:00:00Z"}"#;
    for (records, verdict) in [
        (&[][..], Verdict::Pass),
        (&[withdrawn], Verdict::Pass),
        (&[r#"{"id":"X-1"}"#], Verdict::KevUnavailable),
    ] {
        let r = report_on(records, &purls, Kev::Unavailable("x"));
        assert_eq!(r.verdict(&[FailOn::Kev]), verdict, "{records:?}");
    }
}

#[test]
fn the_severity_of_the_affected_package_is_used() {
    let entry = |name: &str, vector: &str| {
        format!(
            r#"{{"package":{{"ecosystem":"npm","name":"{name}"}},
            "severity":[{{"type":"CVSS_V3","score":"{vector}"}}]}}"#
        )
    };
    let affected = [
        entry("a", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
        entry("b", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ]
    .join(",");
    let purls = ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"];
    let levels = |json: &str| -> Vec<(String, Option<u8>)> {
        let r = report_on(&[json], &purls, Kev::Unavailable("x"));
        // One record, counted once with its highest level.
        assert_eq!((r.summary.records, r.summary.critical), (1, 1));
        (r.findings.iter())
            .map(|m| (m.purl.clone(), m.severity.score))
            .collect()
    };
    let row = |purl: &str, score| (purl.to_owned(), score);
    assert_eq!(
        levels(&format!(r#"{{"id":"X-1","affected":[{affected}]}}"#)),
        [
            row(purls[1], Some(98)),
            row(purls[0], Some(53)),
            row(purls[2], None)
        ]
    );
    // A score for the whole record comes first.
    let whole = r#"[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}]"#;
    assert_eq!(
        levels(&format!(
            r#"{{"id":"X-1","severity":{whole},"affected":[{affected}]}}"#
        )),
        purls.map(|p| row(p, Some(100)))
    );
}

#[test]
fn nuget_names_match_without_case() {
    let json = r#"{"id":"X-1","affected":[{"package":{"ecosystem":"NuGet","name":"Newtonsoft.Json",
        "purl":"pkg:nuget/Newtonsoft.Json"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"13.0.1"}]}]}]}"#;
    let purls = ["pkg:nuget/newtonsoft.json@12.0.1", "pkg:nuget/other@1.0.0"];
    let r = report_on(&[json], &purls, Kev::Unavailable("x"));
    assert_eq!(r.findings[0].fixed_versions, ["13.0.1"]);
    assert!(r.findings[1].fixed_versions.is_empty());
}

#[test]
fn cargo_names_match_in_any_spelling() {
    let json = r#"{"id":"X-1","affected":[{"package":{"ecosystem":"crates.io","name":"lock_api",
        "purl":"pkg:cargo/lock_api"},
        "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.4.2"}]}]}]}"#;
    let same = [
        "pkg:cargo/Lock-API@0.4.1",
        "pkg:cargo/lock-api@0.4.1",
        "pkg:cargo/lock_api@0.4.1",
    ];
    let r = report_on(&[json], &same, Kev::Unavailable("x"));
    assert_eq!(r.findings.len(), 3);
    for finding in &r.findings {
        assert_eq!(finding.fixed_versions, ["0.4.2"], "{}", finding.purl);
        assert_eq!(finding.severity.level, Level::Critical, "{}", finding.purl);
    }
    let r = report_on(&[json], &["pkg:cargo/lockapi@0.4.1"], Kev::Unavailable("x"));
    assert!(r.findings[0].fixed_versions.is_empty());
}

/// The fields SARIF 2.1.0 requires, and those GitHub code scanning uses,
/// with their types (sections 3.13 to 3.27 of the specification).
#[test]
fn sarif_has_the_required_structure() {
    let mut osv = report();
    osv.findings[0].vulnerability.summary =
        Some("[x](1) ##[error]a \u{1b}[2J\n::error::b \\".to_owned());
    let catalog = catalog();
    let r = VulnReport::build(&sbom(), &osv, Kev::Catalog(&catalog)).unwrap();
    let text = r.to_sarif("sboms/app.cdx.json");
    assert!(!text.contains('\u{1b}') && !text.contains("##["), "{text}");
    let log: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(log["version"], "2.1.0");
    assert_eq!(log["$schema"], SARIF_SCHEMA);
    let runs = log["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "hullmark");
    assert_eq!(driver["version"], crate::VERSION);
    assert!(
        driver["informationUri"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    let rules = driver["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    // Sorted, one per ID, without the withdrawn record.
    assert_eq!(
        ids,
        [
            "GHSA-35jh-r3h4-6jhm",
            "GHSA-jfh8-c2jp-5v3q",
            "PYSEC-2021-66"
        ]
    );
    for rule in rules {
        assert!(rule["shortDescription"]["text"].is_string(), "{rule}");
        assert!(
            rule["helpUri"]
                .as_str()
                .unwrap()
                .starts_with("https://osv.dev/")
        );
    }
    assert_eq!(rules[1]["properties"]["security-severity"], "10.0");
    assert!(rules[2]["properties"].get("security-severity").is_none());
    let results = runs[0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    let levels = ["none", "note", "warning", "error"];
    for result in results {
        let id = result["ruleId"].as_str().unwrap();
        let index = usize::try_from(result["ruleIndex"].as_u64().unwrap()).unwrap();
        assert_eq!(rules[index]["id"], id);
        assert!(
            levels.contains(&result["level"].as_str().unwrap()),
            "{result}"
        );
        assert!(result["message"]["text"].is_string());
        let locations = result["locations"].as_array().unwrap();
        assert_eq!(
            locations[0]["physicalLocation"]["artifactLocation"]["uri"],
            "sboms/app.cdx.json"
        );
        let region = &locations[0]["physicalLocation"]["region"];
        for key in ["startLine", "startColumn", "endLine", "endColumn"] {
            assert_eq!(region[key], 1, "{key}");
        }
        let fingerprints = result["partialFingerprints"].as_object().unwrap();
        assert!(!fingerprints.is_empty());
        assert!(fingerprints.values().all(serde_json::Value::is_string));
    }
    // Known exploited is an error; unknown severity a warning.
    assert_eq!(results[0]["level"], "error");
    assert_eq!(results[2]["level"], "error");
    assert_eq!(results[1]["level"], "error");
    // Brackets and backslashes in text from OSV are escaped.
    let message = results[1]["message"]["text"].as_str().unwrap();
    assert!(
        message.ends_with("\\[x\\](1) ##\\\\\\[error\\]a \\\\u{1b}\\[2J\\\\n::error::b \\\\"),
        "{message}"
    );
    assert!(!message.chars().any(char::is_control), "{message}");
}

/// GitHub tells alerts apart by this hash only, so a record that affects two
/// packages must give two values, and the same ones in every run and build.
#[test]
fn sarif_results_have_distinct_github_fingerprints() {
    let mut osv = report();
    osv.findings[0].packages = vec![0, 1];
    let r = VulnReport::build(&sbom(), &osv, Kev::Catalog(&catalog())).unwrap();
    let log: serde_json::Value = serde_json::from_str(&r.to_sarif("a.json")).unwrap();
    let results = log["runs"][0]["results"].as_array().unwrap();
    let rules: BTreeSet<_> = results.iter().map(|r| r["ruleId"].as_str()).collect();
    let hashes: BTreeSet<_> = results
        .iter()
        .map(|r| r["partialFingerprints"]["primaryLocationLineHash"].as_str())
        .collect();
    assert!(rules.len() < results.len(), "no rule with two packages");
    assert_eq!(hashes.len(), results.len());
    // Published FNV-1a test values.
    assert_eq!(sarif::fnv1a(""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(sarif::fnv1a("a"), 0xaf63_dc4c_8601_ec8c);
}

#[test]
fn sarif_invocation_reports_what_was_not_checked() {
    let r = VulnReport::build(&sbom(), &report(), Kev::Unavailable("offline")).unwrap();
    let log: serde_json::Value = serde_json::from_str(&r.to_sarif("a.json")).unwrap();
    let invocation = &log["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], true);
    let texts: Vec<&str> = (invocation["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter())
    .inspect(|n| {
        let text = n["message"]["text"].as_str().unwrap();
        let level = ["warning", "note"][usize::from(text.contains("the product"))];
        assert_eq!(n["level"], level);
    })
    .map(|n| n["message"]["text"].as_str().unwrap())
    .collect();
    assert_eq!(
        texts,
        [
            "4 of 7 components checked",
            "1 component not checked: no package URL",
            "1 component not checked: distribution packages are not checked yet",
            "CISA KEV flags unavailable: offline",
            "not checked: pkg:npm/app@1.0.0 (the product this SBOM describes)",
        ]
    );
    // Many of them do not make the log long.
    let mut many = sbom();
    let product = many.components[3].clone();
    let mut osv = report();
    osv.skipped = (0..7)
        .map(|component| Skipped {
            component,
            reason: SkipReason::Product,
        })
        .collect();
    many.components = vec![product; 7];
    let r = VulnReport::build(&many, &osv, Kev::Catalog(&catalog())).unwrap();
    let app = "pkg:npm/app@1.0.0, ".repeat(5);
    let note = format!("not checked: {app}2 more (the product this SBOM describes)");
    assert!(r.to_sarif("a.json").contains(&note));
}

#[test]
fn sbom_warnings_come_first_in_the_warnings_and_in_sarif() {
    let mut r = VulnReport::build(&sbom(), &report(), Kev::Catalog(&catalog())).unwrap();
    r.warnings = vec!["other".to_owned()];
    r.add_sbom_warnings(&["the SBOM lacks [x]".to_owned()]);
    let json: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(json["warnings"][0], "the SBOM lacks [x]");
    assert_eq!(json["warnings"][1], "other");
    assert!(json.get("sbom_warnings").is_none());
    let log: serde_json::Value = serde_json::from_str(&r.to_sarif("a.json")).unwrap();
    let first = &log["runs"][0]["invocations"][0]["toolExecutionNotifications"][0];
    assert_eq!(first["message"]["text"], "the SBOM lacks \\[x\\]");
}

#[test]
fn sarif_levels_follow_severity() {
    let r = VulnReport::build(&sbom(), &report(), Kev::Unavailable("x")).unwrap();
    let log: serde_json::Value = serde_json::from_str(&r.to_sarif("a.json")).unwrap();
    let levels: Vec<&str> = (log["runs"][0]["results"].as_array().unwrap().iter())
        .map(|r| r["level"].as_str().unwrap())
        .collect();
    assert_eq!(levels, ["error", "error", "warning"]);
}

/// Reports go through [`REASONS`]: a reason missing there would hide its
/// components. serde names every variant in its error.
#[test]
fn reasons_lists_every_skip_reason() {
    let error = serde_json::from_str::<SkipReason>(r#""""#).unwrap_err();
    let error = error.to_string();
    let mut variants: Vec<&str> = error.split('`').skip(3).step_by(2).collect();
    variants.sort_unstable();
    let mut listed: Vec<String> = REASONS.iter().map(|r| format!("{r:?}")).collect();
    listed.sort_unstable();
    assert_eq!(listed, variants, "{error}");
}

#[test]
fn findings_show_the_version_that_was_looked_up() {
    let mut sbom = sbom();
    let report = report();
    let looked_up = report.packages[0].components[0];
    let purl = sbom.components[looked_up].purl.clone().unwrap();
    // A component that was not checked keeps the version as written.
    for i in [looked_up, report.skipped[0].component] {
        sbom.components[i].version = Some("UNKNOWN".to_owned());
    }
    let r = VulnReport::build(&sbom, &report, Kev::Unavailable("x")).unwrap();
    let package = &report.packages[0].purl;
    let found = r.findings.iter().find(|m| m.purl == *package).unwrap();
    assert!(purl.version().is_some());
    assert_eq!(found.components[0].version.as_deref(), purl.version());
    assert_eq!(r.not_checked[0].version.as_deref(), Some("UNKNOWN"));
}

/// `records` records that each affect all `purls` packages, and
/// `components` components for each package.
fn large(records: usize, purls: usize, components: usize) -> (Sbom, osv::Report) {
    let links: Vec<String> = (0..20)
        .map(|i| format!(r#"{{"type":"WEB","url":"https://example.com/advisories/{i:050}"}}"#))
        .collect();
    let findings = (0..records)
        .map(|i| Finding {
            vulnerability: record(&format!(
                r#"{{"id":"TEST-{i:05}","aliases":["CVE-2024-{i:05}"],
                "summary":"A summary of ordinary length for this vulnerability",
                "references":[{}]}}"#,
                links.join(",")
            )),
            packages: (0..purls).collect(),
        })
        .collect();
    let mut sbom = Sbom::default();
    let mut packages = Vec::new();
    for i in 0..purls {
        let purl = format!("pkg:npm/package-{i}@1.0.0");
        let start = sbom.components.len();
        (sbom.components).extend(std::iter::repeat_n(component(&purl), components));
        packages.push(LookedUp {
            queries: vec![purl.clone()],
            purl,
            components: (start..start + components).collect(),
        });
    }
    let report = osv::Report {
        packages,
        findings,
        checked: purls * components,
        ..osv::Report::default()
    };
    (sbom, report)
}

#[test]
fn a_report_over_the_limit_is_an_error() {
    // Few records and one package URL that thousands of components repeat,
    // or many package URLs with one component each.
    for (records, purls, components) in [(200, 1, 10_000), (200, 1000, 1)] {
        let (sbom, report) = large(records, purls, components);
        let err = VulnReport::build(&sbom, &report, Kev::Unavailable("x")).unwrap_err();
        assert!(matches!(err, Error::OsvLimit { .. }), "{err}");
        assert!(err.to_string().contains("more than 64 MiB"), "{err}");
    }
}

#[test]
fn a_large_ordinary_report_is_within_the_limit() {
    let (sbom, report) = large(250, 20, 2);
    let r = VulnReport::build(&sbom, &report, Kev::Unavailable("x")).unwrap();
    assert_eq!(
        (r.findings.len(), r.summary.affected_components),
        (5000, 40)
    );
    // At least twice as many fit.
    let half = MAX_REPORT_BYTES / 2;
    assert!(VulnReport::build_within(&sbom, &report, Kev::Unavailable("x"), half).is_ok());
}

#[test]
fn findings_and_skipped_components_are_counted() {
    let text = |len: usize| 32 + len;
    let item = |len: usize| size_of::<String>() + text(len);
    let sbom = Sbom {
        components: vec![component("pkg:npm/ab@1.0.0"), Component::new("vendored")],
        ..Sbom::default()
    };
    // The summary has a quote (2) and a control character (12).
    let vulnerability = record(
        r#"{"id":"T-1","aliases":["CVE-1"],"summary":"a\"\u0001","withdrawn":"2024",
        "severity":[{"type":"CVSS_V2","score":"AV:N"}],
        "references":[{"type":"WEB","url":"https://a.example"}],
        "affected":[{"package":{"ecosystem":"npm","name":"ab"},
          "ranges":[{"type":"SEMVER","events":[{"fixed":"1.0.1"},{"fixed":"1.0.1"}]}]}]}"#,
    );
    let report = osv::Report {
        packages: vec![LookedUp {
            purl: "pkg:npm/ab@1.0.0".to_owned(),
            queries: vec!["pkg:npm/ab@1.0.0".to_owned()],
            components: vec![0],
        }],
        findings: vec![Finding {
            vulnerability,
            packages: vec![0],
        }],
        skipped: vec![Skipped {
            component: 1,
            reason: SkipReason::NoPurl,
        }],
        checked: 1,
        warnings: Vec::new(),
    };
    let row = 2 * size_of::<Match>() + text(3) + item(5) + text(1 + 2 + 12) + text(4) + text(4);
    let link = size_of::<Reference>() + text(3) + text(17);
    let affected = text(16) + item(5) + size_of::<ComponentRef>() + text(2) + text(5);
    let not_checked = 2 * size_of::<NotChecked>() + text(8);
    let size = row + link + affected + not_checked;
    let build = |limit| VulnReport::build_within(&sbom, &report, Kev::Unavailable("x"), limit);
    assert_eq!(build(size).unwrap().findings.len(), 1);
    assert!(matches!(build(size - 1), Err(Error::OsvLimit { .. })));
}
