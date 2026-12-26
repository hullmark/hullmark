use super::*;

const LODASH_INJECTION: &[u8] =
    include_bytes!("../../../../tests/fixtures/http/osv/GHSA-35jh-r3h4-6jhm.json");
const LODASH_REDOS: &[u8] =
    include_bytes!("../../../../tests/fixtures/http/osv/GHSA-29mw-wpgm-hmr9.json");
const BATCH: &[u8] = include_bytes!("../../../../tests/fixtures/http/osv/querybatch.json");

fn message(err: Error) -> String {
    match err {
        Error::OsvResponse { message } => message,
        other => format!("unexpected error: {other}"),
    }
}

fn parse(json: &[u8], id: &str) -> Vulnerability {
    let parsed = parse_vulnerability(json, id).unwrap();
    assert_eq!(parsed.warnings, Vec::<String>::new());
    parsed.vulnerability
}

fn vuln_error(json: &str, id: &str) -> String {
    message(parse_vulnerability(json.as_bytes(), id).unwrap_err())
}

fn batch_error(json: &str, queries: usize) -> String {
    message(parse_batch(json.as_bytes(), queries).unwrap_err())
}

#[test]
fn parses_a_record_and_ignores_unknown_fields() {
    let vuln = parse(LODASH_INJECTION, "GHSA-35jh-r3h4-6jhm");
    assert_eq!(vuln.id, "GHSA-35jh-r3h4-6jhm");
    assert_eq!(vuln.aliases, ["CVE-2021-23337"]);
    assert_eq!(vuln.summary.as_deref(), Some("Command Injection in lodash"));
    assert_eq!(vuln.modified.as_deref(), Some("2024-03-01T12:00:41.140Z"));
    assert_eq!(vuln.withdrawn, None);
    let cvss = vuln.cvss().unwrap();
    assert_eq!(cvss.version, "3.1");
    assert_eq!(cvss.vector, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H");
    assert_eq!(vuln.affected.len(), 2);
    let package = vuln.affected[0].package.as_ref().unwrap();
    assert_eq!(
        (package.ecosystem.as_str(), package.name.as_str()),
        ("npm", "lodash")
    );
    assert_eq!(
        vuln.affected[0].ranges[0].events,
        [
            Event::Introduced("0".into()),
            Event::Fixed("4.17.21".into())
        ]
    );
    // `javascript:` is dropped.
    let urls: Vec<&str> = vuln.references.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
            "https://github.com/lodash/lodash"
        ]
    );
    assert!(vuln.retained_bytes() > 500);
}

#[test]
fn references_with_unsafe_characters_are_dropped() {
    let refs: Vec<String> = [
        "https://ok.example/a?b=c#d",
        "https://x.example/a b",
        "https://x.example/a\\tb",
        "https://x.example/\\u001b[2J",
        "https://x.example/\\u202e",
        "https://x.example/<script>",
        "https://x.example/a\\\"b",
        "HTTP://ok.example/",
    ]
    .iter()
    .map(|u| format!(r#"{{"type":"WEB","url":"{u}"}}"#))
    .collect();
    let body = format!(r#"{{"id":"X-1","references":[{}]}}"#, refs.join(","));
    let vuln = parse(body.as_bytes(), "X-1");
    let urls: Vec<&str> = vuln.references.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls, ["https://ok.example/a?b=c#d", "HTTP://ok.example/"]);
}

#[test]
fn aliases_are_sorted_and_deduplicated() {
    let vuln = parse(LODASH_REDOS, "GHSA-29mw-wpgm-hmr9");
    assert_eq!(vuln.aliases, ["CVE-2020-28500"]);
}

#[test]
fn a_minimal_record_has_unknown_severity() {
    let vuln = parse(br#"{"id":"PYSEC-2021-1"}"#, "PYSEC-2021-1");
    assert!(vuln.aliases.is_empty() && vuln.affected.is_empty());
    assert_eq!(vuln.cvss(), None);
    let ubuntu = r#"{"id":"UBUNTU-CVE-2024-1","severity":[{"type":"Ubuntu","score":"medium"}]}"#;
    let vuln = parse(ubuntu.as_bytes(), "UBUNTU-CVE-2024-1");
    assert_eq!(vuln.cvss(), None);
}

#[test]
fn the_highest_cvss_version_wins() {
    let json = r#"{"id":"X-1","severity":[
        {"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"},
        {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
        {"type":"CVSS_V3","score":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}"#;
    let vuln = parse(json.as_bytes(), "X-1");
    assert_eq!(vuln.cvss().unwrap().version, "4.0");
    let v2 = r#"{"id":"X-1","severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}]}"#;
    let vuln = parse(v2.as_bytes(), "X-1");
    assert_eq!(vuln.cvss().unwrap().version, "2.0");
}

/// `{"id":"X-1","severity":[{"type":"<kind>","score":"<score>"}]}`.
fn with_severity(kind: &str, score: &str) -> Vec<u8> {
    let severity = serde_json::json!([{ "type": kind, "score": score }]);
    format!(r#"{{"id":"X-1","severity":{severity}}}"#).into_bytes()
}

#[test]
fn cvss_vectors_follow_the_grammar() {
    for (kind, score, version) in [
        (
            "CVSS_V2",
            "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:POC/RL:OF/RC:C",
            "2.0",
        ),
        (
            "CVSS_V3",
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "3.0",
        ),
        (
            "CVSS_V3",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X",
            "3.1",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Amber",
            "4.0",
        ),
    ] {
        assert_eq!(cvss_version(kind, score), Some(version), "{score}");
        let vuln = parse(&with_severity(kind, score), "X-1");
        assert_eq!(
            vuln.cvss(),
            Some(Cvss {
                version,
                vector: score
            })
        );
    }
}

#[test]
fn invalid_cvss_vectors_are_dropped_with_a_warning() {
    let long = format!("CVSS:3.1/{}", vec!["AV:N"; 60].join("/"));
    for (kind, score) in [
        ("CVSS_V3", "<svg/onload=alert(1)>"),
        ("CVSS_V3", "CVSS:3.1/AV:N/[x](javascript:alert(1))"),
        ("CVSS_V3", "CVSS:3.1/AV:N/##[error]x"),
        ("CVSS_V3", "CVSS:3.1/AV:N\n::error::x"),
        ("CVSS_V3", "CVSS:3.1/\u{1b}[2J"),
        ("CVSS_V3", ""),
        ("CVSS_V3", "CVSS:3.1/"),
        ("CVSS_V3", "CVSS:3.1/AV:N//AC:L"),
        ("CVSS_V3", "CVSS:3.1/AVXY:N"),
        ("CVSS_V3", "CVSS:3.1/AV:NNNNNN"),
        ("CVSS_V3", "CVSS:3.1/AV:N:L"),
        ("CVSS_V3", &long),
        // The version must match the type.
        ("CVSS_V3", "CVSS:4.0/AV:N/AC:L"),
        ("CVSS_V4", "CVSS:3.1/AV:N/AC:L"),
        ("CVSS_V2", "CVSS:3.1/AV:N/AC:L"),
        ("CVSS_V3", "AV:N/AC:L/Au:N/C:P/I:P/A:P"),
        ("CVSS_V2", "(AV:N/AC:L/Au:N/C:P/I:P/A:P)"),
    ] {
        assert_eq!(cvss_version(kind, score), None, "{score}");
        let parsed = parse_vulnerability(&with_severity(kind, score), "X-1").unwrap();
        assert!(parsed.vulnerability.severity.is_empty(), "{score}");
        assert_eq!(parsed.vulnerability.cvss(), None);
        assert_eq!(parsed.warnings.len(), 1, "{score}");
        let warning = &parsed.warnings[0];
        assert!(warning.starts_with("X-1: dropped invalid `"), "{warning}");
        assert!(!warning.chars().any(char::is_control), "{warning}");
        assert!(!warning.contains("##["), "{warning}");
    }
    // Other scoring systems are kept as they are.
    let parsed = parse_vulnerability(&with_severity("Ubuntu", "<b>high</b>"), "X-1").unwrap();
    assert_eq!(parsed.vulnerability.severity.len(), 1);
    assert!(parsed.warnings.is_empty());
}

#[test]
fn invalid_aliases_are_dropped_with_a_warning() {
    let json =
        br#"{"id":"X-1","aliases":["CVE-2","../x","CVE-1","CVE-2"],"upstream":["a b","CVE-3"]}"#;
    let parsed = parse_vulnerability(json, "X-1").unwrap();
    assert_eq!(parsed.vulnerability.aliases, ["CVE-1", "CVE-2"]);
    assert_eq!(parsed.vulnerability.upstream, ["CVE-3"]);
    assert_eq!(
        parsed.warnings,
        [
            "X-1: dropped invalid alias `../x`",
            "X-1: dropped invalid upstream ID `a b`"
        ]
    );
}

#[test]
fn warnings_about_one_record_are_limited() {
    let many = |field: &str, item: &str| {
        let body = record_with(field, item, MAX_ALIASES);
        parse_vulnerability(body.as_bytes(), "X-1")
            .unwrap()
            .warnings
    };
    let warnings = many("aliases", r#""a b""#);
    assert_eq!(warnings.len(), MAX_RECORD_WARNINGS + 1);
    assert_eq!(
        warnings[MAX_RECORD_WARNINGS],
        format!(
            "X-1: dropped {} more invalid values",
            MAX_ALIASES - MAX_RECORD_WARNINGS
        )
    );
}

#[test]
fn invalid_records_are_errors() {
    for (json, expected) in [
        ("not json", "invalid vulnerability record"),
        (r#"{"summary":"no id"}"#, "missing field `id`"),
        (r#"{"id":"X-1","id":"X-1"}"#, "duplicate field `id`"),
        (r#"{"id":"X-2"}"#, "asked for `X-1` and got `X-2`"),
        (
            r#"{"id":"X-1","aliases":"CVE-1"}"#,
            "invalid vulnerability record",
        ),
        (
            r#"{"id":"X-1","severity":[{"type":"CVSS_V3"}]}"#,
            "missing field `score`",
        ),
        (
            r#"{"id":"X-1","affected":[{"ranges":[{"type":"SEMVER","events":[{}]}]}]}"#,
            "invalid vulnerability record",
        ),
        (
            r#"{"id":"X-1","affected":[{"ranges":[{"type":"SEMVER","events":[{"fixed":"1","introduced":"0"}]}]}]}"#,
            "invalid vulnerability record",
        ),
        (
            r#"{"id":"X-1","affected":[{"ranges":[{"type":"SEMVER","events":[{"patched":"1"}]}]}]}"#,
            "unknown variant `patched`",
        ),
        (
            r#"{"id":"X-1","affected":[{"package":{"name":"a"}}]}"#,
            "missing field `ecosystem`",
        ),
    ] {
        let message = vuln_error(json, "X-1");
        assert!(message.contains(expected), "{json}: {message}");
        assert!(!message.contains('\u{1b}'), "{message}");
    }
}

#[test]
fn null_is_an_empty_list() {
    let json = br#"{"id":"X-1","aliases":null,"upstream":null,"severity":null,"references":null,
        "affected":[{"ranges":null,"severity":null},{"ranges":[{"type":"SEMVER","events":null}]}]}"#;
    let vuln = parse(json, "X-1");
    assert!(vuln.aliases.is_empty() && vuln.upstream.is_empty() && vuln.severity.is_empty());
    assert!(vuln.references.is_empty() && vuln.affected[0].ranges.is_empty());
    assert!(vuln.affected[1].ranges[0].events.is_empty());
    let vuln = parse(br#"{"id":"X-1","affected":null}"#, "X-1");
    assert!(vuln.affected.is_empty());
    let results = parse_batch(br#"{"results":[{"vulns":null}]}"#, 1).unwrap();
    assert!(results[0].ids.is_empty());
}

#[test]
fn an_empty_withdrawn_is_not_withdrawn() {
    for (value, expected) in [
        (r#""""#, None),
        (r#"" ""#, None),
        ("null", None),
        (r#""2024-01-01T00:00:00Z""#, Some("2024-01-01T00:00:00Z")),
    ] {
        let json = format!(r#"{{"id":"X-1","withdrawn":{value}}}"#);
        let vuln = parse(json.as_bytes(), "X-1");
        assert_eq!(vuln.withdrawn.as_deref(), expected, "{value}");
    }
}

#[test]
fn severities_of_a_package_are_checked_too() {
    let json = br#"{"id":"X-1","affected":[{"severity":[
        {"type":"CVSS_V3","score":"<b>"},
        {"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}]}]}"#;
    let parsed = parse_vulnerability(json, "X-1").unwrap();
    assert_eq!(parsed.vulnerability.affected[0].severity.len(), 1);
    assert_eq!(
        parsed.warnings,
        ["X-1: dropped invalid `CVSS_V3` vector `<b>`"]
    );
    let items = vec![r#"{"type":"Ubuntu","score":"low"}"#; MAX_SEVERITIES + 1].join(",");
    let json = format!(r#"{{"id":"X-1","affected":[{{"severity":[{items}]}}]}}"#);
    assert!(vuln_error(&json, "X-1").contains(&format!("more than {MAX_SEVERITIES} items")));
}

/// `{"id":"X-1","<field>":[<item>,<item>,...]}` with `n` items.
fn record_with(field: &str, item: &str, n: usize) -> String {
    let items = vec![item; n].join(",");
    format!(r#"{{"id":"X-1","{field}":[{items}]}}"#)
}

#[test]
fn lists_are_limited_while_reading() {
    let severity = r#"{"type":"Ubuntu","score":"low"}"#;
    let reference = r#"{"type":"WEB","url":"https://a"}"#;
    let affected = r#"{"ranges":[]}"#;
    for (field, item, limit) in [
        ("aliases", r#""CVE-1""#, MAX_ALIASES),
        ("upstream", r#""CVE-1""#, MAX_ALIASES),
        ("severity", severity, MAX_SEVERITIES),
        ("affected", affected, MAX_AFFECTED),
        ("references", reference, MAX_REFERENCES),
    ] {
        assert!(parse_vulnerability(record_with(field, item, limit).as_bytes(), "X-1").is_ok());
        let message = vuln_error(&record_with(field, item, limit + 1), "X-1");
        assert!(
            message.contains(&format!("more than {limit} items")),
            "{message}"
        );
    }
    let events = vec![r#"{"fixed":"1"}"#; MAX_EVENTS + 1].join(",");
    let json = format!(
        r#"{{"id":"X-1","affected":[{{"ranges":[{{"type":"SEMVER","events":[{events}]}}]}}]}}"#
    );
    assert!(vuln_error(&json, "X-1").contains(&format!("more than {MAX_EVENTS} items")));
    let ranges = vec![r#"{"type":"GIT"}"#; MAX_RANGES + 1].join(",");
    let json = format!(r#"{{"id":"X-1","affected":[{{"ranges":[{ranges}]}}]}}"#);
    assert!(vuln_error(&json, "X-1").contains(&format!("more than {MAX_RANGES} items")));
}

#[test]
fn parses_batch_results() {
    let results = parse_batch(BATCH, 3).unwrap();
    assert_eq!(results[0], BatchResult::default());
    let both = ["GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"];
    assert_eq!(results[1].ids, both);
    // Sorted, whatever the order in the response.
    assert_eq!(results[2].ids, both);
    assert!(results.iter().all(|r| r.next_page_token.is_none()));
}

#[test]
fn batch_page_tokens() {
    let json = r#"{"results":[{"vulns":[{"id":"A-1"},{"id":"A-1"}],"next_page_token":"t1"},{"next_page_token":""}]}"#;
    let results = parse_batch(json.as_bytes(), 2).unwrap();
    assert_eq!(results[0].ids, ["A-1"]);
    assert_eq!(results[0].next_page_token.as_deref(), Some("t1"));
    assert_eq!(results[1].next_page_token, None);
    let long = "t".repeat(MAX_TOKEN_LEN + 1);
    let json = format!(r#"{{"results":[{{"next_page_token":"{long}"}}]}}"#);
    assert!(batch_error(&json, 1).contains("page token longer than"));
}

#[test]
fn empty_batch_results() {
    assert_eq!(parse_batch(br#"{"results":[]}"#, 0).unwrap(), []);
    let empty = parse_batch(br#"{"results":[{},{"vulns":[]}]}"#, 2).unwrap();
    assert!(empty.iter().all(|r| r.ids.is_empty()));
}

#[test]
fn invalid_batches_are_errors() {
    for (json, queries, expected) in [
        ("", 1, "invalid querybatch"),
        ("{}", 1, "missing field `results`"),
        (r#"{"results":[{}]}"#, 2, "returned 1 results for 2 queries"),
        (
            r#"{"results":[{},{}]}"#,
            1,
            "returned 2 results for 1 queries",
        ),
        (r#"{"results":[{"vulns":[{}]}]}"#, 1, "missing field `id`"),
        (
            r#"{"results":[{"vulns":[{"id":"../../v1"}]}]}"#,
            1,
            "invalid vulnerability ID",
        ),
        (
            r#"{"results":[{"vulns":[{"id":""}]}]}"#,
            1,
            "invalid vulnerability ID",
        ),
        (
            r#"{"results":[],"results":[]}"#,
            0,
            "duplicate field `results`",
        ),
        (
            r#"{"results":[{"vulns":{"id":"A-1"}}]}"#,
            1,
            "invalid type: map",
        ),
    ] {
        let message = batch_error(json, queries);
        assert!(message.contains(expected), "{json}: {message}");
    }
}

#[test]
fn batch_lists_are_limited_while_reading() {
    // `{}` costs a whole result in memory for three bytes of input.
    let results = vec!["{}"; MAX_BATCH_QUERIES + 1].join(",");
    let json = format!(r#"{{"results":[{results}]}}"#);
    assert!(batch_error(&json, 1).contains(&format!("more than {MAX_BATCH_QUERIES} items")));
    let ids = vec![r#"{"id":"A-1"}"#; MAX_IDS_PER_RESULT + 1].join(",");
    let json = format!(r#"{{"results":[{{"vulns":[{ids}]}}]}}"#);
    assert!(batch_error(&json, 1).contains(&format!("more than {MAX_IDS_PER_RESULT} items")));
}

#[test]
fn valid_ids() {
    for id in [
        "GHSA-35jh-r3h4-6jhm",
        "CVE-2021-23337",
        "RUSTSEC-2021-0001",
        "RHSA-2023:1234",
        "PYSEC-2021_1.2",
    ] {
        assert!(is_valid_id(id), "{id}");
    }
    let long = "A".repeat(MAX_ID_LEN + 1);
    for id in [
        "", ".", "..", "-x", "a/b", "a b", "a?b", "a%2F", "a\n", "\u{e9}", &long,
    ] {
        assert!(!is_valid_id(id), "{id:?}");
    }
}
