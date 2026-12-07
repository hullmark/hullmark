use super::*;

const FIXTURE: &str = include_str!("../../../../tests/fixtures/http/kev/catalog.json");

fn entry(id: &str) -> String {
    format!(r#"{{"cveID":"{id}","dateAdded":"2024-01-02"}}"#)
}

/// A catalog with `entries` (JSON objects) and a matching `count`.
fn catalog(entries: &[String]) -> String {
    format!(
        r#"{{"catalogVersion":"2026.01.01","dateReleased":"2026-01-01T00:00:00Z","count":{},"vulnerabilities":[{}]}}"#,
        entries.len(),
        entries.join(",")
    )
}

fn parse(text: &str) -> Result<KevCatalog> {
    KevCatalog::from_json_bytes(text.as_bytes())
}

/// The message of the `KevInvalid` error for `text`.
#[allow(clippy::panic)] // Test helper: anything else must fail the test.
fn rejected(text: &str) -> String {
    rejected_bytes(text.as_bytes())
}

#[allow(clippy::panic)] // Test helper: anything else must fail the test.
fn rejected_bytes(bytes: &[u8]) -> String {
    match KevCatalog::from_json_bytes(bytes) {
        Err(Error::KevInvalid { message }) => message,
        other => panic!("expected KevInvalid, got {other:?}"),
    }
}

#[test]
fn reads_the_catalog() {
    let kev = parse(FIXTURE).unwrap();
    assert_eq!(kev.catalog_version, "2026.12.01");
    assert_eq!(kev.date_released, "2026-12-01T17:03:12.1234Z");
    let ids: Vec<&str> = kev.entries().iter().map(|e| e.cve_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2021-44228", "CVE-2021-45046", "CVE-2023-4863"]);
    assert_eq!(
        kev.get("CVE-2021-44228"),
        Some(&KevEntry {
            cve_id: "CVE-2021-44228".to_owned(),
            date_added: "2021-12-10".to_owned(),
            vendor_project: Some("Apache".to_owned()),
            product: Some("Log4j2".to_owned()),
            ransomware: RansomwareUse::Known,
            due_date: Some("2021-12-24".to_owned()),
        })
    );
}

#[test]
fn optional_fields_may_be_missing_or_null() {
    let kev = parse(&catalog(&[
        entry("CVE-2024-0001"),
        r#"{"cveID":"CVE-2024-0002","dateAdded":"2024-01-02","product":null,"dueDate":null,"knownRansomwareCampaignUse":null}"#.to_owned(),
    ]))
    .unwrap();
    let e = kev.get("CVE-2024-0002").unwrap();
    assert_eq!((&e.product, &e.due_date), (&None, &None));
    assert_eq!(e.ransomware, RansomwareUse::Unknown);
    assert_eq!(parse(&catalog(&[])).unwrap().entries(), &[]);
}

#[test]
fn matches_by_cve_aliases() {
    let kev = parse(FIXTURE).unwrap();
    // OSV IDs and aliases of one vulnerability: only CVE IDs count, in any
    // letter case.
    let found = kev
        .known_exploited(["GHSA-jfh8-c2jp-5v3q", "cve-2021-44228"])
        .unwrap();
    assert_eq!(found.cve_ids, ["CVE-2021-44228"]);
    assert_eq!(found.date_added, "2021-12-10");
    assert_eq!(found.ransomware, RansomwareUse::Known);

    // Several aliases listed: all IDs, the earliest date, ransomware if any.
    let aliases = vec![
        "CVE-2021-45046".to_owned(),
        "CVE-2021-44228".to_owned(),
        "Cve-2021-45046".to_owned(),
    ];
    let found = kev.known_exploited(&aliases).unwrap();
    assert_eq!(found.cve_ids, ["CVE-2021-44228", "CVE-2021-45046"]);
    assert_eq!(found.date_added, "2021-12-10");
    assert_eq!(found.ransomware, RansomwareUse::Known);

    let found = kev.known_exploited(["CVE-2021-45046"]).unwrap();
    assert_eq!(found.ransomware, RansomwareUse::Unknown);
    assert_eq!(found.date_added, "2023-05-01");

    for none in [
        vec!["GHSA-jfh8-c2jp-5v3q", "RUSTSEC-2021-0001"],
        vec!["CVE-2021-44229"],
        vec![" CVE-2021-44228", "CVE-2021-44228 ", "CVE-2021-044228x"],
        vec![],
    ] {
        assert_eq!(kev.known_exploited(&none), None, "{none:?}");
    }
}

#[test]
fn cve_ids_are_checked_and_normalised() {
    for (input, expected) in [
        ("CVE-2021-44228", "CVE-2021-44228"),
        ("cve-2021-44228", "CVE-2021-44228"),
        ("CvE-1999-0001", "CVE-1999-0001"),
        (
            "CVE-2024-1234567890123456789",
            "CVE-2024-1234567890123456789",
        ),
    ] {
        assert_eq!(
            normalize_cve_id(input).as_deref(),
            Some(expected),
            "{input}"
        );
    }
    for input in [
        "",
        "CVE",
        "CVE-",
        "CVE-2021",
        "CVE-2021-",
        "CVE-2021-123",
        "CVE-21-44228",
        "CVE-20211-44228",
        "CVE-2021-12345678901234567890",
        "CVE-2021-44228-1",
        "CVE-2021-4422a",
        "CVE-２０２１-44228",
        "CVE_2021_44228",
        " CVE-2021-44228",
        "CVE-2021-44228\n",
        "GHSA-jfh8-c2jp-5v3q",
        "XCVE-2021-44228",
        "ÇVE-2021-44228",
    ] {
        assert_eq!(normalize_cve_id(input), None, "{input:?}");
    }
}

#[test]
fn dates_are_checked() {
    for good in ["2021-12-10", "1999-01-31", "2026-12-01"] {
        assert!(is_date(good), "{good}");
    }
    for bad in [
        "",
        "2021-12-1",
        "2021-13-10",
        "2021-00-10",
        "2021-12-00",
        "2021-12-32",
        "2021/12/10",
        "2021-12-10T",
        "+021-12-10",
        "2021-1a-10",
        "２０２１-12-10",
    ] {
        assert!(!is_date(bad), "{bad}");
    }
}

#[test]
fn invalid_entries_reject_the_catalog() {
    let with = |field: &str| {
        catalog(&[format!(
            r#"{{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02",{field}}}"#
        )])
    };
    for (text, expected) in [
        (
            catalog(&[entry("CVE-2024-123")]),
            "invalid cveID `CVE-2024-123`",
        ),
        (catalog(&[entry("GHSA-xxxx")]), "invalid cveID `GHSA-xxxx`"),
        (
            catalog(&[entry("CVE-2024-\\u001b[31m")]),
            "invalid cveID `CVE-2024-\\u{1b}[31m`",
        ),
        (
            with(r#""dueDate":"soon""#),
            "invalid dueDate `soon` for CVE-2024-0001",
        ),
        (
            catalog(&[r#"{"cveID":"CVE-2024-0001","dateAdded":"2024-02-30x"}"#.to_owned()]),
            "invalid dateAdded",
        ),
        (
            with(r#""knownRansomwareCampaignUse":"known""#),
            "invalid knownRansomwareCampaignUse `known`",
        ),
        (
            with(&format!(
                r#""product":"{}""#,
                "x".repeat(MAX_KEV_FIELD_LEN + 1)
            )),
            "product of CVE-2024-0001 is longer than 256 bytes",
        ),
        (with(r#""vendorProject":7"#), "invalid type"),
        (
            with(r#""cveID":"CVE-2024-0002""#),
            "duplicate field `cveID`",
        ),
        (
            catalog(&[r#"{"dateAdded":"2024-01-02"}"#.to_owned()]),
            "missing field `cveID`",
        ),
        (
            catalog(&[r#"{"cveID":"CVE-2024-0001"}"#.to_owned()]),
            "missing field `dateAdded`",
        ),
        (catalog(&["{}".to_owned()]), "missing field"),
        (catalog(&["[]".to_owned()]), "invalid type"),
        (catalog(&["null".to_owned()]), "invalid type"),
        // Derived implementations would accept the field values as an array.
        (
            catalog(&[r#"["CVE-2024-0001","2024-01-02",null,null,null,null]"#.to_owned()]),
            "invalid type: sequence, expected an object",
        ),
    ] {
        let message = rejected(&text);
        assert!(message.contains(expected), "{message} / {expected}");
    }
    // Just within the field limit.
    let longest = with(&format!(r#""product":"{}""#, "x".repeat(MAX_KEV_FIELD_LEN)));
    assert!(parse(&longest).is_ok());
}

#[test]
fn repeated_cve_ids_reject_the_catalog() {
    let message = rejected(&catalog(&[
        entry("CVE-2024-0001"),
        entry("CVE-2024-0002"),
        entry("cve-2024-0001"),
    ]));
    assert_eq!(message, "CVE-2024-0001 is listed twice");
}

#[test]
fn invalid_headers_reject_the_catalog() {
    let header = |version: &str, released: &str, count: &str| {
        format!(
            r#"{{"catalogVersion":{version},"dateReleased":{released},"count":{count},"vulnerabilities":[]}}"#
        )
    };
    for (text, expected) in [
        (header(r#""1""#, r#""2026-01-01""#, "1"), "count is 1, but the catalog has 0 entries"),
        (header(r#""1""#, r#""2026-01-01""#, "-1"), "invalid value"),
        (header(r#""1""#, r#""2026-01-01""#, r#""0""#), "invalid type"),
        (header(r#""""#, r#""2026-01-01""#, "0"), "invalid catalogVersion"),
        (header(r#""a b""#, r#""2026-01-01""#, "0"), "invalid catalogVersion"),
        (header(r#""1""#, r#""yesterday""#, "0"), "invalid dateReleased"),
        (header(r#""1""#, r#""2026-01-01\u001b]0;x""#, "0"), "invalid dateReleased `2026-01-01\\u{1b}]0;x`"),
        (
            header(r#""1""#, &format!(r#""2026-01-01T{}""#, "0".repeat(60)), "0"),
            "invalid dateReleased",
        ),
        (
            r#"{"catalogVersion":"1","catalogVersion":"2","dateReleased":"2026-01-01","count":0,"vulnerabilities":[]}"#.to_owned(),
            "duplicate field `catalogVersion`",
        ),
        (
            r#"{"catalogVersion":"1","dateReleased":"2026-01-01","count":0}"#.to_owned(),
            "missing field `vulnerabilities`",
        ),
        (
            r#"{"catalogVersion":"1","dateReleased":"2026-01-01","count":0,"vulnerabilities":{}}"#.to_owned(),
            "invalid type",
        ),
        (
            r#"["1","2026-01-01",0,[]]"#.to_owned(),
            "invalid type: sequence, expected an object",
        ),
        ("<html>Access denied</html>".to_owned(), "expected value"),
        (FIXTURE[..FIXTURE.len() / 2].to_owned(), "EOF"),
        (format!("{FIXTURE}x"), "trailing characters"),
    ] {
        let message = rejected(&text);
        assert!(message.contains(expected), "{message} / {expected}");
    }
}

#[test]
fn limits_are_enforced() {
    let ids: Vec<String> = (0..=MAX_KEV_ENTRIES)
        .map(|n| entry(&format!("CVE-2024-{n:06}")))
        .collect();
    let message = rejected(&catalog(&ids));
    assert!(message.contains("more than 50000 entries"), "{message}");
    assert_eq!(
        parse(&catalog(&ids[..MAX_KEV_ENTRIES]))
            .unwrap()
            .entries()
            .len(),
        MAX_KEV_ENTRIES
    );

    // Empty objects fail at the first one, before anything is collected.
    let empties = vec!["{}".to_owned(); MAX_KEV_ENTRIES + 1];
    assert!(rejected(&catalog(&empties)).contains("missing field"));

    let mut big = catalog(&[]).into_bytes();
    big.resize(usize::try_from(MAX_KEV_SIZE).unwrap() + 1, b' ');
    assert_eq!(rejected_bytes(&big), "larger than 16777216 bytes");

    let deep = format!(r#"{{"x":{}{}}}"#, "[".repeat(10_000), "]".repeat(10_000));
    // Deep nesting in an ignored field is skipped without recursion.
    assert!(rejected(&deep).contains("missing field `catalogVersion`"));
    let deep = format!(r#"{{"cwes":{}{}}}"#, "[".repeat(10_000), "]".repeat(10_000));
    assert!(rejected(&catalog(&[deep])).contains("missing field `cveID`"));
}

#[test]
fn messages_are_escaped_and_short() {
    let long = format!("\u{1b}]0;{}", "x".repeat(1000));
    let message = rejected(&catalog(&[entry(&long.replace('\u{1b}', "\\u001b"))]));
    assert!(!message.contains('\u{1b}'), "{message}");
    assert!(message.chars().count() < 120, "{message}");
}
