use super::*;

const FIXTURE: &str = include_str!("../../../../tests/fixtures/http/kev/catalog.json");

fn entry(id: &str) -> String {
    format!(r#"{{"cveID":"{id}","dateAdded":"2024-01-02"}}"#)
}

/// An entry for `CVE-2024-0001` with extra `fields`.
fn with(fields: &str) -> String {
    format!(r#"{{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02",{fields}}}"#)
}

/// A catalog with `entries` (JSON objects) and a matching `count`.
fn catalog(entries: &[String]) -> String {
    format!(
        r#"{{"catalogVersion":"2026.01.01","dateReleased":"2026-01-01T00:00:00Z","count":{},"vulnerabilities":[{}]}}"#,
        entries.len(),
        entries.join(",")
    )
}

fn parse(text: &str) -> KevCatalog {
    KevCatalog::from_json_bytes(text.as_bytes()).unwrap()
}

/// The only entry of a catalog with `entries`, and the warnings.
fn single(entries: &[String]) -> (KevEntry, Vec<String>) {
    let kev = parse(&catalog(entries));
    assert_eq!(kev.entries().len(), 1, "{:?}", kev.entries());
    (kev.entries()[0].clone(), kev.warnings)
}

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
    let kev = parse(FIXTURE);
    assert_eq!(kev.catalog_version.as_deref(), Some("2026.12.01"));
    assert_eq!(kev.date_released.as_deref(), Some("2026-12-01"));
    assert_eq!(kev.warnings, Vec::<String>::new());
    let ids: Vec<&str> = kev.entries().iter().map(|e| e.cve_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2021-44228", "CVE-2021-45046", "CVE-2023-4863"]);
    assert_eq!(
        kev.get("CVE-2021-44228"),
        Some(&KevEntry {
            cve_id: "CVE-2021-44228".to_owned(),
            date_added: Some("2021-12-10".to_owned()),
            vendor_project: Some("Apache".to_owned()),
            product: Some("Log4j2".to_owned()),
            ransomware: RansomwareUse::Known,
            due_date: Some("2021-12-24".to_owned()),
        })
    );
}

#[test]
fn optional_fields_may_be_missing_or_null() {
    let (e, warnings) = single(&[
        r#"{"cveID":"CVE-2024-0002","dateAdded":"2024-01-02","product":null,"dueDate":null}"#
            .to_owned(),
    ]);
    assert_eq!((&e.product, &e.due_date), (&None, &None));
    assert_eq!(e.ransomware, RansomwareUse::Unknown);
    assert!(warnings.is_empty(), "{warnings:?}");
    // CISA writes only `Known` or `Unknown`: `null` is shown, like other
    // values that are not strings, instead of being read as missing.
    let (e, warnings) = single(&[with(r#""knownRansomwareCampaignUse":null"#)]);
    assert_eq!(e.ransomware, RansomwareUse::Unrecognized);
    assert_eq!(
        warnings,
        [
            "KEV catalog: 1 entries have an unrecognized knownRansomwareCampaignUse (first: `(null)`)"
        ]
    );
    assert_eq!(parse(&catalog(&[])).entries(), &[]);
}

#[test]
fn matches_by_cve_aliases() {
    let kev = parse(FIXTURE);
    // OSV IDs and aliases of one vulnerability: only CVE IDs count, in any
    // letter case.
    let found = kev
        .known_exploited(["GHSA-jfh8-c2jp-5v3q", "cve-2021-44228"])
        .unwrap();
    assert_eq!(found.cve_ids, ["CVE-2021-44228"]);
    assert_eq!(found.date_added.as_deref(), Some("2021-12-10"));
    assert_eq!(found.ransomware, RansomwareUse::Known);

    // Several IDs listed: all of them, the earliest date, ransomware if any.
    let aliases = vec![
        "CVE-2021-45046".to_owned(),
        "CVE-2021-44228".to_owned(),
        "Cve-2021-45046".to_owned(),
    ];
    let found = kev.known_exploited(&aliases).unwrap();
    assert_eq!(found.cve_ids, ["CVE-2021-44228", "CVE-2021-45046"]);
    assert_eq!(found.date_added.as_deref(), Some("2021-12-10"));
    assert_eq!(found.ransomware, RansomwareUse::Known);

    let found = kev.known_exploited(["CVE-2021-45046"]).unwrap();
    assert_eq!(found.ransomware, RansomwareUse::Unknown);
    assert_eq!(found.date_added.as_deref(), Some("2023-05-01"));

    for none in [
        vec!["GHSA-jfh8-c2jp-5v3q", "RUSTSEC-2021-0001"],
        vec!["CVE-2021-44229"],
        vec![" CVE-2021-44228", "CVE-2021-44228 ", "CVE-2021-044228"],
        vec![],
    ] {
        assert_eq!(kev.known_exploited(&none), None, "{none:?}");
    }
}

#[test]
fn matches_combine_ransomware_and_dates() {
    let kev = parse(&catalog(&[
        r#"{"cveID":"CVE-2024-0001","knownRansomwareCampaignUse":"Suspected"}"#.to_owned(),
        r#"{"cveID":"CVE-2024-0002","dateAdded":"2024-03-01"}"#.to_owned(),
        r#"{"cveID":"CVE-2024-0003","dateAdded":"bad"}"#.to_owned(),
    ]));
    let found = kev
        .known_exploited(["CVE-2024-0001", "CVE-2024-0002"])
        .unwrap();
    assert_eq!(found.ransomware, RansomwareUse::Unrecognized);
    assert_eq!(found.date_added.as_deref(), Some("2024-03-01"));
    let found = kev.known_exploited(["CVE-2024-0003"]).unwrap();
    assert_eq!(found.date_added, None);
}

#[test]
fn cve_ids_are_checked_and_normalised() {
    for (input, expected) in [
        ("CVE-2021-44228", "CVE-2021-44228"),
        ("cve-2021-44228", "CVE-2021-44228"),
        ("CvE-1999-0001", "CVE-1999-0001"),
        ("CVE-2014-0160", "CVE-2014-0160"),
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
        "CVE-2021-01234",
        "CVE-2021-044228",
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
fn dates_follow_the_calendar() {
    for good in [
        "2021-12-10",
        "1999-01-31",
        "2024-02-29",
        "2000-02-29",
        "2021-04-30",
    ] {
        assert!(is_date(good), "{good}");
    }
    for bad in [
        "",
        "2021-12-1",
        "2021-13-10",
        "2021-00-10",
        "2021-12-00",
        "2021-12-32",
        "2021-02-29",
        "2100-02-29",
        "2021-04-31",
        "0000-01-01",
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
fn structural_damage_rejects_the_catalog() {
    for (text, expected) in [
        ("<html>Access denied</html>".to_owned(), "expected value"),
        (FIXTURE[..FIXTURE.len() / 2].to_owned(), "EOF"),
        (format!("{FIXTURE}x"), "trailing characters"),
        (
            r#"["1","2026-01-01",0,[]]"#.to_owned(),
            "invalid type: sequence, expected an object",
        ),
        // Derived implementations would accept the field values as an array.
        (
            catalog(&[r#"["CVE-2024-0001","2024-01-02",null,null,null,null]"#.to_owned()]),
            "invalid type: sequence, expected an object",
        ),
        (catalog(&["null".to_owned()]), "invalid type"),
        (
            catalog(&[with(r#""cveID":"CVE-2024-0002""#)]),
            "duplicate field `cveID`",
        ),
        (
            catalog(&[with(r#""product":"a","product":"b""#)]),
            "duplicate field `product`",
        ),
        (
            catalog(&[with(
                r#""knownRansomwareCampaignUse":null,"knownRansomwareCampaignUse":"Known""#,
            )]),
            "duplicate field `knownRansomwareCampaignUse`",
        ),
        (
            r#"{"catalogVersion":"1","catalogVersion":"2","vulnerabilities":[]}"#.to_owned(),
            "duplicate field `catalogVersion`",
        ),
        (
            r#"{"catalogVersion":"1","dateReleased":"2026-01-01","count":0}"#.to_owned(),
            "missing field `vulnerabilities`",
        ),
        (r#"{"vulnerabilities":{}}"#.to_owned(), "invalid type"),
        (r#"{"vulnerabilities":null}"#.to_owned(), "invalid type"),
    ] {
        let message = rejected(&text);
        assert!(message.contains(expected), "{message} / {expected}");
    }
}

#[test]
fn entries_without_a_usable_cve_id_are_skipped_and_counted() {
    let kev = parse(&catalog(&[
        entry("CVE-2024-123"),
        entry("CVE-2024-\\u001b[31m"),
        r#"{"dateAdded":"2024-01-02"}"#.to_owned(),
        r#"{"cveID":7}"#.to_owned(),
        "{}".to_owned(),
        entry("  cve-2024-0001\\t"),
    ]));
    let ids: Vec<&str> = kev.entries().iter().map(|e| e.cve_id.as_str()).collect();
    assert_eq!(ids, ["CVE-2024-0001"]);
    assert_eq!(
        kev.warnings,
        ["KEV catalog: 5 entries without a usable cveID were skipped (first: `CVE-2024-123`)"]
    );
    let kev = parse(&catalog(&[entry("CVE-2024-\\u001b[31m")]));
    assert_eq!(
        kev.warnings,
        [
            "KEV catalog: 1 entries without a usable cveID were skipped (first: `CVE-2024-\\u{1b}[31m`)"
        ]
    );
}

#[test]
fn damaged_fields_keep_the_entry_with_a_warning() {
    let (e, warnings) = single(&[
        r#"{"cveID":"CVE-2024-0001","dateAdded":"2024-02-30","dueDate":"soon"}"#.to_owned(),
    ]);
    assert_eq!((e.date_added, e.due_date), (None, None));
    assert_eq!(
        warnings,
        [
            "KEV catalog: 1 entries have no valid dateAdded",
            "KEV catalog: 1 entries have an invalid dueDate"
        ]
    );
    let (e, warnings) = single(&[r#"{"cveID":"CVE-2024-0001","dateAdded":5}"#.to_owned()]);
    assert_eq!(e.date_added, None);
    assert_eq!(warnings.len(), 1);

    let long = "é".repeat(MAX_KEV_FIELD_LEN + 1);
    let (e, warnings) = single(&[with(&format!(
        r#""product":"{long}","vendorProject":"{long}""#
    ))]);
    let cut = format!("{}\u{2026}", "é".repeat(MAX_KEV_FIELD_LEN - 1));
    assert_eq!(e.product.as_deref(), Some(cut.as_str()));
    assert_eq!(e.vendor_project.as_deref(), Some(cut.as_str()));
    assert_eq!(
        warnings,
        [
            "KEV catalog: 1 entries have a vendorProject or product longer than 256 characters; it was shortened"
        ]
    );
    // Raw characters are cut, not escaped ones: escaping is for display.
    let raw = format!(
        "{}{}",
        "\\u001b[31m".repeat(20),
        "x".repeat(MAX_KEV_FIELD_LEN)
    );
    let (e, _) = single(&[with(&format!(r#""product":"{raw}""#))]);
    let product = e.product.unwrap();
    assert_eq!(product.chars().count(), MAX_KEV_FIELD_LEN);
    assert!(product.starts_with("\u{1b}[31m\u{1b}[31m"), "{product:?}");
    assert!(product.ends_with("xx\u{2026}"), "{product:?}");
    let longest = "é".repeat(MAX_KEV_FIELD_LEN);
    let (e, warnings) = single(&[with(&format!(r#""product":"{longest}""#))]);
    assert_eq!(e.product.as_deref(), Some(longest.as_str()));
    assert!(warnings.is_empty());

    let (e, warnings) = single(&[with(r#""vendorProject":7,"product":["x"]"#)]);
    assert_eq!((e.vendor_project, e.product), (None, None));
    assert!(warnings.is_empty());
}

#[test]
fn ransomware_values_are_read_leniently() {
    for (value, expected) in [
        (r#""Known""#, RansomwareUse::Known),
        (r#"" KNOWN ""#, RansomwareUse::Known),
        (r#""known (suspected)""#, RansomwareUse::Known),
        (r#""Unknown""#, RansomwareUse::Unknown),
        (r#""\tunknown""#, RansomwareUse::Unknown),
        (r#""Suspected""#, RansomwareUse::Unrecognized),
        (r#""""#, RansomwareUse::Unrecognized),
        ("true", RansomwareUse::Unrecognized),
    ] {
        let field = format!(r#""knownRansomwareCampaignUse":{value}"#);
        let (e, warnings) = single(&[with(&field)]);
        assert_eq!(e.ransomware, expected, "{value}");
        assert_eq!(
            warnings.len(),
            usize::from(expected == RansomwareUse::Unrecognized),
            "{value}"
        );
    }
    let kev = parse(&catalog(&[
        with(r#""knownRansomwareCampaignUse":"Suspected""#),
        r#"{"cveID":"CVE-2024-0002","knownRansomwareCampaignUse":"maybe"}"#.to_owned(),
    ]));
    assert!(kev.warnings.contains(
        &"KEV catalog: 2 entries have an unrecognized knownRansomwareCampaignUse (first: `Suspected`)"
            .to_owned()
    ));
}

#[test]
fn header_problems_are_warnings() {
    let header = |version: &str, released: &str, count: &str| {
        let text = format!(
            r#"{{"catalogVersion":{version},"dateReleased":{released},"count":{count},"vulnerabilities":[{}]}}"#,
            entry("CVE-2024-0001")
        );
        let kev = parse(&text);
        assert_eq!(kev.entries().len(), 1);
        (kev.catalog_version, kev.date_released, kev.warnings)
    };
    let (version, released, warnings) = header(r#""1""#, r#""2026-01-01""#, "1");
    assert_eq!(
        (version.as_deref(), released.as_deref()),
        (Some("1"), Some("2026-01-01"))
    );
    assert!(warnings.is_empty());

    let (_, _, warnings) = header(r#""1""#, r#""2026-01-01""#, "2");
    assert_eq!(
        warnings,
        ["KEV catalog: count is 2, but the catalog has 1 entries"]
    );
    for count in ["-1", r#""1""#, "1.5", "null"] {
        let (_, _, warnings) = header(r#""1""#, r#""2026-01-01""#, count);
        assert_eq!(
            warnings,
            ["KEV catalog: count is missing or invalid"],
            "{count}"
        );
    }
    let long = format!(r#""2026-01-01T{}""#, "0".repeat(60));
    for (version, released) in [
        (r#""""#, r#""yesterday""#),
        (r#""a b""#, r#""2026-02-30""#),
        ("1", r#""2026-01-01\u001b]0;x""#),
        ("null", &long),
        ("2", r#""2026-01-01garbage""#),
        ("3", r#""2026-01-01T00:00:00""#),
        ("4", r#""2026-01-01T24:00:00Z""#),
        ("5", r#""2026-01-01 00:00:00Z""#),
        ("6", r#""2026-01-01T00:00:00.Z""#),
        ("7", r#""2026-01-01T00:00:00+0100""#),
        ("8", r#""2026-01-01T00:60:00Z""#),
        ("9", r#""2026-01-01T00:00:00.1234567890Z""#),
    ] {
        let (version, released, warnings) = header(version, released, "1");
        assert_eq!((version, released), (None, None));
        assert_eq!(
            warnings,
            [
                "KEV catalog: catalogVersion is missing or invalid",
                "KEV catalog: dateReleased is missing or invalid"
            ]
        );
    }
    // Only the date of a valid date and time is kept.
    for released in [
        r#""2026-01-01T17:03:12.1234Z""#,
        r#""2026-01-01T23:59:60+05:30""#,
        r#""2026-01-01T00:00:00.123456789-08:00""#,
    ] {
        let (_, date, warnings) = header(r#""1""#, released, "1");
        assert_eq!(date.as_deref(), Some("2026-01-01"), "{released}");
        assert!(warnings.is_empty(), "{released}: {warnings:?}");
    }
    let kev = parse(r#"{"vulnerabilities":[]}"#);
    assert_eq!(kev.warnings.len(), 3, "{:?}", kev.warnings);
}

#[test]
fn repeated_cve_ids_are_merged_in_any_order() {
    let a = r#"{"cveID":"CVE-2024-0001","dateAdded":"2024-03-01","dueDate":"2024-03-20","vendorProject":"B","product":"y","knownRansomwareCampaignUse":"Known"}"#.to_owned();
    let b = r#"{"cveID":"cve-2024-0001","dateAdded":"2024-02-01","dueDate":"bad","vendorProject":"A","knownRansomwareCampaignUse":"Unknown"}"#.to_owned();
    let c = r#"{"cveID":"CVE-2024-0001","dueDate":"2024-04-01","product":"x","knownRansomwareCampaignUse":"odd"}"#.to_owned();
    let expected = KevEntry {
        cve_id: "CVE-2024-0001".to_owned(),
        date_added: Some("2024-02-01".to_owned()),
        vendor_project: Some("A".to_owned()),
        product: Some("x".to_owned()),
        ransomware: RansomwareUse::Known,
        due_date: Some("2024-03-20".to_owned()),
    };
    let orders = [
        [&a, &b, &c],
        [&a, &c, &b],
        [&b, &a, &c],
        [&b, &c, &a],
        [&c, &a, &b],
        [&c, &b, &a],
    ];
    for order in orders {
        let entries: Vec<String> = order.into_iter().cloned().collect();
        let kev = parse(&catalog(&entries));
        assert_eq!(kev.entries(), std::slice::from_ref(&expected));
        assert!(
            kev.warnings
                .contains(&"KEV catalog: 2 entries repeat a CVE ID; they were merged".to_owned())
        );
    }
    // Without known use, an unrecognized value wins over `Unknown`.
    for order in [[&b, &c], [&c, &b]] {
        let entries: Vec<String> = order.into_iter().cloned().collect();
        let kev = parse(&catalog(&entries));
        assert_eq!(kev.entries()[0].ransomware, RansomwareUse::Unrecognized);
    }
}

#[test]
fn limits_are_enforced() {
    let ids: Vec<String> = (0..=MAX_KEV_ENTRIES)
        .map(|n| entry(&format!("CVE-2024-{}", 100_000 + n)))
        .collect();
    let message = rejected(&catalog(&ids));
    assert!(message.contains("more than 50000 entries"), "{message}");
    assert_eq!(
        parse(&catalog(&ids[..MAX_KEV_ENTRIES])).entries().len(),
        MAX_KEV_ENTRIES
    );
    // Skipped entries count too.
    let empties = vec!["{}".to_owned(); MAX_KEV_ENTRIES + 1];
    assert!(rejected(&catalog(&empties)).contains("more than 50000 entries"));

    let mut big = catalog(&[]).into_bytes();
    big.resize(usize::try_from(MAX_KEV_SIZE).unwrap() + 1, b' ');
    assert_eq!(rejected_bytes(&big), "larger than 16777216 bytes");

    // Deep nesting in an ignored or loosely read field is skipped without
    // recursion.
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let kev = parse(&format!(r#"{{"x":{deep},"vulnerabilities":[]}}"#));
    assert!(kev.entries().is_empty());
    let (e, _) = single(&[with(&format!(r#""cwes":{deep},"product":{deep}"#))]);
    assert_eq!(e.product, None);
}

#[test]
fn implausibly_short_catalogs_are_rejected() {
    let ids: Vec<String> = (0..MIN_KEV_ENTRIES)
        .map(|n| entry(&format!("CVE-2024-{}", 10_000 + n)))
        .collect();
    let kev = parse(&catalog(&ids));
    assert!(check_min_entries(&kev).is_ok());
    let short = parse(&catalog(&ids[1..]));
    let Err(Error::KevInvalid { message }) = check_min_entries(&short) else {
        unreachable!("a catalog under the lower limit must be rejected");
    };
    assert_eq!(
        message,
        "only 999 usable entries, fewer than the 1000 expected"
    );
}

#[test]
fn a_shrink_is_below_90_percent() {
    assert!(!shrank(1000, 1111));
    assert!(shrank(1000, 1112));
    assert!(!shrank(1500, 1500));
    assert!(!shrank(2000, 1500));
    assert!(!shrank(usize::MAX, usize::MAX));
}

#[test]
fn shrink_notes_round_trip_and_reject_anything_else() {
    let note = ShrinkNote {
        cached: "0123456789abcdef".repeat(4),
        entries: 1349,
    };
    let bytes = note.encode();
    assert_eq!(ShrinkNote::decode(&bytes), Some(note));
    let text = String::from_utf8(bytes).unwrap();
    let bad = [
        text.replace("hullmark-kev-shrink 1", "hullmark-kev-shrink 2"),
        text.replace("0123", "0A23"),
        text.replacen("01", "", 1),
        text.replace("1349", "-1"),
        text.replace("1349", ""),
        text.replace("1349", "12345678901"),
        text.trim_end().to_owned(),
        format!("{text}extra\n"),
        text.replace("entries", "Entries"),
    ];
    for bad in bad {
        assert_eq!(ShrinkNote::decode(bad.as_bytes()), None, "{bad:?}");
    }
}
