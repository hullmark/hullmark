//! `hullmark deadlines`: output formats and usage errors.

use std::process::Output;

use assert_cmd::Command;

const VULNERABILITY: [&str; 6] = [
    "--type",
    "vulnerability",
    "--aware",
    "2027-01-08T17:40+01:00",
    "--measure-available",
    "2027-01-09T10:00+01:00",
];
const INCIDENT: [&str; 4] = ["--type", "incident", "--aware", "2026-09-10T16:40Z"];

// A setup failure must fail the test.
#[allow(clippy::unwrap_used)]
fn deadlines(args: &[&str], format: &str) -> Output {
    Command::cargo_bin("hullmark")
        .unwrap()
        .current_dir(env!("CARGO_TARGET_TMPDIR"))
        .args(["deadlines", "--format", format])
        .args(args)
        .output()
        .unwrap()
}

fn stdout(args: &[&str], format: &str) -> String {
    let output = deadlines(args, format);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn usage_error(args: &[&str]) -> String {
    let output = deadlines(args, "table");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn formats() {
    for format in ["table", "markdown"] {
        insta::assert_snapshot!(
            format!("vulnerability_{format}"),
            stdout(&VULNERABILITY, format)
        );
        insta::assert_snapshot!(format!("incident_{format}"), stdout(&INCIDENT, format));
    }
    // The JSON form has its snapshots in the core crate.
    let json = stdout(&VULNERABILITY, "json");
    assert!(json.starts_with("{\n  \"schema_version\": 1,\n"), "{json}");
}

#[test]
fn the_table_fits_80_columns_and_drops_seconds() {
    for args in [
        &VULNERABILITY[..],
        // The start of the last period is not given.
        &VULNERABILITY[..4],
        &["--type", "incident", "--aware", "2027-01-08T17:40:59-03:30"],
        &INCIDENT[..],
    ] {
        let text = stdout(args, "table");
        let mut table = text.lines().skip_while(|l| !l.starts_with("Report  "));
        let header = table.next().unwrap_or_default();
        let article = header.find("Article").unwrap_or_default();
        let rows: Vec<&str> = table.take(3).collect();
        for row in &rows {
            assert!(row.len() <= 80, "{row}");
            assert!(row[article..].starts_with("14("), "{text}");
            assert!(!row.contains(":59"), "{row}");
        }
        assert_eq!(rows.len(), 3);
        assert_eq!(text.contains(" 17:40:59 -03:30"), args[3].contains(":59"));
    }
}

#[test]
fn sarif_is_not_supported() {
    let output = deadlines(&VULNERABILITY, "sarif");
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("`deadlines` does not support --format sarif"),
        "{err}"
    );
}

#[test]
fn a_time_without_an_offset_is_rejected() {
    let err = usage_error(&["--type", "incident", "--aware", "2027-01-08T17:40"]);
    assert!(
        err.starts_with("error: invalid --aware `2027-01-08T17:40`: the UTC offset is missing"),
        "{err}"
    );
}

#[test]
fn invalid_combinations_are_rejected() {
    let aware = ["--aware", "2027-01-08T17:40+01:00"];
    let later = "2027-01-09T10:00Z";
    for (args, message) in [
        (
            ["--type", "vulnerability", "--notified", later],
            "invalid option `--notified`: it is for --type incident",
        ),
        (
            ["--type", "incident", "--measure-available", later],
            "invalid option `--measure-available`: it is for --type vulnerability",
        ),
        (
            ["--type", "incident", "--notified", "2027-01-08T16:39Z"],
            "earlier than the time you became aware",
        ),
        (
            ["--type", "incident", "--notified", "soon"],
            "invalid --notified `soon`",
        ),
    ] {
        let err = usage_error(&[&aware[..], &args[..]].concat());
        assert!(err.contains(message), "{err}");
    }
    usage_error(&["--type", "incident"]);
    usage_error(&aware);
}
