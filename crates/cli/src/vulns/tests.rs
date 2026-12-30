//! `vulns` over a fake transport that serves recorded OSV responses and a
//! KEV catalog built from the fixture.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use hullmark_core::Config;
use hullmark_core::kev::KEV_URL;
use hullmark_core::net::{Cache, CacheLocation, Request, Response, Transport, TransportError};
use hullmark_core::osv::{QUERYBATCH_URL, VULNS_URL};
use hullmark_core::purl::Purl;
use hullmark_core::sbom::Limits;

use super::*;
use crate::settings::resolve;
use crate::{Cli, Command};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures");
const SBOM: &str = "sbom/handwritten/vulns.cdx.json";

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(Path::new(ROOT).join(path)).unwrap()
}

/// The KEV fixture with enough extra entries to pass the lower limit.
fn kev_catalog() -> Vec<u8> {
    let text = String::from_utf8(fixture("http/kev/catalog.json")).unwrap();
    let extra: Vec<String> = (0..1100)
        .map(|i| format!(
                r#"{{"cveID":"CVE-2020-{}","dateAdded":"2020-01-01","knownRansomwareCampaignUse":"Unknown"}}"#,
                10_000 + i
            ))
        .collect();
    text.replace("\"count\": 3", "\"count\": 1103")
        .replacen(
            "\"vulnerabilities\": [",
            &format!("\"vulnerabilities\": [{},", extra.join(",")),
            1,
        )
        .into_bytes()
}

/// Serves the recorded responses; the KEV reply can be replaced. Counts
/// requests; with `none`, any request fails the test.
type Replies = BTreeMap<String, (u16, Vec<u8>)>;

#[derive(Clone)]
struct Fake {
    replies: Arc<Mutex<Replies>>,
    sent: Arc<AtomicUsize>,
    none: bool,
}

impl Fake {
    fn new() -> Self {
        let mut replies = BTreeMap::new();
        replies.insert(
            QUERYBATCH_URL.to_owned(),
            (200, fixture("http/osv/vulns/querybatch.json")),
        );
        for id in [
            "GHSA-jfh8-c2jp-5v3q",
            "TEST-V4-0001",
            "TEST-WITHDRAWN-0001",
            "TEST-HOSTILE-0001",
        ] {
            let body = fixture(&format!("http/osv/vulns/{id}.json"));
            replies.insert(format!("{VULNS_URL}{id}"), (200, body));
        }
        for id in ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"] {
            let body = fixture(&format!("http/osv/{id}.json"));
            replies.insert(format!("{VULNS_URL}{id}"), (200, body));
        }
        replies.insert(KEV_URL.to_owned(), (200, kev_catalog()));
        Self {
            replies: Arc::new(Mutex::new(replies)),
            sent: Arc::new(AtomicUsize::new(0)),
            none: false,
        }
    }

    fn kev(self, status: u16, body: &[u8]) -> Self {
        (self.replies.lock().unwrap()).insert(KEV_URL.to_owned(), (status, body.to_vec()));
        self
    }
}

#[allow(clippy::panic)] // a request in a test without network must fail it
impl Transport for Fake {
    fn send(&self, request: &Request, _: Duration) -> Result<Response, TransportError> {
        assert!(!self.none, "unexpected request to {}", request.url);
        self.sent.fetch_add(1, Ordering::SeqCst);
        let replies = self.replies.lock().unwrap();
        let Some((status, body)) = replies.get(&request.url) else {
            panic!("unexpected request to {}", request.url);
        };
        Ok(Response {
            status: *status,
            headers: Vec::new(),
            body: body.clone(),
        })
    }
}

/// A fresh directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hullmark-cli-vulns-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `hullmark <argv> vulns <SBOM>` against `fake`, with the cache in
/// `cache` if given.
#[allow(clippy::panic)] // test helper
fn run_with(fake: &Fake, argv: &[&str], cache: Option<&Path>) -> Output {
    let args = ["hullmark"]
        .into_iter()
        .chain(argv.iter().copied())
        .chain(["vulns", SBOM]);
    let cli = Cli::try_parse_from(args).unwrap();
    let Command::Vulns(vulns) = &cli.command else {
        panic!("not vulns");
    };
    let settings = resolve(&cli.global, &Config::default()).unwrap();
    let mut client =
        Client::with_transport(Box::new(fake.clone()), settings.offline).with_sleep(|_| {});
    if let Some(dir) = cache {
        client = client.with_cache(Cache::new(CacheLocation::Flag(dir.to_path_buf())));
    }
    let path = Path::new(ROOT).join(SBOM);
    let (sbom, _) = Sbom::read_file(&path, &Limits::default()).unwrap();
    check(&client, &sbom, &[], vulns, &settings).unwrap()
}

fn run(fake: &Fake, argv: &[&str]) -> Output {
    run_with(fake, argv, None)
}

fn exit(output: &Output) -> Exit {
    match &output.exit {
        Ok(exit) => *exit,
        Err(err) => err.exit(),
    }
}

/// Checks that nothing in `text` can reach a terminal or CI log as a
/// control sequence or workflow command.
fn assert_safe(text: &str) {
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(!text.contains("##["), "{text}");
    assert!(
        !text.lines().any(|l| l.trim_start().starts_with("::")),
        "{text}"
    );
}

#[test]
fn table_snapshot() {
    let out = run(&Fake::new(), &[]);
    assert_safe(&out.stdout);
    insta::assert_snapshot!("vulns_table", out.stdout);
    insta::assert_snapshot!("vulns_table_stderr", out.stderr.join("\n"));
    assert_eq!(exit(&out), Exit::Ok);
}

/// The alias cells of GHSA-35jh-r3h4-6jhm in the table and in Markdown if
/// OSV gives it `aliases`; JSON must list all of them.
fn alias_cells(aliases: &[&str]) -> (String, String) {
    let id = "GHSA-35jh-r3h4-6jhm";
    let record = String::from_utf8(fixture(&format!("http/osv/{id}.json"))).unwrap();
    let (start, rest) = record.split_once("\"aliases\":").unwrap();
    let (_, end) = rest.split_once(']').unwrap();
    let body = format!("{start}\"aliases\":{aliases:?}{end}").into_bytes();
    let line = |format, text: &str| {
        let fake = Fake::new();
        (fake.replies.lock().unwrap()).insert(format!("{VULNS_URL}{id}"), (200, body.clone()));
        let out = run(&fake, &["--format", format]).stdout;
        if format == "json" {
            for alias in aliases {
                assert!(out.contains(&format!("\"{alias}\"")), "{alias}: {out}");
            }
        }
        out.lines().find(|l| l.contains(text)).unwrap().to_owned()
    };
    line("json", id);
    let table = line("table", id);
    let table = table.split_once(id).unwrap().1.split_once(" high").unwrap();
    let markdown = line("markdown", &format!("vulnerability/{id}"));
    let markdown = markdown.split(" | ").nth(3).unwrap();
    (table.0.trim().to_owned(), markdown.to_owned())
}

#[test]
fn tables_show_few_aliases() {
    let cells = |table: &str, markdown: &str| (table.to_owned(), markdown.to_owned());
    // The order in the record does not matter.
    for aliases in [
        [
            "CVE-2023-44487",
            "BIT-nginx-1",
            "GO-2023-2102",
            "BIT-envoy-1",
        ],
        [
            "BIT-envoy-1",
            "GO-2023-2102",
            "BIT-nginx-1",
            "CVE-2023-44487",
        ],
    ] {
        let expected = cells("CVE-2023-44487 +3", "CVE\\-2023\\-44487 \\+3");
        assert_eq!(alias_cells(&aliases), expected);
    }
    // At most two CVE IDs, with the one in the KEV catalog first.
    let many = ["CVE-2020-1", "CVE-2020-2", "CVE-2020-3", "CVE-2021-44228"];
    let expected = cells(
        "CVE-2021-44228, CVE-2020-1 +2",
        "CVE\\-2021\\-44228, CVE\\-2020\\-1 \\+2",
    );
    assert_eq!(alias_cells(&many), expected);
    // Also if the record writes that ID in lower case.
    let lower = ["CVE-2020-1", "CVE-2020-2", "cve-2021-44228"];
    let expected = cells(
        "cve-2021-44228, CVE-2020-1 +1",
        "cve\\-2021\\-44228, CVE\\-2020\\-1 \\+1",
    );
    assert_eq!(alias_cells(&lower), expected);
    let two = cells("CVE-2020-1, CVE-2020-2", "CVE\\-2020\\-1, CVE\\-2020\\-2");
    assert_eq!(alias_cells(&many[..2]), two);
    // Without a CVE ID, the first alias.
    let expected = cells("GO-1 +1", "GO\\-1 \\+1");
    assert_eq!(alias_cells(&["PYSEC-1", "GO-1"]), expected);
    assert_eq!(alias_cells(&["GO-1"]), cells("GO-1", "GO\\-1"));
    assert_eq!(alias_cells(&[]), cells("-", "\\-"));
}

#[test]
fn json_snapshot() {
    let out = run(&Fake::new(), &["--format", "json"]);
    assert_safe(&out.stdout);
    insta::assert_snapshot!("vulns_json", out.stdout);
    assert!(out.stdout.starts_with("{\n  \"schema_version\": 1,"));
    // The hostile text keeps its value in JSON, escaped.
    assert!(out.stdout.contains("\\u001b[31mred"), "{}", out.stdout);
    assert!(
        out.stderr
            .iter()
            .any(|l| l.starts_with("summary: 5 OSV records"))
    );
}

#[test]
fn output_is_deterministic() {
    let a = run(&Fake::new(), &["--format", "json"]);
    let b = run(&Fake::new(), &["--format", "json"]);
    assert_eq!(a.stdout, b.stdout);
}

#[test]
#[allow(clippy::panic)] // a parse failure must fail the test
fn fail_on_thresholds() {
    for (flags, code) in [
        (&["--fail-on", "critical"][..], Exit::Findings),
        (&["--fail-on", "kev"], Exit::Findings),
        (&["--fail-on", "medium"], Exit::Findings),
    ] {
        let fake = Fake::new();
        let args = ["hullmark", "vulns", SBOM]
            .into_iter()
            .chain(flags.iter().copied());
        let cli = Cli::try_parse_from(args).unwrap();
        let Command::Vulns(vulns) = &cli.command else {
            panic!("not vulns");
        };
        let settings = resolve(&cli.global, &Config::default()).unwrap();
        let client = Client::with_transport(Box::new(fake), false).with_sleep(|_| {});
        let (sbom, _) = Sbom::read_file(&Path::new(ROOT).join(SBOM), &Limits::default()).unwrap();
        let out = check(&client, &sbom, &[], vulns, &settings).unwrap();
        assert_eq!(exit(&out), code, "{flags:?}");
        if flags[1] != "kev" {
            assert!(
                (out.stderr.iter()).any(|l| l.starts_with("note: 1 OSV record with unknown")),
                "{:?}",
                out.stderr
            );
        }
    }
}

#[test]
fn kev_failure_keeps_the_osv_results() {
    let fake = Fake::new().kev(404, b"");
    let out = run(&fake, &[]);
    let stderr = out.stderr.join("\n");
    assert!(
        stderr
            .contains("warning: KEV flags unavailable: www.cisa.gov answered with HTTP status 404"),
        "{stderr}"
    );
    assert!(out.stdout.contains("GHSA-jfh8-c2jp-5v3q"), "{}", out.stdout);
    assert!(
        out.stdout.contains("CISA KEV unavailable"),
        "{}",
        out.stdout
    );
    assert_eq!(exit(&out), Exit::Ok);

    // A damaged catalog is the same.
    let damaged = Fake::new().kev(200, b"[]");
    let out = run(&damaged, &["--format", "json"]);
    assert!(out.stderr.join("\n").contains("invalid CISA KEV catalog"));
    assert!(out.stdout.contains("\"status\": \"unknown\""));
}

#[test]
fn fail_on_kev_without_the_catalog() {
    let sbom = Path::new(ROOT).join(SBOM);
    // Alone: the result is not known, so 3.
    let argv = ["hullmark", "vulns", SBOM, "--fail-on", "kev"];
    let out = check_argv(Fake::new().kev(404, b""), &argv, &sbom);
    assert!(!out.stdout.is_empty());
    let err = out.exit.unwrap_err();
    assert!(matches!(err, CliError::KevUnavailable), "{err}");
    assert_eq!(err.exit(), Exit::Io);
    assert!(err.report().contains("hint: "));
    // With another threshold that is reached: 1, with a warning.
    let argv = [
        "hullmark",
        "vulns",
        SBOM,
        "--fail-on",
        "kev",
        "--fail-on",
        "high",
    ];
    let out = check_argv(Fake::new().kev(404, b""), &argv, &sbom);
    assert_eq!(exit(&out), Exit::Findings);
    assert!(
        (out.stderr.iter()).any(|l| l.starts_with("warning: --fail-on kev could not be checked")),
        "{:?}",
        out.stderr
    );
}

/// Runs `argv` (with `vulns`) on the SBOM file `sbom` against `fake`.
#[allow(clippy::panic)] // test helper
fn check_argv(fake: Fake, argv: &[&str], sbom: &Path) -> Output {
    let cli = Cli::try_parse_from(argv).unwrap();
    let Command::Vulns(vulns) = &cli.command else {
        panic!("not vulns");
    };
    let settings = resolve(&cli.global, &Config::default()).unwrap();
    let client = Client::with_transport(Box::new(fake), settings.offline).with_sleep(|_| {});
    let (sbom, warnings) = Sbom::read_file(sbom, &Limits::default()).unwrap();
    let warnings: Vec<String> = warnings.iter().map(ToString::to_string).collect();
    check(&client, &sbom, &warnings, vulns, &settings).unwrap()
}

#[test]
fn hostile_sbom_text_is_escaped_in_every_format() {
    let dir = TempDir::new();
    let file = dir.0.join("hostile.cdx.json");
    let names = [
        "::error::a",
        "b\\u001b[31mc",
        "d\\n::warning::e",
        "f|g <script>h</script> [i](javascript:j) ##[error]k",
    ];
    let components: Vec<String> = (names.iter())
        .map(|n| format!(r#"{{"type":"library","name":"{n}","version":"{n}"}}"#))
        .collect();
    let doc = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}}"#,
        components.join(",")
    );
    std::fs::write(&file, doc).unwrap();
    for format in ["table", "json", "markdown", "sarif"] {
        let argv = ["hullmark", "--format", format, "vulns", "x.json"];
        let out = check_argv(Fake::new(), &argv, &file);
        assert_safe(&out.stdout);
        assert_safe(&out.stderr.join("\n"));
        if format == "markdown" {
            for bad in ["<script>", "](javascript:", "f|g"] {
                assert!(!out.stdout.contains(bad), "{bad}: {}", out.stdout);
            }
        }
        if format == "table" {
            assert!(
                out.stdout.contains("not checked: \\::error::a"),
                "{}",
                out.stdout
            );
        }
        // Nothing was checked: always a warning, exit 0 without --fail-on.
        assert!(
            (out.stderr.iter()).any(|l| l.starts_with("warning: 0 of 4 components checked")),
            "{:?}",
            out.stderr
        );
        assert_eq!(exit(&out), Exit::Ok);
    }
    let argv = [
        "hullmark",
        "--quiet",
        "vulns",
        "x.json",
        "--fail-on",
        "high",
    ];
    let out = check_argv(Fake::new(), &argv, &file);
    assert!(out.stderr.iter().any(|l| l.starts_with("warning: 0 of 4")));
    let err = out.exit.unwrap_err();
    assert!(matches!(err, CliError::NothingChecked), "{err}");
    // That comes first: trying again when the KEV catalog is there would not
    // help.
    let argv = ["hullmark", "vulns", "x.json", "--fail-on", "kev"];
    let out = check_argv(Fake::new().kev(404, b""), &argv, &file);
    let err = out.exit.unwrap_err();
    assert!(matches!(err, CliError::NothingChecked), "{err}");
    assert_eq!(err.exit(), Exit::Usage);
}

/// A version that is not looked up must not leave a report that looks clean.
#[test]
fn a_dropped_version_is_a_warning_in_every_report() {
    let dir = TempDir::new();
    let file = dir.0.join("versions.cdx.json");
    let mut purls = vec!["pkg:npm/is-odd@3.0.1", "pkg:npm/lodash@latest"];
    let check_all = |purls: &[&str], expected: &str| {
        let components: Vec<String> = (purls.iter())
            .map(|p| format!(r#"{{"type": "library", "name": "x", "purl": "{p}"}}"#))
            .collect();
        let doc = format!(
            r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{}]}}"#,
            components.join(",")
        );
        std::fs::write(&file, doc).unwrap();
        for format in ["table", "json", "markdown", "sarif"] {
            let fake = Fake::new();
            (fake.replies.lock().unwrap()).insert(
                QUERYBATCH_URL.to_owned(),
                (200, br#"{"results":[{}]}"#.to_vec()),
            );
            let argv = [
                "hullmark",
                "vulns",
                "x.json",
                "-q",
                "--format",
                format,
                "--fail-on",
                "high",
            ];
            let out = check_argv(fake, &argv, &file);
            assert_eq!(exit(&out), Exit::Ok);
            let line =
                format!("warning: {expected}; correct the version in the SBOM and run vulns again");
            assert_eq!(
                out.stderr.iter().filter(|l| **l == line).count(),
                1,
                "{:?}",
                out.stderr
            );
            let start = expected.split(" because").next().unwrap();
            // The table has no warnings, only the component and the reason.
            let shown = if format == "table" {
                "not checked: pkg:npm/lodash"
            } else {
                start
            };
            assert!(out.stdout.contains(shown), "{format}: {}", out.stdout);
        }
    };
    check_all(
        &purls,
        "1 component not checked because the package URL has no usable version: pkg:npm/lodash",
    );
    // The same name without its versions is there once.
    let same = [
        "pkg:npm/is-odd@3.0.1",
        "pkg:npm/lodash@latest",
        "pkg:npm/lodash@next",
        "pkg:npm/lodash@beta",
        "pkg:npm/lodash@canary",
        "pkg:npm/lodash@rc",
        "pkg:npm/lodash@x",
        "pkg:npm/zzz@next",
    ];
    check_all(
        &same,
        "7 components not checked because the package URL has no usable version: pkg:npm/lodash, pkg:npm/zzz",
    );
    purls.extend([
        "pkg:cargo/b@x",
        "pkg:cargo/c@x",
        "pkg:cargo/d@x",
        "pkg:cargo/e@x",
        "pkg:cargo/f@x",
        "pkg:cargo/g@x",
    ]);
    check_all(
        &purls,
        "7 components not checked because the package URL has no usable version: pkg:npm/lodash, pkg:cargo/b, pkg:cargo/c, pkg:cargo/d, pkg:cargo/e and 2 more",
    );
}

/// The fixture has a password (`s3cretpw`) and a user name (`someone`) in
/// every place where SBOM tools write addresses and paths.
#[test]
fn no_output_shows_a_password_or_a_local_path() {
    let path = Path::new(ROOT).join("sbom/handwritten/addresses.cdx.json");
    let (_, reading) = Sbom::read_file(&path, &Limits::default()).unwrap();
    assert!(reading.len() > 5);
    let clean = |text: &str| !text.contains("s3cretpw") && !text.contains("someone");
    for warning in &reading {
        assert!(clean(warning.message()), "{warning}");
    }
    for format in ["table", "markdown", "sarif", "json"] {
        let fake = Fake::new();
        let batch = br#"{"results":[{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]},{}]}"#;
        (fake.replies.lock().unwrap()).insert(QUERYBATCH_URL.to_owned(), (200, batch.to_vec()));
        let argv = ["hullmark", "vulns", "x.json", "--format", format];
        let out = check_argv(fake, &argv, &path);
        let shown = match format {
            // The findings and components in JSON are those of the SBOM.
            "json" => out.stdout.split("\"warnings\"").nth(1).unwrap(),
            _ => &out.stdout,
        };
        assert!(clean(shown), "{format}: {shown}");
        let stderr = out.stderr.join("\n");
        assert!(clean(&stderr), "{format}: {stderr}");
        // The components are still there.
        if format == "table" {
            for line in [
                "not checked: product - the product",
                "not checked: pnpm - no package URL",
                "not checked: nopurl - no package URL",
                "not checked: pkg:npm/noversion - ",
                "not checked: pkg:npm/version - the name or version is not that",
            ] {
                assert!(shown.contains(line), "{line}: {shown}");
            }
            assert!(shown.contains("\nlodash "), "{shown}");
        }
    }
}

#[test]
fn offline_uses_the_cache_of_an_earlier_run() {
    let dir = TempDir::new();
    let online = Fake::new();
    let cache = dir.0.join("cache");
    let first = run_with(&online, &["--format", "json"], Some(&cache));
    let requests = online.sent.load(Ordering::SeqCst);
    assert_eq!(requests, 8, "1 batch, 6 records, 1 catalog");

    let offline = Fake {
        none: true,
        ..Fake::new()
    };
    let flags = ["--format", "json", "--offline"];
    let second = run_with(&offline, &flags, Some(&cache));
    // The data is recent: the same report, and only notes.
    assert_eq!(first.stdout, second.stdout);
    let stderr = second.stderr.join("\n");
    for host in ["api.osv.dev", "www.cisa.gov"] {
        assert!(
            stderr.contains(&format!("note: using recent cached data from {host}")),
            "{stderr}"
        );
    }
    let quiet = [&flags[..], &["--quiet"]].concat();
    let third = run_with(&offline, &quiet, Some(&cache));
    assert_eq!(first.stdout, third.stdout);
    let stderr = third.stderr.join("\n");
    assert!(!stderr.contains("cached data"), "{stderr}");

    // Data that has expired: warnings, also with --quiet and in the report.
    for file in std::fs::read_dir(&cache).unwrap() {
        let path = file.unwrap().path();
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        let (start, rest) = text.split_once("fetched ").unwrap();
        let (time, rest) = rest.split_once('\n').unwrap();
        let time = time.parse::<u64>().unwrap() - 30 * 3600;
        std::fs::write(&path, format!("{start}fetched {time}\n{rest}")).unwrap();
    }
    let fourth = run_with(&offline, &quiet, Some(&cache));
    assert!(fourth.stdout.contains("using cached data from api.osv.dev"));
    let stderr = fourth.stderr.join("\n");
    for host in ["api.osv.dev", "www.cisa.gov"] {
        let line = format!("warning: using cached data from {host} that is 30 hours old");
        assert!(stderr.contains(&line), "{stderr}");
    }
}

#[cfg(unix)]
#[test]
fn an_unusable_cache_is_one_warning_for_both_services() {
    let dir = TempDir::new();
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&dir.0, &link).unwrap();
    let out = run_with(&Fake::new(), &[], Some(&link));
    let lines = (out.stderr.iter()).filter(|l| l.contains(CACHE_PROBLEM));
    assert_eq!(lines.count(), 1, "{:?}", out.stderr);
}

#[test]
fn the_product_alone_is_no_warning() {
    let dir = TempDir::new();
    let file = dir.0.join("app.cdx.json");
    let doc = r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
        "metadata":{"component":{"type":"application","bom-ref":"app","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}},
        "components":[{"type":"application","bom-ref":"app","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"},
          {"type":"library","name":"serde","version":"1.0.200","purl":"pkg:cargo/serde@1.0.200"}]}"#;
    std::fs::write(&file, doc).unwrap();
    let fake = Fake::new();
    (fake.replies.lock().unwrap()).insert(
        QUERYBATCH_URL.to_owned(),
        (200, br#"{"results":[{}]}"#.to_vec()),
    );
    let out = check_argv(fake, &["hullmark", "vulns", "x.json"], &file);
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    assert!(
        out.stdout
            .contains("not checked: pkg:npm/app@1.0.0 - the product this SBOM describes"),
        "{}",
        out.stdout
    );
}

/// Runs `vulns` with `flags` on a CycloneDX SBOM with `components`; no
/// request is allowed.
fn check_components(components: &[String], flags: &[&str]) -> Output {
    let dir = TempDir::new();
    let file = dir.0.join("bom.cdx.json");
    let doc = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}}"#,
        components.join(",")
    );
    std::fs::write(&file, doc).unwrap();
    let argv: Vec<&str> = ["hullmark", "vulns", "x.json"]
        .into_iter()
        .chain(flags.iter().copied())
        .collect();
    check_argv(Fake::new(), &argv, &file)
}

/// A component with the version in `purl`, or `UNKNOWN` as Syft writes it.
fn from_purl(name: &str, purl: &str) -> String {
    let version = purl.rsplit_once('@').map_or("UNKNOWN", |(_, v)| v);
    format!(r#"{{"type":"library","name":"{name}","version":"{version}","purl":"{purl}"}}"#)
}

/// The table for lodash with vulnerabilities, in an SBOM with `copies`
/// components for its package URL, each with a name of 100 characters.
fn table_with_long_cell(copies: usize) -> String {
    let fake = Fake::new();
    let id = "GHSA-35jh-r3h4-6jhm";
    let batch = format!(r#"{{"results":[{{"vulns":[{{"id":"{id}"}}]}}]}}"#);
    (fake.replies.lock().unwrap()).insert(QUERYBATCH_URL.to_owned(), (200, batch.into_bytes()));
    let components: Vec<String> = (0..copies)
        .map(|i| from_purl(&format!("{i:0100}"), "pkg:npm/lodash@4.17.20"))
        .collect();
    let dir = TempDir::new();
    let file = dir.0.join("bom.cdx.json");
    let doc = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}}"#,
        components.join(",")
    );
    std::fs::write(&file, doc).unwrap();
    check_argv(fake, &["hullmark", "vulns", "x.json"], &file).stdout
}

#[test]
fn very_long_cells_do_not_break_the_table() {
    // Wider than the 65535 characters that `{:<width$}` allows, and aligned.
    let out = table_with_long_cell(1000);
    let mut lines = out.lines();
    let (header, row) = (lines.next().unwrap(), lines.next().unwrap());
    assert_eq!(header.find("Version"), row.find("4.17.20"));
    assert!(row.contains("GHSA-35jh-r3h4-6jhm"), "{} bytes", row.len());

    // Too wide to align: the padding would be larger than the table.
    let out = table_with_long_cell(MAX_ALIGNED / 2 / 100);
    assert!(out.starts_with("Component  Version  Vulnerability  "));
    assert!(out.contains("  4.17.20  GHSA-35jh-r3h4-6jhm  "));
}

/// `vulns` with `flags` on `pkg:npm/bad@1.0.0`, for which OSV has `record`
/// with the ID `id`.
fn check_record(id: &str, record: &str, flags: &[&str]) -> Output {
    check_record_for(&from_purl("bad", "pkg:npm/bad@1.0.0"), id, record, flags)
}

/// [`check_record`] for another component.
fn check_record_for(component: &str, id: &str, record: &str, flags: &[&str]) -> Output {
    let fake = Fake::new();
    {
        let mut replies = fake.replies.lock().unwrap();
        let batch = format!(r#"{{"results":[{{"vulns":[{{"id":"{id}"}}]}}]}}"#);
        replies.insert(QUERYBATCH_URL.to_owned(), (200, batch.into_bytes()));
        let body = record.as_bytes().to_vec();
        replies.insert(format!("{VULNS_URL}{id}"), (200, body));
    }
    let dir = TempDir::new();
    let file = dir.0.join("bom.cdx.json");
    let doc =
        format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{component}]}}"#);
    std::fs::write(&file, doc).unwrap();
    let argv: Vec<&str> = ["hullmark", "vulns", "x.json"]
        .into_iter()
        .chain(flags.iter().copied())
        .collect();
    check_argv(fake, &argv, &file)
}

#[test]
fn malicious_packages_fail_and_say_why() {
    let id = "MAL-2024-1";
    let record = r#"{"id":"MAL-2024-1","summary":"Malicious code in bad (npm)"}"#;
    let out = check_record(id, record, &["--fail-on", "critical"]);
    assert_eq!(exit(&out), Exit::Findings);
    assert!(out.stdout.contains("critical (malicious package)"));
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    let md = check_record(id, record, &["--format", "markdown"]);
    let cell = "| critical \\(malicious package\\) |";
    assert!(md.stdout.contains(cell), "{}", md.stdout);
}

/// Malicious packages can have look-alike letters in the name. OSV compares
/// them exactly, so they must be looked up as they are.
#[test]
fn a_look_alike_nuget_name_is_found() {
    let id = "MAL-2024-11508";
    // The second `a` of the name is Cyrillic.
    let record = r#"{"id":"MAL-2024-11508","summary":"Malicious code","affected":[
        {"package":{"ecosystem":"NuGet","name":"Gun\u0430.Forms.Net"},"versions":["1.0.0"]}]}"#;
    let component = from_purl(
        "Gun\u{430}.Forms.Net",
        "pkg:nuget/Gun%D0%B0.Forms.Net@1.0.0",
    );
    let out = check_record_for(&component, id, record, &["--fail-on", "critical"]);
    assert_eq!(exit(&out), Exit::Findings);
    assert!(out.stdout.contains("critical (malicious package)"));
    assert!(out.stdout.contains(id), "{}", out.stdout);
}

/// A version of four numbers looks like an IPv4 address, but not next to a
/// package URL with the same version.
#[test]
fn a_name_with_its_version_is_shown() {
    let component = from_purl("rexml@3.1.7.3", "pkg:gem/rexml@3.1.7.3");
    let out = check_record_for(&component, "X-1", r#"{"id":"X-1"}"#, &[]);
    assert!(out.stdout.contains("\nrexml@3.1.7.3 "), "{}", out.stdout);
}

#[test]
fn unknown_severity_is_noted_or_fails() {
    // A v3 vector, but not a valid one.
    let id = "X-1";
    let record = r#"{"id":"X-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:Q/AC:L"}]}"#;
    // No other threshold is reached: a warning, also with --quiet.
    for flags in [&["--fail-on", "medium"][..], &["--fail-on", "medium", "-q"]] {
        let out = check_record(id, record, flags);
        assert_eq!(exit(&out), Exit::Ok);
        assert_eq!(
            out.stderr,
            [
                "warning: 1 OSV record with unknown severity (no valid CVSS v3 vector) not counted for --fail-on; review them, or add --fail-on unknown"
            ]
        );
    }
    for flags in [&[][..], &["--fail-on", "kev"]] {
        let out = check_record(id, record, flags);
        assert!(out.stderr.is_empty(), "{:?}", out.stderr);
    }
    // Another threshold is reached: `fail_on_thresholds` has the note.
    let out = run(&Fake::new(), &["-q"]);
    assert!(out.stderr.iter().all(|l| l.starts_with("warning: ")));
    let flags = ["--fail-on", "medium", "--fail-on", "unknown"];
    let out = check_record(id, record, &flags);
    assert_eq!(exit(&out), Exit::Findings);
    assert!(out.stderr.is_empty(), "{:?}", out.stderr);
}

/// A record with a severity for one package only: the other row is unknown,
/// although the summary counts the record as high.
#[test]
fn records_with_an_unknown_row_are_counted() {
    let fake = Fake::new();
    let record = r#"{"id":"X-1","affected":[{"package":{"ecosystem":"npm","name":"a"},
        "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}]}"#;
    {
        let mut replies = fake.replies.lock().unwrap();
        let batch = br#"{"results":[{"vulns":[{"id":"X-1"}]},{"vulns":[{"id":"X-1"}]}]}"#;
        replies.insert(QUERYBATCH_URL.to_owned(), (200, batch.to_vec()));
        let body = record.as_bytes().to_vec();
        replies.insert(format!("{VULNS_URL}X-1"), (200, body));
    }
    let dir = TempDir::new();
    let file = dir.0.join("bom.cdx.json");
    // The version of the package URL was looked up, not the one next to it.
    let doc = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{},
        {{"type":"library","name":"b","version":"9.9.9","purl":"pkg:npm/b@1.0.0"}}]}}"#,
        from_purl("a", "pkg:npm/a@2.0.0")
    );
    std::fs::write(&file, doc).unwrap();
    let argv = ["hullmark", "vulns", "x.json", "--fail-on", "critical"];
    let out = check_argv(fake, &argv, &file);
    assert!(
        out.stdout
            .contains("1 high, 0 medium, 0 low, 0 none, 0 unknown")
    );
    assert!(
        (out.stderr.iter()).any(|l| l.starts_with("warning: 1 OSV record with unknown severity")),
        "{:?}",
        out.stderr
    );
    let row = out.stdout.lines().find(|l| l.starts_with("b ")).unwrap();
    assert!(row.contains(" 1.0.0 ") && !row.contains("9.9.9"), "{row}");
}

/// The most rows with small records that fit in a report: run alone, in
/// release, to measure memory:
/// `cargo test --release -p hullmark memory_report -- --ignored --nocapture`.
#[test]
#[ignore = "measures memory; run alone"]
fn memory_report() {
    let fake = Fake::new();
    let ids: Vec<String> = (0..5000).map(|i| format!("T-{i:05}")).collect();
    let vulns: Vec<String> = ids.iter().map(|id| format!(r#"{{"id":"{id}"}}"#)).collect();
    let result = format!(r#"{{"vulns":[{}]}}"#, vulns.join(","));
    let batch = format!(r#"{{"results":[{}]}}"#, vec![result; 15].join(","));
    {
        let mut replies = fake.replies.lock().unwrap();
        replies.insert(QUERYBATCH_URL.to_owned(), (200, batch.into_bytes()));
        for id in &ids {
            let body = format!(r#"{{"id":"{id}"}}"#).into_bytes();
            replies.insert(format!("{VULNS_URL}{id}"), (200, body));
        }
    }
    let components: Vec<String> = (0..15)
        .map(|i| from_purl("p", &format!("pkg:npm/p@1.0.{i}")))
        .collect();
    let dir = TempDir::new();
    let file = dir.0.join("bom.cdx.json");
    let doc = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}}"#,
        components.join(",")
    );
    std::fs::write(&file, doc).unwrap();
    for format in ["table", "markdown", "json", "sarif"] {
        let argv = ["hullmark", "vulns", "x.json", "--format", format];
        let bytes = check_argv(fake.clone(), &argv, &file).stdout.len();
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let peak = status.lines().find(|l| l.starts_with("VmHWM:"));
        println!("{format}: {bytes} bytes, peak so far {peak:?}");
    }
}

fn not_checked_lines(out: &Output, prefix: &str) -> Vec<String> {
    (out.stdout.lines())
        .filter(|l| l.starts_with(prefix))
        .map(str::to_owned)
        .collect()
}

#[test]
fn equal_not_checked_lines_are_joined_with_a_count() {
    let action = |name: &str| from_purl(name, &format!("pkg:github/{name}@v7"));
    let mut components = vec![action("actions/setup-java")];
    components.extend(vec![action("actions/checkout"); 12]);
    components.push(from_purl("wrapper", "pkg:maven/org.example/wrapper"));
    for _ in 0..2 {
        components.push(r#"{"type":"library","name":"./action","version":"UNKNOWN"}"#.to_owned());
    }
    let out = check_components(&components, &[]);
    let expected = [
        "not checked: ./action (2 components) - no package URL",
        "not checked: pkg:maven/org.example/wrapper - the package URL has no known version",
        "not checked: pkg:github/actions/checkout@v7 (12 components) - package type not supported yet",
        "not checked: pkg:github/actions/setup-java@v7 - package type not supported yet",
    ];
    assert_eq!(not_checked_lines(&out, "not checked: "), expected);
    // The same whatever the order in the file.
    components.reverse();
    assert_eq!(check_components(&components, &[]).stdout, out.stdout);

    let md = check_components(&components, &["--format", "markdown"]);
    let line = "- pkg\\:github\\/actions\\/checkout\\@v7 \\(12 components\\) \\- package type";
    assert_eq!(not_checked_lines(&md, line).len(), 1, "{}", md.stdout);
    // JSON lists every component, with the version as written.
    let json = check_components(&components, &["--format", "json"]).stdout;
    assert_eq!(json.matches("\"type_not_supported_yet\"").count(), 13);
    assert_eq!(json.matches("\"version\": \"UNKNOWN\"").count(), 3);
}

#[test]
fn the_rest_of_a_long_list_counts_components() {
    let mut components = Vec::new();
    for i in 0..22 {
        let action = from_purl("a", &format!("pkg:github/a/a{i:02}@v1"));
        components.extend(vec![action; 3]);
    }
    let out = check_components(&components, &[]);
    let lines = not_checked_lines(&out, "not checked: ");
    assert_eq!(lines.len(), 6);
    assert_eq!(
        lines[5],
        "not checked: 51 more components - package type not supported yet (--format json lists all)"
    );
}

#[test]
fn only_local_packages_is_nothing_checked() {
    let components = [
        from_purl("app", "pkg:npm/app@0.0.0-use.local"),
        from_purl("ui", "pkg:npm/%40acme/ui@0.0.0-use.local"),
    ];
    let warning = "warning: 0 of 2 components checked; not checked: 2 (a local Yarn package, version 0.0.0-use.local)";
    let out = check_components(&components, &[]);
    assert_eq!(out.stderr, [warning]);
    assert_eq!(exit(&out), Exit::Ok);
    let out = check_components(&components, &["--fail-on", "critical", "--quiet"]);
    assert_eq!(out.stderr, [warning]);
    let err = out.exit.unwrap_err();
    assert!(matches!(err, CliError::NothingChecked), "{err}");
    assert_eq!(err.exit(), Exit::Usage);
}

/// Checks `doc` with `--fail-on medium`; OSV answers with `results`. Also
/// returns the warnings about the SBOM.
#[allow(clippy::panic)] // test helper
fn check_document(doc: &str, format: &str, results: &str) -> (Output, Vec<String>) {
    let dir = TempDir::new();
    let path = dir.0.join("sbom.json");
    std::fs::write(&path, doc).unwrap();
    let argv = ["hullmark", "--format", format, "vulns", "--fail-on"];
    let argv = argv.into_iter().chain(["medium", path.to_str().unwrap()]);
    let cli = Cli::try_parse_from(argv).unwrap();
    let Command::Vulns(vulns) = &cli.command else {
        panic!("not vulns");
    };
    let settings = resolve(&cli.global, &Config::default()).unwrap();
    let (sbom, warnings) = load(vulns, &settings).unwrap();
    (
        check_with(&sbom, &warnings, vulns, &settings, results),
        warnings,
    )
}

fn check_with(
    sbom: &Sbom,
    warnings: &[String],
    args: &VulnsArgs,
    settings: &Settings,
    results: &str,
) -> Output {
    let fake = Fake::new();
    let batch = format!(r#"{{"results":[{results}]}}"#).into_bytes();
    (fake.replies.lock().unwrap()).insert(QUERYBATCH_URL.to_owned(), (200, batch));
    let client = Client::with_transport(Box::new(fake), settings.offline).with_sleep(|_| {});
    check(&client, sbom, warnings, args, settings).unwrap()
}

/// Like [`check_document`] with `--format table`, for the SBOM `doc` that Syft
/// made for a directory with `files`.
#[allow(clippy::panic)] // test helper
fn check_directory(files: &[(&str, &str)], doc: &str, results: &str) -> (Output, Vec<String>) {
    let dir = TempDir::new();
    for (path, content) in files {
        let path = dir.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let argv = ["hullmark", "vulns", "--fail-on", "medium", "x"];
    let cli = Cli::try_parse_from(argv).unwrap();
    let Command::Vulns(vulns) = &cli.command else {
        panic!("not vulns");
    };
    let settings = resolve(&cli.global, &Config::default()).unwrap();
    let (mut sbom, _) = Sbom::from_json_bytes(doc.as_bytes()).unwrap();
    let warnings = gaps::mark_and_report(Some(&dir.0), &mut sbom, false);
    (
        check_with(&sbom, &warnings, vulns, &settings, results),
        warnings,
    )
}

/// An SBOM as Syft writes it for a directory.
fn directory(components: &[String]) -> String {
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{{"component":{{"type":"file","name":"fl2"}}}},"components":[{}]}}"#,
        components.join(",")
    )
}

/// The same packages in SPDX 2.2: name, package URL and `sourceInfo`.
fn spdx_directory(packages: &[(&str, &str, &str)]) -> String {
    let packages: String = (packages.iter())
        .map(|(name, purl, info)| {
            format!(
                r#"{{"SPDXID":"SPDXRef-{name}","name":"{name}","sourceInfo":"acquired package info from {info}","externalRefs":[{{"referenceType":"purl","referenceLocator":"{purl}"}}]}},"#
            )
        })
        .collect();
    format!(
        r#"{{"spdxVersion":"SPDX-2.2","documentDescribes":["SPDXRef-DocumentRoot-Directory-fl2"],"packages":[{packages}{{"name":"fl2","SPDXID":"SPDXRef-DocumentRoot-Directory-fl2"}}]}}"#
    )
}

/// A package as Syft finds it in a `pubspec.yaml` or `pubspec.lock`.
fn dart(name: &str, version: &str, path: &str) -> String {
    let ty = if path.ends_with(".lock") {
        "dart-pubspec-lock-entry"
    } else {
        "dart-pubspec"
    };
    format!(
        r#"{{"type":"library","name":"{name}","version":"{version}","purl":"pkg:pub/{name}@{version}","properties":[{{"name":"syft:package:metadataType","value":"{ty}"}},{{"name":"syft:location:0:path","value":"{path}"}}]}}"#
    )
}

fn tray_app() -> String {
    from_purl("tray-app", "pkg:npm/tray-app@1.0.0")
}

#[test]
fn a_project_without_its_dependencies_is_not_reported_as_checked() {
    let app = dart("habit_app", "1.4.0", "/pubspec.yaml");
    let ui_kit = dart("ui_kit", "1.0.0", "/packages/ui_kit/pubspec.yaml");
    let only_dart = "the SBOM lists only Dart or Flutter projects, no dependencies.";
    let (out, warnings) = check_document(&directory(std::slice::from_ref(&app)), "table", "");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(only_dart), "{warnings:?}");
    insta::assert_snapshot!("only_the_project_table", out.stdout);
    // A local package is looked up, but says nothing about dependencies.
    let spdx = spdx_directory(&[
        (
            "habit_app",
            "pkg:pub/habit_app@1.4.0",
            "pubspec manifest: /pubspec.yaml",
        ),
        (
            "ui_kit",
            "pkg:pub/ui_kit@1.0.0",
            "pubspec manifest: /packages/ui_kit/pubspec.yaml",
        ),
    ]);
    for doc in [&directory(&[app, ui_kit]), &spdx] {
        for format in ["table", "markdown"] {
            let (out, warnings) = check_document(doc, format, "{}");
            assert!(matches!(out.exit, Err(CliError::NothingChecked)), "{doc}");
            assert!(warnings[0].starts_with(only_dart), "{warnings:?}");
            assert!(!out.stdout.contains("No known vulnerabilities"));
            assert!(
                out.stdout
                    .contains("None of their dependencies was checked.")
            );
        }
    }
}

/// A copy of a published package in the project can be vulnerable.
#[test]
fn nested_dart_packages_are_looked_up() {
    let found = r#"{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]}"#;
    let nested = dart("http", "0.13.0", "/third_party/http/pubspec.yaml");
    let app = dart("app", "1.0.0", "/pubspec.yaml");
    let locked = dart("path", "1.8.0", "/pubspec.lock");
    let spdx = spdx_directory(&[(
        "http",
        "pkg:pub/http@0.13.0",
        "pubspec manifest: /third_party/http/pubspec.yaml",
    )]);
    for (doc, results) in [
        (directory(std::slice::from_ref(&nested)), found.to_owned()),
        (spdx, found.to_owned()),
        // Next to npm packages, which come first in the request.
        (
            directory(&[app.clone(), nested.clone(), tray_app()]),
            format!("{{}},{found}"),
        ),
        (directory(&[app, nested, locked]), format!("{found},{{}}")),
    ] {
        let (out, _) = check_document(&doc, "table", &results);
        assert_eq!(exit(&out), Exit::Findings, "{doc}");
        assert!(out.stdout.contains("GHSA-35jh-r3h4-6jhm"));
    }
}

/// A Flutter app without a lock file next to an npm project.
#[test]
fn missing_dart_dependencies_are_a_warning_next_to_other_packages() {
    let app = dart("app", "1.0.0", "/pubspec.yaml");
    let lodash = from_purl("lodash", "pkg:npm/lodash@4.17.21");
    let warning = "the SBOM lists a Dart or Flutter project, but no packages from a pubspec.lock.";
    let spdx = spdx_directory(&[
        (
            "app",
            "pkg:pub/app@1.0.0",
            "pubspec manifest: /pubspec.yaml",
        ),
        (
            "tray-app",
            "pkg:npm/tray-app@1.0.0",
            "installed node module manifest file: /functions/package-lock.json",
        ),
    ]);
    for doc in [directory(&[app.clone(), tray_app()]), spdx] {
        let (out, warnings) = check_document(&doc, "table", "{}");
        assert!(warnings[0].starts_with(warning), "{warnings:?}");
        assert!(!out.stdout.contains("No known vulnerabilities"), "{doc}");
    }
    // A local package was checked as well, so it is not the only one.
    let ui_kit = dart("ui_kit", "1.0.0", "/packages/ui_kit/pubspec.yaml");
    let doc = directory(&[app.clone(), ui_kit, tray_app()]);
    for format in ["table", "markdown"] {
        let (out, _) = check_document(&doc, format, "{},{}");
        assert!(
            (out.stdout).contains("Only one of them is not a local package."),
            "{}",
            out.stdout
        );
    }
    let doc = directory(&[app.clone(), tray_app(), lodash.clone()]);
    let (_, warnings) = check_document(&doc, "table", "{},{}");
    assert!(warnings[0].starts_with(warning), "{warnings:?}");
    let locked = dart("path", "1.8.0", "/pubspec.lock");
    let doc = directory(&[app, locked, lodash]);
    let (out, warnings) = check_document(&doc, "table", "{},{}");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(exit(&out), Exit::Ok);
    assert!(out.stdout.contains("No known vulnerabilities"));
}

/// Syft lists the packages of an npm workspace like dependencies and leaves
/// out the development dependencies.
#[test]
fn npm_packages_of_the_directory_are_no_dependencies() {
    let files = [
        (
            "package.json",
            r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"],"devDependencies":{"vite":"5"}}"#,
        ),
        ("package-lock.json", "{}"),
        (
            "packages/a/package.json",
            r#"{"name":"@ws/a","version":"1.0.0"}"#,
        ),
    ];
    let root = from_purl("root", "pkg:npm/root@1.0.0");
    let member = from_purl("@ws/a", "pkg:npm/%40ws/a@1.0.0");
    let lodash = from_purl("lodash", "pkg:npm/lodash@4.17.20");
    let warning = "the SBOM lists npm packages from this directory, but no npm dependencies.";
    let own = [root.clone(), member.clone()];
    let (out, warnings) = check_directory(&files, &directory(&own), "{},{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(warning), "{warnings:?}");
    assert!(!out.stdout.contains("No known vulnerabilities"));
    assert!(
        out.stdout
            .contains("None of their dependencies was checked.")
    );
    // The project alone, too.
    let (out, warnings) = check_directory(&files[..2], &directory(&own[..1]), "{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    // They are looked up: one can be a copy of a published package.
    let found = r#"{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm"}]}"#;
    let (out, _) = check_directory(&files, &directory(&own), &format!("{found},{{}}"));
    assert_eq!(exit(&out), Exit::Findings);
    // With a dependency, nothing changes.
    let doc = directory(&[root, member, lodash]);
    let (out, warnings) = check_directory(&files, &doc, "{},{},{}");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(exit(&out), Exit::Ok);
    assert!(out.stdout.contains("No known vulnerabilities"));
    // Dependencies of another language were checked, but they are no reason
    // to say nothing about npm.
    let flask = from_purl("flask", "pkg:pypi/flask@3.0.0");
    let jinja = from_purl("jinja2", "pkg:pypi/jinja2@3.1.6");
    let doc = directory(&[own[0].clone(), flask, jinja]);
    let (out, warnings) = check_directory(&files, &doc, "{},{},{}");
    assert_eq!(exit(&out), Exit::Ok);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(warning), "{warnings:?}");
    // Next to a Dart project.
    let doc = directory(&[own[0].clone(), dart("app", "1.0.0", "/pubspec.yaml")]);
    let (out, warnings) = check_directory(&files, &doc, "{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert!(warnings[0].starts_with(warning), "{warnings:?}");
    assert!(warnings[1].starts_with("the SBOM lists a Dart or Flutter project, but no"));
}

/// As in `npm version` without `npm install`: Syft lists the old versions.
#[test]
fn npm_packages_newer_than_the_lock_file_are_no_dependencies() {
    let files = [
        (
            "package.json",
            r#"{"name":"root","version":"1.1.0","workspaces":["packages/*"],"devDependencies":{"vite":"5"}}"#,
        ),
        ("package-lock.json", "{}"),
        (
            "packages/a/package.json",
            r#"{"name":"@ws/a","version":"1.1.0"}"#,
        ),
    ];
    let own = [
        from_purl("root", "pkg:npm/root@1.0.0"),
        from_purl("@ws/a", "pkg:npm/%40ws/a@1.0.0"),
        from_purl("@ws/a", "pkg:npm/%40ws/a"),
    ];
    let (out, warnings) = check_directory(&files, &directory(&own), "{},{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert!(warnings[0].contains("but no npm dependencies"));
    // Nor are the modules of a program that npm installed.
    let esbuild = r#"{"type":"library","name":"stdlib","purl":"pkg:golang/stdlib@1.20.1","properties":[{"name":"syft:location:0:path","value":"/node_modules/esbuild/bin/esbuild"}]}"#;
    let doc = directory(&[own[0].clone(), esbuild.to_owned()]);
    let (out, warnings) = check_directory(&files, &doc, "{},{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    // The error refers to a warning, so there is one without npm packages too.
    let (_, warnings) = check_document(&directory(&[esbuild.to_owned()]), "table", "{}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lists Go programs that npm installed"));
}

/// Syft finds the Go standard library only in compiled programs.
#[test]
fn a_missing_go_standard_library_is_a_warning() {
    let errors = from_purl("errors", "pkg:golang/github.com/pkg/errors@v0.9.1");
    let pflag = from_purl("pflag", "pkg:golang/github.com/spf13/pflag@v1.0.5");
    let doc = directory(&[errors.clone(), pflag.clone()]);
    let warning =
        "the SBOM lists Go modules, but not the Go standard library, so it was not checked";
    let (out, warnings) = check_document(&doc, "markdown", "{},{}");
    assert_eq!(exit(&out), Exit::Ok);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with(warning), "{warnings:?}");
    assert!(out.stdout.contains("the Go standard library, so it"));
    // Once for a directory.
    let (_, warnings) = check_directory(&[("go.mod", "module a")], &doc, "{},{}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lacks the Go standard library, which go.mod uses"));
    // As Syft writes it.
    let std = r#"{"type":"library","name":"stdlib","version":"go1.27.3","purl":"pkg:golang/stdlib@1.27.3"}"#;
    let doc = directory(&[errors, pflag, std.to_owned()]);
    let (_, warnings) = check_document(&doc, "table", "{},{},{}");
    assert!(warnings.is_empty(), "{warnings:?}");
    // The one of a tool that npm installed is not the one of the product, and
    // a front end without Go code of its own needs none.
    let properties = r#""properties":[{"name":"syft:location:0:path","value":"/node_modules/esbuild/bin/esbuild"}],"purl""#;
    let tool = std.replace(r#""purl""#, properties);
    let vite = from_purl("vite", "pkg:npm/vite@5.0.0");
    let doc = directory(&[tool.clone(), vite.clone()]);
    let (_, warnings) = check_document(&doc, "table", "{},{}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lists only one package that is not from"));
    let react = from_purl("react", "pkg:npm/react@19.0.0");
    let doc = directory(&[tool, vite, react]);
    let (_, warnings) = check_document(&doc, "table", "{},{},{}");
    assert!(warnings.is_empty(), "{warnings:?}");
    let (_, warnings) = check_directory(&[("go.mod", "module a")], &doc, "{},{},{}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lacks the Go standard library, which go.mod uses"));
}

/// The warning about the missing lock file says it all.
#[test]
fn a_dart_project_without_a_lock_file_gives_one_warning() {
    let pubspec = "name: app\ndependencies:\n  http: ^1.0.0\n";
    let files = [("pubspec.yaml", pubspec)];
    let app = dart("app", "1.0.0", "/pubspec.yaml");
    let ui_kit = dart("ui_kit", "1.0.0", "/packages/ui_kit/pubspec.yaml");
    let doc = directory(&[app.clone(), ui_kit]);
    let (out, warnings) = check_directory(&files, &doc, "{}");
    assert!(matches!(out.exit, Err(CliError::NothingChecked)));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lacks Dart dependencies of pubspec.yaml"));
    // A project that names no dependencies has no such warning.
    let (_, warnings) = check_directory(&[("pubspec.yaml", "name: app\n")], &doc, "{}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("the SBOM lists only Dart or Flutter projects"));
    // The other package may be a project without its dependencies, too.
    let (_, warnings) = check_directory(&files, &directory(&[app, tray_app()]), "{}");
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings[1].starts_with(
            "the SBOM lists only one package that is not from the scanned directory ("
        )
    );
}

/// The only package can be a real one, so it is checked, but not called clean.
#[test]
fn the_only_package_of_a_directory_is_checked_with_a_warning() {
    for format in ["table", "markdown"] {
        let (out, warnings) = check_document(&directory(&[tray_app()]), format, "{}");
        assert_eq!(exit(&out), Exit::Ok);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("the SBOM lists only one package ("));
        assert!(!out.stdout.contains("No known vulnerabilities"));
        insta::assert_snapshot!(format!("the_only_package_{format}"), out.stdout);
    }
}

#[test]
fn an_empty_sbom_gives_no_reasons() {
    let out = check_components(&[], &[]);
    assert_eq!(out.stderr, ["warning: 0 of 0 components checked"]);
}

#[test]
fn progress_is_only_for_a_terminal() {
    let settings = |argv: &[&str]| {
        let args = ["hullmark"].iter().chain(argv).chain(&["vulns", SBOM]);
        let cli = Cli::try_parse_from(args).unwrap();
        resolve(&cli.global, &Config::default()).unwrap()
    };
    let path = Path::new(ROOT).join(SBOM);
    let (sbom, _) = Sbom::read_file(&path, &Limits::default()).unwrap();
    assert_eq!(
        progress(&sbom, &settings(&[]), true).as_deref(),
        Some("looking up 5 components in OSV...")
    );
    assert_eq!(progress(&sbom, &settings(&[]), false), None);
    assert_eq!(progress(&sbom, &settings(&["--quiet"]), true), None);
    assert_eq!(progress(&sbom, &settings(&["--offline"]), true), None);
    // Nothing to look up.
    assert_eq!(progress(&Sbom::default(), &settings(&[]), true), None);
}

#[test]
fn quiet_keeps_warnings_but_not_notes() {
    let fake = Fake::new().kev(404, b"");
    let out = run(&fake, &["--format", "json", "--quiet"]);
    assert!(
        out.stderr.iter().all(|l| l.starts_with("warning: ")),
        "{:?}",
        out.stderr
    );
    assert!(!out.stderr.is_empty());
}

#[test]
fn markdown_snapshot() {
    let out = run(&Fake::new(), &["--format", "markdown"]);
    let md = &out.stdout;
    assert_safe(md);
    for bad in [
        "<script>",
        "<b>",
        "<i>",
        "](javascript:",
        "javascript:alert",
    ] {
        assert!(!md.contains(bad), "{bad}: {md}");
    }
    // Every table row has exactly the 8 cell separators of 7 columns.
    for line in md.lines().filter(|l| l.starts_with('|')) {
        let unescaped = (line.char_indices())
            .filter(|(i, c)| *c == '|' && !line[..*i].ends_with('\\'))
            .count();
        assert_eq!(unescaped, 8, "{line}");
    }
    // The only links are to osv.dev.
    for (start, _) in md.match_indices("](") {
        assert!(
            md[start..].starts_with("](https://osv.dev/vulnerability/"),
            "{md}"
        );
    }
    insta::assert_snapshot!("vulns_markdown", md);
}

#[test]
fn markdown_shows_an_unavailable_catalog() {
    let fake = Fake::new().kev(404, b"");
    let out = run(&fake, &["--format", "markdown"]);
    assert!(
        out.stdout
            .contains("> **CISA KEV flags unavailable:** www\\.cisa\\.gov answered"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("| \\? |"), "{}", out.stdout);
}

#[test]
fn sarif_snapshot() {
    let out = run(&Fake::new(), &["--format", "sarif"]);
    assert_safe(&out.stdout);
    assert!(out.stdout.contains("\"version\": \"2.1.0\""));
    // The relative path as passed.
    assert!(
        out.stdout.contains(&format!("\"uri\": \"{SBOM}\"")),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("TEST-WITHDRAWN-0001"));
    assert!(out.stderr.iter().any(|l| l.starts_with("summary: ")));
    // The snapshot must not change with every release.
    let version = format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION"));
    assert_eq!(out.stdout.matches(&version).count(), 1, "{}", out.stdout);
    let sarif = out.stdout.replace(&version, "\"version\": \"[VERSION]\"");
    insta::assert_snapshot!("vulns_sarif", sarif);
}

#[test]
fn artifact_uris_are_relative() {
    let cwd = std::env::current_dir().unwrap();
    for (path, uri) in [
        (PathBuf::from("sbom.json"), "sbom.json"),
        (PathBuf::from("./out/sbom.cdx.json"), "out/sbom.cdx.json"),
        (PathBuf::from("../sbom.json"), "sbom.json"),
        (PathBuf::from("a/b/c.json"), "a/b/c.json"),
        (PathBuf::from("a/../b/c.json"), "c.json"),
        (PathBuf::from("a b/#?%.json"), "a%20b/%23%3F%25.json"),
        (PathBuf::from("."), "."),
        // Absolute: only the file name, also below the current directory.
        (cwd.join("x/sbom.json"), "sbom.json"),
    ] {
        assert_eq!(artifact_uri(&path), uri, "{}", path.display());
    }
    // Outside the current directory: only the file name.
    let outside = std::env::temp_dir().join("elsewhere").join("sbom.json");
    if !outside.starts_with(&cwd) {
        assert_eq!(artifact_uri(&outside), "sbom.json");
    }
}

/// Serves the OSV responses recorded for a golden project (see
/// `tests/golden/README.md`): each `querybatch` result by its package URL,
/// whatever the order of the queries, the records from `vulns/` and the
/// KEV catalog.
struct Golden {
    results: BTreeMap<String, String>,
    vulns: PathBuf,
}

/// The package URLs a `querybatch` request asks about, in order. Go modules
/// are asked for by name.
fn purls_in(json: &str) -> Vec<String> {
    let field = |query: &str, key: &str| {
        let (_, rest) = query.split_once(&format!("\"{key}\""))?;
        Some(rest.split('"').nth(1).unwrap().to_owned())
    };
    (objects_in(json, "queries").iter())
        .map(|query| {
            field(query, "purl").unwrap_or_else(|| {
                let (name, version) = (field(query, "name"), field(query, "version"));
                let (name, version) = (name.unwrap(), version.unwrap());
                let (namespace, name) = name.rsplit_once('/').unwrap();
                Purl::new("golang", Some(namespace), name, Some(&version), [], None)
                    .unwrap()
                    .to_string()
            })
        })
        .collect()
}

/// The objects of the array `key` in a `querybatch` request or response, as
/// text.
fn objects_in(json: &str, key: &str) -> Vec<String> {
    let start = json.find(&format!("\"{key}\"")).unwrap();
    let array = start + json[start..].find('[').unwrap() + 1;
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    let mut out = Vec::new();
    let mut begin = 0;
    for (i, c) in json[array..].char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if in_string => escaped = true,
            '"' => in_string = !in_string,
            _ if in_string => {}
            '{' => {
                if depth == 0 {
                    begin = array + i;
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    out.push(json[begin..=array + i].to_owned());
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    out
}

impl Golden {
    fn load(project: &str) -> Self {
        let dir = Path::new(ROOT).join("http/osv/golden");
        let read =
            |name: String| String::from_utf8(fixture(&format!("http/osv/golden/{name}"))).unwrap();
        let purls = purls_in(&read(format!("{project}.querybatch.request.json")));
        let results = objects_in(
            &read(format!("{project}.querybatch.response.json")),
            "results",
        );
        assert_eq!(purls.len(), results.len(), "{project}: recording");
        let results = (purls.into_iter().zip(results))
            .map(|(purl, result)| (Purl::parse(&purl).unwrap().to_string(), result))
            .collect();
        Self {
            results,
            vulns: dir.join("vulns"),
        }
    }
}

#[allow(clippy::panic)] // a request without a recording must fail the test
impl Transport for Golden {
    fn send(&self, request: &Request, _: Duration) -> Result<Response, TransportError> {
        let (status, body) = if request.url == QUERYBATCH_URL {
            let body = String::from_utf8(request.body.clone()).unwrap();
            let results: Vec<&str> = (purls_in(&body).iter())
                .map(|p| {
                    (self.results.get(p).map(String::as_str))
                        .unwrap_or_else(|| panic!("no recording for {p}"))
                })
                .collect();
            (
                200,
                format!("{{\"results\":[{}]}}", results.join(",")).into_bytes(),
            )
        } else if let Some(id) = request.url.strip_prefix(VULNS_URL) {
            match std::fs::read(self.vulns.join(format!("{id}.json"))) {
                Ok(body) => (200, body),
                Err(_) => (404, Vec::new()),
            }
        } else if request.url == KEV_URL {
            (200, kev_catalog())
        } else {
            panic!("unexpected request to {}", request.url);
        };
        Ok(Response {
            status,
            headers: Vec::new(),
            body,
        })
    }
}

/// `hullmark vulns --format json` on the golden SBOMs lists exactly the
/// OSV records that `osv::query` finds for them, which
/// `crates/core/tests/golden.rs` compares with osv-scanner.
#[test]
#[allow(clippy::panic)] // a parse failure must fail the test
fn golden_projects_match_the_lookup() {
    for project in [
        "golden-cargo",
        "golden-go",
        "golden-gradle",
        "golden-npm",
        "golden-pypi",
        "golden-swift",
    ] {
        let file = Path::new(ROOT).join(format!("sbom/{project}.cdx-1.6.json"));
        let cli = Cli::try_parse_from(["hullmark", "--format", "json", "vulns", "x.json"]).unwrap();
        let Command::Vulns(vulns) = &cli.command else {
            panic!("not vulns");
        };
        let settings = resolve(&cli.global, &Config::default()).unwrap();
        let client = Client::with_transport(Box::new(Golden::load(project)), false);
        let (sbom, _) = Sbom::read_file(&file, &Limits::default()).unwrap();
        let out = check(&client, &sbom, &[], vulns, &settings).unwrap();
        let shown: BTreeSet<&str> = (out.stdout.lines())
            .filter_map(|l| l.strip_prefix("      \"id\": \"")?.strip_suffix("\","))
            .collect();
        let report = osv::query(&client, &sbom, &Options::default()).unwrap();
        let found: BTreeSet<&str> = (report.findings.iter())
            .map(|f| f.vulnerability.id.as_str())
            .collect();
        assert!(!found.is_empty(), "{project}");
        assert_eq!(shown, found, "{project}");
    }
}

#[test]
#[allow(clippy::panic)]
fn sbom_warnings_add_no_links_or_mentions_to_markdown() {
    let args = ["hullmark", "--format", "markdown", "vulns", "x.json"];
    let cli = Cli::try_parse_from(args).unwrap();
    let Command::Vulns(vulns) = &cli.command else {
        panic!("not vulns");
    };
    let settings = resolve(&cli.global, &Config::default()).unwrap();
    let client = Client::with_transport(Box::new(Fake::new()), false).with_sleep(|_| {});
    let path = Path::new(ROOT).join(SBOM);
    let (sbom, _) = Sbom::read_file(&path, &Limits::default()).unwrap();
    let gap =
        "lacks @someone/`x`/build.gradle and www.example.org/<b>, see https://example.org/a#b";
    let out = check(&client, &sbom, &[gap.to_owned()], vulns, &settings).unwrap();
    let line = (out.stdout.lines())
        .find(|l| l.starts_with("> **Warning:**"))
        .unwrap();
    assert_eq!(
        line,
        "> **Warning:** lacks `@someone/'x'/build.gradle` and `www.example.org/<b>`, see `https://example.org/a#b`"
    );
}

#[test]
fn problems_in_the_sbom_are_in_every_report() {
    let components = [
        from_purl("app", "pkg:deb/debian/app@1.0"),
        r#"{"type":"library","name":"","version":"3"}"#.to_owned(),
        r#"{"type":"library","purl":"pkg:deb/debian/nameless@2.0"}"#.to_owned(),
    ];
    let skipped = "skipped a component without a name and without a valid package URL";
    let renamed = "a component without a name is listed as `nameless`, the name in its package URL";
    for (format, before) in [
        ("json", "\"warnings\": [\n    \""),
        ("markdown", "\n> **Warning:** "),
        ("sarif", "\"text\": \""),
    ] {
        let out = check_components(&components, &["--format", format, "-q"]);
        let stdout = out.stdout.replace("\\`", "`");
        assert!(stdout.contains(&format!("{before}{skipped}")), "{stdout}");
        assert!(stdout.contains(renamed), "{stdout}");
    }
    let out = check_components(&components, &[]);
    let line = "not checked: pkg:deb/debian/nameless@2.0 - distribution packages";
    assert!(out.stdout.contains(line), "{}", out.stdout);
}

/// The warnings from reading the SBOM quote no address from a name, a
/// version or a package URL in any report.
#[test]
fn problems_in_the_sbom_show_no_address() {
    let long = "x".repeat(5000);
    let components = [
        // Another version than in the package URL, an invalid package
        // URL, a name that is too long, and none.
        r#"{"type":"library","name":"b@https://user:pw@host/x.tgz","version":"https://user:pw@host/x.tgz","purl":"pkg:deb/debian/b@1.0"}"#.to_owned(),
        r#"{"type":"library","name":"b@https://user:pw@host/x.tgz","version":"1","purl":"https://user:pw@host/x.tgz"}"#.to_owned(),
        format!(r#"{{"type":"library","name":"b@https://user:pw@host/{long}"}}"#),
        format!(r#"{{"type":"library","name":"b@https://user:pw@host/{long}","purl":"pkg:deb/user:pw/c@1.0"}}"#),
        r#"{"type":"library","purl":"pkg:deb/debian/d%40user%3Apw@1.0"}"#.to_owned(),
        r#"{"type":"library","purl":"https://user:pw@host/x.tgz"}"#.to_owned(),
    ];
    let expected = [
        "component `b`: the version differs from the package URL version",
        "component `b`: invalid package URL: it must start with `pkg:`",
        "skipped a component with a name longer than 4096 bytes and without a valid package URL",
        "a component with a name longer than 4096 bytes is listed as `c`, the name in its package URL",
        "a component without a name is listed as `d`, the name in its package URL",
        "skipped a component without a name and without a valid package URL",
    ];
    for format in ["json", "markdown", "sarif"] {
        let out = check_components(&components, &["--format", format]);
        let stdout = out.stdout.replace("\\`", "`");
        // The components in JSON are those of the SBOM.
        let shown = match format {
            "json" => stdout.split("\"warnings\"").nth(1).unwrap(),
            _ => &stdout,
        };
        for warning in expected {
            assert!(shown.contains(warning), "{format}: {warning}: {shown}");
        }
        for secret in ["user", "pw", "host"] {
            assert!(!shown.contains(secret), "{format}: {shown}");
        }
    }
}

/// The product of an SPDX document is listed like that of CycloneDX, which
/// is no reason for a warning.
#[test]
fn a_spdx_sbom_without_problems_gives_no_warning() {
    let dir = TempDir::new();
    let file = dir.0.join("app.spdx.json");
    let package = |id: &str, name: &str| {
        format!(
            r#"{{"SPDXID":"SPDXRef-{id}","name":"{name}","versionInfo":"1.0.0","externalRefs":[{{
            "referenceType":"purl","referenceLocator":"pkg:npm/{name}@1.0.0"}}]}}"#
        )
    };
    let doc = format!(
        r#"{{"spdxVersion":"SPDX-2.3","documentDescribes":["SPDXRef-a"],"packages":[{},{}]}}"#,
        package("a", "app"),
        package("b", "lib")
    );
    std::fs::write(&file, doc).unwrap();
    for format in ["table", "json", "markdown", "sarif"] {
        let fake = Fake::new();
        (fake.replies.lock().unwrap()).insert(
            QUERYBATCH_URL.to_owned(),
            (200, br#"{"results":[{}]}"#.to_vec()),
        );
        let argv = ["hullmark", "vulns", "x.json", "-q", "--format", format];
        let out = check_argv(fake, &argv, &file);
        assert!(out.stderr.is_empty(), "{format}: {:?}", out.stderr);
        let shown = match format {
            "json" => out.stdout.contains("\"warnings\": []"),
            "sarif" => {
                !out.stdout.contains("\"level\": \"warning\"")
                    && out
                        .stdout
                        .contains("not checked: pkg:npm/app@1.0.0 (the product")
            }
            "markdown" => !out.stdout.contains("Warning"),
            _ => out
                .stdout
                .contains("not checked: pkg:npm/app@1.0.0 - the product"),
        };
        assert!(shown, "{format}: {}", out.stdout);
    }
}
