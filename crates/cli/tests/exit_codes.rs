//! Exit codes of the `hullmark` binary. See `docs/exit-codes.md`.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;

// Test helpers below may fail loudly: a setup failure must fail the test.
#[allow(clippy::unwrap_used)]
fn hullmark() -> Command {
    let mut cmd = Command::cargo_bin("hullmark").unwrap();
    cmd.env_remove("NO_COLOR");
    cmd
}

/// A fresh directory under Cargo's per-target temp directory, removed on drop.
struct TestDir(PathBuf);

#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn with_config(text: &str) -> Self {
        let dir = Self::new();
        std::fs::write(dir.0.join("hullmark.toml"), text).unwrap();
        dir
    }

    fn run(&self, args: &[&str]) -> Output {
        hullmark().current_dir(&self.0).args(args).output().unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_exits_with_0() {
    hullmark().arg("--help").assert().code(0);
    hullmark().args(["check", "--help"]).assert().code(0);
}

#[test]
fn version_exits_with_0_and_shows_commit_and_date() {
    let output = hullmark().arg("--version").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let prefix = format!("hullmark {} (", env!("CARGO_PKG_VERSION"));
    let inner = stdout.strip_prefix(&prefix).unwrap().strip_suffix(")\n");
    let (commit, date) = inner.unwrap().split_once(' ').unwrap();
    assert!(
        commit == "unknown" || commit.len() == 12 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "{stdout}"
    );
    // build.rs validates the full YYYY-MM-DD shape.
    assert!(date == "unknown" || date.len() == 10, "{stdout}");
    // The User-Agent and SARIF output use the version of the core crate.
    assert_eq!(hullmark_core::VERSION, env!("CARGO_PKG_VERSION"));
}

#[test]
fn usage_errors_exit_with_2() {
    hullmark().arg("--no-such-flag").assert().code(2);
    hullmark()
        .args(["check", "--format", "html"])
        .assert()
        .code(2);
    hullmark().arg("sbom").assert().code(2);
    // Without a subcommand the help goes to stderr as a usage error.
    hullmark().assert().code(2);
}

#[test]
fn valid_config_file_is_accepted() {
    let dir = TestDir::with_config("format = \"markdown\"\noffline = true\n");
    // The file is accepted; `check` then stops at the missing answers file.
    let output = dir.run(&["check", "--answers", "missing.toml", "--format", "table"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("invalid answers file"));
}

#[test]
fn broken_config_file_exits_with_2() {
    let dir = TestDir::with_config("format = \n");
    let output = dir.run(&["check"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(
        err.contains("invalid configuration file hullmark.toml"),
        "{err}"
    );
    assert!(err.contains("hint: "), "{err}");
}

#[test]
fn unknown_config_key_exits_with_2() {
    let dir = TestDir::with_config("colour = true\n");
    let output = dir.run(&["vulns", "sbom.json"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("hullmark.toml"), "{err}");
    assert!(err.contains("colour"), "{err}");
}

#[test]
fn cache_dir_in_the_config_file_exits_with_2() {
    let dir = TestDir::with_config("cache_dir = \".hm\"\n");
    let output = dir.run(&["vulns", "sbom.json"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(
        err.contains("`cache_dir` is not supported in hullmark.toml"),
        "{err}"
    );
    assert!(err.contains("--cache-dir"), "{err}");
}

#[test]
fn no_cache_conflicts_with_offline_mode() {
    let dir = TestDir::new();
    let output = dir.run(&["vulns", "sbom.json", "--no-cache", "--offline"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--offline"));
    let output = dir.run(&["vulns", "sbom.json", "--no-cache", "--cache-dir", "c"]);
    assert_eq!(output.status.code(), Some(2));
    // One flag before the subcommand and one after it.
    for (args, needle) in [
        (
            ["--no-cache", "vulns", "sbom.json", "--cache-dir=c"],
            "together with --cache-dir",
        ),
        (
            ["--cache-dir=c", "vulns", "sbom.json", "--no-cache"],
            "together with --cache-dir",
        ),
        (
            ["--offline", "vulns", "sbom.json", "--no-cache"],
            "remove --offline",
        ),
    ] {
        let output = dir.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(stderr(&output).contains(needle), "{}", stderr(&output));
    }
    let dir = TestDir::with_config("offline = true\n");
    let output = dir.run(&["vulns", "sbom.json", "--no-cache"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(
        err.contains("--no-cache cannot be used in offline mode"),
        "{err}"
    );
    assert!(err.contains("hint: "), "{err}");
}

#[test]
fn config_text_cannot_inject_terminal_or_ci_commands() {
    let payload = "\\u001b[31m\\u001b]8;;x\\u0007a\\n::error title=x::injected";
    for text in [
        format!("\"{payload}\" = 1\n"),
        format!("format = \"{payload}\"\n"),
    ] {
        let dir = TestDir::with_config(&text);
        let output = dir.run(&["check"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(!output.stderr.contains(&0x1b), "{}", stderr(&output));
        let err = stderr(&output);
        assert!(err.contains("injected"), "{err}");
        assert!(!err.lines().any(|l| l.starts_with("::")), "{err}");
    }
}

#[test]
fn not_a_regular_file_exits_with_2() {
    let dir = TestDir::new();
    std::fs::create_dir(dir.0.join("hullmark.toml")).unwrap();
    let output = dir.run(&["check"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("not a regular file"));
}

#[test]
fn explicit_config_replaces_the_local_file() {
    let dir = TestDir::with_config("this is not toml");
    std::fs::write(dir.0.join("other.toml"), "offline = true\n").unwrap();
    let output = dir.run(&[
        "check",
        "--config",
        "other.toml",
        "--answers",
        "missing.toml",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("invalid answers file"));
}

#[test]
fn missing_explicit_config_exits_with_2() {
    let dir = TestDir::new();
    let output = dir.run(&["check", "--config", "other.toml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("other.toml not found"));
}

#[cfg(unix)]
#[test]
fn unreadable_config_exits_with_3() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::with_config("offline = true\n");
    let path = dir.0.join("hullmark.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        eprintln!("running with permissions that ignore file modes; skipping");
        return;
    }
    let output = dir.run(&["check"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(stderr(&output).contains("hint: check the file permissions"));
}

/// Fails if stderr has a control character other than the line feeds that
/// end its lines, a bidirectional formatting character or a line or
/// paragraph separator.
fn assert_clean_stderr(output: &Output) {
    let err = stderr(output);
    let bad = |c: char| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    assert!(!err.chars().any(bad), "{err:?}");
    for line in err.lines() {
        assert_eq!(hullmark_core::escape_for_terminal(line), line, "{err}");
    }
    assert!(
        !err.lines().any(|l| l.trim_start().starts_with("::")),
        "{err}"
    );
}

#[test]
fn arguments_cannot_inject_terminal_or_ci_commands() {
    let dir = TestDir::new();
    let payloads = [
        "\n::error::injected",
        "x\r::error::injected",
        "\u{9b}31minjected",
        "\u{1b}]8;;x\u{7}injected",
        "\u{2028}::error::injected",
        "\u{2029}injected",
        "\u{202e}injected",
        "\u{85}::error::injected",
        "x ##[error]injected",
        "##vso[task.setvariable]injected",
        "##teamcity[message text='injected']",
        "a\u{200b}injected",
        "\u{e0041}injected",
    ];
    for payload in payloads {
        let flag = format!("--{payload}");
        for args in [
            vec![payload],
            vec!["check", payload],
            vec![flag.as_str()],
            vec!["check", "--format", payload],
            vec!["sbom", "inspect", payload],
            vec!["check", "--config", payload],
        ] {
            let output = dir.run(&args);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert_clean_stderr(&output);
            let err = stderr(&output);
            assert!(err.contains("injected"), "{err}");
            assert!(err.contains("hint: "), "{err}");
            assert_eq!(err.lines().count(), 2, "{err}");
        }
    }
}

#[test]
fn config_errors_print_no_raw_control_characters() {
    let dir = TestDir::new();
    std::fs::write(
        dir.0.join("hullmark.toml"),
        "\"\\u0085\\u2028\\u2029\\u202e\\u009b\\n::error::k\" = 1\n",
    )
    .unwrap();
    let output = dir.run(&["check"]);
    assert_eq!(output.status.code(), Some(2));
    assert_clean_stderr(&output);
    assert!(stderr(&output).contains("\\u{2028}"), "{}", stderr(&output));
}

#[cfg(unix)]
#[test]
fn symlinked_config_has_a_specific_hint() {
    let dir = TestDir::new();
    std::fs::write(dir.0.join("real.toml"), "offline = true\n").unwrap();
    std::os::unix::fs::symlink("real.toml", dir.0.join("hullmark.toml")).unwrap();
    let output = dir.run(&["check"]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("hullmark.toml is a symbolic link"), "{err}");
    assert!(
        err.contains("hint: replace the link with a regular file"),
        "{err}"
    );
    assert!(err.contains("--config"), "{err}");
    // Passed explicitly, the link is followed.
    let output = dir.run(&[
        "check",
        "--config",
        "hullmark.toml",
        "--answers",
        "missing.toml",
    ]);
    assert!(stderr(&output).contains("invalid answers file"));
}

#[cfg(unix)]
#[test]
fn fifo_config_does_not_block() {
    let dir = TestDir::new();
    let created = std::process::Command::new("mkfifo")
        .arg(dir.0.join("hullmark.toml"))
        .status();
    if !created.is_ok_and(|s| s.success()) {
        eprintln!("mkfifo is not available; skipping");
        return;
    }
    for args in [&["check"][..], &["check", "--config", "hullmark.toml"]] {
        let output = dir.run(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("not a regular file"));
    }
}

#[test]
fn vulns_without_an_sbom_exits_with_2() {
    let dir = TestDir::new();
    let output = dir.run(&["vulns", "missing.json", "--offline", "--cache-dir", "c"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("missing.json"));
    assert!(stderr(&output).contains("also takes a directory"));
}

/// A closed pipe or a full disk behind standard error does not change the
/// exit code.
#[test]
#[allow(clippy::unwrap_used)]
fn an_unusable_stderr_keeps_the_exit_code() {
    let dir = TestDir::new();
    let run = |args: &[&str], stderr: std::process::Stdio| {
        std::process::Command::new(env!("CARGO_BIN_EXE_hullmark"))
            .current_dir(&dir.0)
            .args(args)
            .stderr(stderr)
            .output()
            .unwrap()
    };
    let cases = [
        (&["vulns", "missing.json"][..], 2),
        (&["--no-such-option"], 2),
        (&["init", "--dry-run", "--support-until", "2001-01"], 0),
        (&["check", "--init-answers", "a.toml", "--force"], 0),
    ];
    for (args, code) in cases {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = run(args, writer.into());
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        // The result is still complete.
        assert_eq!(output.stdout.is_empty(), args[0] != "init", "{args:?}");
        if cfg!(target_os = "linux") {
            let full = std::fs::File::options().write(true).open("/dev/full");
            let output = run(args, full.unwrap().into());
            assert_eq!(output.status.code(), Some(code), "{args:?}");
        }
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn vulns_offline_without_cached_data_exits_with_3() {
    let dir = TestDir::new();
    let sbom = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}]}"#;
    std::fs::write(dir.0.join("sbom.json"), sbom).unwrap();
    let output = dir.run(&["vulns", "sbom.json", "--offline", "--cache-dir", "c"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(stderr(&output).contains("no cached data from api.osv.dev"));
}

#[test]
#[allow(clippy::unwrap_used)]
fn vulns_with_nothing_to_check_says_so() {
    let dir = TestDir::new();
    let sbom = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "vendored", "version": "1.0"}]}"#;
    std::fs::write(dir.0.join("sbom.json"), sbom).unwrap();
    let output = dir.run(&["vulns", "sbom.json", "--offline", "--cache-dir", "c"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("not checked: vendored 1.0 - no package URL"),
        "{stdout}"
    );
    assert!(stdout.contains("0 of 1 components checked"), "{stdout}");
    // No KEV catalog in the cache: a warning, not an error.
    assert!(stderr(&output).contains("warning: KEV flags unavailable"));
    let output = dir.run(&[
        "vulns",
        "sbom.json",
        "--offline",
        "--cache-dir",
        "c",
        "--fail-on",
        "kev",
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("no dependency in the SBOM could be checked"));
    let output = dir.run(&["vulns", "sbom.json", "--offline", "--cache-dir", "c", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stderr(&output).contains("warning: 0 of 1 components checked"));
}

/// Skipped components are not in the counts, so the warning is printed even
/// with `--quiet`; the exit code stays the same.
#[test]
#[allow(clippy::unwrap_used)]
fn vulns_reports_skipped_components_with_quiet() {
    let dir = TestDir::new();
    let sbom = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "version": "1.0"},
        {"type": "library", "name": "vendored", "version": "1.0"}]}"#;
    std::fs::write(dir.0.join("sbom.json"), sbom).unwrap();
    let args = ["vulns", "sbom.json", "--offline", "--cache-dir", "c", "-q"];
    let output = dir.run(&[&args[..], &["--format", "json"]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let warning = "skipped a component without a name and without a valid package URL";
    let line = format!("warning: {warning}\n");
    assert_eq!(stderr(&output).matches(&line).count(), 1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json = format!("\"warnings\": [\n    \"{warning}\"");
    assert!(stdout.contains(&json), "{stdout}");
}

/// Reports and CI logs are published. The same names, versions and package
/// URLs in both formats; none is looked up, so no network is needed.
#[test]
#[allow(clippy::unwrap_used)]
fn vulns_warnings_show_no_address_or_local_path() {
    let dir = TestDir::new();
    let cyclonedx = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"name": "Users/alice/lib", "version": "2", "purl": "pkg:swift/Users/alice/lib@1"},
        {"group": "Users/alice", "name": "lib", "purl": "bad"},
        {"purl": "pkg:swift/Users/alice/lib@1"},
        {"name": "b@https://user:pw@host/x.tgz", "purl": "https://user:pw@host/x.tgz"},
        {"name": "c", "version": "https://user:pw@host/x.tgz", "purl": "pkg:generic/c@1"},
        {"name": "@someone:s3cretpw@npm.example.com/x", "purl": "bad"}]}"#;
    let reference = |purl: &str| {
        format!(r#""externalRefs": [{{"referenceType": "purl", "referenceLocator": "{purl}"}}]"#)
    };
    let spdx = format!(
        r#"{{"spdxVersion": "SPDX-2.3", "documentDescribes": ["a"], "packages": [
        {{"SPDXID": "a", "name": "Users/alice/lib", "versionInfo": "2", {}}},
        {{"name": "Users/alice/lib", {bad}}}, {{{}}},
        {{"name": "b@https://user:pw@host/x.tgz", {}}},
        {{"name": "c", "versionInfo": "https://user:pw@host/x.tgz", {}}},
        {{"name": "@someone:s3cretpw@npm.example.com/x", {bad}}}]}}"#,
        reference("pkg:swift/Users/alice/lib@1"),
        reference("pkg:swift/Users/alice/lib@1"),
        reference("https://user:pw@host/x.tgz"),
        reference("pkg:generic/c@1"),
        bad = reference("bad"),
    );
    let expected = [
        "component `lib`: version `2` differs from the package URL version `1`",
        "component `lib`: invalid package URL: it must start with `pkg:`",
        "a component without a name is listed as `lib`, the name in its package URL",
        "component `b`: invalid package URL: it must start with `pkg:`",
        "component `c`: the version differs from the package URL version",
        "component `(name not shown: it is a path, an address or a token)`: invalid package URL",
    ];
    for (file, text) in [("a.cdx.json", cyclonedx), ("a.spdx.json", &spdx)] {
        std::fs::write(dir.0.join(file), text).unwrap();
        for format in ["table", "json", "markdown", "sarif"] {
            let args = ["vulns", file, "--offline", "--cache-dir", "c", "-q"];
            let output = dir.run(&[&args[..], &["--format", format]].concat());
            assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            // The components in JSON are those of the SBOM.
            let shown = match format {
                "json" => stdout.split("\"warnings\"").nth(1).unwrap(),
                _ => &stdout,
            };
            // Without the escapes of Markdown.
            let (shown, err) = (shown.replace('\\', ""), stderr(&output));
            for warning in expected {
                assert!(err.contains(warning), "{file}: {warning}: {err}");
                // The table has no warnings.
                assert_eq!(
                    shown.contains(warning),
                    format != "table",
                    "{warning}: {shown}"
                );
            }
            for secret in [
                "alice",
                "Users",
                "user",
                "pw",
                "x.tgz",
                "someone",
                "s3cret",
                "npm.example",
            ] {
                assert!(!shown.contains(secret), "{file} {format} {secret}: {shown}");
                assert!(!err.contains(secret), "{file} {format} {secret}: {err}");
            }
        }
    }
}

#[test]
fn sarif_is_only_for_vulns() {
    let dir = TestDir::new();
    for args in [
        &["--format", "sarif", "check"][..],
        &["--format", "sarif", "init", "--dry-run"],
        &["--format", "sarif", "sbom", "generate", "."],
    ] {
        let output = dir.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&output).contains("does not support --format sarif"),
            "{args:?}"
        );
    }
    let dir = TestDir::with_config("format = \"sarif\"\n");
    let output = dir.run(&["init", "--dry-run"]);
    assert_eq!(output.status.code(), Some(2));
}
