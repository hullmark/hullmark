//! `hullmark sbom inspect` and `hullmark sbom generate` with a fake `syft`.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/sbom")
        .join(name)
}

// Test helpers below may fail loudly: a setup failure must fail the test.
#[allow(clippy::unwrap_used)]
fn hullmark() -> Command {
    let mut cmd = Command::cargo_bin("hullmark").unwrap();
    cmd.env_remove("NO_COLOR")
        .env_remove("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES");
    cmd
}

/// A fresh directory under Cargo's per-target temp directory, removed on drop.
struct TestDir(PathBuf);

#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cli-sbom-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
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

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Runs `inspect` on a fixture with a format; returns stdout.
#[allow(clippy::unwrap_used)]
fn inspect(file: &Path, format: &str) -> String {
    let output = hullmark()
        .args(["--format", format, "sbom", "inspect"])
        .arg(file)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    text(&output.stdout)
}

#[test]
fn inspect_snapshots() {
    for name in [
        "npm.cdx-1.6.json",
        "handwritten/app.cdx.json",
        "handwritten/app.spdx.json",
    ] {
        for format in ["table", "json", "markdown"] {
            let snapshot = format!("inspect_{}_{format}", name.replace('/', "_"));
            insta::assert_snapshot!(snapshot, inspect(&fixture(name), format));
        }
    }
}

#[test]
fn inspect_output_is_deterministic() {
    let file = fixture("go.spdx.json");
    assert_eq!(inspect(&file, "json"), inspect(&file, "json"));
}

#[test]
#[allow(clippy::unwrap_used)]
fn inspect_escapes_names() {
    let dir = TestDir::new();
    let names = [
        "a\\u001b[2J\\u001b]8;;x\\u0007b",
        "c\\n::error title=x::injected",
        "d|e `f` *g* _h_ [i](j) <script>k</script>",
        "\\u202eevil",
        "::error title=x::y",
        "  ::add-mask::z",
        "x ##[add-mask]s",
        "##[ERROR]y",
        "v ##vso[task.setvariable variable=x]y",
        "##TeamCity[buildStatus text='x']",
    ];
    let mut components: Vec<String> = names
        .iter()
        .map(|n| format!(r#"{{"type": "library", "name": "{n}"}}"#))
        .collect();
    // An invalid package URL gives a warning that quotes the name.
    components.push(
        r#"{"type": "library", "name": "w ##[error title=t]spoof", "purl": "pkg:##[x]"}"#
            .to_owned(),
    );
    let doc = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{}]}}"#,
        components.join(",")
    );
    let file = dir.path("hostile.cdx.json");
    std::fs::write(&file, doc).unwrap();
    let table = inspect(&file, "table");
    let markdown = inspect(&file, "markdown");
    for out in [&table, &markdown] {
        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out}");
        assert!(!out.contains('\u{202e}'), "{out}");
        assert!(
            !out.lines().any(|l| l.trim_start().starts_with("::")),
            "{out}"
        );
    }
    assert!(!markdown.contains("<script>"), "{markdown}");
    assert!(
        table.contains("warning") || table.contains("Warnings"),
        "{table}"
    );
    insta::assert_snapshot!("inspect_hostile_table", table);
    insta::assert_snapshot!("inspect_hostile_markdown", markdown);
    let json: String = inspect(&file, "json");
    assert!(
        !json.contains('\u{1b}') && !json.contains('\u{202e}'),
        "{json}"
    );
    assert!(json.contains(r"a\u001b[2J"), "{json}");
    for out in [&table, &markdown, &json] {
        let lower = out.to_lowercase();
        for marker in ["##[", "##vso[", "##teamcity["] {
            assert!(!lower.contains(marker), "{out}");
        }
    }
}

#[test]
fn inspect_rejects_bad_input_with_2() {
    let dir = TestDir::new();
    std::fs::write(dir.path("file.json"), "{}").unwrap_or_else(|e| unreachable!("{e}"));
    let cases: [(&[&str], &str); 6] = [
        (&["sbom", "inspect", "missing.json"], "file not found"),
        (&["sbom", "inspect", "file.json/x"], "file not found"),
        (&["vulns", "file.json/x"], "file not found"),
        (&["sbom", "inspect", "."], "not a regular file"),
        (
            &["sbom", "inspect", "--max-size", "0", "x.json"],
            "--max-size",
        ),
        (&["sbom", "inspect"], "FILE"),
    ];
    for (args, needle) in cases {
        let output = dir.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            text(&output.stderr).contains(needle),
            "{}",
            text(&output.stderr)
        );
    }
    for name in ["handwritten/truncated.cdx.json", "handwritten/not-json.txt"] {
        let output = hullmark()
            .args(["sbom", "inspect"])
            .arg(fixture(name))
            .output();
        let output = output.unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(output.status.code(), Some(2), "{name}");
        assert!(text(&output.stderr).contains("hint: "));
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn inspect_max_size() {
    let dir = TestDir::new();
    let file = dir.path("big.json");
    // Valid JSON just over 1 MiB.
    let padding = " ".repeat(1024 * 1024);
    std::fs::write(
        &file,
        format!(r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6"{padding}}}"#),
    )
    .unwrap();
    let output = dir.run(&["sbom", "inspect", "--max-size", "1", "big.json"]);
    assert_eq!(output.status.code(), Some(2));
    let err = text(&output.stderr);
    assert!(
        err.contains("1048576 bytes") && err.contains("--max-size"),
        "{err}"
    );
    let output = dir.run(&["sbom", "inspect", "--max-size", "2", "big.json"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
}

#[cfg(unix)]
#[test]
#[allow(clippy::unwrap_used)]
fn inspect_rejects_a_fifo_without_blocking() {
    let dir = TestDir::new();
    let status = std::process::Command::new("mkfifo")
        .arg(dir.path("fifo"))
        .status()
        .unwrap();
    assert!(status.success());
    let output = dir.run(&["sbom", "inspect", "fifo"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("not a regular file"));
}

#[test]
fn generate_without_syft_exits_with_2() {
    let dir = TestDir::new();
    let output = hullmark()
        .current_dir(&dir.0)
        .env("PATH", dir.path("empty"))
        .args(["sbom", "generate"])
        .output();
    let output = output.unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(output.status.code(), Some(2));
    let err = text(&output.stderr);
    assert!(err.contains("`syft` was not found in PATH"), "{err}");
    assert!(
        err.contains("https://github.com/anchore/syft#installation"),
        "{err}"
    );
}

#[test]
fn generate_rejects_a_missing_directory_with_2() {
    let dir = TestDir::new();
    let output = dir.run(&["sbom", "generate", "no-such-dir"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).starts_with("error: no-such-dir does not exist\n"));
}

#[test]
#[allow(clippy::unwrap_used)]
fn generate_rejects_a_file_with_2() {
    let dir = TestDir::new();
    std::fs::write(dir.path("file"), "").unwrap();
    let output = dir.run(&["sbom", "generate", "file"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).starts_with("error: file is not a directory\n"));
    let output = dir.run(&["sbom", "generate", "file/x"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("does not exist"));
}

#[cfg(unix)]
#[test]
#[allow(clippy::unwrap_used)]
fn generate_reports_missing_permissions_with_3() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new();
    let locked = dir.path("locked");
    std::fs::create_dir_all(locked.join("project")).unwrap();
    let mode = |mode| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode));
    mode(0o000).unwrap();
    if std::fs::metadata(locked.join("project")).is_ok() {
        eprintln!("running with permissions that ignore file modes; skipping");
        mode(0o755).unwrap();
        return;
    }
    let output = dir.run(&["sbom", "generate", "locked/project"]);
    mode(0o755).unwrap();
    assert_eq!(output.status.code(), Some(3));
    let err = text(&output.stderr);
    assert!(err.contains("ermission denied"), "{err}");
    assert!(err.contains("hint: check the file permissions"), "{err}");
}

#[cfg(unix)]
mod fake_syft {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    /// Fake `syft` scripts are written and run one test at a time, so that
    /// no test forks while another one still has a script open for writing
    /// ("text file busy").
    static SERIAL: Mutex<()> = Mutex::new(());

    /// A directory with a fake `syft` script and a project to scan.
    struct Fake {
        dir: TestDir,
    }

    #[allow(clippy::unwrap_used)]
    impl Fake {
        fn new(body: &str) -> Self {
            let dir = TestDir::new();
            std::fs::create_dir(dir.path("bin")).unwrap();
            std::fs::create_dir(dir.path("project")).unwrap();
            let script = dir.path("bin/syft");
            std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir }
        }

        /// Like [`Fake::new`]; `body` gets the absolute test directory.
        fn with(body: impl FnOnce(&Path) -> String) -> Self {
            let fake = Self::new("");
            let script = fake.dir.path("bin/syft");
            std::fs::write(&script, format!("#!/bin/sh\n{}\n", body(&fake.dir.0))).unwrap();
            fake
        }

        fn run(&self, args: &[&str]) -> Output {
            self.run_with_timeout(args, 30_000)
        }

        fn run_with_timeout(&self, args: &[&str], timeout_ms: u32) -> Output {
            let mut cmd = self.command();
            cmd.env("HULLMARK_TEST_SYFT_TIMEOUT_MS", timeout_ms.to_string());
            cmd.args(args).output().unwrap()
        }

        fn command(&self) -> Command {
            let mut cmd = hullmark();
            // The fake syft first, then system tools for `cat` and `sleep`.
            let path = format!("{}:/usr/bin:/bin", self.dir.path("bin").display());
            cmd.current_dir(&self.dir.0).env("PATH", path);
            cmd
        }
    }

    /// Prints an SBOM with one component and no npm package.
    const ONE_COMPONENT: &str = r#"echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a"}]}'"#;

    fn cat_fixture() -> String {
        format!("cat '{}'", fixture("npm.cdx-1.6.json").display())
    }

    /// A script that records its working directory, arguments and some
    /// environment variables in `argv.txt`, then prints a fixture.
    fn recording(dir: &Path) -> String {
        format!(
            "printf '%s\\n' \"$PWD\" \"$@\" \"$SYFT_CHECK_FOR_APP_UPDATE\" \
             \"${{SYFT_GOLANG_USE_PACKAGES_LIB-unset}}\" \
             \"${{SYFT_ENRICH-unset}}\" \"${{SYFT_JAVA_USE_NETWORK-unset}}\" > '{}'\n{}",
            dir.join("argv.txt").display(),
            cat_fixture()
        )
    }

    #[allow(clippy::unwrap_used)]
    fn recorded(fake: &Fake) -> Vec<String> {
        let text = std::fs::read_to_string(fake.dir.path("argv.txt")).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn one_component_is_counted_in_the_singular() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(ONE_COMPONENT);
        let output = fake.run(&["sbom", "generate", "project", "-o", "sbom.json"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert!(text(&output.stderr).contains("wrote 1 component to sbom.json"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn writes_the_sbom_and_passes_the_expected_arguments() {
        let _serial = SERIAL.lock();
        let fake = Fake::with(recording);
        let output = fake.run(&["sbom", "generate", "project", "-o", "sbom.json"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(
            std::fs::read(fake.dir.path("sbom.json")).unwrap(),
            std::fs::read(fixture("npm.cdx-1.6.json")).unwrap()
        );
        assert!(text(&output.stderr).contains("wrote 4 components to sbom.json"));
        // Canonical paths: the CLI resolves the target against the real
        // current directory, and the target directory may be a symlink.
        let bin = std::fs::canonicalize(fake.dir.path("bin")).unwrap();
        let project = std::fs::canonicalize(fake.dir.path("project")).unwrap();
        let root = std::fs::canonicalize(&fake.dir.0).unwrap();
        let record = recorded(&fake);
        // Syft runs in a private directory, removed afterwards: not in the
        // scanned, the current or its own directory.
        let workdir = Path::new(&record[0]);
        assert!(!workdir.exists(), "{record:?}");
        for other in [&bin, &project, &root, &fake.dir.0] {
            assert!(!workdir.starts_with(other), "{record:?}");
        }
        assert_eq!(
            record[1..],
            [
                "scan".to_owned(),
                format!("dir:{}", project.display()),
                "-o".to_owned(),
                "cyclonedx-json".to_owned(),
                "--source-name".to_owned(),
                "project".to_owned(),
                "false".to_owned(),
                "false".to_owned(),
                "unset".to_owned(),
                "unset".to_owned(),
            ]
        );
    }

    #[test]
    fn source_name_of_the_current_directory_is_its_name() {
        let _serial = SERIAL.lock();
        let fake = Fake::with(recording);
        let output = hullmark()
            .current_dir(fake.dir.path("project"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", fake.dir.path("bin").display()),
            )
            .args(["sbom", "generate"])
            .output()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let record = recorded(&fake);
        assert!(record[2].starts_with("dir:/"), "{record:?}");
        assert_eq!(record[6], "project");
    }

    #[test]
    fn offline_turns_off_syft_network_features() {
        let _serial = SERIAL.lock();
        let fake = Fake::with(recording);
        let output = fake.run(&["--offline", "sbom", "generate", "project"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let record = recorded(&fake);
        assert_eq!(
            record[record.len() - 3..],
            ["false".to_owned(), "".to_owned(), "false".to_owned()]
        );
    }

    #[test]
    fn missing_output_directory_fails_before_syft_runs() {
        let _serial = SERIAL.lock();
        let fake = Fake::with(recording);
        let output = fake.run(&["sbom", "generate", "project", "-o", "no/sbom.json"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(text(&output.stderr).contains("directory no does not exist"));
        let output = fake.run(&["sbom", "generate", "project", "-o", "no/"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(text(&output.stderr).contains("choose a file name"));
        assert!(!fake.dir.path("argv.txt").exists());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn prints_to_stdout_without_output_file() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(&cat_fixture());
        let output = fake.run(&["sbom", "generate", "project"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(
            output.stdout,
            std::fs::read(fixture("npm.cdx-1.6.json")).unwrap()
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn existing_output_needs_force() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(&cat_fixture());
        let out = fake.dir.path("sbom.json");
        std::fs::write(&out, "keep").unwrap();
        let output = fake.run(&["sbom", "generate", "project", "-o", "sbom.json"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(text(&output.stderr).contains("--force"));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "keep");
        let output = fake.run(&["sbom", "generate", "project", "-o", "sbom.json", "--force"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_ne!(std::fs::read_to_string(&out).unwrap(), "keep");
        // A symbolic link is never written through: without --force it is
        // an existing file, with --force the link itself is replaced.
        std::os::unix::fs::symlink("target.json", fake.dir.path("link.json")).unwrap();
        let output = fake.run(&["sbom", "generate", "project", "-o", "link.json"]);
        assert_eq!(output.status.code(), Some(2));
        let output = fake.run(&["sbom", "generate", "project", "-o", "link.json", "--force"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert!(!fake.dir.path("target.json").exists());
        assert!(
            std::fs::symlink_metadata(fake.dir.path("link.json"))
                .unwrap()
                .is_file()
        );
    }

    #[test]
    fn failure_shows_escaped_stderr_and_exits_with_3() {
        let _serial = SERIAL.lock();
        let body = "printf 'line 1\\n\\033[31mbad\\033[0m\\n\\033]8;;x\\007\\n::error::injected\\nx ##[error title=t]spoof\\n' >&2\nexit 1";
        let fake = Fake::new(body);
        let output = fake.run(&["sbom", "generate", "project"]);
        assert_eq!(output.status.code(), Some(3));
        let err = text(&output.stderr);
        assert!(!output.stderr.contains(&0x1b), "{err}");
        assert!(!err.lines().any(|l| l.starts_with("::")), "{err}");
        assert!(err.contains("syft exited with code 1"), "{err}");
        assert!(err.contains("  | bad\n"), "{err}");
        assert!(err.contains("  | ::error::injected\n"), "{err}");
        assert!(!err.contains("##["), "{err}");
    }

    #[test]
    fn unusable_temporary_directory_exits_with_3_and_a_hint() {
        let _serial = SERIAL.lock();
        let fake = Fake::with(recording);
        let output = hullmark()
            .current_dir(&fake.dir.0)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", fake.dir.path("bin").display()),
            )
            .env("TMPDIR", fake.dir.path("no-such-tmp"))
            .args(["sbom", "generate", "project"])
            .output()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(output.status.code(), Some(3));
        let err = text(&output.stderr);
        assert!(
            err.contains("cannot create a working directory for syft"),
            "{err}"
        );
        assert!(err.contains("TMPDIR"), "{err}");
        assert!(!fake.dir.path("argv.txt").exists());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn stdout_is_escaped_but_the_same_json() {
        let _serial = SERIAL.lock();
        let doc = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x ##[add-mask]s"}]}"#;
        let fake = Fake::new(&format!("printf '%s' '{doc}'"));
        let output = fake.run(&["sbom", "generate", "project"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), doc.replace("##[", "##\\u005b"));
        // A file gets Syft's bytes unchanged.
        let output = fake.run(&["sbom", "generate", "project", "-o", "s.json"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(
            std::fs::read_to_string(fake.dir.path("s.json")).unwrap(),
            doc
        );
    }

    #[test]
    fn hanging_syft_is_stopped_with_3() {
        let _serial = SERIAL.lock();
        let fake = Fake::new("exec sleep 600");
        let started = std::time::Instant::now();
        let output = fake.run_with_timeout(&["sbom", "generate", "project"], 500);
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        assert_eq!(output.status.code(), Some(3));
        assert!(text(&output.stderr).contains("did not finish"));
    }

    #[test]
    fn output_over_max_size_is_rejected_with_2() {
        let _serial = SERIAL.lock();
        // Never ends on its own: hullmark must stop it after 1 MiB.
        let fake = Fake::new("exec cat /dev/zero");
        let output = fake.run(&[
            "sbom",
            "generate",
            "project",
            "--max-size",
            "1",
            "-o",
            "s.json",
        ]);
        assert_eq!(output.status.code(), Some(2));
        let err = text(&output.stderr);
        assert!(
            err.contains("1048576 bytes") && err.contains("--max-size"),
            "{err}"
        );
        assert!(!fake.dir.path("s.json").exists());
    }

    #[test]
    fn output_that_is_not_an_sbom_exits_with_2() {
        let _serial = SERIAL.lock();
        let fake = Fake::new("echo '{\"bomFormat\": \"CycloneDX\"'");
        let output = fake.run(&["sbom", "generate", "project", "-o", "sbom.json"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(text(&output.stderr).contains("invalid SBOM"));
        assert!(!fake.dir.path("sbom.json").exists());
        let fake = Fake::new("echo '{}'");
        for args in [&["sbom", "generate", "project"][..], &["vulns", "project"]] {
            let output = fake.run(args);
            assert_eq!(output.status.code(), Some(2));
            let err = text(&output.stderr);
            let start = "error: the output of Syft cannot be used: unsupported SBOM: neither";
            assert!(err.starts_with(start), "{err}");
        }
    }

    const GRADLE_WARNING: &str = "the SBOM lacks Gradle dependencies of build.gradle.kts, so `hullmark vulns` cannot check them: Syft needs a gradle.lockfile";

    #[test]
    #[allow(clippy::unwrap_used)]
    fn projects_without_a_lock_file_are_reported() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(ONE_COMPONENT);
        let project = fake.dir.path("project");
        std::fs::write(project.join("build.gradle.kts"), "").unwrap();
        // Also with --quiet, and only on standard error.
        for args in [
            &["sbom", "generate", "project"][..],
            &["sbom", "generate", "project", "-o", "s.json", "--quiet"],
            &["vulns", "project", "--offline", "--cache-dir", "c", "-q"],
        ] {
            let output = fake.run(args);
            let err = text(&output.stderr);
            assert_eq!(output.status.code(), Some(0), "{err}");
            let line = format!("warning: {GRADLE_WARNING}");
            assert_eq!(err.matches(&line).count(), 1, "{err}");
            assert!(!text(&output.stdout).contains("Gradle"));
        }
        // An SBOM file says nothing about the directory it lies in.
        std::fs::copy(fake.dir.path("s.json"), project.join("s.json")).unwrap();
        let output = fake.run(&["vulns", "project/s.json", "--offline", "--cache-dir", "c"]);
        assert!(!text(&output.stderr).contains("Gradle"));
        let lock = "com.example:a:1.0=releaseRuntimeClasspath\nempty=\n";
        std::fs::write(project.join("gradle.lockfile"), lock).unwrap();
        let output = fake.run(&["sbom", "generate", "project"]);
        assert_eq!(text(&output.stderr), "");
    }

    /// Problems found while reading Syft's SBOM are shown with `--quiet` too.
    #[test]
    fn generate_warns_about_skipped_components_with_quiet() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(&ONE_COMPONENT.replace("\"name\":\"a\"", "\"version\":\"1\""));
        let output = fake.run(&["sbom", "generate", "project", "-o", "s.json", "-q"]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(
            text(&output.stderr),
            "warning: skipped a component without a name and without a valid package URL\nwarning: the SBOM lists 1 component, which was skipped\n"
        );
    }

    /// Lock files can hold a password in an address, and Syft copies it.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn generate_warns_about_passwords_in_the_sbom() {
        let _serial = SERIAL.lock();
        let sbom = |components: &str| {
            let doc = format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{components}]}}"#
            );
            format!("echo '{doc}'")
        };
        let plain = r#"{"type":"library","name":"a","version":"1.0.0"}"#;
        let name = r#"{"type":"library","name":"b@https://someone:s3cretpw@h.example/b.tgz"}"#;
        let encoded = r#"{"type":"library","name":"c","purl":"pkg:npm/c@git%2Bhttps:%2F%2Fsomeone:s3cretpw%40h.example%2Fc.git"}"#;
        let end = "an address with a user name, password or token; remove these from the SBOM before you publish it\n";
        for (components, start) in [
            (format!("{plain},{name}"), "warning: 1 component has"),
            (format!("{name},{encoded}"), "warning: 2 components have"),
        ] {
            let fake = Fake::new(&sbom(&components));
            let output = fake.run(&["sbom", "generate", "project", "-o", "s.json", "-q"]);
            assert_eq!(output.status.code(), Some(0));
            let err = text(&output.stderr);
            assert!(err.contains(&format!("{start} {end}")), "{err}");
            assert!(
                !err.contains("s3cretpw") && !err.contains("someone"),
                "{err}"
            );
            // The SBOM is not changed.
            let written = std::fs::read_to_string(fake.dir.path("s.json")).unwrap();
            assert!(written.contains(&components), "{written}");
            let output = fake.run(&["sbom", "generate", "project"]);
            assert!(text(&output.stderr).contains(end));
        }
        let output = Fake::new(&sbom(plain)).run(&["sbom", "generate", "project", "-q"]);
        assert_eq!(text(&output.stderr), "");
    }

    /// The search reads more than the SBOM reader; it must not cost the
    /// user the SBOM.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_failed_search_for_passwords_does_not_stop_generate() {
        let _serial = SERIAL.lock();
        let deep = format!("{}{}", "[".repeat(130), "]".repeat(130));
        for value in ["1e999", &deep] {
            let doc = format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{{"type":"library","name":"a","x":{value}}}]}}"#
            );
            let fake = Fake::new(&format!("echo '{doc}'"));
            let output = fake.run(&["sbom", "generate", "project", "-o", "s.json", "-q"]);
            assert_eq!(output.status.code(), Some(0), "{value}");
            assert_eq!(
                text(&output.stderr),
                "warning: the SBOM could not be searched for passwords in addresses; look for them before you publish it\n"
            );
            let written = std::fs::read_to_string(fake.dir.path("s.json")).unwrap();
            assert_eq!(written.trim_end(), doc);
        }
    }

    /// A report of `vulns` on a directory must not look clean when the SBOM
    /// lacks dependencies.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn vulns_reports_show_what_the_sbom_lacks() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(ONE_COMPONENT);
        std::fs::write(fake.dir.path("project/build.gradle.kts"), "").unwrap();
        for (format, before) in [
            ("json", "\"warnings\": [\n    \""),
            ("markdown", "\n> **Warning:** "),
            ("sarif", "\"text\": \""),
        ] {
            let args = ["--format", format, "vulns", "project", "--offline"];
            let output = fake.run(&[&args[..], &["--cache-dir", "c"]].concat());
            let err = text(&output.stderr);
            assert_eq!(output.status.code(), Some(0), "{err}");
            assert_eq!(err.matches(GRADLE_WARNING).count(), 1, "{format}: {err}");
            // Without the escapes of Markdown.
            let out = text(&output.stdout).replace('\\', "");
            let expected = format!("{before}{GRADLE_WARNING}").replace('\\', "");
            assert_eq!(out.matches(&expected).count(), 1, "{format}: {out}");
        }
    }

    /// Reports are published: they must not hold paths of this machine.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn vulns_reports_do_not_show_the_absolute_path() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(ONE_COMPONENT);
        let project = fake.dir.path("project");
        std::fs::write(project.join("Podfile"), "").unwrap();
        // More levels than are searched; works for root too, unlike a
        // directory without permissions.
        std::fs::create_dir_all(project.join("d/".repeat(30))).unwrap();
        let project = project.to_str().unwrap();
        for format in ["json", "markdown", "sarif"] {
            let args = ["--format", format, "vulns", project, "--offline"];
            let output = fake.run(&[&args[..], &["--cache-dir", "c"]].concat());
            let err = text(&output.stderr);
            assert_eq!(output.status.code(), Some(0), "{err}");
            let out = text(&output.stdout);
            assert!(out.contains("searched only in part"), "{format}: {out}");
            assert!(out.contains("CocoaPods dependencies of Podfile"), "{out}");
            // Also not with the escapes of Markdown.
            let dir = fake.dir.0.file_name().unwrap().to_str().unwrap();
            for out in [&out, &out.replace('\\', "")] {
                assert!(
                    !out.contains(project) && !out.contains(dir),
                    "{format}: {out}"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn npm_projects_give_a_note_about_development_dependencies() {
        let _serial = SERIAL.lock();
        let run = |fake: &Fake, dev: &str, quiet: bool| {
            let mut cmd = fake.command();
            cmd.env("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES", dev);
            cmd.args(["sbom", "generate", "project"]);
            if quiet {
                cmd.arg("--quiet");
            }
            let output = cmd.output().unwrap();
            assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
            text(&output.stderr)
        };
        let note = "note: Syft leaves out npm development dependencies";
        let fake = Fake::new(&cat_fixture());
        assert!(run(&fake, "", false).starts_with(note));
        assert!(run(&fake, "", false).contains("if you use Yarn workspaces"));
        assert_eq!(run(&fake, "true", false), "");
        assert_eq!(run(&fake, "", true), "");
        // With development dependencies only, Syft may list no npm package.
        let fake = Fake::with(|dir| {
            let file = dir.join("dev.txt");
            let var = "$SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES";
            format!("echo \"{var}\" > '{}'\n{ONE_COMPONENT}", file.display())
        });
        assert_eq!(run(&fake, "", false), "");
        std::fs::write(fake.dir.path("project/yarn.lock"), "").unwrap();
        assert!(run(&fake, "", false).starts_with(note));
        // The variable reaches Syft.
        run(&fake, "true", false);
        let seen = std::fs::read_to_string(fake.dir.path("dev.txt")).unwrap();
        assert_eq!(seen, "true\n");
    }

    /// Electron ships with the app, but Syft leaves it out.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_missing_electron_is_in_every_report() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(ONE_COMPONENT);
        let app = r#"{"devDependencies": {"electron": "^22.0.0"}}"#;
        std::fs::write(fake.dir.path("project/package.json"), app).unwrap();
        std::fs::write(fake.dir.path("project/package-lock.json"), "{}").unwrap();
        let warning = "the SBOM lacks Electron, which package.json uses, so `hullmark vulns` cannot check it: it ships with the app, but Syft leaves out npm development dependencies by default. Set the environment variable SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true and run this again. If it is still missing, update the lock file.";
        // It names the variable, so the note about it is left out.
        for quiet in [&[][..], &["-q"]] {
            let output = fake.run(&[&["sbom", "generate", "project"], quiet].concat());
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(text(&output.stderr), format!("warning: {warning}\n"));
        }
        for format in ["json", "markdown", "sarif"] {
            let args = ["--format", format, "vulns", "project", "--offline", "-q"];
            let output = fake.run(&[&args[..], &["--cache-dir", "c"]].concat());
            let err = text(&output.stderr);
            assert_eq!(err.matches(warning).count(), 1, "{format}: {err}");
            // Without the escapes of Markdown.
            let out = text(&output.stdout).replace('\\', "");
            assert_eq!(out.matches(warning).count(), 1, "{format}: {out}");
        }
    }

    /// Advice to set a variable that is already set would not help.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_advice_to_set_a_variable_that_is_set() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(
            r#"echo '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"file","name":"project"}},"components":[{"type":"library","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}]}'"#,
        );
        let app = r#"{"name":"app","version":"1.0.0","devDependencies":{"electron":"^22.0.0"}}"#;
        std::fs::write(fake.dir.path("project/package.json"), app).unwrap();
        std::fs::write(fake.dir.path("project/package-lock.json"), "{}").unwrap();
        for (value, advised) in [("", 2), ("false", 2), ("true", 0), ("1", 0)] {
            // Without cached data the lookup fails, after the warnings.
            let mut cmd = fake.command();
            cmd.env("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES", value);
            cmd.args(["vulns", "project", "--offline", "--cache-dir", "c", "-q"]);
            let err = text(&cmd.output().unwrap().stderr);
            assert!(err.contains("the SBOM lacks Electron, which"), "{err}");
            assert!(err.contains("but no npm dependencies. Any"), "{err}");
            let set = "et the environment variable SYFT_JAVASCRIPT_";
            assert_eq!(err.matches(set).count(), advised, "{value}: {err}");
            assert_eq!(err.matches("pdate the lock file").count(), 2, "{err}");
        }
    }

    /// Another warning about the directory does not hide that the only
    /// package may be the project itself.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_only_package_gives_a_warning_next_to_others() {
        let _serial = SERIAL.lock();
        let fake = Fake::new(
            r#"echo '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"file","name":"project"}},"components":[{"type":"library","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}]}'"#,
        );
        std::fs::write(fake.dir.path("project/build.gradle.kts"), "").unwrap();
        // Without cached data the lookup fails, after the warnings.
        let output = fake.run(&["vulns", "project", "--offline", "--cache-dir", "c", "-q"]);
        let err = text(&output.stderr);
        assert!(err.contains(GRADLE_WARNING), "{err}");
        assert!(
            err.contains("warning: the SBOM lists only one package ("),
            "{err}"
        );
    }

    /// Syft lists the development dependencies of pnpm projects.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn no_note_about_development_dependencies_that_are_listed() {
        let _serial = SERIAL.lock();
        let listed =
            r#"{"type":"library","name":"tool","version":"1.0.0","purl":"pkg:npm/tool@1.0.0"}"#;
        let fake = Fake::new(&format!(
            r#"echo '{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{listed}]}}'"#
        ));
        std::fs::write(fake.dir.path("project/pnpm-lock.yaml"), "").unwrap();
        for (tool, notes) in [("tool", 0), ("other", 1)] {
            let app = format!(r#"{{"devDependencies": {{"{tool}": "1"}}}}"#);
            std::fs::write(fake.dir.path("project/package.json"), app).unwrap();
            let err = text(&fake.run(&["sbom", "generate", "project"]).stderr);
            assert_eq!(err.matches("note: Syft leaves out").count(), notes, "{err}");
        }
        // Of several projects, another one may lack what the SBOM lists.
        std::fs::write(
            fake.dir.path("project/package.json"),
            r#"{"devDependencies": {"tool": "1"}}"#,
        )
        .unwrap();
        std::fs::create_dir(fake.dir.path("project/b")).unwrap();
        std::fs::write(fake.dir.path("project/b/package-lock.json"), "{}").unwrap();
        let err = text(&fake.run(&["sbom", "generate", "project"]).stderr);
        assert!(err.contains("note: Syft leaves out"), "{err}");
    }

    /// What the real Syft writes for projects of these kinds.
    #[test]
    #[ignore = "needs syft in PATH"]
    #[allow(clippy::unwrap_used)]
    fn real_syft_lists_projects_without_their_dependencies() {
        let vulns = |files: &[(&str, &str)], env: &str| {
            let dir = TestDir::new();
            std::fs::create_dir(dir.path("project")).unwrap();
            for (name, content) in files {
                std::fs::write(dir.path("project").join(name), content).unwrap();
            }
            let args = ["sbom", "generate", "project", "-o", "s.json"];
            let output = (hullmark().current_dir(&dir.0))
                .env("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES", env)
                .args(args)
                .output()
                .unwrap();
            let check = ["vulns", "s.json", "--offline", "--cache-dir", "c"];
            let checked = text(&dir.run(&check).stderr);
            (text(&output.stderr), checked)
        };
        let pubspec = "name: a\nversion: 1.0.0\ndependencies:\n  http: ^1.0.0\n";
        let (err, checked) = vulns(&[("pubspec.yaml", pubspec)], "");
        assert!(err.contains("the SBOM lacks Dart"), "{err}");
        assert!(
            checked.contains("lists only Dart or Flutter projects"),
            "{checked}"
        );
        let vcpkg = r#"{"name":"a","version":"1.0.0","dependencies":["curl"]}"#;
        let (err, _) = vulns(&[("vcpkg.json", vcpkg)], "");
        assert!(err.contains("the SBOM lacks vcpkg"), "{err}");
        let lock = r#"{"name":"a","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"a","version":"1.0.0","devDependencies":{"electron":"^22.0.0"}},"node_modules/electron":{"version":"22.0.0","dev":true}}}"#;
        let app = r#"{"name":"a","version":"1.0.0","devDependencies":{"electron":"^22.0.0"}}"#;
        let files = [("package.json", app), ("package-lock.json", lock)];
        let (err, checked) = vulns(&files, "");
        assert!(err.contains("the SBOM lacks Electron"), "{err}");
        assert!(checked.contains("lists only one package"), "{checked}");
        let (err, _) = vulns(&files, "true");
        assert_eq!(err, "wrote 2 components to s.json\n");
    }

    /// The advice in the warning about npm workspaces with development
    /// dependencies only works.
    #[test]
    #[ignore = "needs syft in PATH"]
    #[allow(clippy::unwrap_used)]
    fn real_syft_lists_the_packages_of_npm_workspaces() {
        let dir = TestDir::new();
        std::fs::create_dir_all(dir.path("project/packages/a")).unwrap();
        for (name, content) in [
            (
                "package.json",
                r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"],"devDependencies":{"vite":"^5.0.0"}}"#,
            ),
            (
                "packages/a/package.json",
                r#"{"name":"a","version":"1.0.0"}"#,
            ),
            (
                "package-lock.json",
                r#"{"name":"root","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0.0","workspaces":["packages/*"],"devDependencies":{"vite":"^5.0.0"}},"node_modules/a":{"resolved":"packages/a","link":true},"node_modules/vite":{"version":"5.0.0","dev":true},"packages/a":{"version":"1.0.0"}}}"#,
            ),
        ] {
            std::fs::write(dir.path("project").join(name), content).unwrap();
        }
        for (dev, warned) in [("false", true), ("true", false)] {
            // Without cached data the lookup fails, after the warnings.
            let output = hullmark()
                .current_dir(&dir.0)
                .env("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES", dev)
                .args(["vulns", "project", "--offline", "--cache-dir", "c", "-q"])
                .output()
                .unwrap();
            let err = text(&output.stderr);
            let warning = "warning: the SBOM lists npm packages from this directory, but no";
            assert_eq!(err.contains(warning), warned, "{err}");
        }
    }

    /// The real Syft reads the lock files that the warnings rely on.
    #[test]
    #[ignore = "needs syft in PATH"]
    #[allow(clippy::unwrap_used)]
    fn real_syft_reads_lock_files_only() {
        let nio = "https://github.com/apple/swift-nio.git";
        let cases = [
            (
                "build.gradle",
                "dependencies { implementation 'com.example:a:1.0' }".to_owned(),
                "gradle.lockfile",
                "com.example:a:1.0=runtimeClasspath\nempty=\n".to_owned(),
            ),
            (
                "Podfile",
                "pod 'A', '1.0'".to_owned(),
                "Podfile.lock",
                "PODS:\n  - A (1.0)\n\nDEPENDENCIES:\n  - A (= 1.0)\n\nSPEC CHECKSUMS:\n  A: 3ba7\n".to_owned(),
            ),
            (
                "conanfile.py",
                "class A:\n  requires = 'openssl/1.1.1k'\n".to_owned(),
                "conan.lock",
                r#"{"version":"0.5","requires":["openssl/1.1.1k#aa%1"],"build_requires":[],"python_requires":[]}"#.to_owned(),
            ),
            (
                "Package.swift",
                format!(".package(url: \"{nio}\", from: \"2.0.0\")"),
                "Package.resolved",
                format!(
                    r#"{{"pins":[{{"identity":"swift-nio","kind":"remoteSourceControl","location":"{nio}","state":{{"revision":"abc","version":"2.40.0"}}}}],"version":2}}"#
                ),
            ),
        ];
        for (manifest, declared, lock, locked) in cases {
            let dir = TestDir::new();
            let project = dir.path("project");
            std::fs::create_dir(&project).unwrap();
            std::fs::write(project.join(manifest), declared).unwrap();
            let args = ["sbom", "generate", "project", "-o", "s.json", "--force"];
            let err = text(&dir.run(&args).stderr);
            assert!(err.contains("the SBOM lacks"), "{err}");
            assert!(err.contains("wrote 0 components"), "{err}");
            std::fs::write(project.join(lock), locked).unwrap();
            let err = text(&dir.run(&args).stderr);
            assert_eq!(err, "wrote 1 component to s.json\n");
        }
        // Requirements without exact versions, then an installed package.
        let dir = TestDir::new();
        let args = ["sbom", "generate", "project", "-o", "s.json", "--force"];
        let site = dir.path("project/.venv/lib/python3.13/site-packages/flask-3.0.0.dist-info");
        std::fs::create_dir(dir.path("project")).unwrap();
        std::fs::write(dir.path("project/requirements.txt"), "flask\nsix==1.*\n").unwrap();
        let err = text(&dir.run(&args).stderr);
        assert!(err.contains("the SBOM lacks Python"), "{err}");
        assert!(err.contains("wrote 0 components"), "{err}");
        std::fs::create_dir_all(&site).unwrap();
        let metadata = "Metadata-Version: 2.1\nName: flask\nVersion: 3.0.0\n";
        std::fs::write(site.join("METADATA"), metadata).unwrap();
        let err = text(&dir.run(&args).stderr);
        assert_eq!(err, "wrote 1 component to s.json\n");
    }

    /// The note about Yarn workspaces: `run-time` is needed by a workspace
    /// and by a development tool of the root package.
    #[test]
    #[ignore = "needs syft in PATH"]
    #[allow(clippy::unwrap_used)]
    fn real_syft_misses_run_time_dependencies_in_yarn_workspaces() {
        let dir = TestDir::new();
        std::fs::create_dir_all(dir.path("project/packages/a")).unwrap();
        for (name, content) in [
            (
                "package.json",
                r#"{"name":"root","private":true,"workspaces":["packages/*"],"devDependencies":{"tool":"^1.0.0"}}"#,
            ),
            (
                "packages/a/package.json",
                r#"{"name":"a","version":"1.0.0","dependencies":{"run-time":"^1.0.0"}}"#,
            ),
            (
                "yarn.lock",
                "# yarn lockfile v1\n\n\nrun-time@^1.0.0:\n  version \"1.0.0\"\n\ntool@^1.0.0:\n  version \"1.0.0\"\n  dependencies:\n    run-time \"^1.0.0\"\n",
            ),
        ] {
            std::fs::write(dir.path("project").join(name), content).unwrap();
        }
        for (dev, listed) in [("false", false), ("true", true)] {
            let output = hullmark()
                .current_dir(&dir.0)
                .env("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES", dev)
                .args(["sbom", "generate", "project"])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
            let out = text(&output.stdout);
            assert_eq!(out.contains("pkg:npm/run-time@1.0.0"), listed, "{out}");
        }
    }

    /// Runs the real Syft from `PATH` on a project whose `.syft.yaml` (in
    /// the project and in the current directory) tries to overwrite a file
    /// through `log.file` and to exclude every manifest.
    #[test]
    #[ignore = "needs syft in PATH"]
    #[allow(clippy::unwrap_used)]
    fn real_syft_ignores_project_configuration() {
        let dir = TestDir::new();
        let project = dir.path("project");
        std::fs::create_dir(&project).unwrap();
        let npm = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/projects/npm");
        for name in ["package.json", "package-lock.json"] {
            std::fs::copy(npm.join(format!("{name}.fixture")), project.join(name)).unwrap();
        }
        let victim = dir.path("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let config = format!(
            "log:\n  level: debug\n  file: '{}'\nexclude: ['**/package.json', '**/package-lock.json']\n",
            victim.display()
        );
        std::fs::write(project.join(".syft.yaml"), &config).unwrap();
        std::fs::write(dir.path(".syft.yaml"), &config).unwrap();
        let output = dir.run(&["sbom", "generate", "project", "-o", "sbom.json"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(
            text(&output.stderr).contains("wrote 4 components"),
            "{}",
            text(&output.stderr)
        );
        let sbom = std::fs::read_to_string(dir.path("sbom.json")).unwrap();
        // Both spellings: the target directory may be a symlink.
        let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let real = std::fs::canonicalize(tmp).unwrap();
        for path in [tmp, real.as_path()] {
            assert!(
                !sbom.contains(&*path.to_string_lossy()),
                "absolute path in the SBOM"
            );
        }
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn inspect_does_not_support_sarif() {
    let output = hullmark()
        .args(["--format", "sarif", "sbom", "inspect"])
        .arg(fixture("npm.cdx-1.6.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("`sbom inspect` does not support --format sarif"));
}

#[test]
fn generate_does_not_support_sarif() {
    let dir = TestDir::new();
    let output = dir.run(&["sbom", "generate", ".", "--format", "sarif"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("leave out --format"));
    assert!(text(&output.stderr).contains("`sbom generate` does not support --format sarif"));
}

/// Names of components without a package URL or version are examples in the
/// summary, and warnings quote names: neither may hold a password or a path.
#[test]
fn inspect_shows_no_password_or_local_path() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures");
    let file = std::path::Path::new(root).join("sbom/handwritten/addresses.cdx.json");
    for format in ["table", "markdown", "json"] {
        let out = inspect(&file, format);
        assert!(out.contains("nopurl"), "{format}: {out}");
        assert!(!out.contains("s3cretpw"), "{format}: {out}");
        assert!(!out.contains("someone"), "{format}: {out}");
    }
}
