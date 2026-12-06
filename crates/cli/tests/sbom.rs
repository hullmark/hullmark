//! `hullmark sbom inspect`.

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
    let cases: [(&[&str], &str); 4] = [
        (&["sbom", "inspect", "missing.json"], "file not found"),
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
