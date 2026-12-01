//! Exit codes of the `hullmark` binary. See `docs/exit-codes.md`.

// Test-only crate: helpers outside `#[test]` functions may fail loudly.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use assert_cmd::Command;

fn hullmark() -> Command {
    let mut cmd = Command::cargo_bin("hullmark").unwrap();
    cmd.env_remove("NO_COLOR");
    cmd
}

/// A fresh, empty directory under the system temp directory.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hullmark-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn with_config(name: &str, text: &str) -> Self {
        let dir = Self::new(name);
        std::fs::write(dir.0.join("hullmark.toml"), text).unwrap();
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stderr(output: &std::process::Output) -> String {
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
    let inner = stdout
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(")\n"))
        .unwrap_or_else(|| panic!("unexpected version: {stdout}"));
    let (commit, date) = inner.split_once(' ').unwrap();
    assert!(
        commit == "unknown"
            || (commit.len() == 12 && commit.bytes().all(|b| b.is_ascii_hexdigit())),
        "{stdout}"
    );
    let date_ok = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    assert!(date == "unknown" || date_ok, "{stdout}");
}

#[test]
fn usage_errors_exit_with_2() {
    hullmark().arg("--no-such-flag").assert().code(2);
    hullmark()
        .args(["check", "--format", "sarif"])
        .assert()
        .code(2);
    hullmark().args(["check", "-q", "-v"]).assert().code(2);
    // Without a subcommand the help goes to stderr as a usage error.
    hullmark().assert().code(2);
}

#[test]
fn stubs_exit_with_2_and_a_hint() {
    let dir = TempDir::new("stubs");
    for name in ["check", "sbom", "vulns", "init"] {
        let output = hullmark()
            .current_dir(&dir.0)
            .args([name, "--offline", "--no-color", "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let err = stderr(&output);
        assert!(
            err.contains(&format!("`{name}` is not implemented yet")),
            "{err}"
        );
        assert!(err.contains("hint: "), "{err}");
    }
}

#[test]
fn valid_config_file_is_accepted() {
    let dir = TempDir::with_config("valid", "format = \"markdown\"\noffline = true\n");
    let output = hullmark()
        .current_dir(&dir.0)
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("not implemented yet"));
}

#[test]
fn broken_config_file_exits_with_2() {
    let dir = TempDir::with_config("broken", "format = \n");
    let output = hullmark()
        .current_dir(&dir.0)
        .arg("check")
        .output()
        .unwrap();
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
    let dir = TempDir::with_config("unknown-key", "colour = true\n");
    let output = hullmark()
        .current_dir(&dir.0)
        .arg("vulns")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(err.contains("hullmark.toml"), "{err}");
    assert!(err.contains("colour"), "{err}");
}

#[test]
fn missing_explicit_config_exits_with_2() {
    let dir = TempDir::new("missing");
    let output = hullmark()
        .current_dir(&dir.0)
        .args(["check", "--config", "other.toml"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("other.toml not found"));
}

#[test]
fn unreadable_config_exits_with_3() {
    // A directory named like the configuration file cannot be read.
    let dir = TempDir::new("is-a-dir");
    std::fs::create_dir(dir.0.join("hullmark.toml")).unwrap();
    hullmark().current_dir(&dir.0).arg("check").assert().code(3);
}
