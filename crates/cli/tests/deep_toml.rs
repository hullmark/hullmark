//! TOML files with values thousands of levels deep end in an ordinary
//! error, also where the main thread has a stack of 1 MiB, as on Windows.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Most keys in a dotted key, and most inline tables in each other, that
/// the parser accepts.
const KEYS: usize = 79;
const TABLES: usize = 80;

/// The deepest value the parser accepts, under `key` in the table `header`.
/// `name` is the key used on every level.
fn deep(header: &str, key: &str, name: &str) -> String {
    let dotted = vec![name; KEYS].join(".");
    let first = vec![name; KEYS - 1].join(".");
    format!(
        "{header}\n{key}.{first}={{{}{name}=\"x\"{}",
        format!("{dotted}={{").repeat(TABLES - 1),
        "}".repeat(TABLES)
    )
}

/// Runs hullmark in an empty directory with `file` in it.
// A setup failure must fail the test.
#[allow(clippy::unwrap_used)]
fn run(test: &str, file: &str, text: &str, args: &[&str]) -> Output {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("deep-toml-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join(file);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, text).unwrap();
    let output = with_small_stack(Path::new(env!("CARGO_BIN_EXE_hullmark")))
        .args(args)
        .current_dir(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    output
}

#[cfg(unix)]
fn with_small_stack(program: &Path) -> Command {
    let mut command = Command::new("sh");
    command
        .args(["-c", "ulimit -s 1024 && exec \"$0\" \"$@\""])
        .arg(program);
    command
}

#[cfg(not(unix))]
fn with_small_stack(program: &Path) -> Command {
    Command::new(program)
}

/// The error must come from hullmark, not from the parser's own limits:
/// then the whole depth was read.
fn assert_error(output: &Output, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{}: {stderr}", output.status);
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn configuration_file() {
    let text = deep("", "cache_dir", "a");
    let output = run("config", "hullmark.toml", &text, &["sbom", "inspect", "x"]);
    assert_error(&output, "`cache_dir` is not supported");
}

#[test]
fn answers_file() {
    // Empty keys keep the question id short, so that every level is visited.
    let text = deep("", "answers", "\"\"");
    let args = ["check", "--answers", "answers.toml"];
    let output = run("answers", "answers.toml", &text, &args);
    assert_error(&output, "unknown question ``");
}

#[test]
fn rule_files() {
    let args = ["check", "--rules-dir", "rules", "--answers", "x"];
    for (test, header, key, message) in [
        (
            "rule-date",
            "[[rule]]\n[rule.source]",
            "retrieved",
            "expected a date",
        ),
        (
            "rule-check",
            "[[rule]]\n[rule.check]\ntype=\"file_exists\"",
            "x",
            "unknown field `x`",
        ),
    ] {
        let output = run(test, "rules/deep.toml", &deep(header, key, "a"), &args);
        assert_error(&output, message);
    }
}
