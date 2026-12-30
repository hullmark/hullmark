//! `hullmark init`: drafting, overwrite protection, dry run and validation.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use assert_cmd::Command;
use hullmark_core::security_txt;

// Test helpers below may fail loudly: a setup failure must fail the test.
#[allow(clippy::unwrap_used)]
fn hullmark() -> Command {
    let mut cmd = Command::cargo_bin("hullmark").unwrap();
    cmd.env_remove("NO_COLOR");
    cmd
}

/// A fresh directory under Cargo's per-target temp directory, removed on drop.
struct TestDir(PathBuf);

// Setup failures in the helpers must fail the test loudly.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cli-init-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        hullmark()
            .current_dir(&self.0)
            .arg("init")
            .args(args)
            .output()
            .unwrap()
    }

    /// Names in the directory and in `.well-known`, sorted.
    fn entries(&self) -> Vec<String> {
        let mut names = Vec::new();
        for dir in [self.0.clone(), self.path(".well-known")] {
            if let Ok(read) = std::fs::read_dir(&dir) {
                for entry in read {
                    let entry = entry.unwrap();
                    let rel = entry.path().strip_prefix(&self.0).unwrap().to_owned();
                    names.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        names.sort();
        names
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

const FULL: [&str; 8] = [
    "--contact",
    "mailto:security@example.com",
    "--policy-url",
    "https://example.com/SECURITY.md",
    "--languages",
    "en,de",
    "--support-until",
    "2031-12",
];

#[test]
fn writes_both_files_and_prints_the_readme_section() {
    let dir = TestDir::new();
    let output = dir.run(&FULL);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        dir.entries(),
        [".well-known", ".well-known/security.txt", "SECURITY.md"]
    );
    let stdout = text(&output.stdout);
    assert!(stdout.starts_with("\n## Support period\n"), "{stdout}");
    assert!(stdout.contains("the end of December 2031"), "{stdout}");
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("wrote SECURITY.md\nwrote .well-known/security.txt\n"),
        "{stderr}"
    );
    let md = dir.read("SECURITY.md");
    assert!(md.contains("<mailto:security@example.com>"), "{md}");
    assert!(md.contains("| 2031-12 |"), "{md}");
    let txt = dir.read(".well-known/security.txt");
    assert_eq!(security_txt::validate(&txt, SystemTime::now()), []);
    assert!(
        txt.contains("Policy: https://example.com/SECURITY.md\n"),
        "{txt}"
    );
    assert!(txt.contains("Preferred-Languages: en, de\n"), "{txt}");
}

/// `hullmark init -q >> README.md`, also if the README does not end with a
/// line break.
#[test]
fn the_readme_section_can_be_appended() {
    let dir = TestDir::new();
    let section = text(&dir.run(&["-q"]).stdout);
    for readme in ["Text without newline", "Text\n", ""] {
        let readme = format!("{readme}{section}");
        assert!(readme.lines().any(|l| l == "## Support period"), "{readme}");
    }
}

#[test]
fn without_options_leaves_placeholders() {
    let dir = TestDir::new();
    let output = dir.run(&["-q"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stderr), "");
    let txt = dir.read(".well-known/security.txt");
    assert!(txt.contains("Contact: [REPLACE:"), "{txt}");
    // The placeholder contact is the only problem the format check finds.
    let problems = security_txt::validate(&txt, SystemTime::now());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(dir.read("SECURITY.md").contains("[REPLACE:"));
}

#[test]
fn existing_files_are_kept_without_force() {
    let dir = TestDir::new();
    std::fs::write(dir.path("SECURITY.md"), "ours\n").unwrap();
    let output = dir.run(&FULL);
    assert_eq!(output.status.code(), Some(2));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("SECURITY.md already exists"), "{stderr}");
    assert!(
        stderr.contains("hint: pass --dry-run to see the changes, --force to replace the files, or --dir to use another directory"),
        "{stderr}"
    );
    // Nothing is written, not even the other file.
    assert_eq!(dir.read("SECURITY.md"), "ours\n");
    assert_eq!(dir.entries(), ["SECURITY.md"]);

    let output = dir.run(&["--force"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(dir.read("SECURITY.md").starts_with("<!--"));
    // A second run without --force refuses security.txt as well.
    std::fs::remove_file(dir.path("SECURITY.md")).unwrap();
    let output = dir.run(&[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("security.txt already exists"));
    assert_eq!(dir.entries(), [".well-known", ".well-known/security.txt"]);
}

#[test]
fn dry_run_shows_a_diff_and_writes_nothing() {
    let dir = TestDir::new();
    let output = dir.run(&["--dry-run", "--contact", "https://example.com/report"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(dir.entries(), Vec::<String>::new());
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("--- /dev/null\n+++ b/SECURITY.md\n@@ -0,0 +1,"),
        "{stdout}"
    );
    assert!(
        stdout.contains("+++ b/.well-known/security.txt\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("+Contact: https://example.com/report\n"),
        "{stdout}"
    );
    assert!(text(&output.stderr).contains("nothing was written"));

    // An existing file: only the changed lines and their context.
    dir.run(&[]);
    let before = dir.read("SECURITY.md");
    let output = dir.run(&["--dry-run", "--contact", "mailto:sec@example.com"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(dir.read("SECURITY.md"), before);
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("--- a/SECURITY.md\n+++ b/SECURITY.md\n@@ -14,"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "\n+Please report security vulnerabilities privately to <mailto:sec@example.com>.\n"
        ),
        "{stdout}"
    );
    assert!(!stdout.contains("\n-## Supported versions"), "{stdout}");
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("note: SECURITY.md exists; pass --force"),
        "{stderr}"
    );
}

#[test]
fn dry_run_escapes_existing_content() {
    let dir = TestDir::new();
    std::fs::write(
        dir.path("SECURITY.md"),
        "\u{1b}]0;x\u{7}\n::error::injected\n",
    )
    .unwrap();
    let output = dir.run(&["--dry-run"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = text(&output.stdout);
    assert!(!stdout.contains('\u{1b}'), "{stdout}");
    assert!(
        stdout.lines().all(|l| !l.trim_start().starts_with("::")),
        "{stdout}"
    );
}

#[test]
fn invalid_values_exit_with_2_and_are_escaped() {
    let dir = TestDir::new();
    for args in [
        ["--contact", "javascript:alert(1)"],
        ["--contact", "http://example.com/"],
        [
            "--contact",
            "mailto:a@example.com\nPolicy: https://evil.example/",
        ],
        ["--contact", "https://example.com/\u{1b}[2J"],
        ["--policy-url", "mailto:a@example.com"],
        ["--canonical", "https://user@example.com/"],
        ["--languages", "en;de"],
        ["--support-until", "2031-13"],
    ] {
        let output = dir.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = text(&output.stderr);
        assert_eq!(stderr.lines().count(), 2, "{stderr}");
        // Control characters are rejected before the values are parsed.
        let control = args[1].chars().any(char::is_control);
        let start = if control {
            "error: argument 3 "
        } else {
            "error: invalid "
        };
        assert!(stderr.starts_with(start), "{stderr}");
        assert!(!stderr.contains('\u{1b}'), "{stderr}");
        assert_eq!(dir.entries(), Vec::<String>::new());
    }
}

#[test]
fn missing_directory_exits_with_2() {
    let dir = TestDir::new();
    let output = dir.run(&["--dir", "no-such-dir"]);
    assert_eq!(output.status.code(), Some(2));
    std::fs::write(dir.path("file"), "").unwrap();
    let output = dir.run(&["--dir", "file"]);
    assert_eq!(output.status.code(), Some(2));
    std::fs::create_dir(dir.path("site")).unwrap();
    let output = dir.run(&["--dir", "site", "-q"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(dir.path("site/.well-known/security.txt").is_file());
}

#[cfg(unix)]
#[test]
fn force_replaces_symbolic_links_not_their_targets() {
    let dir = TestDir::new();
    std::fs::write(dir.path("victim"), "secret-target-content\n").unwrap();
    std::os::unix::fs::symlink("victim", dir.path("SECURITY.md")).unwrap();
    // A dry run does not read through the link.
    let output = dir.run(&["--dry-run"]);
    assert!(!text(&output.stdout).contains("secret-target-content"));
    assert_eq!(dir.run(&[]).status.code(), Some(2));
    let output = dir.run(&["--force"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(dir.read("victim"), "secret-target-content\n");
    assert!(
        std::fs::symlink_metadata(dir.path("SECURITY.md"))
            .unwrap()
            .is_file()
    );
}

#[cfg(unix)]
#[test]
fn a_linked_well_known_directory_is_refused() {
    let dir = TestDir::new();
    std::fs::create_dir(dir.path("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", dir.path(".well-known")).unwrap();
    let output = dir.run(&["--force"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("is a symbolic link"));
    assert!(!dir.path("SECURITY.md").exists());
    assert!(!dir.path("elsewhere/security.txt").exists());
}

#[test]
fn a_directory_in_place_of_a_file_is_refused() {
    let dir = TestDir::new();
    std::fs::create_dir(dir.path("SECURITY.md")).unwrap();
    let output = dir.run(&["--force"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("not a regular file"));
}

#[test]
fn a_file_named_well_known_is_reported() {
    let dir = TestDir::new();
    std::fs::write(dir.path(".well-known"), "").unwrap();
    let output = dir.run(&[]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("is a file, not a directory"), "{stderr}");
    assert!(stderr.contains("rename or remove it"), "{stderr}");
    assert!(!dir.path("SECURITY.md").exists());
}

#[test]
fn a_past_support_end_gives_a_warning() {
    let dir = TestDir::new();
    let output = dir.run(&["--dry-run", "--support-until", "2001-01"]);
    assert_eq!(output.status.code(), Some(0));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("warning: --support-until 2001-01 is in the past"),
        "{stderr}"
    );
    let output = dir.run(&["--dry-run", "--support-until", "2001-01", "-q"]);
    assert_eq!(
        text(&output.stderr),
        "warning: --support-until 2001-01 is in the past\n"
    );
}

#[cfg(unix)]
#[test]
fn a_failed_second_write_removes_the_first_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new();
    let well_known = dir.path(".well-known");
    std::fs::create_dir(&well_known).unwrap();
    std::fs::set_permissions(&well_known, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Permissions do not stop root; nothing to test then.
    let probe = well_known.join("probe");
    if std::fs::write(&probe, "").is_ok() {
        let _ = std::fs::remove_file(&probe);
        std::fs::set_permissions(&well_known, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let output = dir.run(&[]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert!(!dir.path("SECURITY.md").exists());
    // With --force an existing SECURITY.md is replaced and stays replaced.
    std::fs::write(dir.path("SECURITY.md"), "ours\n").unwrap();
    let output = dir.run(&["--force"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(dir.read("SECURITY.md").starts_with("<!--"));
    std::fs::set_permissions(&well_known, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Writes a policy to `dir/SECURITY.md`; the content must never be shown.
#[allow(clippy::unwrap_used)]
fn add_policy(dir: &TestDir, name: &str) {
    std::fs::create_dir(dir.path(name)).unwrap();
    std::fs::write(dir.path(name).join("SECURITY.md"), "private text\n").unwrap();
}

#[test]
fn a_policy_in_another_directory_gives_a_warning() {
    const GITHUB: &str =
        "warning: there is already a security policy in .github/SECURITY.md; keep only one\n";
    const DOCS: &str =
        "warning: there is already a security policy in docs/SECURITY.md; keep only one\n";
    let dir = TestDir::new();
    assert!(!text(&dir.run(&["--dry-run"]).stderr).contains("warning"));
    add_policy(&dir, "docs");
    let output = dir.run(&["--dry-run"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output.stderr).starts_with(DOCS));
    assert!(!text(&output.stdout).contains("private text"));
    assert!(!dir.path("SECURITY.md").exists());

    add_policy(&dir, ".github");
    let output = dir.run(&[]);
    assert_eq!(output.status.code(), Some(0));
    let stderr = text(&output.stderr);
    let expected = format!("{GITHUB}{DOCS}wrote SECURITY.md\n");
    assert!(stderr.starts_with(&expected), "{stderr}");
    assert!(dir.path("SECURITY.md").exists());
    assert_eq!(dir.read("docs/SECURITY.md"), "private text\n");

    // Notes are hidden, warnings are not.
    let output = dir.run(&["--quiet", "--force"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stderr), format!("{GITHUB}{DOCS}"));
}

/// Other systems often ignore letter case: there it is the same file.
#[cfg(target_os = "linux")]
#[test]
fn a_policy_in_other_letter_case_gives_a_warning() {
    const WARNING: &str = "warning: there is already a security policy in security.md; keep only one, named SECURITY.md, which hullmark check looks for\n";
    let dir = TestDir::new();
    std::fs::write(dir.path("security.md"), "private text\n").unwrap();
    for args in [&["--quiet", "--dry-run"][..], &["-q"], &["-q", "--force"]] {
        let output = dir.run(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert_eq!(text(&output.stderr), WARNING, "{args:?}");
        assert!(!text(&output.stdout).contains("private text"), "{args:?}");
    }
    assert_eq!(dir.read("security.md"), "private text\n");
}

#[test]
fn another_security_txt_gives_a_warning() {
    let dir = TestDir::new();
    let names = [
        "security.txt",
        "public/.well-known/security.txt",
        "static/.well-known/security.txt",
    ];
    for name in names {
        let path = dir.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "private text\n").unwrap();
    }
    let warnings: String = names
        .iter()
        .map(|name| {
            format!("warning: there is already another security.txt: {name}; keep only one\n")
        })
        .collect();
    let output = dir.run(&["--dry-run"]);
    assert_eq!(output.status.code(), Some(0));
    let stderr = text(&output.stderr);
    assert!(stderr.starts_with(&warnings), "{stderr}");
    assert!(!text(&output.stdout).contains("private text"));

    let output = dir.run(&["--quiet"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stderr), warnings);
    // The file that `init` writes itself is not another one.
    std::fs::remove_file(dir.path("security.txt")).unwrap();
    std::fs::remove_dir_all(dir.path("public")).unwrap();
    std::fs::remove_dir_all(dir.path("static")).unwrap();
    assert!(!text(&dir.run(&["--dry-run"]).stderr).contains("warning"));
}

#[test]
fn directories_with_the_names_of_the_files_do_not_count() {
    let dir = TestDir::new();
    std::fs::create_dir_all(dir.path("docs/SECURITY.md")).unwrap();
    std::fs::create_dir_all(dir.path("security.txt")).unwrap();
    assert!(!text(&dir.run(&["--dry-run"]).stderr).contains("warning"));
}

#[cfg(unix)]
#[test]
fn links_to_a_policy_are_not_followed() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new();
    // A link in place of the file counts, even if it leads nowhere.
    std::fs::create_dir(dir.path("docs")).unwrap();
    symlink("missing.md", dir.path("docs/SECURITY.md")).unwrap();
    // A linked directory is not searched.
    add_policy(&dir, "elsewhere");
    symlink("elsewhere", dir.path(".github")).unwrap();
    std::fs::create_dir(dir.path("public")).unwrap();
    std::fs::write(dir.path("elsewhere/security.txt"), "private text\n").unwrap();
    symlink("../elsewhere", dir.path("public/.well-known")).unwrap();
    let stderr = text(&dir.run(&["--dry-run"]).stderr);
    assert_eq!(stderr.matches("warning: ").count(), 1, "{stderr}");
    assert!(
        stderr.contains("policy in docs/SECURITY.md; keep"),
        "{stderr}"
    );
}
