//! `hullmark check`: reports for different answers, the answers file, the
//! template, overrides and exit codes.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;

const DISCLAIMER_END: &str = "does not by itself show that a product meets the Regulation.";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/check")
}

/// A copy of the fixture project, with a valid `.well-known/security.txt`
/// that expires in about half a year (dates are not part of the report).
struct Project(PathBuf);

// Setup failures in the helpers must fail the test loudly.
#[allow(clippy::unwrap_used)]
impl Project {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cli-check-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".well-known")).unwrap();
        for name in ["SECURITY.md", "README.md"] {
            std::fs::copy(fixtures().join("project").join(name), dir.join(name)).unwrap();
        }
        let project = Self(dir);
        project.write(".well-known/security.txt", &security_txt(180));
        project
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::cargo_bin("hullmark").unwrap();
        cmd.env_remove("NO_COLOR")
            .current_dir(&self.0)
            .arg("check")
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A security.txt that expires in `days` days, in RFC 3339 form.
fn security_txt(days: u64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + days * 86_400;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "Contact: mailto:security@example.com\nExpires: {year:04}-{month:02}-{day:02}T{:02}:00:00Z\n",
        rest / 3600
    )
}

/// The report without backslash escapes and code spans: what is left can
/// act as Markdown.
fn active_markdown(report: &str) -> String {
    let mut out = String::new();
    let mut chars = report.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '`' => {
                chars.find(|c| *c == '`');
            }
            c => out.push(c),
        }
    }
    out
}

fn answers(name: &str) -> String {
    fixtures()
        .join("answers")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn paid_eu_product_with_a_partly_prepared_project() {
    let project = Project::new();
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml")]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let terminal = stdout(&output);
    assert!(terminal.contains("Your answer: \"Not applicable, justified in the risk assessment\". It counts as met only if \"Documented cybersecurity risk assessment\" (risk.assessment-documented) is answered \"Yes\""), "{terminal}");
    assert!(terminal.starts_with("CRA readiness check\n\nHullmark helps you prepare"));
    assert!(terminal.trim_end().ends_with(DISCLAIMER_END));
    assert!(terminal.contains("Score: 5 of 30 applicable rules met (16%)."));
    insta::assert_snapshot!("paid-eu-terminal", terminal);
    let report = project.read("CRA-READINESS.md");
    assert!(report.starts_with("# CRA readiness report\n\n> Hullmark helps you prepare"));
    assert!(report.trim_end().ends_with(DISCLAIMER_END));
    insta::assert_snapshot!("paid-eu-report", report);
    assert!(stderr(&output).contains("wrote CRA-READINESS.md"));
}

#[test]
fn template_answers_keep_every_obligation() {
    let project = Project::new();
    let output = project.run(&["--init-answers", "answers.toml"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let output = project.run(&["--answers", "answers.toml", "--no-report"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!project.path("CRA-READINESS.md").exists());
    let terminal = stdout(&output);
    assert!(terminal.contains("Score: 3 of 30 applicable rules met (10%)."));
    insta::assert_snapshot!("all-unsure-terminal", terminal);
    let output = project.run(&[
        "--answers",
        "answers.toml",
        "--format",
        "markdown",
        "--no-report",
    ]);
    insta::assert_snapshot!("all-unsure-report", stdout(&output));
}

#[test]
fn web_only_service_is_outside_the_checklist() {
    let project = Project::new();
    let output = project.run(&[
        "--answers",
        &answers("saas.toml"),
        "--report",
        "report.md",
        "--fail-under",
        "100",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("\nGaps (0)\n"));
    let report = project.read("report.md");
    assert!(report.contains("Score: none of the 30 scored rules apply, based on your answers."));
    insta::assert_snapshot!("saas-report", report);
}

/// "None of the rules apply" is not the whole answer for an importer.
#[test]
fn an_importer_is_told_about_other_duties() {
    let project = Project::new();
    let paid = std::fs::read_to_string(answers("paid-eu-partial.toml")).unwrap_or_default();
    project.write(
        "importer.toml",
        &paid.replace("role = \"manufacturer\"", "role = \"importer\""),
    );
    let output = project.run(&["--answers", "importer.toml"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    insta::assert_snapshot!("importer-terminal", stdout(&output));
    insta::assert_snapshot!("importer-report", project.read("CRA-READINESS.md"));
}

#[test]
fn empty_files_are_gaps_with_a_fitting_hint() {
    let project = Project::new();
    for name in ["SECURITY.md", "README.md", ".well-known/security.txt"] {
        project.write(name, "\n");
    }
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    for text in [
        "      SECURITY.md: the file is empty\n      hullmark init drafts SECURITY.md",
        "      README.md: the file is empty; it should have a Markdown heading that starts with \"Support period\"",
        "      .well-known/security.txt: the file is empty; it should contain \"Contact:\"\n      hullmark init drafts",
    ] {
        assert!(terminal.contains(text), "{text}: {terminal}");
    }
    // Only for the missing SBOM itself.
    assert_eq!(terminal.matches("hullmark sbom generate").count(), 1);
}

#[test]
fn the_report_says_that_the_policy_text_is_not_checked() {
    let project = Project::new();
    project.write("SECURITY.md", "## Support period\n");
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    for text in [
        "is published (found SECURITY.md; text of the section not checked)\n",
        "disclosure policy (found SECURITY.md; content not checked)\n",
        "point of contact (found .well-known/security.txt)\n",
    ] {
        assert!(terminal.contains(text), "{text}: {terminal}");
    }
}

#[test]
fn a_draft_next_to_the_finished_file_is_a_warning() {
    let project = Project::new();
    project.write("SECURITY.md", "Write to [REPLACE: address].\n");
    project.write(".github/SECURITY.md", "Write to us.\n");
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml")]);
    let terminal = stdout(&output);
    assert!(
        terminal.contains("(found .github/SECURITY.md; content not checked)\n      warning: SECURITY.md: still contains \"[REPLACE:\" placeholders;"),
        "{terminal}"
    );
    let report = project.read("CRA-READINESS.md");
    assert!(
        report.contains("\n  - Warning: `SECURITY.md`: still contains"),
        "{report}"
    );
}

#[test]
fn many_problems_of_a_file_are_counted() {
    let project = Project::new();
    let valid = project.read(".well-known/security.txt");
    let bad = format!("{valid}{}", "x\n".repeat(30_000));
    project.write(".well-known/security.txt", &bad);
    project.write("security.txt", &bad);
    let args = ["--answers", &answers("paid-eu-partial.toml"), "--force"];
    let more = "and 29990 more problems\n";
    let gap = stdout(&project.run(&args));
    assert!(
        gap.contains(&format!("\n      .well-known/security.txt: {more}")),
        "{gap}"
    );
    assert_eq!(gap.matches(more).count(), 2);
    assert!(project.read("CRA-READINESS.md").len() < 100_000);
    project.write("static/.well-known/security.txt", &valid);
    let met = stdout(&project.run(&args));
    assert!(
        met.contains(&format!("\n      warning: security.txt: {more}")),
        "{met}"
    );
    assert_eq!(met.matches(more).count(), 2);
    assert!(project.read("CRA-READINESS.md").len() < 100_000);
}

#[test]
fn a_problem_names_its_file_once() {
    let project = Project::new();
    project.write(
        ".well-known/security.txt",
        "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n",
    );
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    assert!(
        terminal.contains("      .well-known/security.txt: line 2: "),
        "{terminal}"
    );
}

#[test]
fn fail_under_sets_the_exit_code() {
    let project = Project::new();
    let paid = answers("paid-eu-partial.toml");
    for (threshold, code) in [("16", 0), ("17", 1), ("0", 0)] {
        let output = project.run(&["--answers", &paid, "--no-report", "--fail-under", threshold]);
        assert_eq!(output.status.code(), Some(code), "{threshold}");
        assert!(stdout(&output).contains("Score: 5 of 30"));
    }
    for bad in ["101", "-1", "x"] {
        let output = project.run(&["--answers", &paid, "--fail-under", bad]);
        assert_eq!(output.status.code(), Some(2), "{bad}");
    }
}

#[test]
fn drafts_from_init_are_gaps() {
    let project = Project::new();
    project.write(
        "SECURITY.md",
        "Reply within [REPLACE: number] days.\n## Support period\n",
    );
    project.write(".well-known/security.txt", &security_txt(400));
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    assert!(
        terminal.contains("SECURITY.md: still contains \"[REPLACE:\" placeholders;"),
        "{terminal}"
    );
    assert!(
        terminal.contains("Expires is more than a year ahead"),
        "{terminal}"
    );
    assert!(terminal.contains("Score: 3 of 30"), "{terminal}");
}

/// What `check` prints about `vuln.sbom` for different SBOM files, as text
/// and as Markdown.
#[test]
#[allow(clippy::unwrap_used)] // Setup failures must fail the test loudly.
fn sbom_content_decides_the_sbom_rule() {
    let sboms = fixtures().join("../sbom/handwritten");
    let fixture = |name: &str| std::fs::read_to_string(sboms.join(name)).unwrap();
    let good = fixture("minimal.cdx-1.7.json");
    let xml = "<?xml version=\"1.0\"?>\n<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>\n";
    let maven = "<?xml version=\"1.0\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\"/>\n";
    let nested = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}{}]}}"#,
        "{\"name\":\"a\",\"components\":[".repeat(40),
        "]}".repeat(40)
    );
    let product = r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"type":"application","name":"app","bom-ref":"app"}},
"components":[{"type":"application","name":"app","bom-ref":"app"}]}"#;
    let cases = [
        ("empty file", "sbom.json", ""),
        ("empty file that the hint replaces", "sbom.cdx.json", ""),
        ("text", "sbom.json", "hi\n"),
        (
            "no components",
            "sbom.json",
            &fixture("no-components.cdx.json"),
        ),
        ("only the product", "sbom.json", product),
        ("truncated", "sbom.json", &fixture("truncated.cdx.json")),
        ("over a reader limit", "sbom.json", &nested),
        ("unrelated JSON", "sbom.json", "{\"name\": \"app\"}\n"),
        ("Maven XML", "bom.xml", maven),
        ("CycloneDX JSON", "sbom.json", &good),
        (
            "CycloneDX 1.3",
            "sbom.json",
            &good.replace("\"1.7\"", "\"1.3\""),
        ),
        ("CycloneDX XML", "bom.xml", xml),
        ("SPDX 3", "sbom.json", &fixture("spdx-3.json")),
        (
            "SPDX tag-value",
            "sbom.spdx",
            "SPDXVersion: SPDX-2.3\nPackageName: a\n",
        ),
    ];
    let mut out = String::new();
    for (name, path, text) in cases {
        let project = Project::new();
        project.write(path, text);
        let output = project.run(&["--answers", &answers("paid-eu-partial.toml")]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        out.push_str(&format!("== {name}\n"));
        let mut inside = false;
        for line in stdout(&output).lines() {
            inside = line.contains("vuln.sbom:") || inside && line.starts_with("      ");
            if inside {
                out.push_str(&format!("{line}\n"));
            }
        }
        let report = project.read("CRA-READINESS.md");
        let mut lines = report.lines().skip_while(|l| !l.contains("(`vuln.sbom`"));
        let title = lines.next().unwrap_or_default();
        out.push_str(&format!("{title}\n"));
        if title.starts_with('#') {
            for line in lines
                .skip(1)
                .take_while(|l| !l.starts_with("- What the rule asks"))
            {
                out.push_str(&format!("{line}\n"));
            }
        }
    }
    insta::assert_snapshot!("sbom-content", out);
}

#[test]
fn an_sbom_in_utf_16_says_how_to_fix_it() {
    let project = Project::new();
    let bytes: Vec<u8> = "\u{feff}{}"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(std::fs::write(project.path("sbom.json"), bytes).is_ok());
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    assert!(
        terminal.contains(
            "sbom.json: UTF-16 text, which Windows PowerShell 5.1 writes with \">\"; save it as UTF-8\n"
        ),
        "{terminal}"
    );
}

#[test]
fn text_from_an_sbom_is_escaped() {
    let hostile = "<img src=x> ##[error] [a](javascript:x) @someone \\u001b[31m\\n::error::x";
    for sbom in [
        format!(r#"{{"bomFormat":"{hostile}","specVersion":"1.6"}}"#),
        format!(r#"{{"bomFormat":"CycloneDX","specVersion":"{hostile}"}}"#),
        format!(r#"{{"spdxVersion":"{hostile}"}}"#),
    ] {
        let project = Project::new();
        project.write("sbom.json", &sbom);
        let output = project.run(&["--answers", &answers("paid-eu-partial.toml")]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let terminal = stdout(&output);
        let report = project.read("CRA-READINESS.md");
        for text in [&terminal, &report] {
            assert!(text.contains("unsupported SBOM: "), "{text}");
            assert!(text.contains("someone"), "{text}");
            assert!(!text.contains("##[error]"), "{text}");
            assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
            assert!(text.lines().all(|l| !l.trim_start().starts_with("::")));
        }
        let active = active_markdown(&report);
        for raw in ["<img", "[a", "](", "@"] {
            assert!(!active.contains(raw), "{raw}: {active}");
        }
    }
}

#[test]
fn missing_text_and_files_say_what_to_write() {
    let project = Project::new();
    project.write("SECURITY.md", "Support period: until 2031-12.\n");
    std::fs::remove_file(project.path(".well-known/security.txt")).unwrap_or_default();
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    for text in [
        "SECURITY.md: does not have a Markdown heading that starts with \"Support period\" (for example \"## Support period\")",
        "One of them should contain \"Contact:\".",
        "if one of them exists, use --dry-run",
    ] {
        assert!(terminal.contains(text), "{text}: {terminal}");
    }
    for name in ["SECURITY.md", "README.md"] {
        std::fs::remove_file(project.path(name)).unwrap_or_default();
    }
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    let terminal = stdout(&output);
    assert!(
        terminal.contains("One of them should have a Markdown heading that starts with"),
        "{terminal}"
    );
}

#[test]
fn without_answers_and_a_terminal_check_stops() {
    let project = Project::new();
    let output = project.run(&[]);
    assert_eq!(output.status.code(), Some(2));
    let err = stderr(&output);
    assert!(
        err.contains("error: no answers: standard input is not a terminal"),
        "{err}"
    );
    assert!(err.contains("hint: pass --answers FILE"), "{err}");
    assert!(!project.path("CRA-READINESS.md").exists());
}

#[test]
fn invalid_answers_exit_with_2() {
    let project = Project::new();
    for (text, message) in [
        (
            "[answers]\nscope.nope = \"yes\"\n",
            "unknown question `scope.nope`",
        ),
        (
            "[answers]\nvuln.testing = \"maybe\"\n",
            "has no answer `maybe`",
        ),
        (
            "[answers]\nvuln.testing = \"yes\"\nvuln.testing = \"no\"\n",
            "duplicate key",
        ),
        (
            "[answers]\n\"vuln.testing\" = \"yes\"\nvuln.testing = \"no\"\n",
            "answered twice",
        ),
        ("answers = \"yes\"\n", "must be a table"),
    ] {
        project.write("answers.toml", text);
        let output = project.run(&["--answers", "answers.toml"]);
        assert_eq!(output.status.code(), Some(2), "{text}");
        let err = stderr(&output);
        assert!(err.contains(message), "{err}");
        assert!(err.contains("hint: write a template"), "{err}");
    }
    project.write("answers.toml", &"#".repeat(256 * 1024 + 1));
    let output = project.run(&["--answers", "answers.toml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("larger than 256 KiB"));
    let output = project.run(&["--answers", "missing.toml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!project.path("CRA-READINESS.md").exists());
}

#[test]
fn files_are_not_replaced_without_force() {
    let project = Project::new();
    project.write("answers.toml", "keep\n");
    let output = project.run(&["--init-answers", "answers.toml"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(project.read("answers.toml"), "keep\n");
    let output = project.run(&["--init-answers", "answers.toml", "--force"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        project
            .read("answers.toml")
            .contains("\"scope.eu-market\" = \"unsure\"")
    );

    project.write("CRA-READINESS.md", "keep\n");
    let output = project.run(&["--answers", "answers.toml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("already exists"));
    assert_eq!(project.read("CRA-READINESS.md"), "keep\n");
    let output = project.run(&["--answers", "answers.toml", "--force"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        project
            .read("CRA-READINESS.md")
            .starts_with("# CRA readiness report")
    );
}

#[test]
fn the_report_never_replaces_the_answers() {
    let project = Project::new();
    let output = project.run(&["--init-answers", "answers.toml"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let before = project.read("answers.toml");
    for path in ["answers.toml", "./.well-known/../answers.toml"] {
        let args = ["--answers", "answers.toml", "--report", path];
        for args in [&args[..], &[&args[..], &["--force"]].concat()] {
            let output = project.run(args);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            let err = stderr(&output);
            assert!(err.contains("answers.toml is the answers file"), "{err}");
        }
    }
    assert_eq!(project.read("answers.toml"), before);
    // The template and the report are different runs.
    let output = project.run(&["--init-answers", "other.toml", "--report", "report.md"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!project.path("other.toml").exists());
}

/// `-o` means "instead of standard output" in `sbom generate`; `check` has
/// `--report` and points to it.
#[test]
fn output_options_are_errors_that_name_the_report_options() {
    let project = Project::new();
    let paid = answers("paid-eu-partial.toml");
    for (args, option, instead) in [
        (&["-o", "x"][..], "-o <FILE>", "--report"),
        (&["-ox"], "-o <FILE>", "--report"),
        (&["--output", "x"], "--output <FILE>", "--report"),
        (&["--output=x"], "--output <FILE>", "--report"),
        (&["--no-output"], "--no-output", "--no-report"),
    ] {
        let output = project.run(&[&["--answers", &paid], args].concat());
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let err = stderr(&output);
        let message = format!(
            "error: unexpected argument '{option}' found\n\n  tip: a similar argument exists: '{instead}'\n"
        );
        assert!(err.starts_with(&message), "{args:?}: {err}");
        assert!(stdout(&output).is_empty());
    }
    let output = project.run(&["--answers", &paid, "--report", "x", "--no-report"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!project.path("CRA-READINESS.md").exists());
    assert!(!project.path("x").exists());
}

#[test]
fn overrides_are_shown_and_escaped() {
    let project = Project::new();
    std::fs::create_dir_all(project.path("local-rules")).unwrap_or_default();
    std::fs::copy(
        fixtures().join("rules/local.toml"),
        project.path("local-rules/local.toml"),
    )
    .unwrap_or_default();
    // With an answer whose note is hostile too.
    let paid = std::fs::read_to_string(answers("paid-eu-partial.toml")).unwrap_or_default();
    project.write("answers.toml", &format!("{paid}\nlocal.markup = \"no\"\n"));
    let output = project.run(&["--answers", "answers.toml", "--rules-dir", "local-rules"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let terminal = stdout(&output);
    assert!(terminal.contains("Rules from --rules-dir, not part of hullmark (2):"));
    assert!(terminal.contains("  local.markup added by local.toml"));
    assert!(terminal.contains("  vuln.sbom replaced by local.toml"));
    assert!(terminal.lines().all(|l| !l.trim_start().starts_with("::")));
    assert!(!terminal.contains("##[group]"));
    let report = project.read("CRA-READINESS.md");
    assert!(report.contains("- `vuln.sbom` replaced by `local.toml`"));
    let active = active_markdown(&report);
    assert!(active.contains("Title with"), "{active}");
    assert!(active.contains("A note with"), "{active}");
    for raw in [
        "<b", "<script", "<img", "[a", "](", "|", "*this", "&lt", "$", "@", "#123", "www.", "- #",
        "- - ", "- ::",
    ] {
        assert!(!active.contains(raw), "{raw}: {active}");
    }
    let urls: Vec<&str> = active.lines().filter(|l| l.contains("://")).collect();
    assert!(
        urls.iter().all(|l| l.starts_with("- <https://")),
        "{urls:?}"
    );
    // Ordinary punctuation is not escaped.
    assert!(report.contains("- What the rule asks: An SBOM is kept with each release.\n"));
    insta::assert_snapshot!("override-report", report);
    // A rules directory in the project is not read without the flag.
    let output = project.run(&["--answers", &answers("paid-eu-partial.toml"), "--no-report"]);
    assert!(!stdout(&output).contains("--rules-dir"));
}

#[test]
fn json_and_missing_directories_are_usage_errors() {
    let project = Project::new();
    let paid = answers("paid-eu-partial.toml");
    let output = project.run(&["--answers", &paid, "--format", "json"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("does not support --format json"));
    let output = project.run(&["missing-dir", "--answers", &paid]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot check missing-dir"));
}
