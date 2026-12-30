//! Loading rules from directories: the test rules in
//! `tests/fixtures/rules/` and override directories.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use hullmark_core::rules::{
    Answers, Applicability, Check, MAX_RULE_FILE_SIZE, MAX_RULE_FILES, MAX_RULES, MAX_SBOM_RULES,
    RuleKind, RuleOrigin, Severity,
};
use hullmark_core::{Error, RuleSet};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rules")
        .join(name)
}

/// The built-in rules with the rules from `dir`.
fn with_rules_from(dir: &Path) -> hullmark_core::Result<RuleSet> {
    RuleSet::builtin()?.with_overrides(dir)
}

/// The ids of the rules that are not built in.
fn added_ids(set: &RuleSet) -> Vec<&str> {
    set.rules()
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| matches!(set.origin(id), Some(RuleOrigin::Added { .. })))
        .collect()
}

/// A fresh directory under Cargo's per-target temp directory, removed on drop.
struct TestDir(PathBuf);

// Test helpers: failing to set up the directory must fail the test.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-rules-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Test helper: a wrong result must fail the calling test.
#[allow(clippy::panic)]
fn rules_invalid(result: hullmark_core::Result<RuleSet>) -> (PathBuf, String) {
    match result {
        Err(Error::RulesInvalid { path, message }) => (path, message),
        other => panic!("expected RulesInvalid, got {other:?}"),
    }
}

// Test helper: a broken fixture must fail the calling test.
#[allow(clippy::unwrap_used)]
fn valid_rule(id: &str) -> String {
    std::fs::read_to_string(fixtures("override/local.toml"))
        .unwrap()
        .split("[[rule]]")
        .nth(1)
        .map(|rule| format!("[[rule]]{}", rule.replace("test.security-policy", id)))
        .unwrap()
}

#[test]
fn loads_the_test_rules() {
    let set = with_rules_from(&fixtures("valid")).unwrap();
    assert_eq!(
        added_ids(&set),
        ["test.connected", "test.eu-market", "test.security-policy"]
    );
    let policy = set.get("test.security-policy").unwrap();
    assert_eq!(policy.kind, RuleKind::Check);
    assert_eq!(policy.severity, Severity::High);
    assert!(matches!(&policy.check, Some(Check::FileExists { paths }) if paths.len() == 2));
    assert_eq!(policy.cra_ref[0].to_string(), "Annex I, Part II(5)");
    assert_eq!(set.get("test.eu-market").unwrap().answers.len(), 3);
}

#[test]
fn test_rules_apply_by_answers() {
    use Applicability::{Applies, NotApplicable, Unknown};
    let set = with_rules_from(&fixtures("valid")).unwrap();
    let check = |pairs: &[(&str, &str)], expected: [Applicability; 3]| {
        let answers: Answers = pairs
            .iter()
            .map(|(q, a)| ((*q).to_owned(), (*a).to_owned()))
            .collect();
        let all = set.applicability(&answers);
        let got: Vec<Applicability> = added_ids(&set).into_iter().map(|id| all[id]).collect();
        assert_eq!(got, expected, "{pairs:?}");
    };
    // test.connected, test.eu-market, test.security-policy
    check(&[], [Unknown, Applies, Unknown]);
    check(&[("test.eu-market", "yes")], [Applies, Applies, Applies]);
    check(&[("test.eu-market", "unsure")], [Applies, Applies, Unknown]);
    check(
        &[("test.eu-market", "unsure"), ("test.connected", "yes")],
        [Applies, Applies, Applies],
    );
    check(
        &[("test.eu-market", "unsure"), ("test.connected", "no")],
        [Applies, Applies, NotApplicable],
    );
    check(
        &[("test.eu-market", "no"), ("test.connected", "yes")],
        [NotApplicable, Applies, NotApplicable],
    );
}

#[test]
fn overrides_replace_and_add_rules() {
    let set = with_rules_from(&fixtures("valid"))
        .unwrap()
        .with_overrides(&fixtures("override"))
        .unwrap();
    assert_eq!(set.overridden(), ["test.security-policy"]);
    assert_eq!(
        added_ids(&set),
        ["test.connected", "test.eu-market", "test.extra"]
    );
    let policy = set.get("test.security-policy").unwrap();
    assert_eq!(policy.severity, Severity::Medium);
    assert!(policy.applies_if.is_none());
    assert!(set.get("test.extra").is_some());
    let local = fixtures("override").join("local.toml");
    assert_eq!(
        set.origin("test.security-policy"),
        Some(RuleOrigin::Replaced { file: &local })
    );
    assert_eq!(
        set.origin("test.extra"),
        Some(RuleOrigin::Added { file: &local })
    );
    let questions = fixtures("valid").join("questions.toml");
    assert_eq!(
        set.origin("test.connected"),
        Some(RuleOrigin::Added { file: &questions })
    );
}

#[test]
fn overrides_are_validated_against_the_whole_set() {
    let dir = TestDir::new();
    let rule = valid_rule("test.new").replace(
        "kind = \"check\"",
        "kind = \"check\"\napplies_if = { all = [{ question = \"test.connected\", in = [\"maybe\"] }] }",
    );
    dir.write("a.toml", rule);
    let err = with_rules_from(&fixtures("valid"))
        .unwrap()
        .with_overrides(&dir.0)
        .unwrap_err();
    assert!(
        matches!(&err, Error::RuleInvalid { id, .. } if id == "test.new"),
        "{err}"
    );
    assert!(err.to_string().contains("no answer `maybe`"), "{err}");
}

#[test]
fn duplicate_ids_in_an_override_directory_are_rejected() {
    let dir = TestDir::new();
    dir.write("a.toml", valid_rule("x"));
    dir.write("b.toml", valid_rule("x"));
    let err = with_rules_from(&dir.0).unwrap_err();
    assert!(matches!(&err, Error::RuleInvalid { path, .. } if path.ends_with("b.toml")));
    assert!(err.to_string().contains("a.toml"), "{err}");
}

#[test]
fn only_toml_files_are_read() {
    let dir = TestDir::new();
    dir.write("a.toml", valid_rule("x"));
    dir.write("README.md", "not a rule");
    dir.write("b.toml.bak", "not toml");
    std::fs::create_dir(dir.0.join("sub")).unwrap();
    dir.write("sub/c.toml", "not toml");
    std::fs::create_dir(dir.0.join("d.toml")).unwrap();
    dir.write(".#a.toml", "editor lock file");
    dir.write(".hidden.toml", "not toml");
    dir.write("UPPER.TOML", valid_rule("y"));
    let set = with_rules_from(&dir.0).unwrap();
    assert_eq!(added_ids(&set), ["x", "y"]);
}

#[test]
fn rejects_missing_directories_and_files() {
    let dir = TestDir::new();
    let err = with_rules_from(&dir.0.join("nope")).unwrap_err();
    assert!(
        matches!(err, Error::RulesDir { reason, .. } if reason.contains("does not exist")),
        "{err}"
    );
    let file = dir.write("a.toml", valid_rule("x"));
    let err = with_rules_from(&file).unwrap_err();
    assert!(
        matches!(err, Error::RulesDir { reason, .. } if reason == "not a directory"),
        "{err}"
    );
}

/// Writes `files` files of 16 rules each, with ids `<prefix><n>`.
fn write_many_rules(dir: &TestDir, prefix: &str, files: usize) -> usize {
    for f in 0..files {
        let text: String = (0..16)
            .map(|r| valid_rule(&format!("{prefix}{f}-{r}")))
            .collect();
        dir.write(&format!("{f}.toml"), text);
    }
    files * 16
}

#[test]
fn rejects_more_than_max_rules_in_one_directory() {
    let dir = TestDir::new();
    let count = write_many_rules(&dir, "x", MAX_RULES / 16 + 1);
    assert!(count > MAX_RULES && count / 16 <= MAX_RULE_FILES);
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("more than 1000 rules"), "{msg}");
}

#[test]
fn rejects_more_than_max_rules_together() {
    let first = TestDir::new();
    let second = TestDir::new();
    write_many_rules(&first, "a", MAX_RULES / 32 + 1);
    write_many_rules(&second, "b", MAX_RULES / 32 + 1);
    let set = with_rules_from(&first.0).unwrap();
    let (path, msg) = rules_invalid(set.with_overrides(&second.0));
    assert!(msg.contains("more than 1000 rules"), "{msg}");
    assert_eq!(path, second.0);
}

#[test]
fn a_replaced_question_that_breaks_a_built_in_rule_is_named() {
    let rest = "title = \"T\"\nsummary = \"S\"\nseverity = \"low\"\n\
                cra_ref = [{ article = 13 }]\n\
                source = { url = \"https://example.com/\", retrieved = \"2026-12-01\" }\n";
    let question = "kind = \"question\"\nquestion = \"Q?\"\n\
                    answers = [{ id = \"yes\", label = \"Yes\" }, { id = \"no\", label = \"No\" }]\n";
    let check = "kind = \"check\"\ncheck = { type = \"file_exists\", paths = [\"a.md\"] }\n";
    for (kind, expected) in [
        (question, "has no answer `unsure`"),
        (check, "which is not a question"),
    ] {
        let dir = TestDir::new();
        let text = format!("[[rule]]\nid = \"scope.digital-element\"\n{kind}{rest}");
        let file = dir.write("mine.toml", text);
        let error = with_rules_from(&dir.0).unwrap_err();
        assert!(
            matches!(
                &error,
                Error::RuleInvalid { path, id, message }
                    if *path == file
                        && id == "scope.digital-element"
                        && message.starts_with("the built-in rule `")
                        && message.contains(expected)
            ),
            "{error}"
        );
    }
    // A mistake in the condition of the user's own rule.
    let dir = TestDir::new();
    let condition =
        "applies_if = { all = [{ question = \"scope.digital-element\", in = [\"maybe\"] }] }\n";
    let file = dir.write(
        "mine.toml",
        format!("[[rule]]\nid = \"own.rule\"\n{check}{condition}{rest}"),
    );
    let error = with_rules_from(&dir.0).unwrap_err();
    assert!(
        matches!(&error, Error::RuleInvalid { path, id, .. } if *path == file && id == "own.rule"),
        "{error}"
    );
}

#[test]
fn rejects_more_than_max_sbom_rules() {
    let sbom_rule = |id: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\ntitle = \"T\"\nsummary = \"S\"\nkind = \"check\"\n\
             check = {{ type = \"sbom\", paths = [\"sbom.json\"] }}\nseverity = \"low\"\n\
             cra_ref = [{{ article = 13 }}]\n\
             source = {{ url = \"https://example.com/\", retrieved = \"2026-12-01\" }}\n"
        )
    };
    let dir = TestDir::new();
    // The built-in rule `vuln.sbom` counts, unless it is replaced.
    let mut text: String = (1..MAX_SBOM_RULES)
        .map(|n| sbom_rule(&format!("x{n}")))
        .collect();
    text.push_str(&sbom_rule("vuln.sbom"));
    dir.write("a.toml", &text);
    assert!(with_rules_from(&dir.0).is_ok());
    dir.write("b.toml", sbom_rule("one-more"));
    let (path, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(
        msg.contains("more than 16 rules with an `sbom` check"),
        "{msg}"
    );
    assert_eq!(path, dir.0);
}

#[test]
fn rejects_directories_with_too_many_entries() {
    let dir = TestDir::new();
    for n in 0..=4096 {
        dir.write(&format!("{n}.txt"), "");
    }
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("more than 4096 entries"), "{msg}");
}

#[cfg(unix)]
#[test]
fn error_messages_escape_file_names() {
    let dir = TestDir::new();
    let name = "a\n::error::x##[error]\u{1b}[2J.toml";
    dir.write(name, "[[rule]]\nid = 1\n");
    let err = with_rules_from(&dir.0).unwrap_err();
    let text = err.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(
        !text.contains("##[") && text.contains("a\\n::error::x"),
        "{text}"
    );
    dir.write(name, valid_rule("x"));
    dir.write("b.toml", valid_rule("x"));
    let text = with_rules_from(&dir.0).unwrap_err().to_string();
    assert!(text.contains("already used in"), "{text}");
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(!text.contains("##["), "{text}");
}

#[test]
fn rejects_large_files_and_too_many_files() {
    let dir = TestDir::new();
    let mut big = valid_rule("x");
    big.push_str(&"#".repeat(MAX_RULE_FILE_SIZE as usize));
    dir.write("big.toml", big);
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("larger than 256 KiB"), "{msg}");

    let dir = TestDir::new();
    for n in 0..=MAX_RULE_FILES {
        dir.write(&format!("{n}.toml"), valid_rule(&format!("x{n}")));
    }
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("more than 64 rule files"), "{msg}");
}

#[test]
fn deeply_nested_files_are_errors_not_crashes() {
    let dir = TestDir::new();
    let depth = (MAX_RULE_FILE_SIZE as usize - 100) / 2;
    for nested in [
        format!("x = {}{}", "[".repeat(depth), "]".repeat(depth)),
        format!("x = {}", "{ a = ".repeat(depth / 6)),
    ] {
        dir.write("a.toml", nested);
        rules_invalid(with_rules_from(&dir.0));
    }
}

#[test]
fn rejects_non_utf8_files() {
    let dir = TestDir::new();
    dir.write("a.toml", b"[[rule]]\nid = \"\xff\"\n");
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("UTF-8"), "{msg}");
}

#[cfg(unix)]
#[test]
fn symbolic_links_to_rule_files_are_rejected() {
    let dir = TestDir::new();
    let target = dir.write("rule.txt", valid_rule("x"));
    std::os::unix::fs::symlink(&target, dir.0.join("link.toml")).unwrap();
    let (_, msg) = rules_invalid(with_rules_from(&dir.0));
    assert!(msg.contains("symbolic link"), "{msg}");
}

#[test]
fn builtin_rules_load() {
    let set = RuleSet::builtin().unwrap();
    assert!(set.overridden().is_empty());
    let builtin = set.rules().len();
    let set = set.with_overrides(&fixtures("valid")).unwrap();
    assert_eq!(set.rules().len(), builtin + 3);
    assert!(set.overridden().is_empty());
}
