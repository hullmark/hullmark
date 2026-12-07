//! Loading rules from directories: the test rules in
//! `tests/fixtures/rules/` and override directories.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use hullmark_core::rules::{
    Answers, Applicability, Check, MAX_RULE_FILE_SIZE, MAX_RULE_FILES, RuleKind, Severity,
};
use hullmark_core::{Error, RuleSet};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rules")
        .join(name)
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
    let set = RuleSet::load_dir(&fixtures("valid")).unwrap();
    let ids: Vec<&str> = set.rules().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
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
    let set = RuleSet::load_dir(&fixtures("valid")).unwrap();
    let check = |pairs: &[(&str, &str)], expected: [Applicability; 3]| {
        let answers: Answers = pairs
            .iter()
            .map(|(q, a)| ((*q).to_owned(), (*a).to_owned()))
            .collect();
        let got: Vec<Applicability> = set.applicability(&answers).into_values().collect();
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
    let set = RuleSet::load_dir(&fixtures("valid"))
        .unwrap()
        .with_overrides(&fixtures("override"))
        .unwrap();
    assert_eq!(set.overridden(), ["test.security-policy"]);
    assert_eq!(set.rules().len(), 4);
    let policy = set.get("test.security-policy").unwrap();
    assert_eq!(policy.severity, Severity::Medium);
    assert!(policy.applies_if.is_none());
    assert!(set.get("test.extra").is_some());
}

#[test]
fn overrides_are_validated_against_the_whole_set() {
    let dir = TestDir::new();
    let rule = valid_rule("test.new").replace(
        "kind = \"check\"",
        "kind = \"check\"\napplies_if = { all = [{ question = \"test.connected\", in = [\"maybe\"] }] }",
    );
    dir.write("a.toml", rule);
    let err = RuleSet::load_dir(&fixtures("valid"))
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
    let err = RuleSet::load_dir(&dir.0).unwrap_err();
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
    assert_eq!(RuleSet::load_dir(&dir.0).unwrap().rules().len(), 1);
}

#[test]
fn rejects_missing_directories_and_files() {
    let dir = TestDir::new();
    let (_, msg) = rules_invalid(RuleSet::load_dir(&dir.0.join("nope")));
    assert!(msg.contains("does not exist"), "{msg}");
    let file = dir.write("a.toml", valid_rule("x"));
    let (_, msg) = rules_invalid(RuleSet::load_dir(&file));
    assert!(msg.contains("not a directory"), "{msg}");
    std::fs::create_dir(dir.0.join("d.toml")).unwrap();
    let (path, msg) = rules_invalid(RuleSet::load_dir(&dir.0));
    assert!(
        path.ends_with("d.toml") && msg.contains("not a regular file"),
        "{msg}"
    );
}

#[test]
fn rejects_large_files_and_too_many_files() {
    let dir = TestDir::new();
    let mut big = valid_rule("x");
    big.push_str(&"#".repeat(MAX_RULE_FILE_SIZE as usize));
    dir.write("big.toml", big);
    let (_, msg) = rules_invalid(RuleSet::load_dir(&dir.0));
    assert!(msg.contains("larger than 256 KiB"), "{msg}");

    let dir = TestDir::new();
    for n in 0..=MAX_RULE_FILES {
        dir.write(&format!("{n}.toml"), valid_rule(&format!("x{n}")));
    }
    let (_, msg) = rules_invalid(RuleSet::load_dir(&dir.0));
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
        rules_invalid(RuleSet::load_dir(&dir.0));
    }
}

#[test]
fn rejects_non_utf8_files() {
    let dir = TestDir::new();
    dir.write("a.toml", b"[[rule]]\nid = \"\xff\"\n");
    let (_, msg) = rules_invalid(RuleSet::load_dir(&dir.0));
    assert!(msg.contains("UTF-8"), "{msg}");
}

#[cfg(unix)]
#[test]
fn symbolic_links_to_rule_files_are_rejected() {
    let dir = TestDir::new();
    let target = dir.write("rule.txt", valid_rule("x"));
    std::os::unix::fs::symlink(&target, dir.0.join("link.toml")).unwrap();
    let (_, msg) = rules_invalid(RuleSet::load_dir(&dir.0));
    assert!(msg.contains("symbolic link"), "{msg}");
}

#[test]
fn builtin_rules_load() {
    let set = RuleSet::builtin().unwrap();
    assert!(set.overridden().is_empty());
    let set = set.with_overrides(&fixtures("valid")).unwrap();
    assert_eq!(set.rules().len(), 3);
}
