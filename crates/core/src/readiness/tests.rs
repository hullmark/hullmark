//! Unit tests of the answers file and the score. Checks of files in a
//! repository are tested in `tests/readiness.rs`.

use std::path::Path;

use super::*;
use crate::error::Error;

#[allow(clippy::unwrap_used)] // Test helper: the built-in rules must load.
fn builtin() -> RuleSet {
    RuleSet::builtin().unwrap()
}

fn parse(text: &str) -> crate::Result<Answers> {
    parse_answers(text, Path::new("answers.toml"), &builtin())
}

// Test helper: a wrong result must fail the calling test.
#[allow(clippy::panic)]
fn error(text: &str) -> String {
    match parse(text) {
        Err(e @ Error::AnswersInvalid { .. }) => e.to_string(),
        other => panic!("expected an answers error, got {other:?}"),
    }
}

#[test]
fn reads_dotted_and_quoted_ids() {
    let answers = parse(
        "[answers]\nscope.eu-market = \"yes\"\n\"scope.web-only\" = \"no\"\n\"scope\".data-connection = \"unsure\"\n",
    )
    .unwrap();
    let pairs: Vec<(&str, &str)> = answers
        .iter()
        .map(|(q, a)| (q.as_str(), a.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("scope.data-connection", "unsure"),
            ("scope.eu-market", "yes"),
            ("scope.web-only", "no"),
        ]
    );
    assert!(parse("").unwrap().is_empty());
    assert!(parse("[answers]\n").unwrap().is_empty());
    let table = parse("[answers.scope]\neu-market = \"no\"\n").unwrap();
    assert_eq!(table.get("scope.eu-market").map(String::as_str), Some("no"));
}

#[test]
fn unsure_leaves_questions_without_that_answer_unanswered() {
    let answers = parse("[answers]\nvuln.testing = \"unsure\"\n").unwrap();
    assert!(answers.is_empty());
    let answers = parse("[answers]\nscope.eu-market = \"unsure\"\n").unwrap();
    assert_eq!(
        answers.get("scope.eu-market").map(String::as_str),
        Some("unsure")
    );
}

#[test]
fn rejects_unknown_questions_and_answers() {
    let msg = error("[answers]\nscope.nope = \"yes\"\n");
    assert!(msg.contains("unknown question `scope.nope`"), "{msg}");
    // A check is not a question.
    let msg = error("[answers]\nvuln.sbom = \"yes\"\n");
    assert!(msg.contains("unknown question `vuln.sbom`"), "{msg}");
    let msg = error("[answers]\nvuln.testing = \"maybe\"\n");
    assert!(
        msg.contains("has no answer `maybe`; expected one of: yes, partial, no, unsure"),
        "{msg}"
    );
    let msg = error("[answers]\nscope.eu-market = \"maybe\"\n");
    assert!(msg.ends_with("expected one of: yes, no, unsure"), "{msg}");
}

#[test]
fn rejects_repeated_keys() {
    let msg = error("[answers]\nscope.eu-market = \"yes\"\nscope.eu-market = \"no\"\n");
    assert!(msg.contains("duplicate key"), "{msg}");
    let msg = error("[answers]\n\"scope.eu-market\" = \"yes\"\nscope.eu-market = \"no\"\n");
    assert!(msg.contains("`scope.eu-market` is answered twice"), "{msg}");
}

#[test]
fn rejects_other_shapes() {
    let msg = error("answers = 1\n");
    assert!(msg.contains("must be a table"), "{msg}");
    let msg = error("version = 1\n[answers]\n");
    assert!(msg.contains("unknown key `version`"), "{msg}");
    let msg = error("[answers]\nscope.eu-market = true\n");
    assert!(msg.contains("must be a string"), "{msg}");
    let msg = error("[answers]\nscope.eu-market = [\"yes\"]\n");
    assert!(msg.contains("must be a string"), "{msg}");
    let msg = error("[answers\n");
    assert!(msg.contains("line 1"), "{msg}");
    // Untrusted text in messages is escaped.
    let msg = error("[answers]\n\"a\\u001b[2J\" = \"yes\"\n");
    assert!(!msg.contains('\u{1b}'), "{msg}");
    // Deep nesting is refused, by the parser or by the length of ids.
    let deep = format!("[answers]\n{} = \"yes\"\n", vec!["a"; 40].join("."));
    let msg = error(&deep);
    assert!(msg.contains("must be a string"), "{msg}");
    let deeper = format!("[answers]\n{} = \"yes\"\n", vec!["a"; 1000].join("."));
    let msg = error(&deeper);
    assert!(msg.contains("recursion"), "{msg}");
}

#[test]
fn template_lists_every_question_and_parses() {
    let rules = builtin();
    let template = answers_template(&rules);
    for rule in rules.rules() {
        let line = format!("\n\"{}\" = \"unsure\"\n", rule.id);
        assert_eq!(
            template.contains(&line),
            rule.kind == RuleKind::Question,
            "{}",
            rule.id
        );
    }
    // All scope questions come first.
    let ids: Vec<&str> = template.lines().filter(|l| l.starts_with('"')).collect();
    let scope = ids.iter().filter(|l| l.starts_with("\"scope.")).count();
    assert!(scope > 5);
    assert!(
        ids[..scope].iter().all(|l| l.starts_with("\"scope.")),
        "{ids:?}"
    );
    assert!(ids[0].starts_with("\"scope.digital-element\""));
    let answers = parse(&template).unwrap();
    assert!(answers.values().all(|a| a == UNSURE));
    let unsure_options = rules
        .rules()
        .iter()
        .filter(|r| r.answers.iter().any(|a| a.id == UNSURE))
        .count();
    assert_eq!(answers.len(), unsure_options);
    insta::assert_snapshot!(template.lines().take(16).collect::<Vec<_>>().join("\n"));
}

fn report(gaps: usize, met: usize, unknown: usize) -> Report<'static> {
    static RULE: std::sync::OnceLock<Option<Rule>> = std::sync::OnceLock::new();
    let rule = RULE
        .get_or_init(|| builtin().get("vuln.testing").cloned())
        .as_ref();
    let Some(rule) = rule else {
        return Report {
            gaps: Vec::new(),
            met: Vec::new(),
            unknown: Vec::new(),
            not_applicable: 0,
            context: Vec::new(),
            notes: Vec::new(),
        };
    };
    let item = |status: Status| Item { rule, status };
    Report {
        gaps: (0..gaps).map(|_| item(Status::NotAnswered)).collect(),
        met: (0..met)
            .map(|_| item(Status::MetByAnswer("yes".to_owned())))
            .collect(),
        unknown: vec![rule; unknown],
        not_applicable: 0,
        context: Vec::new(),
        notes: Vec::new(),
    }
}

#[test]
fn percent_counts_unknown_rules_as_not_met() {
    assert_eq!(report(0, 0, 0).percent(), 100);
    assert_eq!(report(1, 1, 0).percent(), 50);
    assert_eq!(report(1, 1, 2).percent(), 25);
    assert_eq!(report(0, 0, 3).percent(), 0);
    // Rounded down: 199 of 200 is not 100 %.
    assert_eq!(report(1, 199, 0).percent(), 99);
    let r = report(2, 3, 4);
    assert_eq!((r.met_count(), r.applicable_count()), (3, 5));
}
