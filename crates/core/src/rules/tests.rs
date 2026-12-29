//! Unit tests of rule parsing, validation and evaluation.

use std::path::Path;

use super::load::{EMBEDDED, Entries, add, build, parse};
use super::validate::{date_days, today};
use super::{Answers, Applicability, RuleSet};
use super::{Place, RuleOrigin};
use crate::error::{Error, Result};

const SOURCE: &str = "cra_ref = [{ article = 13 }]\nsource = { url = \"https://eur-lex.europa.eu/eli/reg/2024/2847/oj\", retrieved = \"2026-12-01\" }\nseverity = \"high\"\n";

/// A valid question rule with answers `yes` and `no`, plus `extra` lines.
fn question(id: &str, extra: &str) -> String {
    format!(
        "[[rule]]\nid = \"{id}\"\ntitle = \"T\"\nsummary = \"S\"\nkind = \"question\"\nquestion = \"Q?\"\nanswers = [{{ id = \"yes\", label = \"Yes\" }}, {{ id = \"no\", label = \"No\" }}]\n{SOURCE}{extra}\n"
    )
}

/// A valid check rule plus `extra` lines.
fn check(id: &str, extra: &str) -> String {
    format!(
        "[[rule]]\nid = \"{id}\"\ntitle = \"T\"\nsummary = \"S\"\nkind = \"check\"\ncheck = {{ type = \"file_exists\", paths = [\"SECURITY.md\"] }}\n{SOURCE}{extra}\n"
    )
}

/// Loads each text as a separate file.
fn load(files: &[&str]) -> Result<RuleSet> {
    let mut entries = Entries::new();
    for (n, text) in files.iter().enumerate() {
        let path = Path::new("test").join(format!("{n}.toml"));
        let rules = parse(&path, text, true)?;
        add(&mut entries, &Place::file(path), rules)?;
    }
    build(entries, Vec::new(), Path::new("test"))
}

// Test helper: a wrong result must fail the calling test.
#[allow(clippy::panic)]
fn error(files: &[&str]) -> String {
    match load(files) {
        Err(e @ (Error::RuleInvalid { .. } | Error::RulesInvalid { .. })) => e.to_string(),
        other => panic!("expected a rule error, got {other:?}"),
    }
}

fn answers(pairs: &[(&str, &str)]) -> Answers {
    pairs
        .iter()
        .map(|(q, a)| ((*q).to_owned(), (*a).to_owned()))
        .collect()
}

#[test]
fn accepts_valid_rules() {
    let set = load(&[&question("q", ""), &check("c", "notes = \"n\"")]).unwrap();
    let ids: Vec<&str> = set.rules().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["c", "q"]);
    assert_eq!(set.get("q").unwrap().answers.len(), 2);
    assert!(set.overridden().is_empty());
}

#[test]
fn records_where_rules_come_from() {
    let mut entries = Entries::new();
    let builtin = Path::new("rules/cra/a.toml");
    let rules = parse(builtin, &question("q", ""), false).unwrap();
    add(&mut entries, &Place::builtin(builtin.to_path_buf()), rules).unwrap();
    let set = build(entries, Vec::new(), Path::new("rules/cra")).unwrap();
    assert_eq!(set.origin("q"), Some(RuleOrigin::Builtin));
    assert_eq!(set.origin("nope"), None);
}

#[test]
fn rejects_rules_without_a_source() {
    for source in [
        "",
        "source = { url = \"https://eur-lex.europa.eu\" }",
        "source = { retrieved = \"2026-12-01\" }",
    ] {
        let text = question("q", "").replace(SOURCE, "")
            + "cra_ref = [{ article = 13 }]\nseverity = \"high\"\n"
            + source;
        let msg = error(&[&text]);
        assert!(
            msg.contains("source") || msg.contains("url") || msg.contains("retrieved"),
            "{msg}"
        );
    }
}

#[test]
fn rejects_bad_sources() {
    for (url, date) in [
        ("http://eur-lex.europa.eu/x", "2026-12-01"),
        ("https://", "2026-12-01"),
        ("https://user@example.com/", "2026-12-01"),
        ("https://localhost/", "2026-12-01"),
        ("https://example.com/a b", "2026-12-01"),
        ("https://ex\u{e4}mple.com/", "2026-12-01"),
        ("https://example.com/", "2026-02-30"),
        ("https://example.com/", "2026-13-01"),
        ("https://example.com/", "1999-01-01"),
        ("https://example.com/", "26-12-01"),
        ("https://example.com/", "2999-01-01"),
        ("https://.", "2026-12-01"),
        ("https://../", "2026-12-01"),
        ("https://-.-", "2026-12-01"),
        ("https://a..b/", "2026-12-01"),
        ("https://-a.com/", "2026-12-01"),
        ("https://a-.com/", "2026-12-01"),
        ("https://a.com./", "2026-12-01"),
        ("https://a.com:443/", "2026-12-01"),
    ] {
        let text = question("q", "").replace(
            "https://eur-lex.europa.eu/eli/reg/2024/2847/oj\", retrieved = \"2026-12-01",
            &format!("{url}\", retrieved = \"{date}"),
        );
        let msg = error(&[&text]);
        assert!(msg.contains("source."), "{url} {date}: {msg}");
    }
    let leap = question("q", "").replace("2026-12-01", "2024-02-29");
    load(&[&leap]).unwrap();
    let ok = question("q", "").replace("eur-lex.europa.eu", "a-b.x1.example");
    load(&[&ok]).unwrap();
    let future = question("q", "").replace("2026-12-01", "2999-01-01");
    assert!(error(&[&future]).contains("in the future"));
}

#[test]
fn counts_days_like_the_calendar() {
    assert_eq!(date_days("2000-01-01"), Some(10_957));
    assert_eq!(date_days("2024-02-29"), Some(19_782));
    assert_eq!(date_days("2024-03-01"), Some(19_783));
    assert_eq!(date_days("2026-12-31"), Some(20_818));
    assert_eq!(date_days("2026-02-29"), None);
}

#[test]
fn tomorrow_is_not_in_the_future_but_the_day_after_is() {
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;
    // Find dates by counting: `date_days` is checked above.
    let date = |days: u64| {
        let mut probe = String::new();
        'search: for year in 2000..3000 {
            for month in 1..=12 {
                for day in 1..=31 {
                    let text = format!("{year:04}-{month:02}-{day:02}");
                    if date_days(&text) == Some(i64::try_from(days).unwrap()) {
                        probe = text;
                        break 'search;
                    }
                }
            }
        }
        probe
    };
    // Files may use dates up to tomorrow. If midnight UTC passes before the
    // load, the loader's today is one day later: tomorrow still loads and
    // today + 3 is still in the future.
    let tomorrow = question("q", "").replace("2026-12-01", &date(today + 1));
    load(&[&tomorrow]).unwrap();
    let later = question("q", "").replace("2026-12-01", &date(today + 3));
    assert!(error(&[&later]).contains("in the future"));
    // Built-in rules do not depend on the clock.
    let path = Path::new("rules/cra/a.toml");
    let soon = question("q", "").replace("2026-12-01", &date(today + 10));
    let mut entries = Entries::new();
    let rules = parse(path, &soon, false).unwrap();
    add(&mut entries, &Place::builtin(path.to_path_buf()), rules).unwrap();
    build(entries, Vec::new(), Path::new("rules/cra")).unwrap();
    assert!(error(&[&soon]).contains("in the future"));
}

#[test]
fn rejects_unknown_fields() {
    for text in [
        question("q", "colour = \"red\""),
        question("q", "").replace("label = \"Yes\"", "label = \"Yes\", score = 1"),
        check("c", "").replace("paths = [", "glob = true, paths = ["),
        question("q", "").replace("article = 13", "article = 13, recital = 1"),
        format!("version = 1\n{}", question("q", "")),
    ] {
        let msg = error(&[&text]);
        assert!(msg.contains("unknown field"), "{msg}");
    }
}

#[test]
fn rejects_duplicate_ids() {
    let msg = error(&[&question("q", ""), &check("q", "")]).replace('\\', "/");
    assert!(msg.contains("already used in test/0.toml"), "{msg}");
    let both = question("q", "") + &question("q", "");
    assert!(error(&[&both]).contains("already used"));
    let answer = question("q", "").replace("id = \"no\"", "id = \"yes\"");
    assert!(error(&[&answer]).contains("listed twice"));
}

#[test]
fn rejects_bad_ids() {
    for id in ["", "Q", "a_b", "-a", "a.", "x y", &"a".repeat(65)] {
        let msg = error(&[&question(id, "")]);
        assert!(msg.contains("`id`"), "{id}: {msg}");
    }
}

#[test]
fn checks_kind_specific_fields() {
    let with_check = question("q", "check = { type = \"file_exists\", paths = [\"a\"] }");
    assert!(error(&[&with_check]).contains("only allowed when `kind` is \"check\""));
    let with_question = check("c", "question = \"Q?\"");
    assert!(error(&[&with_question]).contains("only allowed when `kind` is \"question\""));
    let no_check = check("c", "").replace("check = {", "# {");
    assert!(error(&[&no_check]).contains("needs `check`"));
    let one_answer = question("q", "").replace(", { id = \"no\", label = \"No\" }", "");
    assert!(error(&[&one_answer]).contains("at least 2"));
    let bad_type = check("c", "").replace("file_exists", "command");
    assert!(error(&[&bad_type]).contains("unknown variant"));
    let check_met_by = check("c", "met_by = [\"yes\"]");
    assert!(error(&[&check_met_by]).contains("only allowed when `kind` is \"question\""));
}

#[test]
fn checks_answer_notes() {
    let with = |note: &str| {
        question("q", "").replace(
            "label = \"Yes\"",
            &format!("label = \"Yes\", note = \"{note}\""),
        )
    };
    let set = load(&[&with(&"n".repeat(4000))]).unwrap();
    let answers = &set.get("q").unwrap().answers;
    assert_eq!(answers[0].note.as_deref().map(str::len), Some(4000));
    assert_eq!(answers[1].note, None);
    let msg = error(&[&with(&"n".repeat(4001))]);
    assert!(
        msg.contains("`answers.note` is longer than 4000 characters"),
        "{msg}"
    );
    assert!(error(&[&with(" ")]).contains("`answers.note` is empty"));
    let typo = question("q", "").replace("label = \"Yes\"", "label = \"Yes\", notes = \"n\"");
    assert!(error(&[&typo]).contains("unknown field `notes`"));
}

#[test]
fn checks_met_by() {
    let set = load(&[&question("q", "met_by = [\"yes\"]")]).unwrap();
    assert_eq!(set.get("q").unwrap().met_by, ["yes"]);
    let unknown = question("q", "met_by = [\"maybe\"]");
    assert!(error(&[&unknown]).contains("no answer `maybe`"));
    let many = format!("met_by = [{}]", vec!["\"yes\""; 17].join(", "));
    assert!(error(&[&question("q", &many)]).contains("more than 16"));
    let requires = |q: &str, a: &str| {
        format!(
            "met_by = [\"yes\"]\nmet_by_requires = {{ yes = {{ question = \"{q}\", in = [\"{a}\"] }} }}"
        )
    };
    let set = load(&[&question("q", &requires("r", "yes")), &question("r", "")]).unwrap();
    let condition = &set.get("q").unwrap().met_by_requires["yes"];
    assert_eq!(
        (condition.question.as_str(), condition.answers.as_slice()),
        ("r", &["yes".to_owned()][..])
    );
    let msg = error(&[&question("q", &requires("nope", "yes"))]);
    assert!(
        msg.contains("refers to `nope`, which is not a question"),
        "{msg}"
    );
    let msg = error(&[&question("q", &requires("r", "maybe")), &question("r", "")]);
    assert!(msg.contains("has no answer `maybe`"), "{msg}");
    let msg = error(&[&question("q", &requires("q", "yes"))]);
    assert!(msg.contains("refers to the question itself"), "{msg}");
    let twice = "met_by = [\"yes\", \"yes\"]";
    assert!(error(&[&question("q", twice)]).contains("`yes` is listed twice"));
    let twice_in = "met_by = [\"yes\"]\nmet_by_requires = { yes = { question = \"r\", in = [\"no\", \"no\"] } }";
    let msg = error(&[&question("q", twice_in), &question("r", "")]);
    assert!(msg.contains("`no` is listed twice"), "{msg}");
    let empty_in = "met_by = [\"yes\"]\nmet_by_requires = { yes = { question = \"r\", in = [] } }";
    let msg = error(&[&question("q", empty_in), &question("r", "")]);
    assert!(msg.contains("at least 1"), "{msg}");
    let on_check = check(
        "c",
        "met_by_requires = { yes = { question = \"r\", in = [\"yes\"] } }",
    );
    let msg = error(&[&on_check, &question("r", "")]);
    assert!(
        msg.contains("only allowed when `kind` is \"question\""),
        "{msg}"
    );
    let not_met =
        "met_by = [\"yes\"]\nmet_by_requires = { no = { question = \"r\", in = [\"yes\"] } }";
    let msg = error(&[&question("q", not_met), &question("r", "")]);
    assert!(msg.contains("`no` is not listed in `met_by`"), "{msg}");
}

#[test]
fn rejects_unsafe_check_paths() {
    for path in [
        "/etc/passwd",
        "../x",
        "a/../b",
        "a//b",
        "./a",
        "a\\\\b",
        "*.md",
        "a b",
        "",
    ] {
        let text = check("c", "").replace("SECURITY.md", path);
        let msg = error(&[&text]);
        assert!(msg.contains("check.paths"), "{path}: {msg}");
    }
    let contains = check("c", "").replace(
        "type = \"file_exists\"",
        "type = \"file_contains\", text = \"Contact:\"",
    );
    load(&[&contains]).unwrap();
    let sbom = check("c", "").replace("file_exists", "sbom");
    load(&[&sbom]).unwrap();
    assert!(error(&[&sbom.replace("SECURITY.md", "../a")]).contains("check.paths"));
    let with_text = sbom.replace("type =", "text = \"t\", type =");
    assert!(error(&[&with_text]).contains("text"));
}

#[test]
fn checks_cra_references() {
    for (reference, ok) in [
        ("{ article = 71, paragraph = 2, point = \"a\" }", true),
        ("{ annex = \"VIII\", part = \"I\" }", true),
        ("{ article = 72 }", false),
        ("{ article = 0 }", false),
        ("{ annex = \"IX\" }", false),
        ("{ annex = \"i\" }", false),
        ("{ article = 1, annex = \"I\" }", false),
        ("{ article = 1, part = \"I\" }", false),
        ("{ paragraph = 1 }", false),
        ("{ article = 1, point = \"a\" }", false),
        ("{ article = 1, paragraph = 1, point = \"aa\" }", false),
        ("{ article = 1, paragraph = 0 }", false),
    ] {
        let text = question("q", "").replace("{ article = 13 }", reference);
        assert_eq!(load(&[&text]).is_ok(), ok, "{reference}");
    }
    let empty = question("q", "").replace("[{ article = 13 }]", "[]");
    assert!(error(&[&empty]).contains("cra_ref"));
    let set = load(&[&question("q", "").replace(
        "{ article = 13 }",
        "{ article = 14, paragraph = 2, point = \"a\" }, { annex = \"I\", part = \"II\", paragraph = 5 }",
    )])
    .unwrap();
    let refs: Vec<String> = set.rules()[0]
        .cra_ref
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(refs, ["Article 14(2)(a)", "Annex I, Part II(5)"]);
}

#[test]
fn rejects_control_and_invisible_characters() {
    for bad in ["\\u001b[31m", "\\n::error::x", "\\u202e", "\\u200b", "\\r"] {
        for field in [
            "title = \"T",
            "summary = \"S",
            "question = \"Q?",
            "label = \"Yes",
            "note = \"N",
        ] {
            let text = question("q", "")
                .replace("label = \"Yes\"", "label = \"Yes\", note = \"N\"")
                .replace(field, &format!("{field}{bad}"));
            let msg = error(&[&text]);
            assert!(msg.contains("control or invisible"), "{field} {bad}: {msg}");
        }
        let notes = question("q", &format!("notes = \"a{bad}\""));
        assert!(error(&[&notes]).contains("`notes`"));
        let evidence = check("c", &format!("evidence = [\"a{bad}\"]"));
        assert!(error(&[&evidence]).contains("`evidence`"));
    }
    for bad in ["\\u0007", "\\n", "\\u2800", "\\u180b"] {
        let text = check("c", "").replace(
            "type = \"file_exists\"",
            &format!("type = \"file_contains\", text = \"a{bad}\""),
        );
        assert!(error(&[&text]).contains("`check.text`"), "{bad}");
    }
    let blank = question("q", "").replace("title = \"T\"", "title = \"  \"");
    assert!(error(&[&blank]).contains("`title` is empty"));
}

#[test]
fn error_messages_escape_rule_text() {
    let id = "x\\u001b]0;t\\u0007\\n::error::y";
    let msg = error(&[&question(id, "")]);
    assert!(!msg.chars().any(char::is_control), "{msg:?}");
    let reference = question(
        "q",
        "applies_if = { all = [{ question = \"a\", in = [\"\\u001b\"] }] }",
    );
    let msg = error(&[&reference]);
    assert!(!msg.chars().any(char::is_control), "{msg:?}");
}

#[test]
fn checks_applies_if_references() {
    let q = question("q", "");
    for (condition, expected) in [
        (
            "{ all = [{ question = \"nope\", in = [\"yes\"] }] }",
            "`nope`, which is not a question",
        ),
        (
            "{ all = [{ question = \"c\", in = [\"yes\"] }] }",
            "`c`, which is not a question",
        ),
        (
            "{ all = [{ question = \"q\", in = [\"maybe\"] }] }",
            "has no answer `maybe`",
        ),
        ("{ all = [{ question = \"q\", in = [] }] }", "at least 1"),
        ("{ all = [] }", "exactly one of `all` and `any`"),
        ("{}", "exactly one of `all` and `any`"),
        (
            "{ all = [{ question = \"q\", in = [\"yes\"] }], any = [{ question = \"q\", in = [\"no\"] }] }",
            "exactly one of `all` and `any`",
        ),
        ("{ none = [] }", "unknown field"),
        (
            "{ all = [{ question = \"q\", in = [\"yes\"], not = true }] }",
            "unknown field",
        ),
    ] {
        let rule = check("d", &format!("applies_if = {condition}"));
        let msg = error(&[&q, &check("c", ""), &rule]);
        assert!(msg.contains(expected), "{condition}: {msg}");
    }
}

#[test]
fn rejects_cycles() {
    let cond =
        |q: &str| format!("applies_if = {{ all = [{{ question = \"{q}\", in = [\"yes\"] }}] }}");
    let own = question("a", &cond("a"));
    assert!(error(&[&own]).contains("cycle"));
    let msg = error(&[
        &question("a", &cond("c")),
        &question("b", &cond("a")),
        &question("c", &cond("b")),
        &question("z", &cond("a")),
        &question("0", ""),
    ]);
    assert!(msg.contains("cycle"), "{msg}");
    assert!(!msg.contains("`z`"), "names a rule on the cycle: {msg}");
}

#[test]
fn evaluates_applies_if() {
    use Applicability::{Applies, NotApplicable, Unknown};
    let cond = |kind: &str, parts: &[(&str, &str)]| {
        let list: Vec<String> = parts
            .iter()
            .map(|(q, a)| format!("{{ question = \"{q}\", in = [\"{a}\"] }}"))
            .collect();
        format!("applies_if = {{ {kind} = [{}] }}", list.join(", "))
    };
    let set = load(&[
        &question("a", ""),
        &question("b", &cond("all", &[("a", "yes")])),
        &check("all", &cond("all", &[("a", "yes"), ("b", "yes")])),
        &check("any", &cond("any", &[("a", "no"), ("b", "yes")])),
        &check("plain", ""),
    ])
    .unwrap();
    type Case<'a> = (&'a [(&'a str, &'a str)], [Applicability; 5]);
    let cases: [Case; 7] = [
        // a, all, any, b, plain
        (&[], [Applies, Unknown, Unknown, Unknown, Applies]),
        (
            &[("a", "yes")],
            [Applies, Unknown, Unknown, Applies, Applies],
        ),
        (
            &[("a", "yes"), ("b", "yes")],
            [Applies, Applies, Applies, Applies, Applies],
        ),
        (
            &[("a", "yes"), ("b", "no")],
            [Applies, NotApplicable, NotApplicable, Applies, Applies],
        ),
        // `b` does not apply, so its answer does not count.
        (
            &[("a", "no"), ("b", "yes")],
            [Applies, NotApplicable, Applies, NotApplicable, Applies],
        ),
        (
            &[("a", "no")],
            [Applies, NotApplicable, Applies, NotApplicable, Applies],
        ),
        // Answers that are not options, and unknown questions, are ignored.
        (
            &[("a", "maybe"), ("zzz", "yes")],
            [Applies, Unknown, Unknown, Unknown, Applies],
        ),
    ];
    for (given, expected) in cases {
        let result = set.applicability(&answers(given));
        let got: Vec<Applicability> = result.values().copied().collect();
        assert_eq!(got, expected, "{given:?}");
    }
}

#[test]
fn rejects_files_without_rules_and_bad_toml() {
    assert!(error(&["# nothing\n"]).contains("missing field `rule`"));
    assert!(error(&["rule = []\n"]).contains("no `[[rule]]` tables"));
    let msg = error(&["[[rule]]\nid = \"q\"\nid = \"r\"\n"]);
    assert!(msg.contains("line 3"), "{msg}");
    let date = question("q", "").replace("retrieved = \"2026-12-01\"", "retrieved = 2026-12-01");
    assert_eq!(
        load(&[&date]).unwrap().rules()[0].source.retrieved,
        "2026-12-01"
    );
    for value in ["2026-12-01T10:00:00Z", "10:00:00", "20261201", "[]"] {
        let text = question("q", "").replace("\"2026-12-01\"", value);
        let msg = error(&[&text]);
        assert!(
            msg.contains("retrieved") || msg.contains("expected a date"),
            "{msg}"
        );
    }
}

fn schema_md() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/schema.md");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn schema_examples_are_valid() {
    let schema = schema_md();
    let files: Vec<&str> = schema
        .split("```toml\n")
        .skip(1)
        .filter_map(|block| block.split("```").next())
        .filter(|block| block.starts_with("[[rule]]"))
        .collect();
    assert_eq!(files.len(), 1);
    let set = load(&files).unwrap();
    assert_eq!(set.rules().len(), 2);
    // The `applies_if` fragment uses the same syntax.
    let fragment = schema
        .split("```toml\napplies_if")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    let rule = files[0].replace(
        "applies_if = { any = [{ question = \"example.eu-market\", in = [\"yes\", \"unsure\"] }] }",
        &format!("applies_if{fragment}"),
    );
    let connected = question("example.connected", "");
    let set = load(&[&rule, &connected]).unwrap();
    assert!(
        set.get("example.security-policy")
            .unwrap()
            .applies_if
            .is_some()
    );
}

/// The keys serde expects, taken from its "unknown field" message.
fn expected_keys(text: &str) -> Vec<String> {
    // Parsed directly: `error` shortens long messages.
    let body = text.trim_start_matches("[[rule]]\n");
    let err = toml::from_str::<super::Rule>(body).unwrap_err();
    let msg = err.message();
    assert!(msg.contains("unknown field `zzz`"), "{msg}");
    let list = msg.split("expected ").nth(1).unwrap_or_default();
    let keys: Vec<String> = list
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(keys.len() > 1, "{msg}");
    keys
}

#[test]
fn schema_documents_every_key() {
    let schema = schema_md();
    for key in expected_keys(&question("q", "zzz = 1")) {
        assert!(schema.contains(&format!("| `{key}` |")), "rule key {key}");
    }
    for text in [
        question("q", "").replace("label = \"Yes\"", "label = \"Yes\", zzz = 1"),
        question("q", "").replace("article = 13", "article = 13, zzz = 1"),
        question("q", "").replace("retrieved", "zzz = 1, retrieved"),
        check("c", "applies_if = { zzz = [] }"),
        check("c", "")
            .replace("paths = [", "zzz = 1, text = \"t\", paths = [")
            .replace("file_exists", "file_contains"),
        check(
            "c",
            "applies_if = { all = [{ question = \"q\", in = [\"yes\"], zzz = 1 }] }",
        ),
    ] {
        for key in expected_keys(&text) {
            assert!(schema.contains(&format!("`{key}`")), "key {key}");
        }
    }
    for kind in ["question", "check", "high", "medium", "low"] {
        assert!(schema.contains(&format!("`\"{kind}\"`")), "{kind}");
    }
    for check in ["file_exists", "file_contains", "sbom"] {
        assert!(schema.contains(&format!("| `\"{check}\"` |")), "{check}");
    }
}

#[test]
fn embedded_rules_match_the_rules_directory() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/cra");
    // `include_str!` follows symbolic links, so only regular files may be
    // embedded.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(kind.is_file() && !kind.is_symlink(), "{:?}", entry.path());
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".toml"))
        .collect();
    on_disk.sort();
    let mut embedded: Vec<String> = EMBEDDED.iter().map(|(n, _)| (*n).to_owned()).collect();
    embedded.sort();
    assert_eq!(embedded, on_disk, "update `embedded!` in rules/load.rs");
    let set = RuleSet::builtin().unwrap();
    assert_eq!(set.rules().len(), set.applicability(&Answers::new()).len());
    // The loader does not check the dates of built-in rules; this does.
    let today = today().unwrap();
    for rule in set.rules() {
        let days = date_days(&rule.source.retrieved).unwrap();
        assert!(days <= today, "{} was retrieved in the future", rule.id);
    }
}
