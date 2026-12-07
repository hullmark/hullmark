//! The built-in CRA rules in `rules/cra/`: they load, cite allowed
//! sources, avoid wording that promises compliance, and `applies_if`
//! gives the intended result for typical sets of answers.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use hullmark_core::RuleSet;
use hullmark_core::rules::{Answers, Applicability, Check, Rule, RuleKind, RuleOrigin};

/// Number of rules in `rules/cra/`. Update it when rules are added or
/// removed, so that a rule cannot disappear unnoticed.
const RULE_COUNT: usize = 45;

/// Hosts that a rule's `source` may point to: EUR-Lex, the EU open data
/// portal and publications of the European Commission.
const SOURCE_HOSTS: &[&str] = &[
    "eur-lex.europa.eu",
    "data.europa.eu",
    "commission.europa.eu",
    "digital-strategy.ec.europa.eu",
];

/// Hosts that rule texts (mostly `notes`) may link to, besides
/// [`SOURCE_HOSTS`]: ENISA's announcement of the single reporting platform.
const TEXT_HOSTS: &[&str] = &["www.enisa.europa.eu"];

#[allow(clippy::unwrap_used)] // Test helper: the built-in rules must load.
fn builtin() -> RuleSet {
    RuleSet::builtin().unwrap()
}

/// The host of an `https` URL.
fn host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    rest.split(['/', '?', '#']).next()
}

/// Every text of a rule that a user can see.
fn texts(rule: &Rule) -> Vec<&str> {
    let mut texts = vec![rule.title.as_str(), rule.summary.as_str()];
    texts.extend(rule.question.as_deref());
    texts.extend(rule.answers.iter().map(|a| a.label.as_str()));
    texts.extend(rule.evidence.iter().map(String::as_str));
    texts.extend(rule.notes.as_deref());
    if let Some(Check::FileContains { text, .. }) = &rule.check {
        texts.push(text);
    }
    texts
}

#[test]
fn all_builtin_rules_load() {
    let set = builtin();
    assert_eq!(set.rules().len(), RULE_COUNT);
    assert!(set.overridden().is_empty());
    let ids: BTreeSet<&str> = set.rules().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), RULE_COUNT, "rule ids are unique");
    for rule in set.rules() {
        assert_eq!(
            set.origin(&rule.id),
            Some(RuleOrigin::Builtin),
            "{}",
            rule.id
        );
        // Every scope question can be answered "Not sure yet".
        if rule.kind == RuleKind::Question && rule.id.starts_with("scope.") {
            let unsure = rule.answers.iter().any(|a| a.id == "unsure");
            assert!(unsure, "{} has no \"unsure\" answer", rule.id);
        }
    }
}

#[test]
fn builtin_rules_cite_allowed_sources() {
    for rule in builtin().rules() {
        let url = &rule.source.url;
        let source_host = host(url).unwrap_or_default();
        assert!(
            SOURCE_HOSTS.contains(&source_host),
            "{}: unexpected source host in {url}",
            rule.id
        );
        for text in texts(rule) {
            assert!(!text.contains("http://"), "{}: plain http link", rule.id);
            for (at, _) in text.match_indices("https://") {
                let link = text.get(at..).unwrap_or_default();
                let link_host = host(link).unwrap_or_default();
                assert!(
                    SOURCE_HOSTS.contains(&link_host) || TEXT_HOSTS.contains(&link_host),
                    "{}: unexpected link host {link_host}",
                    rule.id
                );
            }
        }
    }
}

#[test]
fn builtin_rules_do_not_promise_compliance() {
    // "certified" is allowed: the rules name certification schemes and
    // sector rules ("certified under Regulation (EU) 2018/1139").
    let banned = ["compliant", "compliance", "approved", "guarantee"];
    for rule in builtin().rules() {
        for text in texts(rule) {
            let lower = text.to_lowercase();
            for word in banned {
                assert!(!lower.contains(word), "{}: contains {word:?}", rule.id);
            }
        }
    }
}

fn answers(pairs: &[(&str, &str)]) -> Answers {
    pairs
        .iter()
        .map(|(q, a)| ((*q).to_owned(), (*a).to_owned()))
        .collect()
}

/// A paid app or device made available in the EU by its manufacturer,
/// with new versions after 11 December 2027.
const PAID_EU_PRODUCT: &[(&str, &str)] = &[
    ("scope.digital-element", "yes"),
    ("scope.data-connection", "yes"),
    ("scope.eu-market", "yes"),
    ("scope.commercial-activity", "paid"),
    ("scope.web-only", "no"),
    ("scope.sector-exclusion", "none"),
    ("scope.other-exclusions", "none"),
    ("scope.manufacturer-role", "manufacturer"),
    ("scope.placed-before-2027", "new-versions"),
];

/// `PAID_EU_PRODUCT` with one answer replaced.
fn paid_eu_product_with(question: &str, answer: &str) -> Answers {
    let mut answers = answers(PAID_EU_PRODUCT);
    answers.insert(question.to_owned(), answer.to_owned());
    answers
}

/// The scope questions answered "Not sure yet".
fn all_unsure() -> Answers {
    let mut answers = Answers::new();
    for rule in builtin().rules() {
        if rule.id.starts_with("scope.") && rule.answers.iter().any(|a| a.id == "unsure") {
            answers.insert(rule.id.clone(), "unsure".to_owned());
        }
    }
    answers
}

/// The result of `applies_if` for every rule, grouped by outcome.
fn render(answers: &Answers) -> String {
    let set = builtin();
    let result = set.applicability(answers);
    let mut out = String::from("answers:\n");
    for (question, answer) in answers {
        let _ = writeln!(out, "  {question} = {answer}");
    }
    for (title, outcome) in [
        ("applies", Applicability::Applies),
        ("does not apply", Applicability::NotApplicable),
        ("unknown", Applicability::Unknown),
    ] {
        let ids: Vec<&str> = result
            .iter()
            .filter(|(_, a)| **a == outcome)
            .map(|(id, _)| *id)
            .collect();
        let _ = writeln!(out, "{title} ({}):", ids.len());
        for id in ids {
            let _ = writeln!(out, "  {id}");
        }
    }
    out
}

/// Rules other than the scope and category questions: the obligations.
fn obligations(set: &RuleSet) -> Vec<&str> {
    set.rules()
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| !id.starts_with("scope.") && !id.starts_with("category."))
        .collect()
}

fn assert_all(answers: &Answers, ids: &[&str], expected: Applicability) {
    let set = builtin();
    let result = set.applicability(answers);
    for id in ids {
        assert_eq!(result.get(id), Some(&expected), "{id}");
    }
}

#[test]
fn paid_product_on_the_eu_market() {
    let answers = answers(PAID_EU_PRODUCT);
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Applies);
    insta::assert_snapshot!("paid-eu-product", render(&answers));
}

#[test]
fn pure_saas_is_out_of_scope() {
    let answers = paid_eu_product_with("scope.web-only", "yes");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    insta::assert_snapshot!("saas-only", render(&answers));
}

#[test]
fn not_sure_keeps_obligations() {
    let answers = all_unsure();
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Applies);
    insta::assert_snapshot!("all-unsure", render(&answers));
}

#[test]
fn unanswered_questions_give_unknown() {
    let answers = Answers::new();
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Unknown);
    insta::assert_snapshot!("unanswered", render(&answers));
}

#[test]
fn foss_without_monetisation() {
    let answers = paid_eu_product_with("scope.commercial-activity", "foss-not-monetised");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    assert_all(&answers, &["scope.oss-steward"], Applicability::Applies);
    insta::assert_snapshot!("foss-not-monetised", render(&answers));
}

#[test]
fn not_on_the_eu_market() {
    let answers = paid_eu_product_with("scope.eu-market", "no");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    insta::assert_snapshot!("not-eu-market", render(&answers));
}

#[test]
fn excluded_medical_device() {
    let answers = paid_eu_product_with("scope.sector-exclusion", "medical");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    insta::assert_snapshot!("medical-device", render(&answers));
}

#[test]
fn only_legacy_versions_keep_reporting() {
    let answers = paid_eu_product_with("scope.placed-before-2027", "legacy-only");
    let set = builtin();
    let (reporting, other): (Vec<&str>, Vec<&str>) = obligations(&set)
        .into_iter()
        .partition(|id| id.starts_with("report."));
    assert!(!reporting.is_empty());
    assert_all(&answers, &reporting, Applicability::Applies);
    assert_all(&answers, &other, Applicability::NotApplicable);
    insta::assert_snapshot!("legacy-only", render(&answers));
}
