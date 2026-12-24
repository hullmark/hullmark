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
/// [`SOURCE_HOSTS`]: ENISA pages on the single reporting platform.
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
    texts.extend(rule.answers.iter().filter_map(|a| a.note.as_deref()));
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

/// Every obligation question is scored (`met_by`); scope and category
/// questions are not.
#[test]
fn obligation_questions_say_which_answers_are_met() {
    for rule in builtin().rules() {
        let context = rule.id.starts_with("scope.") || rule.id.starts_with("category.");
        match rule.kind {
            RuleKind::Question if context => assert!(rule.met_by.is_empty(), "{}", rule.id),
            RuleKind::Question => {
                assert!(!rule.met_by.is_empty(), "{} has no met_by", rule.id);
                // "No" and "Not sure yet" never count as met.
                for answer in [
                    "no",
                    "partial",
                    "unsure",
                    "not-determined",
                    "planned",
                    "not-documented",
                ] {
                    assert!(!rule.met_by.iter().any(|a| a == answer), "{}", rule.id);
                }
            }
            RuleKind::Check => assert!(!context, "{}", rule.id),
        }
    }
}

/// "Not applicable" is an answer to these Annex I Part I(2) questions only,
/// and counts only with a documented risk assessment.
#[test]
fn not_applicable_needs_the_risk_assessment() {
    let rules = builtin();
    let mut ids = Vec::new();
    for rule in rules.rules() {
        let Some(answer) = rule.answers.iter().find(|a| a.id == "not-applicable") else {
            continue;
        };
        ids.push(rule.id.as_str());
        // The other questions combine several requirements.
        let label = if rule.id == "annex1.secure-by-default" {
            "Not applicable, justified in the risk assessment"
        } else {
            "Some or all parts do not apply, justified in the risk assessment; the rest is met"
        };
        assert_eq!(answer.label, label, "{}", rule.id);
        assert_eq!(rule.met_by, ["yes", "not-applicable"], "{}", rule.id);
        let condition = rule.met_by_requires.get("not-applicable");
        assert!(
            condition.is_some_and(
                |c| c.question == "risk.assessment-documented" && c.answers == ["yes"]
            ),
            "{}",
            rule.id
        );
    }
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "annex1.attack-surface",
            "annex1.data-and-availability",
            "annex1.logging-and-erasure",
            "annex1.protection",
            "annex1.secure-by-default",
            "annex1.security-updates",
        ]
    );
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

/// "None of these" and "Not sure yet" leave the obligations on.
#[test]
fn every_excluded_sector_turns_the_obligations_off() {
    let set = builtin();
    let question = set.get("scope.sector-exclusion").unwrap();
    assert!(question.answers.iter().any(|a| a.id == "l-category"));
    for sector in &question.answers {
        let expected = match sector.id.as_str() {
            "none" | "unsure" => Applicability::Applies,
            _ => Applicability::NotApplicable,
        };
        let answers = paid_eu_product_with("scope.sector-exclusion", &sector.id);
        assert_all(&answers, &obligations(&set), expected);
    }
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

/// The `applies_if` shared by all obligations: the product is in scope,
/// we are its manufacturer, and new units or versions are placed from
/// 11 December 2027. Reporting rules (`report.*`) drop the last
/// condition: Article 14 also covers products placed before that date.
#[test]
#[allow(clippy::panic)] // Test: a missing built-in rule fails it.
fn obligations_share_the_scope_condition() {
    let set = builtin();
    let rules: Vec<&Rule> = set
        .rules()
        .iter()
        .filter(|r| !r.id.starts_with("scope.") && !r.id.starts_with("category."))
        .collect();
    let (reporting, other): (Vec<&Rule>, Vec<&Rule>) =
        rules.into_iter().partition(|r| r.id.starts_with("report."));
    assert!(!reporting.is_empty());
    let Some(first) = other.first() else {
        panic!("no obligations outside report.*");
    };
    let Some(common) = first.applies_if.clone() else {
        panic!("{} has no applies_if", first.id);
    };
    assert!(common.any.is_empty(), "{}: `any` conditions", first.id);
    assert!(
        common
            .all
            .iter()
            .any(|c| c.question == "scope.placed-before-2027"),
        "{}: no condition on scope.placed-before-2027",
        first.id
    );
    for rule in &other {
        assert_eq!(rule.applies_if.as_ref(), Some(&common), "{}", rule.id);
    }
    let mut without_legacy = common.clone();
    without_legacy
        .all
        .retain(|c| c.question != "scope.placed-before-2027");
    for rule in &reporting {
        assert_eq!(
            rule.applies_if.as_ref(),
            Some(&without_legacy),
            "{}",
            rule.id
        );
    }
}

/// Importers and distributors that neither use their own name or
/// trademark nor substantially modify the product have their own duties
/// (Articles 19 and 20), which the checklist does not cover.
#[test]
fn importers_and_distributors_get_no_manufacturer_duties() {
    let set = builtin();
    for role in ["importer", "distributor"] {
        let answers = paid_eu_product_with("scope.manufacturer-role", role);
        assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    }
}

#[test]
fn substantial_modifier_has_manufacturer_duties() {
    let answers = paid_eu_product_with("scope.manufacturer-role", "substantial-modifier");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Applies);
}

#[test]
fn monetised_free_product_is_covered() {
    let answers = paid_eu_product_with("scope.commercial-activity", "monetised");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Applies);
    assert_all(
        &answers,
        &["scope.oss-steward"],
        Applicability::NotApplicable,
    );
}

#[test]
fn not_commercial_is_out_of_scope() {
    let answers = paid_eu_product_with("scope.commercial-activity", "not-commercial");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
    assert_all(
        &answers,
        &["scope.oss-steward"],
        Applicability::NotApplicable,
    );
}

#[test]
fn unsure_commercial_activity_asks_about_stewards() {
    let answers = paid_eu_product_with("scope.commercial-activity", "unsure");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::Applies);
    assert_all(&answers, &["scope.oss-steward"], Applicability::Applies);
}

/// The steward question is asked only for a product the CRA can cover, and
/// its "yes" says that stewards have duties of their own.
#[test]
fn stewards_are_asked_only_in_scope() {
    let foss = ("scope.commercial-activity", "foss-not-monetised");
    let steward = ["scope.oss-steward"];
    assert_all(
        &paid_eu_product_with(foss.0, foss.1),
        &steward,
        Applicability::Applies,
    );
    let conditions = [
        ("scope.digital-element", "no"),
        ("scope.data-connection", "no"),
        ("scope.eu-market", "no"),
        ("scope.web-only", "yes"),
        ("scope.sector-exclusion", "medical"),
        ("scope.other-exclusions", "national-security"),
    ];
    let set = builtin();
    let order: Vec<&str> = set.questions_in_order().map(|r| r.id.as_str()).collect();
    let place = |id: &str| order.iter().position(|q| *q == id);
    for (question, answer) in conditions {
        let mut given = paid_eu_product_with(foss.0, foss.1);
        given.insert(question.to_owned(), answer.to_owned());
        assert_all(&given, &steward, Applicability::NotApplicable);
        given.insert(question.to_owned(), "unsure".to_owned());
        assert_all(&given, &steward, Applicability::Applies);
        assert!(place(question) < place(steward[0]), "{question}");
    }
    let note = set
        .get("scope.oss-steward")
        .and_then(|r| r.answers.iter().find(|a| a.id == "yes"))
        .and_then(|a| a.note.as_deref())
        .unwrap_or_default();
    for reference in ["Article 24(1)", "Article 24(3)", "14(1), 14(3) and 14(8)"] {
        assert!(note.contains(reference), "{reference}: {note}");
    }
}

#[test]
fn no_data_connection_is_out_of_scope() {
    let answers = paid_eu_product_with("scope.data-connection", "no");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
}

#[test]
fn national_security_is_out_of_scope() {
    let answers = paid_eu_product_with("scope.other-exclusions", "national-security");
    let set = builtin();
    assert_all(&answers, &obligations(&set), Applicability::NotApplicable);
}

/// A device of a model designed before 11 December 2027 whose units are
/// still supplied after that date: placing on the market concerns each
/// unit, so the answer is "new-versions" and every obligation applies.
/// Only when every unit was already supplied before then ("legacy-only")
/// do the reporting rules alone remain (`only_legacy_versions_keep_reporting`).
#[test]
#[allow(clippy::panic)] // Test: a missing built-in rule fails it.
fn device_units_supplied_after_2027_are_covered() {
    let set = builtin();
    let Some(question) = set
        .rules()
        .iter()
        .find(|r| r.id == "scope.placed-before-2027")
    else {
        panic!("scope.placed-before-2027 is missing");
    };
    // The question counts hardware units, not models or designs.
    let text = question.question.as_deref().unwrap_or_default();
    assert!(text.contains("for hardware"), "{text}");
    assert!(text.contains("units"), "{text}");
    let legacy = question.answers.iter().find(|a| a.id == "legacy-only");
    assert!(legacy.is_some_and(|a| a.label.contains("units")));

    let answers = paid_eu_product_with("scope.placed-before-2027", "new-versions");
    assert_all(&answers, &obligations(&set), Applicability::Applies);
}
