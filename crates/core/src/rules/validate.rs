//! Checks of single rules and of references between rules.
//!
//! Messages name fields and limits; text from a rule is quoted only
//! through [`snippet`], so it is escaped and short.

use std::collections::{BTreeMap, BTreeSet};

use super::{AppliesIf, Check, CraRef, Rule, RuleKind, Source};
use crate::text::{is_invisible_or_control, snippet};
use crate::time::{days_from_civil, days_in_month};

const MAX_ID: usize = 64;
const MAX_LINE: usize = 200;
const MAX_TEXT: usize = 4000;
const MAX_URL: usize = 2048;
const MAX_ITEMS: usize = 16;

/// Checks one rule on its own. A retrieval date in the future is an
/// error only if `user_file` is set: built-in rules must load even where
/// the system clock is wrong (a test checks their dates instead).
pub(super) fn rule(r: &Rule, user_file: bool) -> Result<(), String> {
    ident("id", &r.id)?;
    text("title", &r.title, MAX_LINE)?;
    text("summary", &r.summary, MAX_TEXT)?;
    match r.kind {
        RuleKind::Question => {
            let question = r.question.as_deref().ok_or("a question needs `question`")?;
            text("question", question, MAX_TEXT)?;
            if r.check.is_some() {
                return Err("`check` is only allowed when `kind` is \"check\"".to_owned());
            }
            count("answers", r.answers.len(), 2)?;
            let mut seen = BTreeSet::new();
            for answer in &r.answers {
                ident("answers.id", &answer.id)?;
                text("answers.label", &answer.label, MAX_LINE)?;
                if let Some(note) = &answer.note {
                    text("answers.note", note, MAX_TEXT)?;
                }
                if !seen.insert(answer.id.as_str()) {
                    return Err(format!("answer `{}` is listed twice", answer.id));
                }
            }
            count_max("met_by", r.met_by.len())?;
            count_max("met_by_requires", r.met_by_requires.len())?;
            for (answer, condition) in &r.met_by_requires {
                if !r.met_by.contains(answer) {
                    let answer = snippet(answer, MAX_ID);
                    return Err(format!(
                        "`met_by_requires`: `{answer}` is not listed in `met_by`"
                    ));
                }
                ident("met_by_requires.question", &condition.question)?;
                if condition.question == r.id {
                    return Err("`met_by_requires` refers to the question itself".to_owned());
                }
                count("met_by_requires.in", condition.answers.len(), 1)?;
                let mut listed = BTreeSet::new();
                for answer in &condition.answers {
                    ident("met_by_requires.in", answer)?;
                    if !listed.insert(answer.as_str()) {
                        return Err(format!("`met_by_requires.in`: `{answer}` is listed twice"));
                    }
                }
            }
            let mut listed = BTreeSet::new();
            for answer in &r.met_by {
                if !listed.insert(answer.as_str()) {
                    let answer = snippet(answer, MAX_ID);
                    return Err(format!("`met_by`: `{answer}` is listed twice"));
                }
                if !seen.contains(answer.as_str()) {
                    let answer = snippet(answer, MAX_ID);
                    return Err(format!("`met_by`: the question has no answer `{answer}`"));
                }
            }
        }
        RuleKind::Check => {
            if r.question.is_some()
                || !r.answers.is_empty()
                || !r.met_by.is_empty()
                || !r.met_by_requires.is_empty()
            {
                return Err(
                    "`question`, `answers`, `met_by` and `met_by_requires` are only allowed when `kind` is \"question\""
                        .to_owned(),
                );
            }
            check(r.check.as_ref().ok_or("a check needs `check`")?)?;
        }
    }
    if let Some(applies_if) = &r.applies_if {
        conditions(applies_if)?;
    }
    count_max("evidence", r.evidence.len())?;
    for item in &r.evidence {
        text("evidence", item, MAX_TEXT)?;
    }
    count("cra_ref", r.cra_ref.len(), 1)?;
    for reference in &r.cra_ref {
        cra_ref(reference)?;
    }
    source(&r.source, user_file)?;
    if let Some(notes) = &r.notes {
        text("notes", notes, MAX_TEXT)?;
    }
    Ok(())
}

/// A condition that does not fit the other rules.
pub(super) struct BadReference {
    /// The index of the rule with the condition.
    pub(super) rule: usize,
    /// The index of the rule it refers to, if there is one that does not fit.
    pub(super) target: Option<usize>,
    /// What is wrong.
    pub(super) message: String,
}

/// Checks that every condition refers to an existing question and to its
/// answers, and returns the rule indices in dependency order.
///
/// # Errors
/// The first condition that does not fit, or a rule that is part of a cycle.
pub(super) fn references(rules: &[Rule]) -> Result<Vec<usize>, BadReference> {
    let index: BTreeMap<&str, usize> = rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();
    // Edges from a question to the rules that depend on it.
    let mut dependents = vec![Vec::new(); rules.len()];
    let mut depends_on = vec![Vec::new(); rules.len()];
    for (i, rule) in rules.iter().enumerate() {
        for condition in rule.applies_if.iter().flat_map(conditions_of) {
            let target = index
                .get(condition.question.as_str())
                .copied()
                .filter(|&t| rules[t].kind == RuleKind::Question)
                .ok_or_else(|| {
                    let id = snippet(&condition.question, MAX_ID);
                    BadReference {
                        rule: i,
                        target: index.get(condition.question.as_str()).copied(),
                        message: format!("`applies_if` refers to `{id}`, which is not a question"),
                    }
                })?;
            for answer in &condition.answers {
                if !rules[target].answers.iter().any(|a| &a.id == answer) {
                    let answer = snippet(answer, MAX_ID);
                    let id = &rules[target].id;
                    return Err(BadReference {
                        rule: i,
                        target: Some(target),
                        message: format!("question `{id}` has no answer `{answer}`"),
                    });
                }
            }
            dependents[target].push(i);
            depends_on[i].push(target);
        }
        for condition in rule.met_by_requires.values() {
            let target = index
                .get(condition.question.as_str())
                .copied()
                .filter(|&t| rules[t].kind == RuleKind::Question)
                .ok_or_else(|| {
                    let id = snippet(&condition.question, MAX_ID);
                    BadReference {
                        rule: i,
                        target: index.get(condition.question.as_str()).copied(),
                        message: format!(
                            "`met_by_requires` refers to `{id}`, which is not a question"
                        ),
                    }
                })?;
            for answer in &condition.answers {
                if !rules[target].answers.iter().any(|a| &a.id == answer) {
                    let answer = snippet(answer, MAX_ID);
                    let id = &rules[target].id;
                    return Err(BadReference {
                        rule: i,
                        target: Some(target),
                        message: format!("question `{id}` has no answer `{answer}`"),
                    });
                }
            }
        }
    }
    // Kahn's algorithm; the ready queue is a sorted set for a stable order,
    // with the scope questions first.
    let key = |i: usize| (!rules[i].id.starts_with("scope."), i);
    let mut waiting: Vec<usize> = depends_on.iter().map(Vec::len).collect();
    let mut ready: BTreeSet<_> = (0..rules.len())
        .filter(|&i| waiting[i] == 0)
        .map(key)
        .collect();
    let mut order = Vec::with_capacity(rules.len());
    while let Some((_, i)) = ready.pop_first() {
        order.push(i);
        for &d in &dependents[i] {
            waiting[d] -= 1;
            if waiting[d] == 0 {
                ready.insert(key(d));
            }
        }
    }
    if order.len() == rules.len() {
        return Ok(order);
    }
    // Every rule left over waits for another left-over rule; walking back
    // `rules.len()` steps from any of them ends on a cycle.
    let mut at = (0..rules.len()).find(|&i| waiting[i] > 0).unwrap_or(0);
    for _ in 0..rules.len() {
        if let Some(&prev) = depends_on[at].iter().find(|&&t| waiting[t] > 0) {
            at = prev;
        }
    }
    Err(BadReference {
        rule: at,
        target: None,
        message: "`applies_if` conditions form a cycle".to_owned(),
    })
}

pub(super) fn conditions_of(a: &AppliesIf) -> impl Iterator<Item = &super::Condition> {
    a.all.iter().chain(&a.any)
}

fn conditions(a: &AppliesIf) -> Result<(), String> {
    if a.all.is_empty() == a.any.is_empty() {
        return Err("`applies_if` needs exactly one of `all` and `any`, not empty".to_owned());
    }
    count_max("applies_if", a.all.len().max(a.any.len()))?;
    for condition in conditions_of(a) {
        ident("applies_if.question", &condition.question)?;
        count("applies_if.in", condition.answers.len(), 1)?;
        for answer in &condition.answers {
            ident("applies_if.in", answer)?;
        }
    }
    Ok(())
}

fn check(c: &Check) -> Result<(), String> {
    if let Check::FileContains { text: needle, .. } = c {
        text("check.text", needle, MAX_LINE)?;
    }
    let paths = c.paths();
    count("check.paths", paths.len(), 1)?;
    for path in paths {
        let ok = path.len() <= MAX_LINE
            && path.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            });
        if !ok {
            let path = snippet(path, MAX_ID);
            return Err(format!(
                "`check.paths`: `{path}` is not a relative path of letters, digits, `.`, `_` and `-` separated by `/`"
            ));
        }
    }
    Ok(())
}

fn cra_ref(r: &CraRef) -> Result<(), String> {
    let roman = |field: &str, value: &str| {
        let ok = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII"].contains(&value);
        ok.then_some(()).ok_or(format!(
            "`cra_ref.{field}` must be a Roman numeral from I to VIII"
        ))
    };
    match (r.article, &r.annex) {
        (Some(1..=71), None) if r.part.is_none() => {}
        (Some(_), None) if r.part.is_some() => {
            return Err("`cra_ref.part` is only allowed with `annex`".to_owned());
        }
        (Some(_), None) => return Err("`cra_ref.article` must be from 1 to 71".to_owned()),
        (None, Some(annex)) => {
            roman("annex", annex)?;
            if let Some(part) = &r.part {
                roman("part", part)?;
            }
        }
        _ => return Err("`cra_ref` needs exactly one of `article` and `annex`".to_owned()),
    }
    if r.paragraph.is_some_and(|p| !(1..=99).contains(&p)) {
        return Err("`cra_ref.paragraph` must be from 1 to 99".to_owned());
    }
    if let Some(point) = &r.point {
        let letter = point.len() == 1 && point.bytes().all(|b| b.is_ascii_lowercase());
        if !letter || r.paragraph.is_none() {
            return Err(
                "`cra_ref.point` must be one letter from a to z, after a `paragraph`".to_owned(),
            );
        }
    }
    Ok(())
}

fn source(s: &Source, user_file: bool) -> Result<(), String> {
    let rest = s.url.strip_prefix("https://").unwrap_or_default();
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Labels are not empty and do not start or end with `-`.
    let host_ok = host.contains('.')
        && host.split('.').all(|label| {
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && label
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
        });
    let url_ok = s.url.len() <= MAX_URL && s.url.bytes().all(|b| b.is_ascii_graphic());
    if !host_ok || !url_ok {
        return Err(
            "`source.url` must be an https URL with a host name and only printable ASCII characters"
                .to_owned(),
        );
    }
    let Some(days) = date_days(&s.retrieved) else {
        return Err("`source.retrieved` must be a date written as \"YYYY-MM-DD\"".to_owned());
    };
    if user_file && today().is_some_and(|today| days > today + 1) {
        return Err("`source.retrieved` is in the future".to_owned());
    }
    Ok(())
}

/// Days since 1970-01-01 in UTC.
#[cfg(not(target_family = "wasm"))]
pub(super) fn today() -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(now.as_secs() / 86_400).ok()
}

/// The browser build has no system clock in std, so dates in the future
/// are not detected there.
#[cfg(target_family = "wasm")]
pub(super) fn today() -> Option<i64> {
    None
}

/// Days since 1970-01-01 of a valid date `YYYY-MM-DD` from the year 2000 on.
pub(super) fn date_days(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let shape = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        });
    let number = |range: std::ops::Range<usize>| s.get(range).and_then(|p| p.parse::<u32>().ok());
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let valid = shape
        && year >= 2000
        && (1..=12).contains(&month)
        && (1..=days_in_month(year.into(), month)).contains(&day);
    valid.then(|| days_from_civil(year.into(), month, day))
}

fn ident(field: &str, value: &str) -> Result<(), String> {
    let b = value.as_bytes();
    let ok = (1..=MAX_ID).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric);
    ok.then_some(()).ok_or_else(|| {
        let value = snippet(value, MAX_ID);
        format!(
            "`{field}`: `{value}` must be 1 to {MAX_ID} characters from a-z, 0-9, `.` and `-`, starting and ending with a letter or digit"
        )
    })
}

/// Text is one line or paragraph: not blank, bounded, and without control
/// or invisible characters (line breaks included), so that a rule cannot
/// hide text or inject terminal and CI log commands.
fn text(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("`{field}` is empty"));
    }
    if value.chars().count() > max {
        return Err(format!("`{field}` is longer than {max} characters"));
    }
    if value.chars().any(is_invisible_or_control) {
        return Err(format!(
            "`{field}` contains a line break, control or invisible character"
        ));
    }
    Ok(())
}

fn count(field: &str, n: usize, min: usize) -> Result<(), String> {
    if n < min {
        return Err(format!("`{field}` needs at least {min} entries"));
    }
    count_max(field, n)
}

fn count_max(field: &str, n: usize) -> Result<(), String> {
    if n > MAX_ITEMS {
        return Err(format!("`{field}` has more than {MAX_ITEMS} entries"));
    }
    Ok(())
}
