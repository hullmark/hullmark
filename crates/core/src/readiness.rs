//! The readiness checklist: answers, automatic checks of a repository and
//! the score that `hullmark check` reports.
//!
//! Scored rules are checks and questions with `met_by` (see
//! `rules/schema.md`). For each scored rule that applies, the result is
//! "met" or a gap. Rules whose applicability is unknown are listed apart
//! and count as not met in [`Report::percent`], so that unanswered scope
//! questions cannot raise the score. Questions without `met_by`, about
//! scope and category, are listed with their answers.

mod answers;
mod repo;
mod sbom;

use std::time::SystemTime;

pub use answers::{MAX_ANSWERS_SIZE, UNSURE, answers_template, load_answers, parse_answers};
pub use repo::{CheckResult, FileProblem, MAX_CHECKED_FILE_SIZE, ProblemKind, Repo};
pub use sbom::{MAX_CHECKED_SBOM_SIZE, UnreadFormat};

use crate::rules::{Answers, Applicability, Rule, RuleKind, RuleSet};

/// The outcome of one scored rule that applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// A question answered with an answer from `met_by` (the answer id).
    MetByAnswer(String),
    /// A check that passed.
    MetByCheck(CheckResult),
    /// A question that is not answered, or answered [`UNSURE`] without
    /// having such an answer.
    NotAnswered,
    /// A question answered with an answer outside `met_by` (the answer id).
    GapAnswer(String),
    /// A question answered with an answer from `met_by` whose condition in
    /// `met_by_requires` does not hold.
    GapRequires {
        /// The answer id.
        answer: String,
        /// The question of the condition that does not hold.
        question: String,
    },
    /// A check that failed.
    GapCheck(CheckResult),
}

impl Status {
    /// Whether the rule is met.
    pub fn is_met(&self) -> bool {
        matches!(self, Self::MetByAnswer(_) | Self::MetByCheck(_))
    }
}

/// A scored rule that applies, with its outcome.
#[derive(Debug, Clone)]
pub struct Item<'a> {
    /// The rule.
    pub rule: &'a Rule,
    /// The outcome.
    pub status: Status,
}

/// A question without `met_by` that applies or may apply, with its answer.
#[derive(Debug, Clone)]
pub struct ContextAnswer<'a> {
    /// The question.
    pub rule: &'a Rule,
    /// The answer id, if answered with one of the question's answers.
    pub answer: Option<&'a str>,
}

/// The note of an answer that was given.
#[derive(Debug, Clone)]
pub struct AnswerNote<'a> {
    /// The question.
    pub rule: &'a Rule,
    /// The note of the answer.
    pub note: &'a str,
}

/// The result of the readiness checklist.
#[derive(Debug, Clone)]
pub struct Report<'a> {
    /// Gaps: high severity first, then by id.
    pub gaps: Vec<Item<'a>>,
    /// Met rules, by id.
    pub met: Vec<Item<'a>>,
    /// Scored rules whose applicability depends on unanswered questions,
    /// by id.
    pub unknown: Vec<&'a Rule>,
    /// Number of scored rules that do not apply.
    pub not_applicable: usize,
    /// Questions without `met_by` that apply or may apply, in dependency
    /// order.
    pub context: Vec<ContextAnswer<'a>>,
    /// Notes of the answers given to questions that apply or may apply, in
    /// dependency order.
    pub notes: Vec<AnswerNote<'a>>,
}

impl Report<'_> {
    /// Number of rules met ("X" in "X of Y").
    pub fn met_count(&self) -> usize {
        self.met.len()
    }

    /// Number of scored rules that apply ("Y" in "X of Y").
    pub fn applicable_count(&self) -> usize {
        self.met.len() + self.gaps.len()
    }

    /// The score in percent, rounded down: rules met out of the rules that
    /// apply plus those that may apply. 100 if no scored rule applies or
    /// may apply.
    pub fn percent(&self) -> u8 {
        let total = self.applicable_count() + self.unknown.len();
        if total == 0 {
            return 100;
        }
        u8::try_from(self.met_count() * 100 / total).unwrap_or(100)
    }
}

/// Whether a rule is scored: a check, or a question with `met_by`.
pub fn is_scored(rule: &Rule) -> bool {
    rule.kind == RuleKind::Check || !rule.met_by.is_empty()
}

/// Runs the checklist: decides which rules apply given `answers`, runs
/// the checks that apply against `repo` (with `now` for dates in
/// `security.txt`) and scores the result.
pub fn evaluate<'a>(
    rules: &'a RuleSet,
    answers: &Answers,
    repo: &Repo,
    now: SystemTime,
) -> Report<'a> {
    let applicability = rules.applicability(answers);
    let applies = |rule: &Rule| {
        applicability
            .get(rule.id.as_str())
            .copied()
            .unwrap_or(Applicability::Unknown)
    };
    let answer_of = |rule: &'a Rule| {
        let given = answers.get(&rule.id)?;
        rule.answers.iter().find(|a| &a.id == given)
    };
    let mut report = Report {
        gaps: Vec::new(),
        met: Vec::new(),
        unknown: Vec::new(),
        not_applicable: 0,
        context: Vec::new(),
        notes: Vec::new(),
    };
    for rule in rules.questions_in_order() {
        if applies(rule) == Applicability::NotApplicable {
            continue;
        }
        let answer = answer_of(rule);
        if !is_scored(rule) {
            report.context.push(ContextAnswer {
                rule,
                answer: answer.map(|a| a.id.as_str()),
            });
        }
        if let Some(note) = answer.and_then(|a| a.note.as_deref()) {
            report.notes.push(AnswerNote { rule, note });
        }
    }
    for rule in rules.rules().iter().filter(|r| is_scored(r)) {
        match applies(rule) {
            Applicability::NotApplicable => report.not_applicable += 1,
            Applicability::Unknown => report.unknown.push(rule),
            Applicability::Applies => {
                let status = match (&rule.check, answer_of(rule).map(|a| a.id.as_str())) {
                    (Some(check), _) => {
                        let result = repo.run(check, now);
                        if result.passed.is_some() {
                            Status::MetByCheck(result)
                        } else {
                            Status::GapCheck(result)
                        }
                    }
                    (None, None) => Status::NotAnswered,
                    (None, Some(answer)) if rule.met_by.iter().any(|m| m == answer) => {
                        match rule.met_by_requires.get(answer) {
                            // As in `applies_if`: the question applies and
                            // has one of the answers.
                            Some(c)
                                if !(rules
                                    .get(&c.question)
                                    .is_some_and(|q| applies(q) == Applicability::Applies)
                                    && answers
                                        .get(&c.question)
                                        .is_some_and(|a| c.answers.contains(a))) =>
                            {
                                Status::GapRequires {
                                    answer: answer.to_owned(),
                                    question: c.question.clone(),
                                }
                            }
                            _ => Status::MetByAnswer(answer.to_owned()),
                        }
                    }
                    (None, Some(answer)) => Status::GapAnswer(answer.to_owned()),
                };
                let item = Item { rule, status };
                if item.status.is_met() {
                    report.met.push(item);
                } else {
                    report.gaps.push(item);
                }
            }
        }
    }
    // Rules are sorted by id; a stable sort keeps that within a severity.
    report
        .gaps
        .sort_by_key(|item| std::cmp::Reverse(item.rule.severity));
    report
}

#[cfg(test)]
mod tests;
