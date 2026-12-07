//! Deciding which rules apply, given the user's answers.

use std::collections::BTreeMap;

use super::validate::conditions_of;
use super::{AppliesIf, RuleSet};

/// The user's answers: question id to answer id.
pub type Answers = BTreeMap<String, String>;

/// Whether a rule applies, in three-valued logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applicability {
    /// The rule applies.
    Applies,
    /// The rule does not apply.
    NotApplicable,
    /// It depends on questions that are not answered yet.
    Unknown,
}

use Applicability::{Applies, NotApplicable, Unknown};

impl Applicability {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (NotApplicable, _) | (_, NotApplicable) => NotApplicable,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Applies, Applies) => Applies,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Applies, _) | (_, Applies) => Applies,
            (Unknown, _) | (_, Unknown) => Unknown,
            (NotApplicable, NotApplicable) => NotApplicable,
        }
    }
}

impl RuleSet {
    /// Decides for every rule whether it applies, keyed by rule id.
    ///
    /// A rule without `applies_if` applies. A condition "question Q has
    /// one of the answers A" holds if Q itself applies and its answer is
    /// in A; it fails if Q does not apply or has another valid answer; it
    /// is [`Applicability::Unknown`] if Q is not answered, its answer is
    /// not one of Q's options, or Q's own applicability is unknown. `all`
    /// and `any` combine conditions in Kleene's three-valued logic, so an
    /// unanswered question gives "unknown", never "does not apply", unless
    /// the other conditions already decide. Answers to unknown questions
    /// are ignored.
    pub fn applicability(&self, answers: &Answers) -> BTreeMap<&str, Applicability> {
        let mut state = vec![Unknown; self.rules.len()];
        for &i in &self.order {
            let Some(rule) = self.rules.get(i) else {
                continue;
            };
            let result = match &rule.applies_if {
                None => Applies,
                Some(applies_if) => self.evaluate(applies_if, answers, &state),
            };
            if let Some(slot) = state.get_mut(i) {
                *slot = result;
            }
        }
        self.rules
            .iter()
            .zip(state)
            .map(|(rule, s)| (rule.id.as_str(), s))
            .collect()
    }

    /// Evaluates conditions whose questions are already in `state`.
    fn evaluate(&self, a: &AppliesIf, answers: &Answers, state: &[Applicability]) -> Applicability {
        let conditions = conditions_of(a).map(|c| {
            let Some(q) = self.index(&c.question) else {
                return Unknown;
            };
            let question_applies = state.get(q).copied().unwrap_or(Unknown);
            let options = self.rules.get(q).map_or(&[][..], |r| &r.answers[..]);
            let answered = match answers.get(&c.question) {
                Some(given) if options.iter().any(|o| &o.id == given) => {
                    if c.answers.contains(given) {
                        Applies
                    } else {
                        NotApplicable
                    }
                }
                _ => Unknown,
            };
            question_applies.and(answered)
        });
        if a.all.is_empty() {
            conditions.fold(NotApplicable, Applicability::or)
        } else {
            conditions.fold(Applies, Applicability::and)
        }
    }
}
