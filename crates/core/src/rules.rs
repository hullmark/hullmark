//! The readiness rules: questions for the user and automatic checks of a
//! repository, kept as data in TOML files.
//!
//! The schema is described in `rules/schema.md`. Built-in rules are
//! embedded in the binary; [`RuleSet::with_overrides`] adds or replaces
//! rules from a directory. Every rule is validated when it is loaded:
//! unknown keys, a missing or non-`https` source, control or invisible
//! characters in any string, duplicate ids, `applies_if` conditions on
//! unknown questions or answers, and cycles between conditions are errors.
//! Renderers still escape rule text, because override files are untrusted.

mod eval;
mod load;
mod validate;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

pub use eval::{Answers, Applicability};
pub use load::{MAX_RULE_FILE_SIZE, MAX_RULE_FILES, MAX_RULES, MAX_SBOM_RULES};

/// One rule: a question for the user or an automatic check.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique id: 1 to 64 characters from `a-z`, `0-9`, `.` and `-`,
    /// starting and ending with a letter or digit.
    pub id: String,
    /// Short title, one line.
    pub title: String,
    /// What the rule is about, one paragraph.
    pub summary: String,
    /// Whether the rule asks the user or checks the repository.
    pub kind: RuleKind,
    /// The question text; required for questions, not allowed for checks.
    pub question: Option<String>,
    /// The possible answers (2 to 16); required for questions only.
    #[serde(default)]
    pub answers: Vec<AnswerOption>,
    /// For questions about an obligation: the answers that count as met
    /// in the readiness score. Questions without it (scope and category
    /// questions) are not scored. Not allowed for checks.
    #[serde(default)]
    pub met_by: Vec<String>,
    /// Answers from `met_by` that count as met only if a condition on
    /// another question holds (it applies and has one of the answers):
    /// answer id to condition (at most 16).
    #[serde(default)]
    pub met_by_requires: BTreeMap<String, Condition>,
    /// When the rule applies; without it the rule always applies.
    pub applies_if: Option<AppliesIf>,
    /// The automatic check; required for checks, not allowed for
    /// questions.
    pub check: Option<Check>,
    /// What a manufacturer can keep as evidence.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// The parts of Regulation (EU) 2024/2847 the rule is based on.
    pub cra_ref: Vec<CraRef>,
    /// Where the rule's content comes from.
    pub source: Source,
    /// How important the rule is.
    pub severity: Severity,
    /// Further remarks.
    pub notes: Option<String>,
}

/// The kind of a [`Rule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// A question the user answers.
    Question,
    /// An automatic check of the repository.
    Check,
}

/// One possible answer to a question.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerOption {
    /// Id of the answer, unique within the question (same characters as
    /// rule ids).
    pub id: String,
    /// The text shown to the user.
    pub label: String,
    /// What the user should know after giving this answer, one paragraph.
    /// Reports show it next to the score.
    pub note: Option<String>,
}

/// Conditions on the answers to other questions. Exactly one of `all` and
/// `any` is given and not empty; conditions do not nest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliesIf {
    /// The rule applies if every condition holds.
    #[serde(default)]
    pub all: Vec<Condition>,
    /// The rule applies if at least one condition holds.
    #[serde(default)]
    pub any: Vec<Condition>,
}

/// "Question `question` applies and has one of the answers `answers`".
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// Id of a question rule.
    pub question: String,
    /// Ids of answers of that question (key `in` in the file).
    #[serde(rename = "in")]
    pub answers: Vec<String>,
}

/// A declarative check of files in the repository. Paths are relative to
/// the repository root, use `/`, and contain only `A-Z`, `a-z`, `0-9`,
/// `.`, `_` and `-` in each component (no `..`, no wildcards). The check
/// passes if it holds for at least one of the paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// One of the files exists.
    FileExists {
        /// Candidate paths (1 to 16).
        paths: Vec<String>,
    },
    /// One of the files contains `text` (literal).
    FileContains {
        /// Candidate paths (1 to 16).
        paths: Vec<String>,
        /// The text to look for, one line.
        text: String,
        /// Match ASCII letters in any case.
        #[serde(default)]
        ignore_case: bool,
        /// Match only in Markdown heading lines (starting with `#`).
        #[serde(default)]
        heading: bool,
    },
    /// One of the files is an SBOM that lists at least one component besides
    /// the product and GitHub Actions, or an SBOM in a format that is
    /// recognised but not read.
    Sbom {
        /// Candidate paths (1 to 16).
        paths: Vec<String>,
    },
}

impl Check {
    /// The candidate paths.
    pub fn paths(&self) -> &[String] {
        match self {
            Self::FileExists { paths }
            | Self::FileContains { paths, .. }
            | Self::Sbom { paths } => paths,
        }
    }
}

/// A reference to Regulation (EU) 2024/2847: exactly one of `article`
/// (1 to 71) and `annex` (`I` to `VIII`); for annexes optionally a `part`
/// (`I` to `VIII`); then optionally a numbered `paragraph` (for annexes:
/// the numbered point) and a lettered `point` (one letter `a` to `z`,
/// only after a paragraph).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CraRef {
    /// Article number.
    pub article: Option<u8>,
    /// Annex number in Roman numerals.
    pub annex: Option<String>,
    /// Part of an annex in Roman numerals.
    pub part: Option<String>,
    /// Paragraph or numbered point, 1 to 99.
    pub paragraph: Option<u8>,
    /// Lettered point.
    pub point: Option<String>,
}

impl fmt::Display for CraRef {
    /// `Article 14(2)(a)` or `Annex I, Part II(1)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.article, &self.annex) {
            (Some(article), _) => write!(f, "Article {article}")?,
            (None, Some(annex)) => write!(f, "Annex {annex}")?,
            (None, None) => f.write_str("Regulation (EU) 2024/2847")?,
        }
        if let Some(part) = &self.part {
            write!(f, ", Part {part}")?;
        }
        if let Some(paragraph) = self.paragraph {
            write!(f, "({paragraph})")?;
        }
        if let Some(point) = &self.point {
            write!(f, "({point})")?;
        }
        Ok(())
    }
}

/// Where a rule's content comes from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// An `https` URL with a plain host name, printable ASCII only.
    pub url: String,
    /// The date the source was read, `YYYY-MM-DD`, written as a TOML
    /// date or a string.
    #[serde(deserialize_with = "date_text")]
    pub retrieved: String,
}

/// A TOML date or string as text; other dates are checked by validation.
fn date_text<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    match toml::Value::deserialize(d)? {
        toml::Value::String(text) => Ok(text),
        toml::Value::Datetime(date) => Ok(date.to_string()),
        _ => Err(serde::de::Error::custom("expected a date")),
    }
}

/// How important a rule is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// A validated set of rules, sorted by id.
#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<Rule>,
    /// Where each rule was read from, parallel to `rules`.
    places: Vec<Place>,
    /// Indices into `rules` such that every question comes before the
    /// rules whose `applies_if` refers to it.
    order: Vec<usize>,
    /// Ids of built-in rules replaced by overrides, sorted.
    overridden: Vec<String>,
}

/// Where a rule was read from.
#[derive(Debug, Clone)]
pub(crate) struct Place {
    /// The file; for built-in rules `rules/cra/<name>`.
    file: PathBuf,
    /// Whether the rule is built into the binary.
    builtin: bool,
}

/// Where a rule in a [`RuleSet`] comes from (see [`RuleSet::origin`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOrigin<'a> {
    /// Built into the binary.
    Builtin,
    /// Read from a file and not replacing another rule.
    Added {
        /// The rule file.
        file: &'a Path,
    },
    /// Read from an override file and replacing a rule with the same id.
    Replaced {
        /// The rule file.
        file: &'a Path,
    },
}

impl RuleSet {
    /// The rules, sorted by id.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The rule with this id.
    pub fn get(&self, id: &str) -> Option<&Rule> {
        let index = self.index(id)?;
        self.rules.get(index)
    }

    /// Ids of rules that [`RuleSet::with_overrides`] replaced, sorted.
    /// Reports should show them, so that replaced rules are visible.
    pub fn overridden(&self) -> &[String] {
        &self.overridden
    }

    /// Where the rule with this id comes from. Reports should mark rules
    /// that are not built in, so that added and replaced rules are visible.
    pub fn origin(&self, id: &str) -> Option<RuleOrigin<'_>> {
        let place = self.places.get(self.index(id)?)?;
        Some(if place.builtin {
            RuleOrigin::Builtin
        } else if self
            .overridden
            .binary_search_by(|o| o.as_str().cmp(id))
            .is_ok()
        {
            RuleOrigin::Replaced { file: &place.file }
        } else {
            RuleOrigin::Added { file: &place.file }
        })
    }

    /// The questions in dependency order: every question comes before the
    /// questions whose `applies_if` refers to it; otherwise questions with
    /// an id in `scope.` come first, then by id.
    pub fn questions_in_order(&self) -> impl Iterator<Item = &Rule> {
        self.order
            .iter()
            .filter_map(|&i| self.rules.get(i))
            .filter(|r| r.kind == RuleKind::Question)
    }

    fn index(&self, id: &str) -> Option<usize> {
        self.rules.binary_search_by(|r| r.id.as_str().cmp(id)).ok()
    }
}

#[cfg(test)]
mod tests;
