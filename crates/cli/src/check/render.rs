//! The readiness report as terminal text.
//!
//! Rule text can come from override files and is untrusted: it is escaped
//! for the terminal (and CI logs). The report has no date
//! or absolute path, so that the same inputs give the same report.

use std::fmt::Write as _;

use hullmark_core::readiness::{FileProblem, Item, ProblemKind, Report, Status};
use hullmark_core::rules::{Check, CraRef, Rule, RuleOrigin, Severity};
use hullmark_core::{RuleSet, escape_for_log_line, escape_for_terminal};

const DISCLAIMER: &str = "hullmark helps you prepare for the EU Cyber Resilience Act \
(Regulation (EU) 2024/2847) and supports self-assessment. This report is not legal advice. \
It is based on your answers and on files in the project, and it does not by itself show \
that a product meets the Regulation.";

/// How to escape untrusted text, and the few marks that differ.
#[derive(Clone, Copy)]
enum Style {
    Terminal,
}

impl Style {
    fn esc(self, text: &str) -> String {
        match self {
            Self::Terminal => escape_for_terminal(text),
        }
    }

    /// An id, path or other short token.
    fn code(self, text: &str) -> String {
        match self {
            Self::Terminal => escape_for_terminal(text),
        }
    }
}

/// The report for the terminal.
pub fn terminal(rules: &RuleSet, report: &Report) -> String {
    let s = Style::Terminal;
    let mut out = format!("CRA readiness check\n\n{DISCLAIMER}\n\n{}\n", score(report));
    overrides(&mut out, rules, s, "");
    let _ = match report.gaps.len() {
        0 => writeln!(out, "\nGaps (0)"),
        n => writeln!(out, "\nGaps ({n}), high severity first:"),
    };
    for item in &report.gaps {
        let rule = item.rule;
        let _ = writeln!(
            out,
            "  [{}] {}: {}",
            severity(rule),
            s.code(&rule.id),
            s.esc(&rule.title)
        );
        for line in gap_lines(rules, item, s) {
            let _ = writeln!(out, "      {}", escape_for_log_line(&line));
        }
        let _ = writeln!(out, "      {}", references(rule));
    }
    let _ = writeln!(out, "\nMet ({}):", report.met.len());
    for item in &report.met {
        let _ = writeln!(
            out,
            "  {}: {} ({})",
            s.code(&item.rule.id),
            s.esc(&item.rule.title),
            met_how(item, s)
        );
        for warning in warnings(item, s) {
            let _ = writeln!(out, "      warning: {warning}");
        }
    }
    if !report.unknown.is_empty() {
        let _ = writeln!(
            out,
            "\nMay apply, depending on unanswered questions ({}):",
            report.unknown.len()
        );
        for rule in &report.unknown {
            let _ = writeln!(out, "  {}: {}", s.code(&rule.id), s.esc(&rule.title));
        }
    }
    let _ = writeln!(out, "\nAnswers that decide which rules apply:");
    for c in &report.context {
        let _ = writeln!(
            out,
            "  {}: {}",
            s.code(&c.rule.id),
            answer_label(c.rule, c.answer, s)
        );
    }
    let _ = writeln!(out, "\n{DISCLAIMER}");
    out
}

fn score(report: &Report) -> String {
    if report.applicable_count() + report.unknown.len() == 0 {
        return match report.not_applicable {
            0 => "Score: no scored rules apply, based on your answers.".to_owned(),
            n => format!("Score: none of the {n} scored rules apply, based on your answers."),
        };
    }
    let mut text = format!(
        "Score: {} of {} applicable rules met ({}%).",
        report.met_count(),
        report.applicable_count(),
        report.percent()
    );
    if !report.unknown.is_empty() {
        let _ = write!(
            text,
            " {} more rules may apply, depending on unanswered questions; they count as not met in the percentage.",
            report.unknown.len()
        );
    }
    if report.not_applicable > 0 {
        let _ = write!(
            text,
            " {} rules do not apply, based on your answers.",
            report.not_applicable
        );
    }
    text
}

/// Rules that are not built in, so that changed content is visible.
fn overrides(out: &mut String, rules: &RuleSet, s: Style, bullet: &str) {
    let mut lines = Vec::new();
    for rule in rules.rules() {
        let (what, file) = match rules.origin(&rule.id) {
            Some(RuleOrigin::Added { file }) => ("added", file),
            Some(RuleOrigin::Replaced { file }) => ("replaced", file),
            _ => continue,
        };
        // Only the file name: the directory is the one passed to --rules-dir.
        let name = file.file_name().unwrap_or(file.as_os_str());
        let file = s.code(&name.to_string_lossy());
        lines.push(format!("{bullet}{} {what} by {file}", s.code(&rule.id)));
    }
    if !lines.is_empty() {
        let _ = writeln!(
            out,
            "\nRules from --rules-dir, not part of hullmark ({}):",
            lines.len()
        );
        for line in lines {
            let _ = writeln!(out, "{}{line}", if bullet.is_empty() { "  " } else { "" });
        }
    }
}

fn severity(rule: &Rule) -> &'static str {
    match rule.severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// The references of a rule: articles, then annexes, with the points of
/// one paragraph together, as in `Annex I, Part I(2)(d), (e), (f)`.
fn references(rule: &Rule) -> String {
    const ROMAN: [&str; 8] = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII"];
    let roman = |n: &Option<String>| ROMAN.iter().position(|r| Some(*r) == n.as_deref());
    let mut refs: Vec<&CraRef> = rule.cra_ref.iter().collect();
    refs.sort_by_key(|r| {
        let part = (roman(&r.annex), roman(&r.part));
        let place = (r.article, part, r.paragraph, r.point.clone());
        (r.annex.is_some(), place)
    });
    refs.dedup();
    let paragraph = |r: &CraRef| CraRef {
        point: None,
        ..r.clone()
    };
    let mut list = String::new();
    let mut last: Option<&CraRef> = None;
    for r in refs {
        let grouped = last.is_some_and(|l| l.point.is_some() && paragraph(l) == paragraph(r));
        let separator = if last.is_some() { ", " } else { "" };
        let _ = match &r.point {
            Some(point) if grouped => write!(list, "{separator}({point})"),
            _ => write!(list, "{separator}{r}"),
        };
        last = Some(r);
    }
    format!(
        "See Regulation (EU) 2024/2847: {}.",
        escape_for_terminal(&list)
    )
}

fn answer_label(rule: &Rule, answer: Option<&str>, s: Style) -> String {
    rule.answers
        .iter()
        .find(|a| Some(a.id.as_str()) == answer)
        .map_or_else(|| "not answered".to_owned(), |a| s.esc(&a.label))
}

fn met_how(item: &Item, s: Style) -> String {
    match &item.status {
        Status::MetByAnswer(answer) => {
            format!("answer: {}", answer_label(item.rule, Some(answer), s))
        }
        Status::MetByCheck(result) => format!(
            "found {}",
            s.code(result.passed.as_deref().unwrap_or_default())
        ),
        _ => String::new(),
    }
}

fn warnings(item: &Item, s: Style) -> Vec<String> {
    match &item.status {
        Status::MetByCheck(result) => result
            .warnings
            .iter()
            .map(|w| problem(w, None, s))
            .collect(),
        _ => Vec::new(),
    }
}

/// What is missing and what to do, one line each (escaped).
fn gap_lines(rules: &RuleSet, item: &Item, s: Style) -> Vec<String> {
    let rule = item.rule;
    match &item.status {
        Status::NotAnswered => vec![format!(
            "Not answered. Question: {}",
            s.esc(rule.question.as_deref().unwrap_or_default())
        )],
        Status::GapAnswer(answer) => vec![format!(
            "Your answer: {}. Question: {}",
            answer_label(rule, Some(answer), s),
            s.esc(rule.question.as_deref().unwrap_or_default())
        )],
        Status::GapRequires { answer, question } => {
            let required = rules.get(question);
            let title = required.map_or(question.as_str(), |q| q.title.as_str());
            let wanted = rule
                .met_by_requires
                .get(answer)
                .map_or(&[][..], |c| &c.answers[..]);
            let labels: Vec<String> = wanted
                .iter()
                .map(|a| required.map_or_else(|| s.esc(a), |q| answer_label(q, Some(a), s)))
                .collect();
            vec![format!(
                "Your answer: \"{}\". It counts as met only if \"{}\" ({}) is answered \"{}\"; document the justification there.",
                answer_label(rule, Some(answer), s),
                s.esc(title),
                s.code(question),
                labels.join("\" or \"")
            )]
        }
        Status::GapCheck(result) if result.problems.is_empty() => {
            let (paths, text) = match &rule.check {
                Some(Check::FileExists { paths }) => (paths.as_slice(), None),
                Some(Check::FileContains { paths, text, .. }) => (paths.as_slice(), Some(text)),
                None => (&[][..], None),
            };
            let list: Vec<String> = paths.iter().map(|p| s.code(p)).collect();
            let mut line = format!("None of these files exists: {}.", list.join(", "));
            if let Some(text) = text {
                let _ = write!(line, " One of them should contain {}.", s.code(text));
            }
            let mut lines = vec![line];
            lines.extend(tool_hint(paths, s));
            lines
        }
        Status::GapCheck(result) => {
            let needle = match &rule.check {
                Some(Check::FileContains { text, .. }) => Some(text.as_str()),
                _ => None,
            };
            let problems = result.problems.iter();
            problems.map(|p| problem(p, needle, s)).collect()
        }
        Status::MetByAnswer(_) | Status::MetByCheck(_) => Vec::new(),
    }
}

/// A hullmark command that creates a missing file, if there is one.
fn tool_hint(paths: &[String], s: Style) -> Option<String> {
    let has = |name: &str| paths.iter().any(|p| p.rsplit('/').next() == Some(name));
    let (command, what) = if has("SECURITY.md") || has("security.txt") {
        (
            "hullmark init",
            "drafts SECURITY.md and .well-known/security.txt",
        )
    } else if paths.iter().any(|p| p.contains("sbom")) {
        (
            "hullmark sbom generate -o sbom.cdx.json",
            "creates an SBOM with Syft",
        )
    } else {
        return None;
    };
    Some(format!("{} {what}.", s.code(command)))
}

/// One problem of a file; `needle` is the text of a `file_contains` check.
fn problem(p: &FileProblem, needle: Option<&str>, s: Style) -> String {
    if p.kind == ProblemKind::TextMissing {
        let needle = s.code(needle.unwrap_or_default());
        return format!("{}: does not contain {needle}", s.code(&p.path));
    }
    let what = match &p.kind {
        ProblemKind::Placeholder => {
            "still contains [REPLACE: placeholders; fill in the draft".to_owned()
        }
        ProblemKind::TextMissing => String::new(),
        ProblemKind::SecurityTxt(problem) => format!("security.txt: {problem}"),
        ProblemKind::OutsideRepository => {
            "a symbolic link that leads outside the project, not followed".to_owned()
        }
        ProblemKind::LocationUnknown => {
            "not counted: the system does not say where the opened file is (is /proc mounted?), so it may be outside the project"
                .to_owned()
        }
        ProblemKind::BrokenLink => "a symbolic link to nothing".to_owned(),
        ProblemKind::NotRegular => "not a regular file".to_owned(),
        ProblemKind::TooLarge => "larger than 1 MiB, not checked".to_owned(),
        ProblemKind::NotUtf8 => "not UTF-8".to_owned(),
        ProblemKind::InvalidPath => "not a plain relative path, not checked".to_owned(),
        ProblemKind::Unreadable(kind) => format!("cannot be read ({kind})"),
    };
    format!("{}: {}", s.code(&p.path), s.esc(&what))
}
