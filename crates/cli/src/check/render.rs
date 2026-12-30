//! The readiness report as terminal text and as Markdown.
//!
//! Rule text can come from override files and is untrusted: it is escaped
//! for the terminal (and CI logs) or for Markdown. The report has no date
//! or absolute path, so that the same inputs give the same report.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use hullmark_core::readiness::{
    FileProblem, Item, ProblemKind, Report, Status, UNSURE, UnreadFormat,
};
use hullmark_core::rules::{Check, CraRef, Rule, RuleOrigin, Severity};
use hullmark_core::security_txt;
use hullmark_core::{
    RuleSet, escape_for_log_line, escape_for_markdown_prose, escape_for_terminal,
    markdown_code_span,
};

const DISCLAIMER: &str = "Hullmark helps you prepare for the EU Cyber Resilience Act \
(Regulation (EU) 2024/2847) and supports self-assessment. This report is not legal advice. \
It is based on your answers and on files in the project, and it does not by itself show \
that a product meets the Regulation.";

/// How to escape untrusted text, and the few marks that differ.
#[derive(Clone, Copy)]
enum Style {
    Terminal,
    Markdown,
}

impl Style {
    fn esc(self, text: &str) -> String {
        match self {
            Self::Terminal => escape_for_terminal(text),
            Self::Markdown => escape_for_markdown_prose(text),
        }
    }

    /// An id, path or other short token.
    fn code(self, text: &str) -> String {
        match self {
            Self::Terminal => escape_for_terminal(text),
            Self::Markdown => markdown_code_span(&escape_for_terminal(text)),
        }
    }

    /// Text to look for or to type, set off from the sentence.
    fn quoted(self, text: &str) -> String {
        match self {
            Self::Terminal => format!("\"{}\"", escape_for_terminal(text)),
            Self::Markdown => self.code(text),
        }
    }
}

/// The report for the terminal.
pub fn terminal(rules: &RuleSet, report: &Report) -> String {
    let s = Style::Terminal;
    let mut out = format!("CRA readiness check\n\n{DISCLAIMER}\n\n{}\n", score(report));
    notes(&mut out, report, s);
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
    let _ = writeln!(out, "\nAnswers about your product (not scored):");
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

/// The report as a Markdown document (`CRA-READINESS.md`).
pub fn markdown(rules: &RuleSet, report: &Report) -> String {
    let s = Style::Markdown;
    let mut out = format!(
        "# CRA readiness report\n\n> {DISCLAIMER}\n\n## Summary\n\n{}\n",
        score(report)
    );
    notes(&mut out, report, s);
    overrides(&mut out, rules, s, "- ");
    out.push_str("\n## Gaps\n\n");
    out.push_str(if report.gaps.is_empty() {
        "No gaps among the rules that apply.\n\n"
    } else {
        "High severity first.\n\n"
    });
    for item in &report.gaps {
        let rule = item.rule;
        let _ = writeln!(
            out,
            "### {} ({}, {} severity)\n",
            s.esc(&rule.title),
            s.code(&rule.id),
            severity(rule)
        );
        for line in gap_lines(rules, item, s) {
            let _ = writeln!(out, "- {line}");
        }
        let _ = writeln!(out, "- What the rule asks: {}", s.esc(&rule.summary));
        if !rule.evidence.is_empty() {
            let evidence: Vec<String> = rule.evidence.iter().map(|e| s.esc(e)).collect();
            let _ = writeln!(out, "- Evidence to keep: {}", evidence.join(" "));
        }
        if let Some(notes) = &rule.notes {
            let _ = writeln!(out, "- Notes: {}", s.esc(notes));
        }
        let _ = writeln!(out, "- {}\n", references(rule));
    }
    let _ = writeln!(out, "## Met\n");
    if report.met.is_empty() {
        out.push_str("None yet.\n");
    }
    for item in &report.met {
        let _ = writeln!(
            out,
            "- {} ({}): {}",
            s.esc(&item.rule.title),
            s.code(&item.rule.id),
            met_how(item, s)
        );
        for warning in warnings(item, s) {
            let _ = writeln!(out, "  - Warning: {warning}");
        }
    }
    if !report.unknown.is_empty() {
        let _ = writeln!(
            out,
            "\n## May apply\n\nThese rules depend on questions that are not answered yet.\n"
        );
        for rule in &report.unknown {
            let _ = writeln!(out, "- {} ({})", s.esc(&rule.title), s.code(&rule.id));
        }
    }
    let _ = writeln!(out, "\n## Answers about your product (not scored)\n");
    for c in &report.context {
        let _ = writeln!(
            out,
            "- {}: {}",
            s.esc(&c.rule.title),
            answer_label(c.rule, c.answer, s)
        );
    }
    let _ = writeln!(out, "\n## Sources\n");
    let sources: BTreeSet<(&str, &str)> = rules
        .rules()
        .iter()
        .map(|r| (r.source.url.as_str(), r.source.retrieved.as_str()))
        .collect();
    for (url, retrieved) in sources {
        let _ = writeln!(out, "- {} (retrieved {})", link(url), s.esc(retrieved));
    }
    let _ = writeln!(out, "\n> {DISCLAIMER}");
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
    text.push_str(&match report.unknown.len() {
        0 => String::new(),
        1 => " 1 more rule may apply, depending on unanswered questions; it counts as not met in the percentage.".to_owned(),
        n => format!(" {n} more rules may apply, depending on unanswered questions; they count as not met in the percentage."),
    });
    text.push_str(&match report.not_applicable {
        0 => String::new(),
        1 => " 1 rule does not apply, based on your answers.".to_owned(),
        n => format!(" {n} rules do not apply, based on your answers."),
    });
    let unsure = report.context.iter().filter(|c| c.answer == Some(UNSURE));
    text.push_str(&match unsure.count() {
        0 => String::new(),
        1 => " 1 question about your product is answered \"Not sure yet\".".to_owned(),
        n => format!(" {n} questions about your product are answered \"Not sure yet\"."),
    });
    text
}

/// What the answers mean beyond the score, such as duties that the
/// checklist does not cover.
fn notes(out: &mut String, report: &Report, s: Style) {
    if !report.notes.is_empty() {
        let _ = writeln!(out, "\nNotes on your answers:");
    }
    for n in &report.notes {
        let _ = match s {
            Style::Terminal => writeln!(out, "  {}: {}", s.code(&n.rule.id), s.esc(n.note)),
            Style::Markdown => writeln!(out, "- {}: {}", s.esc(&n.rule.title), s.esc(n.note)),
        };
    }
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
        Status::MetByCheck(result) => {
            let path = result.passed.as_deref().unwrap_or_default();
            let found = s.code(path);
            if let Some(format) = result.unchecked {
                return format!("found {found}, content not checked: {}", unread(format));
            }
            let limit = match item.rule.check {
                Some(Check::Sbom { .. }) => "; completeness not checked",
                Some(Check::FileContains { heading: true, .. }) => {
                    "; text of the section not checked"
                }
                // The format of a security.txt is checked.
                Some(Check::FileExists { .. }) if !security_txt::is_named(path) => {
                    "; content not checked"
                }
                _ => "",
            };
            format!("found {found}{limit}")
        }
        _ => String::new(),
    }
}

/// Why the content of an SBOM was not checked, and what to do about it.
fn unread(format: UnreadFormat) -> &'static str {
    match format {
        UnreadFormat::CycloneDxXml => {
            "CycloneDX XML is not read; export as JSON 1.4 to 1.7 to have it read"
        }
        UnreadFormat::CycloneDxVersion => {
            "this CycloneDX version is not read; export as 1.4 to 1.7 to have it read"
        }
        UnreadFormat::SpdxTagValue => {
            "SPDX tag-value is not read; export as SPDX 2.3 JSON to have it read"
        }
        UnreadFormat::Spdx3 => "SPDX 3 is not read; export as SPDX 2.3 JSON to have it read",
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
            let paths = rule.check.as_ref().map_or(&[][..], Check::paths);
            let list: Vec<String> = paths.iter().map(|p| s.code(p)).collect();
            let mut line = format!("None of these files exists: {}.", list.join(", "));
            if let Some(needle) = Needle::of(rule) {
                let verb = if needle.heading { "have" } else { "contain" };
                let _ = write!(line, " One of them should {verb} {}.", needle.describe(s));
            }
            let mut lines = vec![line];
            lines.extend(rule.check.as_ref().and_then(|c| tool_hint(c, s)));
            lines
        }
        Status::GapCheck(result) => {
            let needle = Needle::of(rule);
            let problems = result.problems.iter();
            let mut lines: Vec<String> = problems.map(|p| problem(p, needle.as_ref(), s)).collect();
            let create = result.problems.iter().find(|p| {
                matches!(
                    p.kind,
                    ProblemKind::Empty | ProblemKind::OtherXml | ProblemKind::SbomUnusable(_)
                )
            });
            lines.extend(create.and_then(|p| match rule.check.as_ref()? {
                Check::Sbom { .. } => Some(sbom_hint(p.path == SBOM_NAME, s)),
                check => tool_hint(check, s),
            }));
            lines
        }
        Status::MetByAnswer(_) | Status::MetByCheck(_) => Vec::new(),
    }
}

/// The text of a `file_contains` check.
struct Needle<'a> {
    text: &'a str,
    heading: bool,
}

impl<'a> Needle<'a> {
    fn of(rule: &'a Rule) -> Option<Self> {
        match &rule.check {
            Some(Check::FileContains { text, heading, .. }) => Some(Self {
                text,
                heading: *heading,
            }),
            _ => None,
        }
    }

    fn describe(&self, s: Style) -> String {
        let text = s.quoted(self.text);
        if self.heading {
            let example = s.quoted(&format!("## {}", self.text));
            format!("a Markdown heading that starts with {text} (for example {example})")
        } else {
            text
        }
    }

    /// The message for a file that is empty or lacks the text; `None` for
    /// other problems.
    fn missing_from(&self, kind: &ProblemKind, s: Style) -> Option<String> {
        let text = self.describe(s);
        let verb = if self.heading { "have" } else { "contain" };
        match kind {
            ProblemKind::TextMissing if self.heading => Some(format!(
                "does not {verb} {text}; headings in code blocks and HTML comments do not count"
            )),
            ProblemKind::TextMissing => Some(format!("does not {verb} {text}")),
            ProblemKind::Empty => Some(format!("the file is empty; it should {verb} {text}")),
            _ => None,
        }
    }
}

/// A hullmark command that creates a missing file, if there is one.
fn tool_hint(check: &Check, s: Style) -> Option<String> {
    let paths = check.paths();
    let has = |name: &str| paths.iter().any(|p| p.rsplit('/').next() == Some(name));
    if has("SECURITY.md") || has("security.txt") {
        Some(format!(
            "{} drafts SECURITY.md and .well-known/security.txt; if one of them exists, use --dry-run to see the drafts and copy what is missing.",
            s.code("hullmark init")
        ))
    } else if matches!(check, Check::Sbom { .. }) || paths.iter().any(|p| p.contains("sbom")) {
        Some(sbom_hint(false, s))
    } else {
        None
    }
}

/// The file that the hint for a missing SBOM creates.
const SBOM_NAME: &str = "sbom.cdx.json";

/// The command that creates an SBOM; `replace` if the file exists.
fn sbom_hint(replace: bool, s: Style) -> String {
    let (force, what) = if replace {
        (" --force", "replaces the file with a new SBOM from Syft")
    } else {
        ("", "creates an SBOM with Syft")
    };
    let command = format!("hullmark sbom generate -o {SBOM_NAME}{force}");
    format!(
        "{} {what}; run it in the project directory.",
        s.code(&command)
    )
}

/// One problem of a file; `needle` is what a `file_contains` check looks for.
fn problem(p: &FileProblem, needle: Option<&Needle>, s: Style) -> String {
    if let Some(what) = needle.and_then(|n| n.missing_from(&p.kind, s)) {
        return format!("{}: {what}", s.code(&p.path));
    }
    let what = match &p.kind {
        ProblemKind::Placeholder => {
            "still contains \"[REPLACE:\" placeholders; fill them in, or delete the lines that are optional"
                .to_owned()
        }
        ProblemKind::TextMissing => "does not contain the expected text".to_owned(),
        ProblemKind::SecurityTxt(problem) => problem.to_string(),
        ProblemKind::OutsideRepository => {
            "a symbolic link that leads outside the project, not followed".to_owned()
        }
        ProblemKind::LocationUnknown => {
            "not counted: the system does not say where the opened file is (is /proc mounted?), so it may be outside the project"
                .to_owned()
        }
        ProblemKind::BrokenLink => "a symbolic link to nothing".to_owned(),
        ProblemKind::NotRegular => "not a regular file".to_owned(),
        ProblemKind::TooLarge(max) => {
            format!("larger than {} MiB, not checked", max / (1024 * 1024))
        }
        ProblemKind::Empty => "the file is empty".to_owned(),
        ProblemKind::SbomUnusable(message) => format!(
            "{message} (Hullmark reads CycloneDX JSON 1.4 to 1.7 and SPDX JSON 2.2 and 2.3)"
        ),
        ProblemKind::SbomLimit(message) => message.clone(),
        ProblemKind::Utf16 => {
            "UTF-16 text, which Windows PowerShell 5.1 writes with \">\"; save it as UTF-8"
                .to_owned()
        }
        ProblemKind::OtherXml => "XML, but not a CycloneDX SBOM".to_owned(),
        ProblemKind::NoComponents => {
            "lists no components other than the product, local Dart packages and GitHub Actions; create it from the directory that has the product's lockfiles"
                .to_owned()
        }
        ProblemKind::NotUtf8 => "not UTF-8".to_owned(),
        ProblemKind::InvalidPath => "not a plain relative path, not checked".to_owned(),
        ProblemKind::Unreadable(kind) => format!("cannot be read ({kind})"),
        ProblemKind::More(1) => "and 1 more problem".to_owned(),
        ProblemKind::More(n) => format!("and {n} more problems"),
    };
    format!("{}: {}", s.code(&p.path), s.esc(&what))
}

/// A source URL as a Markdown link if it is plain, else as escaped text.
/// Rule validation allows only `https` URLs in printable ASCII.
fn link(url: &str) -> String {
    let plain = url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#@!$&'()*+,;=%".contains(&b));
    if plain {
        format!("<{url}>")
    } else {
        escape_for_markdown_prose(url)
    }
}

#[cfg(test)]
mod tests {
    use hullmark_core::readiness::ContextAnswer;

    use super::*;

    #[test]
    fn score_counts_the_open_questions_about_the_product() {
        let rules = RuleSet::builtin().unwrap();
        let rule = &rules.rules()[0];
        let report = |answers: &[Option<&'static str>]| Report {
            gaps: Vec::new(),
            met: Vec::new(),
            unknown: vec![rule],
            not_applicable: 0,
            context: (answers.iter())
                .map(|&answer| ContextAnswer { rule, answer })
                .collect(),
            notes: Vec::new(),
        };
        let none = score(&report(&[Some("yes"), None]));
        assert!(!none.contains("Not sure yet"), "{none}");
        let one = score(&report(&[Some(UNSURE), Some("yes")]));
        let end = " 1 question about your product is answered \"Not sure yet\".";
        assert!(one.ends_with(end), "{one}");
        let two = score(&report(&[Some(UNSURE), Some(UNSURE)]));
        let end = " 2 questions about your product are answered \"Not sure yet\".";
        assert!(two.ends_with(end), "{two}");
    }

    #[test]
    fn score_uses_the_singular_for_one_rule() {
        let rules = RuleSet::builtin().unwrap();
        let rule = &rules.rules()[0];
        let report = |n: usize| Report {
            gaps: Vec::new(),
            met: Vec::new(),
            unknown: vec![rule; n],
            not_applicable: n,
            context: Vec::new(),
            notes: Vec::new(),
        };
        let one = score(&report(1));
        assert!(one.contains(" 1 more rule may apply,"), "{one}");
        assert!(one.contains("; it counts as not met"), "{one}");
        assert!(
            one.ends_with(" 1 rule does not apply, based on your answers."),
            "{one}"
        );
        let two = score(&report(2));
        assert!(two.contains(" 2 more rules may apply,"), "{two}");
        assert!(
            two.ends_with(" 2 rules do not apply, based on your answers."),
            "{two}"
        );
    }
}
