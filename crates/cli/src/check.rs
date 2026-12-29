//! `hullmark check`: the CRA readiness checklist for a project.

mod render;

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::builder::UnknownArgumentValueParser;
use clap::{Arg, ArgAction, Args};
use hullmark_core::readiness::{self, Repo, UNSURE};
use hullmark_core::rules::{Answers, Applicability, Rule};
use hullmark_core::{OutputFormat, RuleSet, escape_for_terminal};

use crate::error::{CliError, Exit};
use crate::generate::{check_output, write_atomic};
use crate::sbom::emit;
use crate::settings::{Settings, Verbosity};
use crate::stderr;

/// Longest line read as an answer in the questionnaire.
const MAX_ANSWER_LINE: u64 = 1024;

/// `-o` and `--output`, as in `sbom generate`, are errors that suggest
/// `--report`: `check` prints its result to standard output as well.
/// Without the entry for `--no-output`, clap would suggest `--output` for it.
fn output_options() -> [Arg; 3] {
    let unknown = |id, instead| {
        Arg::new(id)
            .value_name("FILE")
            .hide(true)
            .value_parser(UnknownArgumentValueParser::suggest_arg(instead))
    };
    [
        unknown("unknown_o", "--report").short('o'),
        unknown("unknown_output", "--report").long("output"),
        unknown("unknown_no_output", "--no-report")
            .long("no-output")
            .action(ArgAction::SetTrue),
    ]
}

#[derive(Debug, Args)]
#[command(args = output_options())]
pub struct CheckArgs {
    /// Project directory to check
    #[arg(value_name = "DIR", default_value = ".")]
    dir: PathBuf,

    /// Read the answers from FILE instead of asking (for CI)
    #[arg(long, value_name = "FILE")]
    answers: Option<PathBuf>,

    /// Write a template answers file with every question to FILE, and stop
    #[arg(long, value_name = "FILE", conflicts_with_all = ["answers", "fail_under", "report", "no_report"])]
    init_answers: Option<PathBuf>,

    /// Write the Markdown report to FILE
    #[arg(long, value_name = "FILE", default_value = "CRA-READINESS.md")]
    report: PathBuf,

    /// Do not write the Markdown report
    #[arg(long, conflicts_with = "report")]
    no_report: bool,

    /// Replace existing files
    #[arg(long)]
    force: bool,

    /// Add or replace rules with the *.toml files in DIR (shown in the report)
    #[arg(long, value_name = "DIR")]
    rules_dir: Option<PathBuf>,

    /// Exit with 1 if the score is below N percent
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(0..=100))]
    fail_under: Option<u8>,
}

/// Runs the checklist and returns the exit code: 1 only with
/// `--fail-under` and a lower score.
pub fn run(args: &CheckArgs, settings: &Settings) -> Result<Exit, CliError> {
    let quiet = settings.verbosity == Verbosity::Quiet;
    let mut rules = RuleSet::builtin()?;
    if let Some(dir) = &args.rules_dir {
        rules = rules.with_overrides(dir)?;
    }
    if let Some(path) = &args.init_answers {
        check_output(path, args.force)?;
        write_atomic(
            path,
            readiness::answers_template(&rules).as_bytes(),
            args.force,
        )?;
        if !quiet {
            stderr::line(format!("wrote {}", shown(path)));
        }
        return Ok(Exit::Ok);
    }
    let render = match settings.format {
        OutputFormat::Table => render::terminal,
        OutputFormat::Markdown => render::markdown,
        OutputFormat::Json => return Err(CliError::FormatNotSupported("check", "json")),
        OutputFormat::Sarif => return Err(CliError::FormatNotSupported("check", "sarif")),
    };
    let repo = Repo::open(&args.dir)?;
    let report_path = (!args.no_report).then_some(args.report.as_path());
    // Checked before the questions, so that no answers are lost.
    if let Some(path) = report_path {
        if let Some(answers) = &args.answers
            && same_file(answers, path)
        {
            return Err(CliError::ReportOverAnswers(path.to_path_buf()));
        }
        check_output(path, args.force)?;
    }
    let answers = match &args.answers {
        Some(path) => readiness::load_answers(path, &rules)?,
        None if std::io::stdin().is_terminal() => {
            ask(&rules, std::io::stdin().lock(), std::io::stderr().lock())?
        }
        None => return Err(CliError::NoAnswers),
    };
    let report = readiness::evaluate(&rules, &answers, &repo, SystemTime::now());
    if let Some(path) = report_path {
        write_atomic(
            path,
            render::markdown(&rules, &report).as_bytes(),
            args.force,
        )?;
    }
    emit(render(&rules, &report).as_bytes())?;
    if let Some(path) = report_path.filter(|_| !quiet) {
        stderr::line(format!("wrote {}", shown(path)));
    }
    Ok(match args.fail_under {
        Some(n) if report.percent() < n => Exit::Findings,
        _ => Exit::Ok,
    })
}

/// Whether two paths name the same existing file, links resolved.
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

fn shown(path: &Path) -> String {
    escape_for_terminal(&path.display().to_string())
}

/// Asks every question that applies, in dependency order, on `err`
/// (standard error), and reads the answers from `input` (standard input):
/// the number or id of an answer. Enter skips a question; end of input
/// stops asking.
fn ask(rules: &RuleSet, mut input: impl BufRead, mut err: impl Write) -> Result<Answers, CliError> {
    let mut answers = Answers::new();
    let questions: Vec<&Rule> = rules.questions_in_order().collect();
    let total = questions.len();
    for (n, rule) in questions.into_iter().enumerate() {
        let applies = rules.applicability(&answers);
        if applies.get(rule.id.as_str()) == Some(&Applicability::NotApplicable) {
            continue;
        }
        let mut prompt = format!(
            "\n[{}/{total}] {}\n{}\n",
            n + 1,
            escape_for_terminal(&rule.title),
            escape_for_terminal(rule.question.as_deref().unwrap_or_default())
        );
        for (i, answer) in rule.answers.iter().enumerate() {
            prompt.push_str(&format!(
                "  {}) {}\n",
                i + 1,
                escape_for_terminal(&answer.label)
            ));
        }
        prompt.push_str(&format!(
            "Answer 1-{} (Enter to skip): ",
            rule.answers.len()
        ));
        loop {
            write_prompt(&mut err, &prompt)?;
            let Some(line) = read_answer(&mut input)? else {
                // Ctrl-D leaves the cursor behind the prompt.
                write_prompt(&mut err, "\n")?;
                return Ok(answers);
            };
            let line = line.trim();
            if line.is_empty() || line == UNSURE && !rule.answers.iter().any(|a| a.id == UNSURE) {
                break;
            }
            let chosen = line
                .parse::<usize>()
                .ok()
                .and_then(|i| rule.answers.get(i.wrapping_sub(1)))
                .or_else(|| rule.answers.iter().find(|a| a.id == line));
            if let Some(answer) = chosen {
                answers.insert(rule.id.clone(), answer.id.clone());
                break;
            }
            let ids: Vec<&str> = rule.answers.iter().map(|a| a.id.as_str()).collect();
            let help = format!(
                "Please type the number (1-{}) or the id ({}) of an answer.\n",
                ids.len(),
                escape_for_terminal(&ids.join(", "))
            );
            write_prompt(&mut err, &help)?;
        }
    }
    Ok(answers)
}

/// Reads one line of at most [`MAX_ANSWER_LINE`] bytes; `None` at the end
/// of input. A longer line is read to its end and dropped as a whole, so
/// that its rest is not taken as the next answer.
fn read_answer(input: &mut impl BufRead) -> Result<Option<String>, CliError> {
    let io = |source| hullmark_core::Error::Io {
        path: PathBuf::from("standard input"),
        source,
    };
    let mut line = Vec::new();
    let read = (&mut *input)
        .take(MAX_ANSWER_LINE)
        .read_until(b'\n', &mut line)
        .map_err(io)?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') && read as u64 == MAX_ANSWER_LINE {
        let mut rest = Vec::new();
        loop {
            rest.clear();
            let n = (&mut *input)
                .take(MAX_ANSWER_LINE)
                .read_until(b'\n', &mut rest)
                .map_err(io)?;
            if n == 0 || rest.last() == Some(&b'\n') {
                break;
            }
        }
        return Ok(Some("(too long)".to_owned()));
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

fn write_prompt(err: &mut impl Write, text: &str) -> Result<(), CliError> {
    err.write_all(text.as_bytes())
        .and_then(|()| err.flush())
        .map_err(|source| CliError::Write { path: None, source })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_ask(input: &str) -> (Answers, String) {
        let rules = RuleSet::builtin().unwrap();
        let mut prompts = Vec::new();
        let answers = ask(&rules, input.as_bytes(), &mut prompts).unwrap();
        (answers, String::from_utf8(prompts).unwrap())
    }

    #[test]
    fn questionnaire_takes_numbers_and_ids_and_skips() {
        // digital-element: 1 (yes); commercial-activity: "paid";
        // data-connection: invalid, then empty (skipped); eu-market: 3
        // (unsure); end of input stops asking.
        let (answers, prompts) = run_ask("1\npaid\n9\n\n3\n");
        let pairs: Vec<(&str, &str)> = answers
            .iter()
            .map(|(q, a)| (q.as_str(), a.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("scope.commercial-activity", "paid"),
                ("scope.digital-element", "yes"),
                ("scope.eu-market", "unsure"),
            ]
        );
        assert!(prompts.starts_with("\n[1/"), "{prompts}");
        assert!(prompts.ends_with("(Enter to skip): \n"), "{prompts}");
        let help = "Please type the number (1-3) or the id (yes, no, unsure) of an answer.\n";
        assert_eq!(prompts.matches(help).count(), 1, "{prompts}");
        assert!(prompts.contains("  3) Not sure yet\n"));
    }

    #[test]
    fn long_lines_are_dropped_as_a_whole() {
        // A long line ending in "2" must not answer the next prompt.
        let input = format!("{}2\n1\n2\n", "x".repeat(3000));
        let (answers, prompts) = run_ask(&input);
        assert_eq!(
            answers.get("scope.digital-element").map(String::as_str),
            Some("yes")
        );
        assert_eq!(prompts.matches("Please type the number").count(), 1);
    }

    #[test]
    fn questionnaire_skips_questions_that_do_not_apply() {
        // "No" to the first scope question: nothing else applies.
        let (answers, prompts) = run_ask("2\n");
        assert_eq!(answers.len(), 1);
        assert_eq!(prompts.matches("Answer 1-").count(), 1, "{prompts}");
    }

    #[test]
    fn unsure_skips_questions_without_that_answer() {
        let rules = RuleSet::builtin().unwrap();
        let (answers, _) = run_ask(&"unsure\n".repeat(60));
        assert_eq!(
            answers.get("scope.digital-element").map(String::as_str),
            Some(UNSURE)
        );
        assert!(!answers.contains_key("vuln.testing"));
        for question in answers.keys() {
            let rule = rules.get(question).unwrap();
            assert!(rule.answers.iter().any(|a| a.id == UNSURE), "{question}");
        }
    }
}
