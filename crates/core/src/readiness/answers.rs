//! The answers file for `hullmark check --answers`: reading and the
//! template.

use std::fmt::Write as _;
use std::path::Path;

use crate::config::parser_message;
use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited};
use crate::rules::{Answers, RuleKind, RuleSet};
use crate::text::snippet;

/// Largest answers file read, in bytes (256 KiB).
pub const MAX_ANSWERS_SIZE: u64 = 256 * 1024;

/// The answer that every question accepts in an answers file. For a
/// question without its own `unsure` answer it means "not answered".
pub const UNSURE: &str = "unsure";

/// Reads an answers file (see [`parse_answers`]).
///
/// # Errors
/// [`Error::AnswersInvalid`] if the file does not exist, is not a regular
/// file, is larger than [`MAX_ANSWERS_SIZE`], is not UTF-8, or fails
/// [`parse_answers`]; [`Error::Io`] if it cannot be read.
pub fn load_answers(path: &Path, rules: &RuleSet) -> Result<Answers> {
    let invalid = |message: &str| Error::AnswersInvalid {
        path: path.to_path_buf(),
        message: message.to_owned(),
    };
    let bytes = match read_limited(path, MAX_ANSWERS_SIZE, true) {
        Ok(bytes) => bytes,
        Err(ReadError::NotFound) => return Err(invalid("the file does not exist")),
        Err(ReadError::NotRegular | ReadError::Symlink | ReadError::Changed) => {
            return Err(invalid("not a regular file"));
        }
        Err(ReadError::TooLarge) => return Err(invalid("the file is larger than 256 KiB")),
        Err(ReadError::Io(source)) => {
            return Err(Error::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let text = String::from_utf8(bytes).map_err(|_| invalid("not valid UTF-8"))?;
    parse_answers(&text, path, rules)
}

/// Parses the text of an answers file read from `path` (used in errors).
///
/// The file has one table, `[answers]`, that maps question ids to answer
/// ids: `scope.eu-market = "yes"`. Ids may be written as dotted keys or in
/// quotes. Every question accepts [`UNSURE`]; for a question without its
/// own `unsure` answer it leaves the question unanswered.
///
/// # Errors
/// [`Error::AnswersInvalid`] if the text is not TOML (a repeated key
/// included), has other keys than `answers`, a value that is not a string,
/// the same question twice (once quoted and once dotted), or an id that is
/// not a question of `rules`, or an answer the question does not have.
pub fn parse_answers(text: &str, path: &Path, rules: &RuleSet) -> Result<Answers> {
    let invalid = |message: String| Error::AnswersInvalid {
        path: path.to_path_buf(),
        message,
    };
    let mut table: toml::Table =
        toml::from_str(text).map_err(|e| invalid(parser_message(&e, text)))?;
    let answers = table.remove("answers");
    if let Some(key) = table.keys().next() {
        let key = snippet(key, 64);
        return Err(invalid(format!(
            "unknown key `{key}`; answers go in the [answers] table"
        )));
    }
    let mut flat = Vec::new();
    match answers {
        Some(toml::Value::Table(t)) => flatten(String::new(), t, &mut flat).map_err(invalid)?,
        Some(_) => return Err(invalid("`answers` must be a table".to_owned())),
        None => {}
    }
    let mut result = Answers::new();
    let mut seen = std::collections::BTreeSet::new();
    for (id, answer) in flat {
        let shown = snippet(&id, 64);
        if !seen.insert(id.clone()) {
            return Err(invalid(format!("question `{shown}` is answered twice")));
        }
        let rule = rules
            .get(&id)
            .filter(|r| r.kind == RuleKind::Question)
            .ok_or_else(|| invalid(format!("unknown question `{shown}`")))?;
        if rule.answers.iter().any(|a| a.id == answer) {
            result.insert(id, answer);
        } else if answer != UNSURE {
            let answer = snippet(&answer, 64);
            let options: Vec<&str> = rule.answers.iter().map(|a| a.id.as_str()).collect();
            let unsure = if options.contains(&UNSURE) {
                ""
            } else {
                ", unsure"
            };
            return Err(invalid(format!(
                "question `{shown}` has no answer `{answer}`; expected one of: {}{unsure}",
                options.join(", ")
            )));
        }
    }
    Ok(result)
}

/// Collects the string values of a table whose keys may be dotted.
fn flatten(
    prefix: String,
    table: toml::Table,
    out: &mut Vec<(String, String)>,
) -> std::result::Result<(), String> {
    for (key, value) in table {
        let id = if prefix.is_empty() {
            key
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::String(answer) => out.push((id, answer)),
            toml::Value::Table(inner) if id.len() <= 64 => flatten(id, inner, out)?,
            _ => {
                let id = snippet(&id, 64);
                return Err(format!(
                    "the answer to `{id}` must be a string, such as \"yes\""
                ));
            }
        }
    }
    Ok(())
}

/// A template answers file: every question of `rules` in dependency order
/// (the questions that decide whether others apply come first), with its
/// text and answers as comments and the answer `unsure`.
pub fn answers_template(rules: &RuleSet) -> String {
    let mut out = String::from(
        "# Answers for `hullmark check --answers`.\n\
         # Replace \"unsure\" with one of the answers listed above each question.\n\
         # Where a question offers \"Not sure yet\", \"unsure\" keeps the rules that\n\
         # depend on it applicable; elsewhere it means \"not answered yet\", a gap.\n\
         \n[answers]\n",
    );
    for rule in rules.questions_in_order() {
        let question = rule.question.as_deref().unwrap_or_default();
        let _ = write!(out, "\n# {}\n# {question}\n", rule.title);
        for answer in &rule.answers {
            let _ = writeln!(out, "#   {} = {}", answer.id, answer.label);
        }
        // Quoted, so that ids such as `a` and `a.b` cannot clash as tables.
        let _ = writeln!(out, "\"{}\" = \"{UNSURE}\"", rule.id);
    }
    out
}
