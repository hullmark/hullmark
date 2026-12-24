//! Project configuration file (`hullmark.toml`).
//!
//! The file is optional. Every field is optional; command-line flags take
//! precedence over values from the file. The file usually lives in the
//! repository being checked, so it is treated as untrusted input.

use std::path::Path;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited};
use crate::text::snippet;

/// Name of the configuration file looked up in the current directory.
pub const CONFIG_FILE_NAME: &str = "hullmark.toml";

/// Largest configuration file we read, in bytes (1 MiB).
pub const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

/// Longest parser message we keep, in characters.
const MAX_MESSAGE_CHARS: usize = 200;

/// Output format for reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human-readable table (default).
    #[default]
    Table,
    /// JSON for other tools.
    Json,
    /// Markdown for documents and pull requests.
    Markdown,
    /// SARIF 2.1.0 for code scanning; only `vulns` supports it.
    Sarif,
}

/// Settings read from `hullmark.toml`. Unknown keys are rejected.
///
/// The cache directory is deliberately not a setting: a file from the
/// project being checked could otherwise point hullmark at cached data
/// planted in the project. It comes only from `--cache-dir` or the system.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Output format.
    pub format: Option<OutputFormat>,
    /// Never use the network.
    pub offline: Option<bool>,
}

/// A key that [`Config`] rejects, recognised to explain why. It is read on
/// its own, so that errors about other keys do not list it as valid.
#[derive(Deserialize)]
struct Unsupported {
    cache_dir: Option<serde::de::IgnoredAny>,
}

impl Config {
    /// Parses configuration text read from `path`, which is used in error
    /// messages.
    ///
    /// # Errors
    /// [`Error::ConfigInvalid`] if the text is not valid TOML, has unknown
    /// keys or invalid values, or sets `cache_dir`, which is not supported
    /// in the file.
    pub fn parse(text: &str, path: &Path) -> Result<Self> {
        let invalid = |message| Error::ConfigInvalid {
            path: path.to_path_buf(),
            message,
        };
        toml::from_str(text).map_err(|e| {
            let has_cache_dir =
                toml::from_str::<Unsupported>(text).is_ok_and(|u| u.cache_dir.is_some());
            invalid(if has_cache_dir {
                "`cache_dir` is not supported in hullmark.toml; use --cache-dir".to_owned()
            } else {
                parser_message(&e, text)
            })
        })
    }

    /// Reads the configuration file the user passed explicitly. Symbolic
    /// links are followed.
    ///
    /// # Errors
    /// [`Error::ConfigNotFound`] if the file does not exist, and the errors
    /// of [`Config::discover_in`].
    pub fn load(path: &Path) -> Result<Self> {
        read(path, true)?.ok_or_else(|| Error::ConfigNotFound {
            path: path.to_path_buf(),
        })
    }

    /// Reads [`CONFIG_FILE_NAME`] from `dir` if it exists. Pass an empty
    /// path for the current directory. A symbolic link is rejected, because
    /// the file comes from the project being checked.
    ///
    /// # Errors
    /// [`Error::ConfigSymlink`] if the path is a symbolic link;
    /// [`Error::ConfigInvalid`] if it is not a regular file (a directory,
    /// FIFO or device), is not UTF-8 or not a valid configuration; [`Error::ConfigTooLarge`] if it exceeds
    /// [`MAX_CONFIG_SIZE`]; [`Error::Io`] for other read failures.
    pub fn discover_in(dir: &Path) -> Result<Option<Self>> {
        read(&dir.join(CONFIG_FILE_NAME), false)
    }
}

fn read(path: &Path, follow_symlinks: bool) -> Result<Option<Config>> {
    let invalid = |message: &str| Error::ConfigInvalid {
        path: path.to_path_buf(),
        message: message.to_owned(),
    };
    let bytes = match read_limited(path, MAX_CONFIG_SIZE, follow_symlinks) {
        Ok(bytes) => bytes,
        Err(ReadError::NotFound) => return Ok(None),
        Err(ReadError::Symlink) => {
            return Err(Error::ConfigSymlink {
                path: path.to_path_buf(),
            });
        }
        Err(ReadError::NotRegular) => return Err(invalid("not a regular file")),
        Err(ReadError::Changed) => {
            return Err(invalid("the file changed while it was being opened"));
        }
        Err(ReadError::TooLarge) => {
            return Err(Error::ConfigTooLarge {
                path: path.to_path_buf(),
                limit: MAX_CONFIG_SIZE,
            });
        }
        Err(ReadError::Io(source)) => {
            return Err(Error::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let text = String::from_utf8(bytes).map_err(|_| invalid("the file is not valid UTF-8"))?;
    Config::parse(&text, path).map(Some)
}

/// The parser message, escaped and then shortened to at most
/// `MAX_MESSAGE_CHARS` characters plus `...`, with " (line L, column C)".
/// The message may quote keys and values from the file.
pub(crate) fn parser_message(err: &toml::de::Error, text: &str) -> String {
    let mut message = snippet(err.message(), MAX_MESSAGE_CHARS);
    if let Some(before) = err.span().and_then(|s| text.get(..s.start)) {
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
        message.push_str(&format!(" (line {line}, column {column})"));
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new(CONFIG_FILE_NAME))
    }

    // Test helper: a wrong variant must fail the calling test.
    #[allow(clippy::panic)]
    fn message(err: Error) -> String {
        match err {
            Error::ConfigInvalid { message, .. } => message,
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn parses_all_fields() {
        let config = parse("format = \"json\"\noffline = true\n").unwrap();
        assert_eq!(
            config,
            Config {
                format: Some(OutputFormat::Json),
                offline: Some(true),
            }
        );
    }

    #[test]
    fn empty_file_is_default() {
        assert_eq!(parse("").unwrap(), Config::default());
    }

    #[test]
    fn rejects_unknown_key_with_location() {
        let err = parse("format = \"json\"\ncolour = true\n").unwrap_err();
        assert!(err.to_string().contains("hullmark.toml"), "{err}");
        let msg = message(err);
        assert!(msg.contains("colour"), "{msg}");
        assert!(msg.contains("line 2, column 1"), "{msg}");
        assert!(msg.contains("`format` or `offline`"), "{msg}");
        assert!(!msg.contains("cache_dir"), "{msg}");
    }

    #[test]
    fn rejects_bad_value_and_syntax() {
        message(parse("format = \"html\"").unwrap_err());
        message(parse("offline = [").unwrap_err());
    }

    #[test]
    fn messages_have_no_raw_control_characters() {
        for text in [
            "\"a\\u001b[31m\\n::error title=x::injected\" = 1",
            "format = \"\\u001b]8;;x\\u0007\\n::error::injected\"",
        ] {
            let msg = message(parse(text).unwrap_err());
            assert!(!msg.chars().any(char::is_control), "{msg:?}");
        }
    }

    #[test]
    fn long_messages_are_shortened() {
        let key = "k".repeat(10_000);
        let msg = message(parse(&format!("{key} = 1")).unwrap_err());
        assert!(msg.chars().count() < 300, "{}", msg.len());
    }

    #[test]
    fn messages_are_shortened_after_escaping() {
        // Each control character grows to 6 characters when escaped.
        let key = "\\u0001".repeat(5_000);
        let msg = message(parse(&format!("\"{key}\" = 1")).unwrap_err());
        assert!(msg.contains("\\u{1}"), "{msg}");
        let before_location = msg.split(" (line ").next().unwrap_or_default();
        assert!(
            before_location.chars().count() <= MAX_MESSAGE_CHARS + 3,
            "{}",
            msg.chars().count()
        );
        assert!(!msg.chars().any(char::is_control), "{msg:?}");
    }

    #[test]
    fn cache_dir_is_rejected_with_a_pointer_to_the_flag() {
        for value in ["\"cache\"", "\"/tmp/cache\"", "\".\"", "1", "{ a = 1 }"] {
            let msg = message(parse(&format!("cache_dir = {value}")).unwrap_err());
            assert!(
                msg.contains("not supported") && msg.contains("--cache-dir"),
                "{msg}"
            );
        }
    }
}
