//! Project configuration file (`hullmark.toml`).
//!
//! The file is optional. Every field is optional; command-line flags take
//! precedence over values from the file. The file usually lives in the
//! repository being checked, so it is treated as untrusted input.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited};
use crate::text::escape_for_terminal;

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
}

/// Settings read from `hullmark.toml`. Unknown keys are rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Output format.
    pub format: Option<OutputFormat>,
    /// Never use the network.
    pub offline: Option<bool>,
    /// Directory for cached vulnerability data.
    ///
    /// In the file it must be a relative path without `..` that names a
    /// directory below the file's own (not `.`); after loading it is
    /// joined to [`Config::base_dir`].
    pub cache_dir: Option<PathBuf>,
    /// The directory that contains the file, as given (empty for the
    /// current directory). Set by [`Config::parse`]; not a key in the file.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

impl Config {
    /// Parses configuration text read from `path`.
    ///
    /// `path` is used in error messages and to resolve `cache_dir`, which is
    /// joined to the directory of `path`.
    ///
    /// # Errors
    /// [`Error::ConfigInvalid`] if the text is not valid TOML, has unknown
    /// keys or invalid values, or if `cache_dir` is empty, absolute,
    /// contains `..` or names the file's own directory (`.`).
    pub fn parse(text: &str, path: &Path) -> Result<Self> {
        let invalid = |message| Error::ConfigInvalid {
            path: path.to_path_buf(),
            message,
        };
        let mut config: Self =
            toml::from_str(text).map_err(|e| invalid(parser_message(&e, text)))?;
        config.base_dir = path.parent().unwrap_or(Path::new("")).to_path_buf();
        if let Some(dir) = config.cache_dir.take() {
            let relative = dir
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
            let below = dir.components().any(|c| matches!(c, Component::Normal(_)));
            if !relative || !below {
                return Err(invalid(
                    "`cache_dir` must be a relative path without `..` that names a subdirectory"
                        .to_owned(),
                ));
            }
            config.cache_dir = Some(config.base_dir.join(dir));
        }
        Ok(config)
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
    /// [`Error::ConfigInvalid`] if the path is a symbolic link or not a
    /// regular file (a directory, FIFO or device), is not UTF-8 or not a
    /// valid configuration; [`Error::ConfigTooLarge`] if it exceeds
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
        Err(ReadError::Symlink) => return Err(invalid("the file is a symbolic link")),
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

/// The parser message, shortened and escaped, with " (line L, column C)".
/// The message may quote keys and values from the file.
fn parser_message(err: &toml::de::Error, text: &str) -> String {
    let raw = err.message();
    let mut message: String = raw.chars().take(MAX_MESSAGE_CHARS).collect();
    if message.len() < raw.len() {
        message.push_str("...");
    }
    let mut message = escape_for_terminal(&message);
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
        let config = parse("format = \"json\"\noffline = true\ncache_dir = \"cache\"\n").unwrap();
        assert_eq!(
            config,
            Config {
                format: Some(OutputFormat::Json),
                offline: Some(true),
                cache_dir: Some(PathBuf::from("cache")),
                base_dir: PathBuf::new(),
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
    }

    #[test]
    fn rejects_bad_value_and_syntax() {
        message(parse("format = \"sarif\"").unwrap_err());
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
    fn cache_dir_is_relative_to_the_file() {
        let config = Config::parse("cache_dir = \"./c\"", Path::new("project/hullmark.toml"));
        let config = config.unwrap();
        assert_eq!(config.cache_dir, Some(PathBuf::from("project/./c")));
        assert_eq!(config.base_dir, PathBuf::from("project"));
    }

    #[test]
    fn cache_dir_must_stay_below_the_file() {
        for dir in [
            "/tmp/cache",
            "../cache",
            "a/../../b",
            "",
            ".",
            "./.",
            "a/..",
        ] {
            let msg = message(parse(&format!("cache_dir = \"{dir}\"")).unwrap_err());
            assert!(msg.contains("cache_dir"), "{dir}: {msg}");
        }
    }
}
