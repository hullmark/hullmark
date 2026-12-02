//! Project configuration file (`hullmark.toml`).
//!
//! The file is optional. Every field is optional; command-line flags take
//! precedence over values from the file. The file usually lives in the
//! repository being checked, so it is treated as untrusted input.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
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
    /// In the file it must be a relative path without `..`; after loading
    /// it is relative to the directory that contains the file.
    pub cache_dir: Option<PathBuf>,
}

impl Config {
    /// Parses configuration text read from `path`.
    ///
    /// `path` is used in error messages and to resolve `cache_dir`, which is
    /// joined to the directory of `path`.
    ///
    /// # Errors
    /// [`Error::ConfigInvalid`] if the text is not valid TOML, has unknown
    /// keys or invalid values, or if `cache_dir` is empty, absolute or
    /// contains `..`.
    pub fn parse(text: &str, path: &Path) -> Result<Self> {
        let invalid = |message| Error::ConfigInvalid {
            path: path.to_path_buf(),
            message,
        };
        let mut config: Self =
            toml::from_str(text).map_err(|e| invalid(parser_message(&e, text)))?;
        if let Some(dir) = config.cache_dir.take() {
            let relative = dir
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
            if dir.as_os_str().is_empty() || !relative {
                return Err(invalid(
                    "`cache_dir` must be a relative path without `..`".to_owned(),
                ));
            }
            let base = path.parent().unwrap_or(Path::new(""));
            config.cache_dir = Some(base.join(dir));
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
    let io_err = |source| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    let invalid = |message: &str| Error::ConfigInvalid {
        path: path.to_path_buf(),
        message: message.to_owned(),
    };
    let before = if follow_symlinks {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let before = match before {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
    };
    if before.file_type().is_symlink() {
        return Err(invalid("the file is a symbolic link"));
    }
    // Checked before opening, so that a FIFO cannot block us.
    if !before.is_file() {
        return Err(invalid("not a regular file"));
    }
    let file = File::open(path).map_err(io_err)?;
    let after = file.metadata().map_err(io_err)?;
    if !after.is_file() || !same_file(&before, &after) {
        return Err(invalid("the file changed while it was being opened"));
    }
    // Read at most one byte past the limit, so that a growing file cannot
    // make us read without bound.
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() as u64 > MAX_CONFIG_SIZE {
        return Err(Error::ConfigTooLarge {
            path: path.to_path_buf(),
            limit: MAX_CONFIG_SIZE,
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid("the file is not valid UTF-8"))?;
    Config::parse(&text, path).map(Some)
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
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
        assert_eq!(
            config.unwrap().cache_dir,
            Some(PathBuf::from("project/./c"))
        );
    }

    #[test]
    fn cache_dir_must_stay_below_the_file() {
        for dir in ["/tmp/cache", "../cache", "a/../../b", ""] {
            let msg = message(parse(&format!("cache_dir = \"{dir}\"")).unwrap_err());
            assert!(msg.contains("cache_dir"), "{dir}: {msg}");
        }
    }
}
