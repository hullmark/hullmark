//! Project configuration file (`hullmark.toml`).
//!
//! The file is optional. Every field is optional; command-line flags take
//! precedence over values from the file.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};

/// Name of the configuration file looked up in the current directory.
pub const CONFIG_FILE_NAME: &str = "hullmark.toml";

/// Largest configuration file we read, in bytes (1 MiB).
pub const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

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
    pub cache_dir: Option<PathBuf>,
}

impl Config {
    /// Parses configuration text. `path` is used only in error messages.
    ///
    /// # Errors
    /// [`Error::ConfigInvalid`] if the text is not valid TOML, has unknown
    /// keys or has values of the wrong type.
    pub fn parse(text: &str, path: &Path) -> Result<Self> {
        toml::from_str(text).map_err(|e| Error::ConfigInvalid {
            path: path.to_path_buf(),
            message: e.message().to_owned() + &location(text, e.span()),
        })
    }

    /// Reads and parses the configuration file at `path`.
    ///
    /// # Errors
    /// [`Error::ConfigNotFound`] if the file does not exist,
    /// [`Error::ConfigTooLarge`] if it exceeds [`MAX_CONFIG_SIZE`],
    /// [`Error::ConfigInvalid`] if it is not UTF-8 or not a valid
    /// configuration, and [`Error::Io`] for other read failures.
    pub fn load(path: &Path) -> Result<Self> {
        match Self::load_optional(path)? {
            Some(config) => Ok(config),
            None => Err(Error::ConfigNotFound {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Like [`Config::load`], but returns `Ok(None)` if the file does not exist.
    ///
    /// # Errors
    /// The same as [`Config::load`], except for [`Error::ConfigNotFound`].
    pub fn load_optional(path: &Path) -> Result<Option<Self>> {
        let io_err = |source| Error::Io {
            path: path.to_path_buf(),
            source,
        };
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(e)),
        };
        // Read at most one byte past the limit, so that special or growing
        // files cannot make us read without bound.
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
        let text = String::from_utf8(bytes).map_err(|_| Error::ConfigInvalid {
            path: path.to_path_buf(),
            message: "the file is not valid UTF-8".to_owned(),
        })?;
        Self::parse(&text, path).map(Some)
    }
}

/// Formats " (line L, column C)" for a byte span, or "" if unknown.
fn location(text: &str, span: Option<std::ops::Range<usize>>) -> String {
    let Some(before) = span.and_then(|s| text.get(..s.start)) else {
        return String::new();
    };
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    format!(" (line {line}, column {column})")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new(CONFIG_FILE_NAME))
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
        let msg = err.to_string();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{msg}");
        assert!(msg.contains("hullmark.toml"), "{msg}");
        assert!(msg.contains("colour"), "{msg}");
        assert!(msg.contains("line 2, column 1"), "{msg}");
    }

    #[test]
    fn rejects_bad_value_and_syntax() {
        assert!(matches!(
            parse("format = \"sarif\"").unwrap_err(),
            Error::ConfigInvalid { .. }
        ));
        assert!(matches!(
            parse("offline = [").unwrap_err(),
            Error::ConfigInvalid { .. }
        ));
    }

    #[test]
    fn missing_file() {
        let path = Path::new("does-not-exist/hullmark.toml");
        assert_eq!(Config::load_optional(path).unwrap(), None);
        assert!(matches!(
            Config::load(path).unwrap_err(),
            Error::ConfigNotFound { .. }
        ));
    }

    #[test]
    fn rejects_files_over_the_limit() {
        let dir = std::env::temp_dir().join(format!("hullmark-core-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CONFIG_FILE_NAME);
        let mut text = "# padding\n".repeat((MAX_CONFIG_SIZE / 10 + 1) as usize);
        text.push_str("offline = true\n");
        std::fs::write(&path, text).unwrap();
        let result = Config::load(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(
            result.unwrap_err(),
            Error::ConfigTooLarge { limit, .. } if limit == MAX_CONFIG_SIZE
        ));
    }
}
