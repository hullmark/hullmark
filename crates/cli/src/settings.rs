//! Effective settings: command-line flags over `hullmark.toml` over defaults.

use std::ffi::OsStr;

use hullmark_core::net::CacheLocation;
use hullmark_core::{Config, OutputFormat};

use crate::GlobalArgs;

/// How much the tool prints besides results and errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    Quiet,
    Normal,
    Verbose,
}

/// Settings after merging flags, the configuration file and defaults.
// Fields are read by subcommands once they are implemented.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub format: OutputFormat,
    pub offline: bool,
    /// `--cache-dir`, else `cache_dir` from the file, else the system's.
    pub cache: CacheLocation,
    pub color: bool,
    pub verbosity: Verbosity,
}

/// Merges flags with the configuration file. A flag wins over the file;
/// the file wins over the default.
pub fn resolve(args: &GlobalArgs, file: &Config, no_color_env: Option<&OsStr>) -> Settings {
    Settings {
        format: args
            .format
            .map(OutputFormat::from)
            .or(file.format)
            .unwrap_or_default(),
        offline: args.offline || file.offline.unwrap_or(false),
        cache: match (&args.cache_dir, &file.cache_dir) {
            (Some(dir), _) => CacheLocation::Flag(dir.clone()),
            (None, Some(dir)) => CacheLocation::ConfigFile {
                dir: dir.clone(),
                base: file.base_dir.clone(),
            },
            (None, None) => CacheLocation::System,
        },
        color: color_enabled(args.no_color, no_color_env),
        verbosity: match (args.quiet, args.verbose) {
            (true, _) => Verbosity::Quiet,
            (_, true) => Verbosity::Verbose,
            _ => Verbosity::Normal,
        },
    }
}

/// Colour is off if `--no-color` is given or `NO_COLOR` is set to a
/// non-empty value (see <https://no-color.org>).
pub fn color_enabled(no_color_flag: bool, no_color_env: Option<&OsStr>) -> bool {
    !no_color_flag && no_color_env.is_none_or(OsStr::is_empty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FormatArg;
    use std::path::PathBuf;

    #[test]
    fn no_color_env_and_flag() {
        assert!(color_enabled(false, None));
        assert!(color_enabled(false, Some(OsStr::new(""))));
        assert!(!color_enabled(false, Some(OsStr::new("1"))));
        assert!(!color_enabled(true, None));
    }

    #[test]
    fn defaults_without_flags_or_file() {
        let s = resolve(&GlobalArgs::default(), &Config::default(), None);
        assert_eq!(s.format, OutputFormat::Table);
        assert!(!s.offline);
        assert_eq!(s.cache, CacheLocation::System);
        assert!(s.color);
        assert_eq!(s.verbosity, Verbosity::Normal);
    }

    #[test]
    fn file_overrides_defaults() {
        let file = Config {
            format: Some(OutputFormat::Markdown),
            offline: Some(true),
            cache_dir: Some(PathBuf::from("project/from-file")),
            base_dir: PathBuf::from("project"),
        };
        let s = resolve(&GlobalArgs::default(), &file, None);
        assert_eq!(s.format, OutputFormat::Markdown);
        assert!(s.offline);
        assert_eq!(
            s.cache,
            CacheLocation::ConfigFile {
                dir: PathBuf::from("project/from-file"),
                base: PathBuf::from("project"),
            }
        );
    }

    #[test]
    fn flags_override_file() {
        let file = Config {
            format: Some(OutputFormat::Markdown),
            offline: Some(false),
            cache_dir: Some(PathBuf::from("from-file")),
            base_dir: PathBuf::new(),
        };
        let args = GlobalArgs {
            format: Some(FormatArg::Json),
            offline: true,
            cache_dir: Some(PathBuf::from("from-flag")),
            quiet: true,
            ..GlobalArgs::default()
        };
        let s = resolve(&args, &file, Some(OsStr::new("1")));
        assert_eq!(s.format, OutputFormat::Json);
        assert!(s.offline);
        assert_eq!(s.cache, CacheLocation::Flag(PathBuf::from("from-flag")));
        assert!(!s.color);
        assert_eq!(s.verbosity, Verbosity::Quiet);
    }
}
