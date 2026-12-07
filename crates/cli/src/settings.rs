//! Effective settings: command-line flags over `hullmark.toml` over defaults.

use std::ffi::OsStr;

use hullmark_core::net::{CacheLocation, OfflineSource};
use hullmark_core::{Config, OutputFormat};

use crate::GlobalArgs;
use crate::error::CliError;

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
    /// Where offline mode was turned on; `None` when it is off.
    pub offline_source: Option<OfflineSource>,
    /// `--cache-dir`, else the system's; `None` with `--no-cache`.
    pub cache: Option<CacheLocation>,
    pub color: bool,
    pub verbosity: Verbosity,
}

/// Merges flags with the configuration file. A flag wins over the file;
/// the file wins over the default.
///
/// Fails if `--no-cache` meets offline mode from the file (the flags
/// themselves conflict in clap): offline mode reads only the cache.
pub fn resolve(
    args: &GlobalArgs,
    file: &Config,
    no_color_env: Option<&OsStr>,
) -> Result<Settings, CliError> {
    let offline_source = if args.offline {
        Some(OfflineSource::Flag)
    } else if file.offline == Some(true) {
        Some(OfflineSource::ConfigFile)
    } else {
        None
    };
    let offline = offline_source.is_some();
    if args.no_cache && offline {
        return Err(CliError::NoCacheOffline);
    }
    Ok(Settings {
        format: args
            .format
            .map(OutputFormat::from)
            .or(file.format)
            .unwrap_or_default(),
        offline,
        offline_source,
        cache: match (&args.cache_dir, args.no_cache) {
            (_, true) => None,
            (Some(dir), false) => Some(CacheLocation::Flag(dir.clone())),
            (None, false) => Some(CacheLocation::System),
        },
        color: color_enabled(args.no_color, no_color_env),
        verbosity: match (args.quiet, args.verbose) {
            (true, _) => Verbosity::Quiet,
            (_, true) => Verbosity::Verbose,
            _ => Verbosity::Normal,
        },
    })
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
        let s = resolve(&GlobalArgs::default(), &Config::default(), None).unwrap();
        assert_eq!(s.format, OutputFormat::Table);
        assert!(!s.offline);
        assert_eq!(s.offline_source, None);
        assert_eq!(s.cache, Some(CacheLocation::System));
        assert!(s.color);
        assert_eq!(s.verbosity, Verbosity::Normal);
    }

    #[test]
    fn file_overrides_defaults() {
        let file = Config {
            format: Some(OutputFormat::Markdown),
            offline: Some(true),
        };
        let s = resolve(&GlobalArgs::default(), &file, None).unwrap();
        assert_eq!(s.format, OutputFormat::Markdown);
        assert!(s.offline);
        assert_eq!(s.offline_source, Some(OfflineSource::ConfigFile));
        assert_eq!(s.cache, Some(CacheLocation::System));
    }

    #[test]
    fn flags_override_file() {
        let file = Config {
            format: Some(OutputFormat::Markdown),
            offline: Some(false),
        };
        let args = GlobalArgs {
            format: Some(FormatArg::Json),
            offline: true,
            cache_dir: Some(PathBuf::from("from-flag")),
            quiet: true,
            ..GlobalArgs::default()
        };
        let s = resolve(&args, &file, Some(OsStr::new("1"))).unwrap();
        assert_eq!(s.format, OutputFormat::Json);
        assert!(s.offline);
        assert_eq!(s.offline_source, Some(OfflineSource::Flag));
        assert_eq!(
            s.cache,
            Some(CacheLocation::Flag(PathBuf::from("from-flag")))
        );
        assert!(!s.color);
        assert_eq!(s.verbosity, Verbosity::Quiet);
    }

    #[test]
    fn no_cache_turns_the_cache_off_but_not_with_offline_mode() {
        let args = GlobalArgs {
            no_cache: true,
            ..GlobalArgs::default()
        };
        let s = resolve(&args, &Config::default(), None).unwrap();
        assert_eq!(s.cache, None);
        let offline_file = Config {
            offline: Some(true),
            ..Config::default()
        };
        let err = resolve(&args, &offline_file, None).unwrap_err();
        assert!(matches!(err, CliError::NoCacheOffline), "{err}");
    }
}
