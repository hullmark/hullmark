//! Exit codes and user-facing errors.

use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;

use hullmark_core::escape_for_terminal;

/// Process exit codes. See `docs/exit-codes.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Success.
    Ok = 0,
    /// Findings above the threshold (`vulns --fail-on`, `check --fail-under`).
    Findings = 1,
    /// Usage or configuration error.
    Usage = 2,
    /// Network or I/O error.
    Io = 3,
}

impl From<Exit> for std::process::ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit as u8)
    }
}

/// Any error the command-line tool reports to the user.
#[derive(Debug)]
pub enum CliError {
    /// An error from the core library.
    Core(hullmark_core::Error),
    /// A command-line argument contains text that would be escaped for the
    /// terminal; it is not passed to the parser, which would print it
    /// unescaped.
    UnsafeArgument {
        /// Position of the argument, from 1.
        position: usize,
        /// The start of the argument, not escaped.
        start: String,
    },
    /// `--no-cache` with offline mode, from the flag or `hullmark.toml`.
    NoCacheOffline,
    /// `--no-cache` with `--cache-dir`.
    NoCacheWithCacheDir,
    /// The command does not support the output format.
    FormatNotSupported(&'static str, &'static str),
    /// `--fail-on kev` was given, but the CISA KEV catalog is unavailable.
    KevUnavailable,
    /// `--fail-on` was given, but no dependency could be checked.
    NothingChecked,
    /// `check` without `--answers` while standard input is not a terminal.
    NoAnswers,
    /// `check` would write its report over the answers file.
    ReportOverAnswers(PathBuf),
    /// A program the command needs is not in `PATH`.
    ToolNotFound(&'static str),
    /// An external program could not be run, failed or timed out.
    ToolFailed {
        /// What happened.
        message: String,
        /// The last lines of the program's standard error, not escaped.
        stderr: Vec<String>,
    },
    /// Syft ended normally, but its output is not an SBOM that can be read.
    ToolOutput(hullmark_core::Error),
    /// The private working directory for an external program could not be
    /// created in the system temporary directory.
    ToolWorkdir(std::io::Error),
    /// The directory to scan does not exist.
    NoSuchDirectory(PathBuf),
    /// The path to scan is not a directory.
    NotADirectory(PathBuf),
    /// The output file exists and `--force` was not given.
    OutputExists(PathBuf),
    /// A file that `init` would create exists and `--force` was not given.
    DraftExists(PathBuf),
    /// The output path is a directory, device or other special file.
    OutputNotAFile(PathBuf),
    /// The directory for the output file does not exist.
    OutputDirMissing(PathBuf),
    /// A directory to write into is a symbolic link.
    LinkedDirectory(PathBuf),
    /// A file stands where a directory must be created.
    FileInTheWay(PathBuf),
    /// Writing the output failed.
    Write {
        /// Path of the file, or `None` for standard output.
        path: Option<PathBuf>,
        /// The underlying I/O error.
        source: std::io::Error,
    },
}

impl From<hullmark_core::Error> for CliError {
    fn from(err: hullmark_core::Error) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(err) => err.fmt(f),
            Self::UnsafeArgument { position, start } => write!(
                f,
                "argument {position} contains a control, invisible or bidirectional character, a line separator or a CI log command marker such as `##[`: {start}"
            ),
            Self::FormatNotSupported(cmd, format) => {
                write!(f, "`{cmd}` does not support --format {format}")
            }
            Self::NoCacheOffline => {
                f.write_str("--no-cache cannot be used in offline mode, which reads only the cache")
            }
            Self::NoCacheWithCacheDir => {
                f.write_str("--no-cache cannot be used together with --cache-dir")
            }
            Self::NothingChecked => f.write_str(
                "nothing could be checked: no dependency in the SBOM was looked up (see the warning above), so --fail-on cannot be decided",
            ),
            Self::KevUnavailable => f.write_str(
                "--fail-on kev cannot be checked: the CISA KEV catalog is unavailable (see the warning above), and no other threshold is reached",
            ),
            Self::NoAnswers => f.write_str(
                "no answers: standard input is not a terminal, so the questions cannot be asked",
            ),
            Self::ReportOverAnswers(path) => write!(
                f,
                "{} is the answers file and cannot also be the report",
                path.display()
            ),
            Self::ToolNotFound(tool) => write!(f, "`{tool}` was not found in PATH"),
            Self::ToolFailed { message, .. } => f.write_str(message),
            Self::ToolOutput(err) => write!(f, "the output of Syft cannot be used: {err}"),
            Self::ToolWorkdir(source) => write!(
                f,
                "cannot create a working directory for syft in {}: {source}",
                std::env::temp_dir().display()
            ),
            Self::NoSuchDirectory(path) => write!(f, "{} does not exist", path.display()),
            Self::NotADirectory(path) => write!(f, "{} is not a directory", path.display()),
            Self::OutputExists(path) | Self::DraftExists(path) => {
                write!(f, "{} already exists", path.display())
            }
            Self::OutputNotAFile(path) => {
                write!(f, "{} is not a regular file", path.display())
            }
            Self::OutputDirMissing(path) => {
                write!(f, "directory {} does not exist", path.display())
            }
            Self::FileInTheWay(path) => {
                write!(f, "{} is a file, not a directory", path.display())
            }
            Self::LinkedDirectory(path) => {
                write!(f, "{} is a symbolic link", path.display())
            }
            Self::Write { path, source } => match path {
                Some(path) => write!(f, "cannot write {}: {source}", path.display()),
                None => write!(f, "cannot write to standard output: {source}"),
            },
        }
    }
}

impl CliError {
    /// The exit code for this error.
    pub fn exit(&self) -> Exit {
        use hullmark_core::Error as E;
        match self {
            Self::UnsafeArgument { .. }
            | Self::FormatNotSupported(..)
            | Self::NothingChecked
            | Self::NoCacheOffline
            | Self::NoCacheWithCacheDir
            | Self::ToolOutput(_)
            | Self::NoAnswers
            | Self::ReportOverAnswers(_)
            | Self::ToolNotFound(_)
            | Self::NoSuchDirectory(_)
            | Self::NotADirectory(_)
            | Self::OutputExists(_)
            | Self::DraftExists(_)
            | Self::OutputNotAFile(_)
            | Self::OutputDirMissing(_)
            | Self::LinkedDirectory(_)
            | Self::FileInTheWay(_)
            | Self::Core(E::InvalidValue { .. })
            | Self::Core(E::SbomFile { .. })
            | Self::Core(E::ConfigNotFound { .. })
            | Self::Core(E::ConfigTooLarge { .. })
            | Self::Core(E::ConfigInvalid { .. })
            | Self::Core(E::ConfigSymlink { .. })
            | Self::Core(E::SbomInvalid { .. })
            | Self::Core(E::SbomTooLarge { .. })
            | Self::Core(E::SbomUtf16)
            | Self::Core(E::SbomUnsupported { .. })
            | Self::Core(E::NoCacheDir { .. })
            | Self::Core(E::CacheDir { .. })
            | Self::Core(E::RulesDir { .. })
            | Self::Core(E::RulesInvalid { .. })
            | Self::Core(E::RuleInvalid { .. })
            | Self::Core(E::AnswersInvalid { .. })
            | Self::Core(E::RepoDir { .. }) => Exit::Usage,
            Self::ToolFailed { .. }
            | Self::KevUnavailable
            | Self::ToolWorkdir(_)
            | Self::Write { .. }
            | Self::Core(E::Io { .. })
            | Self::Core(E::CacheIo { .. })
            | Self::Core(E::HostNotAllowed { .. })
            | Self::Core(E::OfflineCacheMiss { .. })
            | Self::Core(E::Network { .. })
            | Self::Core(E::HttpStatus { .. })
            | Self::Core(E::ResponseTooLarge { .. })
            | Self::Core(E::KevInvalid { .. })
            | Self::Core(E::OsvResponse { .. })
            | Self::Core(E::OsvLimit { .. }) => Exit::Io,
        }
    }

    /// A short suggestion on what to do next.
    pub fn hint(&self) -> &'static str {
        use hullmark_core::Error as E;
        match self {
            Self::UnsafeArgument { .. } => {
                "remove the character or marker (shown escaped above); for a file whose name contains one, rename the file or pass a link to it with a plain name"
            }
            Self::FormatNotSupported("check", _) => {
                "pass --format table or --format markdown; this also overrides a `format` set in hullmark.toml"
            }
            Self::FormatNotSupported("init" | "sbom generate", _) => {
                "the output of this command is the same for every format: leave out --format, or, if `format` is set in hullmark.toml, pass --format table"
            }
            Self::FormatNotSupported(..) => {
                "use --format table, json or markdown (SARIF is available for `vulns`), or set another `format` in hullmark.toml"
            }
            Self::NoCacheOffline => {
                "remove --no-cache, or turn off offline mode: remove --offline, or remove `offline = true` from hullmark.toml (or pass another file with --config)"
            }
            Self::NoCacheWithCacheDir => {
                "remove one of them: with --no-cache, no cache directory is used"
            }
            Self::NothingChecked => {
                "the warning gives the reasons; if a lock file, versions or package URLs are missing, regenerate the SBOM (for example with `hullmark sbom generate`), or check that this is the SBOM you meant"
            }
            Self::KevUnavailable => {
                "the results above have no KEV flags; try again when www.cisa.gov can be reached (in offline mode, run once without --offline to cache the catalog)"
            }
            Self::NoAnswers => {
                "pass --answers FILE; `hullmark check --init-answers FILE` writes a template with every question"
            }
            Self::ReportOverAnswers(_) => {
                "choose another file for the report with --report, or pass --no-report"
            }
            Self::ToolNotFound(_) => {
                "install Syft (https://github.com/anchore/syft#installation) and make sure it is in PATH, or create the SBOM with another tool and pass that file to `hullmark sbom inspect` or `hullmark vulns`"
            }
            Self::ToolWorkdir(_) => {
                "check that the temporary directory exists and is writable, or point TMPDIR (TEMP on Windows) to one that is"
            }
            Self::ToolFailed { .. } => {
                "run `syft scan dir:<PATH> -o cyclonedx-json` yourself to see the full output"
            }
            Self::ToolOutput(_) => {
                "run `syft scan dir:<PATH> -o cyclonedx-json` yourself to see the output, or create the SBOM with another tool and pass that file to `hullmark sbom inspect` or `hullmark vulns`"
            }
            Self::NoSuchDirectory(_) | Self::NotADirectory(_) => {
                "pass the path of an existing directory"
            }
            Self::OutputExists(_) => "pass --force to replace it, or choose another file",
            Self::DraftExists(_) => {
                "pass --dry-run to see the changes, --force to replace the files, or --dir to use another directory"
            }
            Self::OutputNotAFile(_) => {
                "choose a file name; directories and devices are not replaced"
            }
            Self::OutputDirMissing(_) => "create the directory first, or choose another path",
            Self::FileInTheWay(_) => "rename or remove it, so that the directory can be created",
            Self::LinkedDirectory(_) => {
                "Hullmark does not write through links; replace the link with a directory, or run the command elsewhere and copy the files"
            }
            Self::Core(E::InvalidValue { .. }) => "check the value against the command's --help",
            Self::Write { .. } => "check the path, the permissions and the free disk space",
            Self::Core(E::SbomFile { .. }) => {
                "pass the path of a CycloneDX or SPDX JSON file; `hullmark vulns` also takes a directory, which it scans with Syft"
            }
            Self::Core(E::ConfigNotFound { .. }) => "check the path passed to --config",
            Self::Core(E::ConfigTooLarge { .. }) => {
                "configuration files are limited to 1 MiB; check that this is the right file"
            }
            Self::Core(E::ConfigSymlink { .. }) => {
                "replace the link with a regular file, or pass the file with --config <PATH> (a path given there may be a link)"
            }
            Self::Core(E::ConfigInvalid { .. }) => {
                "fix, replace with a regular file, or remove it; supported keys: format, offline (the cache directory is set with --cache-dir)"
            }
            Self::Core(E::SbomInvalid { .. }) => {
                "check that the file is a complete CycloneDX or SPDX JSON document"
            }
            Self::Core(E::SbomTooLarge { what: "bytes", .. }) => {
                "check that this is the right file or directory; --max-size raises the size limit"
            }
            Self::Core(E::SbomTooLarge { .. }) => {
                "this safety limit cannot be changed; check that the SBOM is the right one, or create a separate SBOM for each part of the product"
            }
            Self::Core(E::SbomUtf16) => {
                "save the file as UTF-8, or write the SBOM with `hullmark sbom generate -o FILE` instead of `>`: Windows PowerShell 5.1 writes redirected output as UTF-16"
            }
            Self::Core(E::SbomUnsupported { .. }) => {
                "supported formats: CycloneDX JSON 1.4 to 1.7 and SPDX JSON 2.2 and 2.3"
            }
            Self::Core(E::RulesDir { .. }) => "check the path of the rules directory",
            Self::Core(E::RulesInvalid { .. }) => {
                "rule files are regular TOML files of at most 256 KiB, at most 64 per directory; see https://github.com/hullmark/hullmark/blob/main/rules/schema.md (latest version)"
            }
            Self::Core(E::RuleInvalid { .. }) => {
                "fix or remove the rule; the format is described in https://github.com/hullmark/hullmark/blob/main/rules/schema.md (latest version)"
            }
            Self::Core(E::AnswersInvalid { .. }) => {
                "write a template with every question and its answers with `hullmark check --init-answers answers.toml`, then edit it"
            }
            Self::Core(E::RepoDir { .. }) => "pass the path of the project's directory",
            Self::Core(E::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
                "check the file permissions"
            }
            Self::Core(E::Io { .. }) => {
                "the file could not be read for the reason above; check that the path names a file or directory that exists and that the drive or network share holding it is available"
            }
            Self::Core(E::NoCacheDir { .. }) => {
                "pass a cache directory with --cache-dir, or set HOME (LOCALAPPDATA on Windows)"
            }
            Self::Core(E::CacheDir { .. }) => {
                "pass another directory with --cache-dir (a directory of yours that only you can write to, not a symbolic link), or fix the permissions of this one"
            }
            Self::Core(E::CacheIo { .. }) => {
                "check the permissions of the cache directory and the free disk space, or pass another directory with --cache-dir"
            }
            Self::Core(E::HostNotAllowed { .. }) => {
                "this is a bug in Hullmark; please report it (https://github.com/hullmark/hullmark/issues)"
            }
            Self::Core(E::OfflineCacheMiss { .. }) => {
                "run once without --offline (and without `offline = true` in hullmark.toml) to download the data"
            }
            Self::Core(E::Network { .. }) => {
                "check the internet connection and the proxy settings (ALL_PROXY, HTTPS_PROXY, HTTP_PROXY, NO_PROXY; only HTTP(S) CONNECT proxies are supported), then try again; --offline uses data cached by an earlier run"
            }
            Self::Core(E::HttpStatus {
                retry_after: Some(_),
                ..
            }) => "the service asked to wait longer than Hullmark waits; try again after that time",
            Self::Core(E::HttpStatus { status, .. }) if *status == 429 || *status >= 500 => {
                "the service may be unavailable or rate-limiting requests; try again later, or use data cached by an earlier run with --offline"
            }
            Self::Core(E::HttpStatus {
                host: "api.osv.dev",
                status: 400,
                ..
            }) => {
                "OSV rejected a request, probably because of a package URL in the SBOM. Hullmark leaves out up to 25 of these, but only if OSV says which ones; look for unusual package URLs in the SBOM, and please report it with the message above (https://github.com/hullmark/hullmark/issues)"
            }
            Self::Core(E::HttpStatus { .. }) => {
                "unexpected response from the service; please report it with the message above (https://github.com/hullmark/hullmark/issues)"
            }
            Self::Core(E::ResponseTooLarge { .. }) => {
                "the response exceeds a safety limit; try again later, and report it if it persists"
            }
            Self::Core(E::KevInvalid { .. }) => {
                "the catalog looks damaged or incomplete and was not cached; try again later (in offline mode, run once without --offline to download it again), and report it if it persists (https://github.com/hullmark/hullmark/issues)"
            }
            Self::Core(E::OsvLimit { .. }) => {
                "the SBOM is too large for one lookup; remove components that repeat the same package URL, split it into smaller SBOMs, or report it if it is not large (https://github.com/hullmark/hullmark/issues)"
            }
            Self::Core(E::OsvResponse { .. }) => {
                "OSV sent data Hullmark does not accept; try again later, and report it with the message above if it persists (https://github.com/hullmark/hullmark/issues)"
            }
        }
    }

    /// The text printed to stderr: the message and a hint, each on one line.
    /// Messages can contain text from untrusted files, so control
    /// characters are escaped and cannot start new lines.
    /// Lines of an external program's output follow the message, indented
    /// and escaped the same way.
    pub fn report(&self) -> String {
        let mut out = format!("error: {}\n", escape_for_terminal(&self.to_string()));
        if let Self::ToolFailed { stderr, .. } = self {
            for line in stderr {
                out.push_str(&format!("  | {}\n", escape_for_terminal(line)));
            }
        }
        out.push_str(&format!("hint: {}\n", escape_for_terminal(self.hint())));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hullmark_core::Error as E;

    #[test]
    fn exit_code_values() {
        let codes = [Exit::Ok, Exit::Findings, Exit::Usage, Exit::Io].map(|e| e as u8);
        assert_eq!(codes, [0, 1, 2, 3]);
    }

    #[test]
    fn errors_map_to_exit_codes() {
        let path = PathBuf::from("hullmark.toml");
        let io = CliError::from(E::Io {
            path: path.clone(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        });
        assert_eq!(io.exit(), Exit::Io);
        let invalid = CliError::from(E::ConfigInvalid {
            path: path.clone(),
            message: "unknown field".to_owned(),
        });
        assert_eq!(invalid.exit(), Exit::Usage);
        let large = CliError::from(E::ConfigTooLarge {
            path: path.clone(),
            limit: 1,
        });
        assert_eq!(large.exit(), Exit::Usage);
        let missing = CliError::from(E::ConfigNotFound { path });
        assert_eq!(missing.exit(), Exit::Usage);
        let sbom_errors = [
            E::SbomInvalid {
                message: "EOF".to_owned(),
            },
            E::SbomTooLarge {
                what: "bytes",
                limit: 1,
            },
            E::SbomUtf16,
            E::SbomUnsupported {
                what: "SPDX-3.0".to_owned(),
            },
        ];
        for err in sbom_errors {
            assert_eq!(CliError::from(err).exit(), Exit::Usage);
        }
    }

    #[test]
    fn report_has_message_and_hint() {
        let report = CliError::NotADirectory(PathBuf::from("file")).report();
        assert!(report.starts_with("error: file is not a directory\nhint: "));
    }

    #[test]
    fn format_hints_fit_the_command() {
        let hint = |command| CliError::FormatNotSupported(command, "sarif").hint();
        assert!(hint("check").contains("--format markdown"));
        assert!(hint("deadlines").contains("table, json or markdown"));
        for command in ["init", "sbom generate"] {
            assert!(hint(command).contains("leave out --format"), "{command}");
            assert!(!hint(command).contains("json"), "{command}");
        }
        for command in ["check", "init", "sbom generate", "sbom inspect"] {
            assert!(hint(command).contains("hullmark.toml"), "{command}");
        }
    }

    #[test]
    fn command_errors_map_to_exit_codes() {
        let path = || PathBuf::from("x");
        for err in [
            CliError::ToolNotFound("syft"),
            CliError::NoAnswers,
            CliError::ReportOverAnswers(path()),
            CliError::FormatNotSupported("check", "json"),
            CliError::NoSuchDirectory(path()),
            CliError::NotADirectory(path()),
            CliError::OutputExists(path()),
            CliError::DraftExists(path()),
            CliError::OutputNotAFile(path()),
            CliError::OutputDirMissing(path()),
            CliError::from(E::SbomFile {
                path: path(),
                reason: "file not found",
            }),
            CliError::from(E::AnswersInvalid {
                path: path(),
                message: "unknown question `x`".to_owned(),
            }),
            CliError::from(E::RepoDir {
                path: path(),
                reason: "not a directory",
            }),
        ] {
            assert_eq!(err.exit(), Exit::Usage, "{err}");
        }
        let failed = CliError::ToolFailed {
            message: "syft exited with code 1".to_owned(),
            stderr: vec![
                "\u{1b}[2J".to_owned(),
                "::error::x\n::warning::y".to_owned(),
            ],
        };
        assert_eq!(failed.exit(), Exit::Io);
        let workdir =
            CliError::ToolWorkdir(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(workdir.exit(), Exit::Io);
        assert!(workdir.report().contains("TMPDIR"));
        let report = failed.report();
        assert_eq!(report.lines().count(), 4, "{report}");
        assert!(!report.contains('\u{1b}'), "{report}");
        assert!(report.lines().all(|l| !l.starts_with("::")), "{report}");
        let write = CliError::Write {
            path: None,
            source: std::io::Error::from(std::io::ErrorKind::StorageFull),
        };
        assert_eq!(write.exit(), Exit::Io);
    }

    #[test]
    fn network_errors_exit_with_3() {
        for err in [
            E::HostNotAllowed {
                url: "https://example.com/".to_owned(),
            },
            E::OfflineCacheMiss {
                host: "api.osv.dev",
            },
            E::Network {
                host: "api.osv.dev",
                reason: "timed out".to_owned(),
            },
            E::HttpStatus {
                host: "www.cisa.gov",
                status: 503,
                retry_after: None,
            },
            E::ResponseTooLarge {
                host: "api.github.com",
                limit: 1,
            },
            E::KevInvalid {
                message: "count is 2, but the catalog has 1 entries".to_owned(),
            },
            E::OsvResponse {
                message: "invalid querybatch: EOF".to_owned(),
            },
            E::OsvLimit {
                message: "more than 10 pages of querybatch results".to_owned(),
            },
        ] {
            let err = CliError::from(err);
            assert_eq!(err.exit(), Exit::Io, "{err}");
            assert_eq!(err.report().lines().count(), 2, "{err}");
        }
        let offline = CliError::from(E::OfflineCacheMiss {
            host: "api.osv.dev",
        });
        assert!(offline.report().contains("--offline"));
        let kev = CliError::from(E::KevInvalid {
            message: "invalid cveID `x`".to_owned(),
        });
        assert!(
            kev.report()
                .starts_with("error: invalid CISA KEV catalog: invalid cveID")
        );
    }

    #[test]
    fn osv_limits_have_their_own_hint() {
        let limit = CliError::from(E::OsvLimit {
            message: "more than 10 pages of querybatch results".to_owned(),
        });
        assert!(limit.hint().contains("split it"), "{}", limit.hint());
        assert!(!limit.hint().contains("try again"), "{}", limit.hint());
        let response = CliError::from(E::OsvResponse {
            message: "invalid querybatch: EOF".to_owned(),
        });
        assert!(response.hint().contains("try again later"));
    }

    #[test]
    fn only_the_size_limit_of_an_sbom_can_be_raised() {
        let hint = |what| CliError::from(E::SbomTooLarge { what, limit: 1 }).hint();
        assert!(hint("bytes").contains("--max-size"));
        for what in ["components", "bytes of data kept in memory"] {
            assert!(!hint(what).contains("--max-size"), "{what}");
        }
    }

    #[test]
    fn http_status_hints() {
        let hint = |status, retry_after| {
            CliError::from(E::HttpStatus {
                host: "api.osv.dev",
                status,
                retry_after,
            })
            .hint()
        };
        for status in [429, 500, 503] {
            assert!(hint(status, None).contains("try again later"), "{status}");
        }
        for status in [301, 400, 404] {
            assert!(hint(status, None).contains("please report it"), "{status}");
        }
        assert!(hint(400, None).contains("Hullmark leaves out up to 25 of these"));
        assert!(hint(429, Some(3600)).contains("try again after that time"));
        let network = CliError::from(E::Network {
            host: "api.osv.dev",
            reason: "SOCKS proxies are not supported".to_owned(),
        });
        assert!(network.hint().contains("HTTP(S) CONNECT"));
    }

    #[test]
    fn cache_errors_map_to_exit_codes() {
        let config = CliError::from(E::CacheDir {
            path: PathBuf::from("project/link\u{1b}[2J\n::error::x"),
            reason: "it is a symbolic link",
        });
        assert_eq!(config.exit(), Exit::Usage);
        let report = config.report();
        assert_eq!(report.lines().count(), 2, "{report}");
        assert!(!report.contains('\u{1b}'), "{report}");
        assert!(config.hint().contains("--cache-dir"));
        let unknown = CliError::from(E::NoCacheDir { variable: "HOME" });
        assert_eq!(unknown.exit(), Exit::Usage);
        assert_eq!(CliError::NoCacheOffline.exit(), Exit::Usage);
        assert!(CliError::NoCacheOffline.report().contains("offline = true"));
        assert!(CliError::NoCacheOffline.hint().contains("--offline"));
        assert_eq!(CliError::NoCacheWithCacheDir.exit(), Exit::Usage);
        assert!(unknown.report().contains("HOME"));
        let io = CliError::from(E::CacheIo {
            path: PathBuf::from("cache"),
            source: std::io::Error::from(std::io::ErrorKind::StorageFull),
        });
        assert_eq!(io.exit(), Exit::Io);
        assert!(io.hint().contains("disk space"));
    }

    #[test]
    fn rule_errors_are_usage_errors() {
        let rules = CliError::from(E::RulesInvalid {
            path: PathBuf::from("rules\n::error::x"),
            message: "more than 64 rule files".to_owned(),
        });
        let rule = CliError::from(E::RuleInvalid {
            path: PathBuf::from("a.toml"),
            id: "x".to_owned(),
            message: "`applies_if` conditions form a cycle".to_owned(),
        });
        for err in [rules, rule] {
            assert_eq!(err.exit(), Exit::Usage);
            let report = err.report();
            assert_eq!(report.lines().count(), 2, "{report}");
            assert!(
                report.contains("https://github.com/hullmark/hullmark/blob/main/rules/schema.md (latest version)"),
                "{report}"
            );
        }
        let dir = CliError::from(E::RulesDir {
            path: PathBuf::from("a\u{1b}[2J\n::error::x"),
            reason: "the directory does not exist",
        });
        assert_eq!(dir.exit(), Exit::Usage);
        let report = dir.report();
        assert_eq!(report.lines().count(), 2, "{report}");
        assert!(!report.contains('\u{1b}'), "{report}");
        assert!(report.contains("hint: check the path of the rules directory"));
    }

    #[test]
    fn config_link_and_io_errors_have_specific_hints() {
        let link = CliError::from(E::ConfigSymlink {
            path: PathBuf::from("hullmark.toml"),
        });
        assert_eq!(link.exit(), Exit::Usage);
        assert!(
            link.hint().starts_with("replace the link"),
            "{}",
            link.hint()
        );
        let io = |kind| {
            CliError::from(E::Io {
                path: PathBuf::from("hullmark.toml"),
                source: std::io::Error::from(kind),
            })
        };
        let denied = io(ErrorKind::PermissionDenied);
        assert_eq!(denied.hint(), "check the file permissions");
        for kind in [
            ErrorKind::Other,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
        ] {
            let err = io(kind);
            assert_eq!(err.exit(), Exit::Io);
            assert!(!err.hint().contains("permissions"), "{}", err.hint());
        }
    }

    #[test]
    fn report_escapes_paths() {
        let err = CliError::from(E::ConfigNotFound {
            path: PathBuf::from("a\u{1b}[2J\n::error::x.toml"),
        });
        let report = err.report();
        assert_eq!(report.lines().count(), 2, "{report}");
        assert!(!report.contains('\u{1b}'), "{report}");
    }
}
