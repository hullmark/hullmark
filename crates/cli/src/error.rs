//! Exit codes and user-facing errors.

use std::fmt;
use std::path::PathBuf;

use hullmark_core::escape_for_terminal;

/// Process exit codes. See `docs/exit-codes.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Success.
    Ok = 0,
    /// Findings above the threshold.
    // Not returned yet: `check` and `vulns` will use it once implemented.
    #[allow(dead_code)]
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
    /// The subcommand is a placeholder.
    NotImplemented(&'static str),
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
            Self::NotImplemented(cmd) => write!(f, "`{cmd}` is not implemented yet"),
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
            Self::NotImplemented(_)
            | Self::Core(E::SbomFile { .. })
            | Self::Core(E::ConfigNotFound { .. })
            | Self::Core(E::ConfigTooLarge { .. })
            | Self::Core(E::ConfigInvalid { .. })
            | Self::Core(E::SbomInvalid { .. })
            | Self::Core(E::SbomTooLarge { .. })
            | Self::Core(E::SbomUnsupported { .. }) => Exit::Usage,
            Self::Write { .. } | Self::Core(E::Io { .. }) => Exit::Io,
        }
    }

    /// A short suggestion on what to do next.
    pub fn hint(&self) -> &'static str {
        use hullmark_core::Error as E;
        match self {
            Self::NotImplemented(_) => {
                "this command is a placeholder in this early version; see CHANGELOG.md for progress"
            }
            Self::Write { .. } => "check the path, the permissions and the free disk space",
            Self::Core(E::SbomFile { .. }) => "pass the path of a CycloneDX or SPDX JSON file",
            Self::Core(E::ConfigNotFound { .. }) => "check the path passed to --config",
            Self::Core(E::ConfigTooLarge { .. }) => {
                "configuration files are limited to 1 MiB; check that this is the right file"
            }
            Self::Core(E::ConfigInvalid { .. }) => {
                "fix, replace with a regular file, or remove it; supported keys: format, offline, cache_dir"
            }
            Self::Core(E::SbomInvalid { .. }) => {
                "check that the file is a complete CycloneDX or SPDX JSON document"
            }
            Self::Core(E::SbomTooLarge { .. }) => {
                "the SBOM exceeds a safety limit; check that this is the right file (--max-size raises the size limit)"
            }
            Self::Core(E::SbomUnsupported { .. }) => {
                "supported formats: CycloneDX JSON 1.4 to 1.7 and SPDX JSON 2.2 and 2.3"
            }
            Self::Core(E::Io { .. }) => "check the file permissions",
        }
    }

    /// The text printed to stderr: the message and a hint, each on one line.
    /// Messages can contain text from untrusted files, so control
    /// characters are escaped and cannot start new lines.
    pub fn report(&self) -> String {
        format!(
            "error: {}\nhint: {}\n",
            escape_for_terminal(&self.to_string()),
            escape_for_terminal(self.hint())
        )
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
        assert_eq!(CliError::NotImplemented("check").exit(), Exit::Usage);
        let sbom_errors = [
            E::SbomInvalid {
                message: "EOF".to_owned(),
            },
            E::SbomTooLarge {
                what: "bytes",
                limit: 1,
            },
            E::SbomUnsupported {
                what: "SPDX-3.0".to_owned(),
            },
            E::SbomFile {
                path: PathBuf::from("sbom.json"),
                reason: "file not found",
            },
        ];
        for err in sbom_errors {
            assert_eq!(CliError::from(err).exit(), Exit::Usage);
        }
    }

    #[test]
    fn report_has_message_and_hint() {
        let report = CliError::NotImplemented("vulns").report();
        assert!(report.starts_with("error: `vulns` is not implemented yet\nhint: "));
    }

    #[test]
    fn write_errors_exit_with_3() {
        let write = CliError::Write {
            path: None,
            source: std::io::Error::from(std::io::ErrorKind::StorageFull),
        };
        assert_eq!(write.exit(), Exit::Io);
        assert!(write.report().contains("standard output"));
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
