//! Error type shared by the core library.

use std::path::PathBuf;

/// Errors returned by `hullmark-core`.
///
/// The command-line tool maps each variant to an exit code and a hint, so
/// variants describe what went wrong rather than how to present it.
///
/// The enum is deliberately not `#[non_exhaustive]`: the command-line tool
/// matches it exhaustively, so a new variant cannot silently get a wrong
/// exit code. Paths are shown as given; callers escape the whole message
/// with [`crate::escape_for_terminal`] before printing it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A configuration file passed explicitly does not exist.
    #[error("configuration file {} not found", path.display())]
    ConfigNotFound {
        /// Path of the missing file.
        path: PathBuf,
    },

    /// A configuration file is larger than [`crate::config::MAX_CONFIG_SIZE`].
    #[error("configuration file {} is larger than {limit} bytes", path.display())]
    ConfigTooLarge {
        /// Path of the file.
        path: PathBuf,
        /// The size limit in bytes.
        limit: u64,
    },

    /// A configuration file is not a regular file, is not valid UTF-8 or
    /// TOML, or contains unknown keys or invalid values.
    #[error("invalid configuration file {}: {message}", path.display())]
    ConfigInvalid {
        /// Path of the file.
        path: PathBuf,
        /// What is wrong, including the line and column when known.
        /// Control characters are already escaped and the text is
        /// shortened to a few hundred characters.
        message: String,
    },

    /// An SBOM is not valid JSON, is truncated, or does not have the
    /// structure of its format.
    #[error("invalid SBOM: {message}")]
    SbomInvalid {
        /// What is wrong, including the line and column when known.
        /// Control characters are already escaped and the text is
        /// shortened to a few hundred characters.
        message: String,
    },

    /// An SBOM exceeds a safety limit (see [`crate::sbom::Limits`]).
    #[error("SBOM exceeds the limit of {limit} {what}")]
    SbomTooLarge {
        /// What is limited: `bytes`, `components` or
        /// `levels of nested components`.
        what: &'static str,
        /// The limit.
        limit: usize,
    },

    /// An SBOM is in a format or format version that is not supported.
    #[error("unsupported SBOM: {what}")]
    SbomUnsupported {
        /// The format or version found. Text from the file is escaped and
        /// shortened.
        what: String,
    },

    /// An SBOM file passed by the user does not exist, is not a regular
    /// file (a directory, FIFO or device), or was replaced while it was
    /// being opened.
    #[error("cannot use SBOM file {}: {reason}", path.display())]
    SbomFile {
        /// Path of the file.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },

    /// Reading a file failed.
    #[error("cannot read {}: {source}", path.display())]
    Io {
        /// Path of the file.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Result type used across `hullmark-core`.
pub type Result<T, E = Error> = std::result::Result<T, E>;
