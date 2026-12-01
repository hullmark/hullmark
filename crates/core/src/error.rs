//! Error type shared by the core library.

use std::path::PathBuf;

/// Errors returned by `hullmark-core`.
///
/// The command-line tool maps each variant to an exit code and a hint, so
/// variants describe what went wrong rather than how to present it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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

    /// A configuration file is not valid UTF-8, not valid TOML, or contains
    /// unknown keys or values of the wrong type.
    #[error("invalid configuration file {}: {message}", path.display())]
    ConfigInvalid {
        /// Path of the file.
        path: PathBuf,
        /// Parser message, including the line and column when known.
        message: String,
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
