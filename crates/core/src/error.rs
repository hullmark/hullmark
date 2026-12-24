//! Error type shared by the core library.

use std::path::PathBuf;

/// Errors returned by `hullmark-core`.
///
/// The command-line tool maps each variant to an exit code and a hint, so
/// variants describe what went wrong rather than how to present it.
///
/// The enum is deliberately not `#[non_exhaustive]`: the command-line tool
/// matches it exhaustively, so a new variant cannot silently get a wrong
/// exit code. Paths are shown as given, except in the rule errors
/// ([`Error::RulesDir`], [`Error::RulesInvalid`], [`Error::RuleInvalid`]),
/// whose messages contain no control characters; callers escape the whole
/// message with [`crate::escape_for_terminal`] before printing it.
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

    /// The configuration file found in a directory is a symbolic link,
    /// which is not followed because the file comes from the project being
    /// checked.
    #[error(
        "configuration file {} is a symbolic link; links are not followed for the file found in the current directory",
        path.display()
    )]
    ConfigSymlink {
        /// Path of the link.
        path: PathBuf,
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
        /// What is limited, such as `bytes` or `components`.
        what: &'static str,
        /// The limit.
        limit: usize,
    },

    /// An SBOM starts with a UTF-16 byte order mark; only UTF-8 is read.
    #[error("unsupported SBOM: the file is UTF-16 text, not UTF-8")]
    SbomUtf16,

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

    /// A URL is not HTTPS to one of the allowed hosts on the default port.
    /// Nothing was sent.
    #[error("refusing to connect to {url}: not an allowed host")]
    HostNotAllowed {
        /// The URL, escaped and shortened.
        url: String,
    },

    /// Offline mode is on and the cache has no data for the request, so
    /// nothing was sent.
    #[error("no cached data from {host}, and offline mode does not use the network")]
    OfflineCacheMiss {
        /// The host the request was for.
        host: &'static str,
    },

    /// A request failed: DNS, connection, TLS, protocol error or timeout.
    #[error("request to {host} failed: {reason}")]
    Network {
        /// The host.
        host: &'static str,
        /// What went wrong, escaped and shortened.
        reason: String,
    },

    /// The server answered with a status other than 2xx, including a
    /// redirect, or with 429 or 5xx when no retry was left: after the last
    /// attempt, at the deadline, or when it asked to wait too long.
    #[error("{host} answered with HTTP status {status}{}", retry_note(*.retry_after))]
    HttpStatus {
        /// The host.
        host: &'static str,
        /// The status code.
        status: u16,
        /// The wait in seconds that a 429 or 5xx response asked for with a
        /// numeric `Retry-After`, if it is longer than
        /// `net::MAX_RETRY_DELAY` (60 s) and so was not retried.
        retry_after: Option<u64>,
    },

    /// A response body is larger than the limit for the request.
    #[error("response from {host} is larger than {limit} bytes")]
    ResponseTooLarge {
        /// The host.
        host: &'static str,
        /// The limit in bytes.
        limit: u64,
    },

    /// The CISA KEV catalog cannot be used: its structure is damaged (not
    /// a JSON object, a repeated key, no `vulnerabilities` array), it
    /// exceeds a limit, or it has fewer entries than the lower limit (see
    /// [`crate::kev`]).
    #[error("invalid CISA KEV catalog: {message}")]
    KevInvalid {
        /// What is wrong. Text from the catalog is escaped and shortened.
        message: String,
    },

    /// A response from OSV does not have the expected structure, has
    /// invalid values, or exceeds a safety limit (see the `MAX_*` constants
    /// in [`crate::osv`]).
    #[error("unexpected response from OSV: {message}")]
    OsvResponse {
        /// What is wrong. Text from the response is escaped and shortened.
        message: String,
    },

    /// A lookup in OSV exceeds a limit that depends on the size of the SBOM
    /// rather than on a single response: too many pages, vulnerabilities,
    /// matches or kept data (see the `MAX_*` constants in [`crate::osv`]), or
    /// a report over [`crate::vulns::MAX_REPORT_BYTES`].
    #[error("the OSV lookup exceeds a limit: {message}")]
    OsvLimit {
        /// Which limit.
        message: String,
    },

    /// No cache directory was given and the system's cache directory is
    /// unknown, because the environment variable it is derived from is not
    /// set to an absolute path.
    #[error("cannot find the system cache directory: {variable} is not set to an absolute path")]
    NoCacheDir {
        /// The environment variable, for example `HOME`.
        variable: &'static str,
    },

    /// The cache directory cannot be used: it is a symbolic link or not a
    /// directory, or on Unix it belongs to another user or is writable by
    /// group or others.
    #[error("cannot use cache directory {}: {reason}", path.display())]
    CacheDir {
        /// The directory.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },

    /// Creating the cache directory, or reading or writing a cache file,
    /// failed.
    #[error("cache error at {}: {source}", path.display())]
    CacheIo {
        /// Path of the directory or file.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A rules directory does not exist or is not a directory.
    #[error("cannot use rules directory {}: {reason}", shown(path))]
    RulesDir {
        /// Path of the directory.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },

    /// A rule file or directory cannot be used: too many
    /// files or rules, a file that is a symbolic link, not a regular file,
    /// too large, not UTF-8, or not TOML of the rule schema.
    /// Unlike other variants, the message escapes the path, so that it
    /// contains no control characters.
    #[error("invalid rules in {}: {message}", shown(path))]
    RulesInvalid {
        /// Path of the file or directory.
        path: PathBuf,
        /// What is wrong, including the line and column when known.
        /// Control characters are already escaped.
        message: String,
    },

    /// A rule breaks the schema or refers to unknown or circular
    /// questions (see `rules/schema.md`).
    /// The message escapes the path.
    #[error("invalid rule `{id}` in {}: {message}", shown(path))]
    RuleInvalid {
        /// Path of the file that defines the rule.
        path: PathBuf,
        /// Id of the rule, escaped and shortened.
        id: String,
        /// What is wrong. Text from the rule is escaped and shortened.
        message: String,
    },

    /// An answers file for `check` does not exist, is not a regular file,
    /// is too large, is not UTF-8 or TOML, or names an unknown question or
    /// answer (see [`crate::readiness::parse_answers`]).
    #[error("invalid answers file {}: {message}", path.display())]
    AnswersInvalid {
        /// Path of the file.
        path: PathBuf,
        /// What is wrong. Text from the file is escaped and shortened.
        message: String,
    },

    /// The repository directory to check does not exist or is not a
    /// directory.
    #[error("cannot check {}: {reason}", path.display())]
    RepoDir {
        /// The directory.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },

    /// A value passed by the user, such as a contact address for
    /// `init`, is not in the expected form.
    #[error("invalid {what} `{value}`: {reason}")]
    InvalidValue {
        /// What the value is for, such as `contact`.
        what: &'static str,
        /// The value, escaped and shortened.
        value: String,
        /// What is expected instead.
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

/// A path escaped with [`crate::escape_for_terminal`]. Escaping again,
/// as the command-line tool does with whole messages, changes nothing.
fn shown(path: &std::path::Path) -> String {
    crate::escape_for_terminal(&path.display().to_string())
}

fn retry_note(retry_after: Option<u64>) -> String {
    retry_after.map_or_else(String::new, |s| {
        format!(" and asked to retry after {s} seconds")
    })
}

/// Result type used across `hullmark-core`.
pub type Result<T, E = Error> = std::result::Result<T, E>;
