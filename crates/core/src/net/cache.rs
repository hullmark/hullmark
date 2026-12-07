//! On-disk cache of successful responses, used by [`super::Client::get`].
//!
//! Each response is one file in the cache directory. Its name is the
//! SHA-256 of the method, URL and body of the request in lowercase hex, so
//! nothing from a request or response ends up in a path. Files are written
//! atomically (a new temporary file in the same directory, synced, then
//! renamed) and read as untrusted input: a file that is not a regular file,
//! is too large, is damaged, has another format or was fetched in the
//! future is ignored.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{KEPT_HEADERS, MAX_HEADER_VALUE, Method, Request, Response};
use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited};

/// How long a cached response is used without asking the server again
/// (24 hours).
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// First line of every cache file; a new format gets a new number.
const MAGIC: &[u8] = b"hullmark-cache 1\n";

/// Room for the lines before the body of a cache file, in bytes.
const MAX_PREAMBLE: u64 = 4096;

/// Longest stored header value: [`MAX_HEADER_VALUE`] bytes that may each
/// have become a 3-byte replacement character.
const MAX_STORED_HEADER: usize = 3 * MAX_HEADER_VALUE;

/// Where the cache directory comes from. The path is not checked until the
/// cache is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLocation {
    /// A directory the user passed (`--cache-dir`). Any path is accepted.
    Flag(PathBuf),
    /// `cache_dir` from a configuration file, which may come from the
    /// project being checked. `dir` must lie below `base`, the directory of
    /// the file, and no existing component between them may be a symbolic
    /// link.
    ConfigFile {
        /// The cache directory, `base` joined with the value from the file.
        dir: PathBuf,
        /// The directory that contains the configuration file.
        base: PathBuf,
    },
    /// The user's cache directory: `$XDG_CACHE_HOME/hullmark` or
    /// `$HOME/.cache/hullmark` on Linux and other Unix systems,
    /// `$HOME/Library/Caches/hullmark` on macOS and
    /// `%LOCALAPPDATA%\hullmark\cache` on Windows.
    System,
}

type EnvFn = dyn Fn(&str) -> Option<OsString>;

/// The response cache: a directory and how long entries stay fresh.
pub struct Cache {
    location: CacheLocation,
    ttl: Duration,
    now: Box<dyn Fn() -> SystemTime>,
    env: Box<EnvFn>,
}

impl Cache {
    /// A cache in `location` with the [`DEFAULT_TTL`].
    pub fn new(location: CacheLocation) -> Self {
        Self {
            location,
            ttl: DEFAULT_TTL,
            now: Box::new(SystemTime::now),
            env: Box::new(|name| std::env::var_os(name)),
        }
    }

    /// Sets how long an entry is used without asking the server again.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Replaces the clock (by default [`SystemTime::now`]).
    #[must_use]
    pub fn with_clock(mut self, now: impl Fn() -> SystemTime + 'static) -> Self {
        self.now = Box::new(now);
        self
    }

    /// Replaces the lookup of environment variables used to find the
    /// system cache directory (by default [`std::env::var_os`]).
    #[must_use]
    pub fn with_env(mut self, env: impl Fn(&str) -> Option<OsString> + 'static) -> Self {
        self.env = Box::new(env);
        self
    }

    /// Where the cache directory comes from.
    pub fn location(&self) -> &CacheLocation {
        &self.location
    }

    /// How long an entry is used without asking the server again.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// The checked cache directory, created with mode 0700 if `create` is
    /// set; `None` if it does not exist and `create` is not set.
    ///
    /// # Errors
    /// [`Error::NoCacheDir`], [`Error::CacheDir`] if the directory or, for
    /// [`CacheLocation::ConfigFile`], a component below the file's
    /// directory is a symbolic link or not a directory;
    /// [`Error::CacheIo`] if it cannot be examined or created.
    pub fn dir(&self, create: bool) -> Result<Option<PathBuf>> {
        let dir = match &self.location {
            CacheLocation::Flag(dir) => dir.clone(),
            CacheLocation::ConfigFile { dir, base } => {
                check_below(dir, base)?;
                dir.clone()
            }
            CacheLocation::System => system_dir(&*self.env)?,
        };
        // Without a trailing `/`, which would make `symlink_metadata`
        // follow a link.
        let dir: PathBuf = dir.components().collect();
        match fs::symlink_metadata(&dir) {
            Ok(meta) => check_dir(&dir, &meta)?,
            Err(e) if e.kind() == ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                create_private_dir(&dir).map_err(io_error(&dir))?;
                if let CacheLocation::ConfigFile { base, .. } = &self.location {
                    check_below(&dir, base)?;
                }
                let meta = fs::symlink_metadata(&dir).map_err(io_error(&dir))?;
                check_dir(&dir, &meta)?;
            }
            Err(e) => return Err(io_error(&dir)(e)),
        }
        Ok(Some(dir))
    }

    /// The cached response for `key` and its age, or `None` if there is no
    /// usable entry. Entries with a body over `max_body` bytes are ignored.
    pub(super) fn load(&self, key: &str, max_body: u64) -> Result<Option<(Response, Duration)>> {
        let Some(dir) = self.dir(false)? else {
            return Ok(None);
        };
        let path = dir.join(key);
        let bytes = match read_limited(&path, max_body.saturating_add(MAX_PREAMBLE), false) {
            Ok(bytes) => bytes,
            Err(ReadError::Io(e)) => return Err(io_error(&path)(e)),
            Err(_) => return Ok(None),
        };
        let Some((fetched, response)) = decode(&bytes) else {
            return Ok(None);
        };
        if response.body.len() as u64 > max_body {
            return Ok(None);
        }
        let fetched = UNIX_EPOCH.checked_add(Duration::from_secs(fetched));
        let age = fetched.and_then(|f| (self.now)().duration_since(f).ok());
        Ok(age.map(|age| (response, age)))
    }

    /// Stores a 2xx `response` under `key`; other statuses are not stored.
    pub(super) fn store(&self, key: &str, response: &Response) -> Result<()> {
        if !(200..=299).contains(&response.status) {
            return Ok(());
        }
        let Some(dir) = self.dir(true)? else {
            return Ok(());
        };
        let now = (self.now)().duration_since(UNIX_EPOCH);
        let bytes = encode(now.map_or(0, |d| d.as_secs()), response);
        write_atomic(&dir, key, &bytes)
    }
}

/// The cache key of `request`: lowercase hex SHA-256 of its method, URL
/// and body, each with its length.
pub(super) fn key(request: &Request) -> String {
    let method: &[u8] = match request.method {
        Method::Get => b"GET",
        Method::Post => b"POST",
    };
    let mut hasher = Sha256::new();
    hasher.update(b"hullmark-cache-key 1\n");
    for part in [method, request.url.as_bytes(), &request.body] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn io_error(path: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |source| Error::CacheIo {
        path: path.to_path_buf(),
        source,
    }
}

fn check_dir(dir: &Path, meta: &fs::Metadata) -> Result<()> {
    let reason = if meta.file_type().is_symlink() {
        "it is a symbolic link"
    } else if !meta.is_dir() {
        "not a directory"
    } else {
        return Ok(());
    };
    Err(Error::CacheDir {
        path: dir.to_path_buf(),
        reason,
    })
}

/// Checks that `dir` names a directory below `base` and that no existing
/// path component from `base` down to `dir` is a symbolic link or not a
/// directory. `base` itself is trusted.
fn check_below(dir: &Path, base: &Path) -> Result<()> {
    let invalid = |path: &Path, reason| Error::CacheDir {
        path: path.to_path_buf(),
        reason,
    };
    let outside = "not a subdirectory of the configuration file's directory";
    let relative = dir.strip_prefix(base).map_err(|_| invalid(dir, outside))?;
    if !relative
        .components()
        .any(|c| matches!(c, Component::Normal(_)))
    {
        return Err(invalid(dir, outside));
    }
    let mut current = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(name) => current.push(name),
            Component::CurDir => continue,
            _ => return Err(invalid(dir, outside)),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(invalid(
                    &current,
                    "a symbolic link; `cache_dir` from a configuration file must not go through one",
                ));
            }
            Ok(meta) if !meta.is_dir() => return Err(invalid(&current, "not a directory")),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(io_error(&current)(e)),
        }
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

#[cfg(windows)]
fn system_dir(env: &EnvFn) -> Result<PathBuf> {
    absolute_var(env, "LOCALAPPDATA")
        .map(|p| p.join("hullmark").join("cache"))
        .ok_or(Error::NoCacheDir {
            variable: "LOCALAPPDATA",
        })
}

#[cfg(target_os = "macos")]
fn system_dir(env: &EnvFn) -> Result<PathBuf> {
    absolute_var(env, "HOME")
        .map(|p| p.join("Library").join("Caches").join("hullmark"))
        .ok_or(Error::NoCacheDir { variable: "HOME" })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn system_dir(env: &EnvFn) -> Result<PathBuf> {
    absolute_var(env, "XDG_CACHE_HOME")
        .or_else(|| absolute_var(env, "HOME").map(|p| p.join(".cache")))
        .map(|p| p.join("hullmark"))
        .ok_or(Error::NoCacheDir { variable: "HOME" })
}

fn absolute_var(env: &EnvFn, name: &str) -> Option<PathBuf> {
    env(name).map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Writes `bytes` to `dir/name` through a new temporary file in `dir`
/// that is synced and renamed; the temporary file is removed on error.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let target = dir.join(name);
    let (temp, mut file) = create_temp(dir, name).map_err(io_error(&target))?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, &target));
    if let Err(e) = result {
        let _ = fs::remove_file(&temp);
        return Err(io_error(&target)(e));
    }
    Ok(())
}

/// Creates `.<name>.<pid>-<n>.tmp` in `dir` with `create_new` (mode 0600
/// on Unix), trying a few numbers if the name is taken.
fn create_temp(dir: &Path, name: &str) -> std::io::Result<(PathBuf, File)> {
    let mut last = std::io::Error::from(ErrorKind::AlreadyExists);
    for n in 0..100 {
        let temp = dir.join(format!(".{name}.{}-{n}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// A cache file: [`MAGIC`], `fetched <unix seconds>`, `status <code>`,
/// then per header `header <name> <length>`, the value and a line feed,
/// then `body <length>` and the body.
fn encode(fetched: u64, response: &Response) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(format!("fetched {fetched}\nstatus {}\n", response.status).bytes());
    let kept = (response.headers.iter()).filter(|(name, value)| {
        KEPT_HEADERS.contains(&name.as_str()) && value.len() <= MAX_STORED_HEADER
    });
    for (name, value) in kept {
        out.extend(format!("header {name} {}\n", value.len()).bytes());
        out.extend(value.bytes());
        out.push(b'\n');
    }
    out.extend(format!("body {}\n", response.body.len()).bytes());
    out.extend(&response.body);
    out
}

/// Parses a cache file written by [`encode`]; `None` if anything is off.
fn decode(bytes: &[u8]) -> Option<(u64, Response)> {
    let mut rest = bytes.strip_prefix(MAGIC)?;
    let fetched = number(next_line(&mut rest)?.strip_prefix("fetched ")?)?;
    let status = number(next_line(&mut rest)?.strip_prefix("status ")?)?;
    let status = u16::try_from(status).ok()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    let body_len = loop {
        let line = next_line(&mut rest)?;
        if let Some(len) = line.strip_prefix("body ") {
            break number(len)?;
        }
        let (name, len) = line.strip_prefix("header ")?.split_once(' ')?;
        let len = usize::try_from(number(len)?).ok()?;
        let known = KEPT_HEADERS.contains(&name) && !headers.iter().any(|(n, _)| n == name);
        if !known || len > MAX_STORED_HEADER || rest.len() <= len || rest[len] != b'\n' {
            return None;
        }
        let value = std::str::from_utf8(&rest[..len]).ok()?;
        headers.push((name.to_owned(), value.to_owned()));
        rest = &rest[len + 1..];
    };
    if !(200..=299).contains(&status) || rest.len() as u64 != body_len {
        return None;
    }
    let body = rest.to_vec();
    Some((
        fetched,
        Response {
            status,
            headers,
            body,
        },
    ))
}

/// The next line of `rest` without its line feed, if it is UTF-8.
fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a str> {
    let end = rest.iter().position(|b| *b == b'\n')?;
    let line = &rest[..end];
    *rest = &rest[end + 1..];
    std::str::from_utf8(line).ok()
}

/// A decimal number of 1 to 20 ASCII digits.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests;
