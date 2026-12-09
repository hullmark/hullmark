//! On-disk cache of successful responses, used by [`super::Client::get`].
//!
//! Each response is one file in the cache directory. Its name is the
//! SHA-256 of the method, URL, headers and body of the request in
//! lowercase hex, so nothing from a request or response ends up in a path.
//! A few small notes of hullmark's own (state that must outlive a run,
//! such as a KEV catalog that is held back) are stored the same way, under
//! the SHA-256 of their name with another prefix.
//! Files are written atomically (a new temporary file in the same
//! directory, synced, then renamed) and read as untrusted input: a file
//! that is not a regular file, is too large, is damaged, has another
//! format or was fetched in the future is ignored, and on Unix so is a
//! file owned by another user or writable by group or others.
//!
//! The cache directory is trusted at the level of the user account: it is
//! only `--cache-dir` or the system cache directory, never a path from a
//! file in the project being checked. On Unix it must belong to the user
//! running hullmark and must not be writable by group or others.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{MAX_HEADER_VALUE, Method, Request, Response, is_reserved};
use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited_with_metadata};

/// How long a cached response is used without asking the server again
/// (24 hours).
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// First line of every cache file; a new format gets a new number.
const MAGIC: &[u8] = b"hullmark-cache 1\n";

/// Room for the lines before the body of a cache file, in bytes.
const MAX_PREAMBLE: u64 = 4096;

/// Response headers stored in the cache: [`super::KEPT_HEADERS`] without
/// `retry-after`, which is meaningless for a stored 2xx response.
const CACHED_HEADERS: [&str; 3] = ["content-type", "etag", "last-modified"];

/// Longest stored header value: [`MAX_HEADER_VALUE`] bytes that may each
/// have become a 3-byte replacement character.
const MAX_STORED_HEADER: usize = 3 * MAX_HEADER_VALUE;

/// Temporary files of ours older than this are removed.
const STALE_TEMP: Duration = Duration::from_secs(60 * 60);

/// Name part of the file that finds out the user ID of this process.
const PROBE: &str = "owner-probe";

/// Where the cache directory comes from. The path is not checked until the
/// cache is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLocation {
    /// A directory the user passed (`--cache-dir`). Any path is accepted,
    /// but the directory itself must not be a symbolic link.
    Flag(PathBuf),
    /// The user's cache directory: `$XDG_CACHE_HOME/hullmark` or
    /// `$HOME/.cache/hullmark` on Linux and other Unix systems,
    /// `$HOME/Library/Caches/hullmark` on macOS and
    /// `%LOCALAPPDATA%\hullmark\cache` on Windows.
    System,
}

impl CacheLocation {
    /// Where the directory comes from, without the path.
    pub fn source(&self) -> CacheSource {
        match self {
            Self::Flag(_) => CacheSource::Flag,
            Self::System => CacheSource::System,
        }
    }
}

/// Where the cache directory of cached data came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheSource {
    /// `--cache-dir`.
    Flag,
    /// The system cache directory.
    System,
}

type EnvFn = dyn Fn(&str) -> Option<OsString> + Send + Sync;

/// The response cache: a directory and how long entries stay fresh.
pub struct Cache {
    location: CacheLocation,
    ttl: Duration,
    now: Box<dyn Fn() -> SystemTime + Send + Sync>,
    env: Box<EnvFn>,
    /// The user ID of this process, once known.
    #[cfg(unix)]
    uid: OnceLock<u32>,
    /// Whether old temporary files were removed in this run.
    swept: AtomicBool,
}

impl Cache {
    /// A cache in `location` with the [`DEFAULT_TTL`].
    pub fn new(location: CacheLocation) -> Self {
        Self {
            location,
            ttl: DEFAULT_TTL,
            now: Box::new(SystemTime::now),
            env: Box::new(|name| std::env::var_os(name)),
            #[cfg(unix)]
            uid: OnceLock::new(),
            swept: AtomicBool::new(false),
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
    pub fn with_clock(mut self, now: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.now = Box::new(now);
        self
    }

    /// Replaces the lookup of environment variables used to find the
    /// system cache directory (by default [`std::env::var_os`]).
    #[must_use]
    pub fn with_env(
        mut self,
        env: impl Fn(&str) -> Option<OsString> + Send + Sync + 'static,
    ) -> Self {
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

    /// The checked cache directory, created (with mode 0700 on Unix) if
    /// `create` is set; `None` if it does not exist and `create` is not
    /// set.
    ///
    /// On Unix, the user ID of this process is taken from a file created
    /// and removed in the directory (std has no `getuid`), so an existing
    /// directory must be writable.
    ///
    /// # Errors
    /// [`Error::NoCacheDir`]; [`Error::CacheDir`] if the directory is a
    /// symbolic link or not a directory, or on Unix belongs to another
    /// user or is writable by group or others; [`Error::CacheIo`] if it
    /// cannot be examined or created.
    pub fn dir(&self, create: bool) -> Result<Option<PathBuf>> {
        let dir = match &self.location {
            CacheLocation::Flag(dir) => dir.clone(),
            CacheLocation::System => system_dir(&*self.env)?,
        };
        // Without a trailing `/`, which would make `symlink_metadata`
        // follow a link.
        let dir: PathBuf = dir.components().collect();
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                create_private_dir(&dir).map_err(io_error(&dir))?;
                fs::symlink_metadata(&dir).map_err(io_error(&dir))?
            }
            Err(e) => return Err(io_error(&dir)(e)),
        };
        check_dir(&dir, &meta)?;
        self.check_private(&dir, &meta)?;
        Ok(Some(dir))
    }

    /// The cached response for `key` and its age, or `None` if there is no
    /// usable entry. Entries with a body over `max_body` bytes are ignored.
    pub(super) fn load(&self, key: &str, max_body: u64) -> Result<Option<(Response, Duration)>> {
        let Some(dir) = self.dir(false)? else {
            return Ok(None);
        };
        let path = dir.join(key);
        let limit = max_body.saturating_add(MAX_PREAMBLE);
        let (bytes, meta) = match read_limited_with_metadata(&path, limit, false) {
            Ok(read) => read,
            Err(ReadError::Io(e)) => return Err(io_error(&path)(e)),
            Err(_) => return Ok(None),
        };
        if !self.is_private_file(&meta) {
            return Ok(None);
        }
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
    /// The first call also removes temporary files of ours older than an
    /// hour, left behind by interrupted runs.
    pub(super) fn store(&self, key: &str, response: &Response) -> Result<()> {
        if !(200..=299).contains(&response.status) {
            return Ok(());
        }
        let Some(dir) = self.dir(true)? else {
            return Ok(());
        };
        if !self.swept.swap(true, Ordering::Relaxed) {
            self.sweep(&dir);
        }
        let now = (self.now)().duration_since(UNIX_EPOCH);
        let bytes = encode(now.map_or(0, |d| d.as_secs()), response);
        write_atomic(&dir, key, &bytes)
    }

    /// The body of the note `name` and its age, or `None` if there is no
    /// usable note. A note is a small file of hullmark's own next to the
    /// cached responses, for state that must outlive a run (see
    /// [`crate::kev`]); it is read like a cached response, as untrusted
    /// input, and its age is the time since it was stored.
    pub(crate) fn load_note(
        &self,
        name: &str,
        max_body: u64,
    ) -> Result<Option<(Vec<u8>, Duration)>> {
        let loaded = self.load(&note_key(name), max_body)?;
        Ok(loaded.map(|(response, age)| (response.body, age)))
    }

    /// Stores the note `name` with `body`, replacing an older one.
    pub(crate) fn store_note(&self, name: &str, body: &[u8]) -> Result<()> {
        let response = Response {
            status: 200,
            headers: Vec::new(),
            body: body.to_vec(),
        };
        self.store(&note_key(name), &response)
    }

    /// Removes the note `name`, if there is one.
    pub(crate) fn remove_note(&self, name: &str) -> Result<()> {
        let Some(dir) = self.dir(false)? else {
            return Ok(());
        };
        let path = dir.join(note_key(name));
        match fs::remove_file(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(io_error(&path)(e)),
            _ => Ok(()),
        }
    }

    /// Removes regular files named like our temporary files that were last
    /// modified more than [`STALE_TEMP`] ago. Errors are ignored.
    fn sweep(&self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let now = (self.now)();
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_str().is_some_and(is_temp_name) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let old = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age > STALE_TEMP);
            if meta.is_file() && old {
                let _ = fs::remove_file(&path);
            }
        }
    }

    /// Checks that `dir` belongs to this process's user and is not
    /// writable by group or others.
    #[cfg(unix)]
    fn check_private(&self, dir: &Path, meta: &fs::Metadata) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let invalid = |reason| Error::CacheDir {
            path: dir.to_path_buf(),
            reason,
        };
        if meta.mode() & 0o022 != 0 {
            return Err(invalid("it is writable by group or others"));
        }
        let uid = match self.uid.get() {
            Some(uid) => *uid,
            None => {
                let uid = probe_uid(dir)?;
                // Another thread may have found it first; it is the same.
                let _ = self.uid.set(uid);
                uid
            }
        };
        if meta.uid() != uid {
            return Err(invalid("it belongs to another user"));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn check_private(&self, _: &Path, _: &fs::Metadata) -> Result<()> {
        Ok(())
    }

    /// Whether a cache file belongs to this process's user and is not
    /// writable by group or others. Called after [`Cache::dir`], which
    /// finds out the user ID.
    #[cfg(unix)]
    fn is_private_file(&self, meta: &fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.uid.get() == Some(&meta.uid()) && meta.mode() & 0o022 == 0
    }

    #[cfg(not(unix))]
    fn is_private_file(&self, _: &fs::Metadata) -> bool {
        true
    }
}

/// The user ID of this process: the owner of a new file created (with
/// `create_new`, mode 0600, a random name) and removed at once, in `dir`
/// or, if that fails (a read-only or foreign directory), in the system's
/// temporary directory. std has no `getuid`.
#[cfg(unix)]
fn probe_uid(dir: &Path) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let probe = |in_dir: &Path| {
        let (path, file) = create_temp(in_dir, PROBE)?;
        let uid = file.metadata().map(|m| m.uid());
        let _ = fs::remove_file(&path);
        uid
    };
    probe(dir)
        .or_else(|_| probe(&std::env::temp_dir()))
        .map_err(io_error(dir))
}

/// The cache key of `request`: lowercase hex SHA-256 of its method, URL,
/// headers (without those [`super::Client::send`] drops, with lowercase
/// names, sorted) and body, each with its length.
pub(super) fn key(request: &Request) -> String {
    let method: &[u8] = match request.method {
        Method::Get => b"GET",
        Method::Post => b"POST",
    };
    let mut headers: Vec<(String, &str)> = (request.headers.iter())
        .filter(|(name, _)| !is_reserved(name))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str()))
        .collect();
    headers.sort();
    let mut hasher = Sha256::new();
    let mut part = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    part(b"hullmark-cache-key 2");
    part(method);
    part(request.url.as_bytes());
    part(&(headers.len() as u64).to_be_bytes());
    for (name, value) in &headers {
        part(name.as_bytes());
        part(value.as_bytes());
    }
    part(&request.body);
    hex(&hasher.finalize())
}

/// The cache file name of the note `name`: like [`key`], but hashed with
/// another prefix, so that it never equals the key of a request.
fn note_key(name: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [b"hullmark-cache-note 1".as_slice(), name.as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hex(&hasher.finalize())
}

/// The SHA-256 of `bytes` in lowercase hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

/// Creates `.<name>.<pid>-<random>.tmp` in `dir` with `create_new` (mode
/// 0600 on Unix), trying again if the name is taken.
fn create_temp(dir: &Path, name: &str) -> std::io::Result<(PathBuf, File)> {
    let mut last = std::io::Error::from(ErrorKind::AlreadyExists);
    for n in 0..100 {
        let pid = std::process::id();
        let temp = dir.join(format!(".{name}.{pid}-{:016x}.tmp", random(n)));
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

/// A hard-to-guess number without a random number crate: the time in
/// nanoseconds and `n`, hashed with the random keys of `RandomState`.
fn random(n: u32) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(n);
    hasher.finish()
}

/// Whether `name` has the form [`create_temp`] uses:
/// `.<64 hex digits or PROBE>.<digits>-<16 hex digits>.tmp`.
fn is_temp_name(name: &str) -> bool {
    let Some(inner) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) else {
        return false;
    };
    let Some((stem, unique)) = inner.split_once('.') else {
        return false;
    };
    let Some((pid, rand)) = unique.split_once('-') else {
        return false;
    };
    let hex =
        |s: &str, len| s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let stem_ok = stem == PROBE || hex(stem, 64);
    let pid_ok = !pid.is_empty() && pid.len() <= 10 && pid.bytes().all(|b| b.is_ascii_digit());
    stem_ok && pid_ok && hex(rand, 16)
}

/// A cache file: [`MAGIC`], `fetched <unix seconds>`, `status <code>`,
/// then per header `header <name> <length>`, the value and a line feed,
/// then `body <length>` and the body.
fn encode(fetched: u64, response: &Response) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(format!("fetched {fetched}\nstatus {}\n", response.status).bytes());
    let kept = (response.headers.iter()).filter(|(name, value)| {
        CACHED_HEADERS.contains(&name.as_str()) && value.len() <= MAX_STORED_HEADER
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
        let known = CACHED_HEADERS.contains(&name) && !headers.iter().any(|(n, _)| n == name);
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

/// A decimal number of 1 to 20 ASCII digits, without leading zeros.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty()
        && text.len() <= 20
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    digits.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests;
