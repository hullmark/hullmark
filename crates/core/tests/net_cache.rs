//! The response cache of `net::Client::get`, on disk, with a fake transport.
#![cfg(feature = "net")]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use hullmark_core::Error;
use hullmark_core::net::{
    Cache, CacheLocation, Client, DEFAULT_TTL, Fetched, Origin, Request, Response, Transport,
    TransportError,
};

const HOUR: Duration = Duration::from_secs(3600);
const URL: &str = "https://api.osv.dev/v1/vulns/GHSA-test";

/// A fresh directory under Cargo's per-target temp directory, removed on
/// drop.
struct TestDir(PathBuf);

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-net-cache-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Reply = Result<Response, TransportError>;

/// Replays canned replies; a request without a reply fails the test.
#[derive(Clone, Default)]
struct Fake {
    replies: Rc<RefCell<VecDeque<Reply>>>,
    calls: Rc<Cell<usize>>,
}

impl Fake {
    fn reply(&self, reply: Reply) {
        self.replies.borrow_mut().push_back(reply);
    }
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::panic)]
impl Transport for Fake {
    fn send(&self, request: &Request, _: Duration) -> Reply {
        self.calls.set(self.calls.get() + 1);
        match self.replies.borrow_mut().pop_front() {
            Some(reply) => reply,
            None => panic!("unexpected request to {}", request.url),
        }
    }
}

fn ok(body: &str) -> Reply {
    Ok(Response {
        status: 200,
        headers: vec![("etag".to_owned(), "\"1\"".to_owned())],
        body: body.as_bytes().to_vec(),
    })
}

/// A client over `fake` with a cache in `dir` and a clock that reads
/// `clock`.
fn client(fake: &Fake, dir: &Path, offline: bool, clock: &Rc<Cell<SystemTime>>) -> Client {
    let clock = Rc::clone(clock);
    let cache = Cache::new(CacheLocation::Flag(dir.to_path_buf())).with_clock(move || clock.get());
    Client::with_transport(Box::new(fake.clone()), offline)
        .with_sleep(|_| {})
        .with_cache(cache)
}

struct Setup {
    dir: TestDir,
    cache: PathBuf,
    fake: Fake,
    clock: Rc<Cell<SystemTime>>,
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl Setup {
    fn new() -> Self {
        let dir = TestDir::new();
        let cache = dir.path("cache");
        Self {
            dir,
            cache,
            fake: Fake::default(),
            clock: Rc::new(Cell::new(SystemTime::UNIX_EPOCH + 1_000_000 * HOUR)),
        }
    }

    fn get(&self, offline: bool, request: &Request) -> Result<Fetched, Error> {
        client(&self.fake, &self.cache, offline, &self.clock).get(request)
    }

    fn advance(&self, by: Duration) {
        self.clock.set(self.clock.get() + by);
    }

    /// The names in the cache directory, sorted.
    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.cache)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The only cache file, after one successful request.
    fn entry(&self) -> PathBuf {
        let files = self.files();
        assert_eq!(files.len(), 1, "{files:?}");
        self.cache.join(&files[0])
    }

    /// Stores `body` for [`URL`] through the network and returns the file.
    fn seed(&self, body: &str) -> PathBuf {
        self.fake.reply(ok(body));
        let fetched = self.get(false, &Request::get(URL)).unwrap();
        assert_eq!(fetched.origin, Origin::Network);
        self.entry()
    }
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn body(fetched: &Fetched) -> &str {
    std::str::from_utf8(&fetched.response.body).unwrap()
}

#[test]
fn fresh_entries_are_used_without_the_network() {
    let s = Setup::new();
    let file = s.seed("first");
    let name = file.file_name().unwrap().to_str().unwrap();
    assert_eq!(name.len(), 64);
    assert!(name.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
    s.advance(DEFAULT_TTL - Duration::from_secs(1));
    // No reply is queued: a request would fail the test.
    let fetched = s.get(false, &Request::get(URL)).unwrap();
    assert_eq!(body(&fetched), "first");
    assert_eq!(fetched.response.header("etag"), Some("\"1\""));
    assert_eq!(
        fetched.origin,
        Origin::Cache {
            age: DEFAULT_TTL - Duration::from_secs(1),
            expired: false
        }
    );
    assert_eq!(s.fake.calls.get(), 1);
}

#[test]
fn expired_entries_are_fetched_again_and_replaced() {
    let s = Setup::new();
    s.seed("old");
    s.advance(DEFAULT_TTL);
    s.fake.reply(ok("new"));
    let fetched = s.get(false, &Request::get(URL)).unwrap();
    assert_eq!((body(&fetched), fetched.origin), ("new", Origin::Network));
    assert_eq!(s.files().len(), 1);
    let again = s.get(false, &Request::get(URL)).unwrap();
    assert_eq!(body(&again), "new");
    assert_eq!(s.fake.calls.get(), 2);
}

#[test]
fn a_network_error_is_not_hidden_by_an_expired_entry() {
    let s = Setup::new();
    let file = s.seed("old");
    s.advance(2 * DEFAULT_TTL);
    s.fake.reply(Err(TransportError::Timeout));
    let err = s.get(false, &Request::get(URL)).unwrap_err();
    assert!(matches!(err, Error::Network { .. }), "{err}");
    s.fake.reply(Ok(Response {
        status: 404,
        ..Response::default()
    }));
    let err = s.get(false, &Request::get(URL)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 404, .. }),
        "{err}"
    );
    // The old entry is kept for offline use, and errors are not cached.
    assert!(std::fs::read(&file).unwrap().ends_with(b"old"));
    assert_eq!(s.files().len(), 1);
}

#[test]
fn offline_uses_entries_of_any_age_and_reports_it() {
    let s = Setup::new();
    s.seed("cached");
    s.advance(30 * HOUR);
    let fetched = s.get(true, &Request::get(URL)).unwrap();
    assert_eq!(body(&fetched), "cached");
    assert_eq!(
        fetched.origin,
        Origin::Cache {
            age: 30 * HOUR,
            expired: true
        }
    );
    let err = s.get(true, &Request::get(format!("{URL}x"))).unwrap_err();
    assert!(
        matches!(
            err,
            Error::OfflineCacheMiss {
                host: "api.osv.dev"
            }
        ),
        "{err}"
    );
    assert_eq!(s.fake.calls.get(), 1);
}

#[test]
fn offline_without_a_cache_directory_is_a_miss_and_creates_nothing() {
    let s = Setup::new();
    let err = s.get(true, &Request::get(URL)).unwrap_err();
    assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
    assert!(!s.cache.exists());
    let no_cache = Client::with_transport(Box::new(s.fake.clone()), true);
    let err = no_cache.get(&Request::get(URL)).unwrap_err();
    assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
}

#[test]
fn different_requests_have_different_entries() {
    let s = Setup::new();
    let requests = [
        Request::get(URL),
        Request::get(format!("{URL}2")),
        Request::post_json("https://api.osv.dev/v1/query", b"{\"a\":1}".to_vec()),
        Request::post_json("https://api.osv.dev/v1/query", b"{\"a\":2}".to_vec()),
    ];
    for (i, request) in requests.iter().enumerate() {
        s.fake.reply(ok(&i.to_string()));
        s.get(false, request).unwrap();
    }
    assert_eq!(s.files().len(), requests.len());
    for (i, request) in requests.iter().enumerate() {
        assert_eq!(body(&s.get(true, request).unwrap()), i.to_string());
    }
}

#[test]
fn writes_leave_no_temporary_files_and_failures_clean_up() {
    let s = Setup::new();
    let file = s.seed("a");
    s.advance(DEFAULT_TTL);
    s.seed("b");
    assert!(!s.files().iter().any(|n| n.ends_with(".tmp")));
    // A directory in place of the entry: the rename fails, the temporary
    // file is removed and the error names the entry.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("keep"), "x").unwrap();
    s.advance(DEFAULT_TTL);
    s.fake.reply(ok("c"));
    let err = s.get(false, &Request::get(URL)).unwrap_err();
    assert!(
        matches!(&err, Error::CacheIo { path, .. } if *path == file),
        "{err}"
    );
    assert_eq!(s.files().len(), 1, "{:?}", s.files());
}

#[test]
fn unusable_entries_are_misses() {
    let s = Setup::new();
    let file = s.seed("good");
    let valid = std::fs::read(&file).unwrap();
    let mut future = String::from_utf8(valid.clone()).unwrap();
    let fetched_line = future.lines().nth(1).unwrap().to_owned();
    let secs: u64 = fetched_line["fetched ".len()..].parse().unwrap();
    future = future.replace(&fetched_line, &format!("fetched {}", secs + 10));
    let mut huge = valid.clone();
    huge.extend(std::iter::repeat_n(b' ', 8192));
    let small = || Request::get(URL).with_max_response_size(64);
    for (what, bytes) in [
        ("garbage", b"\x00\xffnot a cache file".to_vec()),
        ("empty", Vec::new()),
        ("truncated", valid[..valid.len() - 1].to_vec()),
        ("other format", valid.replacen(b"cache 1", b"cache 9")),
        ("from the future", future.into_bytes()),
        ("too large", huge),
    ] {
        std::fs::write(&file, &bytes).unwrap();
        let err = s.get(true, &small()).unwrap_err();
        assert!(
            matches!(err, Error::OfflineCacheMiss { .. }),
            "{what}: {err}"
        );
        // Online, the entry is fetched again and replaced.
        s.fake.reply(ok("fresh"));
        assert_eq!(body(&s.get(false, &small()).unwrap()), "fresh", "{what}");
    }
    // A body over the request's limit is not used either.
    let big = Request::get(URL).with_max_response_size(2);
    assert!(s.get(true, &big).is_err());
}

trait ReplaceBytes {
    fn replacen(&self, from: &[u8], to: &[u8]) -> Vec<u8>;
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl ReplaceBytes for Vec<u8> {
    fn replacen(&self, from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = self.windows(from.len()).position(|w| w == from).unwrap();
        [&self[..at], to, &self[at + from.len()..]].concat()
    }
}

#[cfg(unix)]
#[test]
fn fifos_and_symlinks_are_misses() {
    let s = Setup::new();
    let file = s.seed("good");
    std::fs::remove_file(&file).unwrap();
    let created = std::process::Command::new("mkfifo").arg(&file).status();
    if created.is_ok_and(|st| st.success()) {
        let err = s.get(true, &Request::get(URL)).unwrap_err();
        assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
        std::fs::remove_file(&file).unwrap();
    } else {
        eprintln!("mkfifo is not available; skipping the FIFO case");
    }
    let target = s.dir.path("target");
    std::fs::write(&target, "x").unwrap();
    std::os::unix::fs::symlink(&target, &file).unwrap();
    let err = s.get(true, &Request::get(URL)).unwrap_err();
    assert!(matches!(err, Error::OfflineCacheMiss { .. }), "{err}");
    // Writing replaces the link and leaves its target alone.
    s.fake.reply(ok("new"));
    s.get(false, &Request::get(URL)).unwrap();
    assert!(std::fs::symlink_metadata(&file).unwrap().is_file());
    assert_eq!(std::fs::read(&target).unwrap(), b"x");
}

#[cfg(unix)]
#[test]
fn directories_and_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new();
    let nested = s.dir.path("a/b/cache");
    let fake = Fake::default();
    fake.reply(ok("x"));
    client(&fake, &nested, false, &s.clock)
        .get(&Request::get(URL))
        .unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for dir in ["a", "a/b", "a/b/cache"] {
        assert_eq!(mode(&s.dir.path(dir)), 0o700, "{dir}");
    }
    let entry = std::fs::read_dir(&nested).unwrap().next().unwrap().unwrap();
    assert_eq!(mode(&entry.path()), 0o600);
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used, clippy::panic)]
fn cache_dir_error(cache: Cache) -> (PathBuf, &'static str) {
    let fake = Fake::default();
    fake.reply(ok("x"));
    let client = Client::with_transport(Box::new(fake), false).with_cache(cache);
    match client.get(&Request::get(URL)).unwrap_err() {
        Error::CacheDir { path, reason } => (path, reason),
        other => panic!("unexpected error: {other}"),
    }
}

#[cfg(unix)]
#[test]
fn unusable_cache_directories_are_errors() {
    let s = Setup::new();
    let real = s.dir.path("real");
    std::fs::create_dir(&real).unwrap();
    let link = s.dir.path("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let file = s.dir.path("file");
    std::fs::write(&file, "x").unwrap();
    let mut slash = link.clone().into_os_string();
    slash.push("/");
    let slash = PathBuf::from(slash);
    for (dir, reason) in [
        (&link, "symbolic link"),
        (&slash, "symbolic link"),
        (&file, "not a directory"),
    ] {
        let (path, why) = cache_dir_error(Cache::new(CacheLocation::Flag(dir.clone())));
        assert_eq!(path, link.parent().unwrap().join(dir.file_name().unwrap()));
        assert!(why.contains(reason), "{why}");
    }
    // A component of a flag path may be a link; the directory itself not.
    let fake = Fake::default();
    fake.reply(ok("x"));
    client(&fake, &link.join("sub"), false, &s.clock)
        .get(&Request::get(URL))
        .unwrap();
    assert!(real.join("sub").is_dir());
}

#[cfg(unix)]
#[test]
fn cache_dir_from_a_file_must_not_go_through_links() {
    let s = Setup::new();
    let base = s.dir.path("project");
    std::fs::create_dir_all(base.join("real/inner")).unwrap();
    std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
    std::os::unix::fs::symlink(s.dir.path("outside"), base.join("dangling")).unwrap();
    std::fs::write(base.join("file"), "x").unwrap();
    let from_file = |rel: &str| {
        Cache::new(CacheLocation::ConfigFile {
            dir: base.join(rel),
            base: base.clone(),
        })
    };
    for (rel, bad, reason) in [
        ("link/inner/cache", "link", "symbolic link"),
        ("link", "link", "symbolic link"),
        ("./link/new", "link", "symbolic link"),
        ("dangling/cache", "dangling", "symbolic link"),
        ("file/cache", "file", "not a directory"),
    ] {
        let (path, why) = cache_dir_error(from_file(rel));
        assert_eq!(path, base.join(bad), "{rel}");
        assert!(why.contains(reason), "{rel}: {why}");
    }
    for rel in [".", "./.", ""] {
        let (_, why) = cache_dir_error(from_file(rel));
        assert!(why.contains("subdirectory"), "{rel}: {why}");
    }
    let outside = Cache::new(CacheLocation::ConfigFile {
        dir: s.dir.path("elsewhere"),
        base: base.clone(),
    });
    assert!(cache_dir_error(outside).1.contains("subdirectory"));
    assert!(!s.dir.path("outside").exists());
    // A plain path below the file's directory works, and is created.
    let fake = Fake::default();
    fake.reply(ok("x"));
    Client::with_transport(Box::new(fake), false)
        .with_cache(from_file("real/inner/cache"))
        .get(&Request::get(URL))
        .unwrap();
    assert!(base.join("real/inner/cache").is_dir());
}

#[test]
fn system_directory_comes_from_the_environment() {
    let s = Setup::new();
    let home = s.dir.path("home");
    let env_home = home.clone();
    let cache = Cache::new(CacheLocation::System).with_env(move |name| match name {
        "HOME" | "LOCALAPPDATA" => Some(env_home.clone().into_os_string()),
        _ => None,
    });
    let fake = Fake::default();
    fake.reply(ok("x"));
    let client = Client::with_transport(Box::new(fake), false).with_cache(cache);
    client.get(&Request::get(URL)).unwrap();
    let dir = client.cache().unwrap().dir(false).unwrap().unwrap();
    assert!(dir.starts_with(&home), "{}", dir.display());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    let unset = Cache::new(CacheLocation::System).with_env(|_| None);
    let client = Client::with_transport(Box::new(Fake::default()), false).with_cache(unset);
    let err = client.get(&Request::get(URL)).unwrap_err();
    assert!(matches!(err, Error::NoCacheDir { .. }), "{err}");
}
