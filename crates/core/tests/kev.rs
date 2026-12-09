//! Downloading the CISA KEV catalog with `kev::fetch`, through the cache,
//! with a fake transport.
#![cfg(feature = "net")]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use hullmark_core::Error;
use hullmark_core::kev::{self, KEV_URL, KevCatalog, MAX_KEV_SIZE};
use hullmark_core::net::{
    Cache, CacheLocation, CacheSource, Client, OfflineSource, Origin, Request, Response, Transport,
    TransportError, cache_warnings,
};

const HOUR: Duration = Duration::from_secs(3600);
const FIXTURE: &str = include_str!("../../../tests/fixtures/http/kev/catalog.json");

/// The fixture with `version` and `extra` more entries, so that it passes
/// the lower limit of `kev::fetch`.
fn build(version: &str, extra: usize) -> String {
    let entries: Vec<String> = (0..extra)
        .map(|i| {
            format!(
                r#"{{"cveID":"CVE-2020-{}","dateAdded":"2020-01-01","knownRansomwareCampaignUse":"Unknown"}}"#,
                10_000 + i
            )
        })
        .collect();
    FIXTURE
        .replace("\"count\": 3", &format!("\"count\": {}", extra + 3))
        .replace("2026.12.01", version)
        .replacen(
            "\"vulnerabilities\": [",
            &format!("\"vulnerabilities\": [{},", entries.join(",")),
            1,
        )
}

/// A plausible catalog of 1,500 entries.
static CATALOG: LazyLock<String> = LazyLock::new(|| build("2026.12.01", 1497));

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
            .join(format!("core-kev-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Reply = Result<Response, TransportError>;

/// Replays canned replies and records requests; a request without a reply
/// fails the test.
#[derive(Clone, Default)]
struct Fake {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    sent: Arc<Mutex<Vec<Request>>>,
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::panic, clippy::unwrap_used)]
impl Transport for Fake {
    fn send(&self, request: &Request, _: Duration) -> Reply {
        self.sent.lock().unwrap().push(request.clone());
        match self.replies.lock().unwrap().pop_front() {
            Some(reply) => reply,
            None => panic!("unexpected request to {}", request.url),
        }
    }
}

fn status(status: u16, body: &str) -> Reply {
    Ok(Response {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.as_bytes().to_vec(),
    })
}

struct Setup {
    _dir: TestDir,
    cache: PathBuf,
    fake: Fake,
    clock: Arc<Mutex<SystemTime>>,
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl Setup {
    fn new() -> Self {
        let dir = TestDir::new();
        Self {
            cache: dir.0.join("cache"),
            _dir: dir,
            fake: Fake::default(),
            clock: Arc::new(Mutex::new(SystemTime::UNIX_EPOCH + 1_000_000 * HOUR)),
        }
    }

    fn reply(&self, reply: Reply) {
        self.fake.replies.lock().unwrap().push_back(reply);
    }

    fn client(&self, offline: bool) -> Client {
        let clock = Arc::clone(&self.clock);
        let cache = Cache::new(CacheLocation::Flag(self.cache.clone()))
            .with_clock(move || *clock.lock().unwrap());
        Client::with_transport(Box::new(self.fake.clone()), offline)
            .with_sleep(|_| {})
            .with_cache(cache)
    }

    fn fetch(&self, offline: bool) -> Result<(KevCatalog, hullmark_core::net::Fetched), Error> {
        kev::fetch(&self.client(offline))
    }

    fn advance(&self, by: Duration) {
        *self.clock.lock().unwrap() += by;
    }

    fn requests(&self) -> usize {
        self.fake.sent.lock().unwrap().len()
    }
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
fn expected() -> KevCatalog {
    KevCatalog::from_json_bytes(CATALOG.as_bytes()).unwrap()
}

#[test]
fn downloads_once_and_reuses_the_cache_for_a_day() {
    let s = Setup::new();
    s.reply(status(200, &CATALOG));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog, expected());
    assert_eq!(fetched.origin, Origin::Network);
    assert!(fetched.cache_error.is_none());
    assert!(fetched.response.body.is_empty());
    let sent = s.fake.sent.lock().unwrap()[0].clone();
    assert_eq!(sent.url, KEV_URL);
    assert_eq!(sent.max_response_size, MAX_KEV_SIZE);
    assert!(sent.body.is_empty());

    // Within 24 hours: from the cache, no request.
    s.advance(23 * HOUR);
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog, expected());
    assert!(matches!(
        fetched.origin,
        Origin::Cache { expired: false, .. }
    ));
    assert_eq!(s.requests(), 1);
    assert!(catalog.known_exploited(["CVE-2021-44228"]).is_some());
}

#[test]
fn offline_mode_uses_the_cache_of_any_age() {
    let s = Setup::new();
    s.reply(status(200, &CATALOG));
    s.fetch(false).unwrap();
    s.advance(30 * HOUR);
    let (catalog, fetched) = s.fetch(true).unwrap();
    assert_eq!(catalog, expected());
    assert_eq!(
        fetched.origin,
        Origin::Cache {
            age: 30 * HOUR,
            expired: true,
            source: CacheSource::Flag,
        }
    );
    assert_eq!(s.requests(), 1);
    assert_eq!(
        cache_warnings("www.cisa.gov", &fetched, Some(OfflineSource::Flag)),
        [
            "using cached data from www.cisa.gov that is 30 hours old (offline mode from --offline; cache directory from --cache-dir)"
        ]
    );
    let found = catalog
        .known_exploited(["GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"])
        .unwrap();
    assert_eq!(found.date_added.as_deref(), Some("2021-12-10"));
}

#[test]
fn offline_mode_without_cached_catalog_is_an_error() {
    let s = Setup::new();
    let err = s.fetch(true).unwrap_err();
    assert!(
        matches!(
            err,
            Error::OfflineCacheMiss {
                host: "www.cisa.gov"
            }
        ),
        "{err:?}"
    );
    let uncached = Client::with_transport(Box::new(s.fake.clone()), true);
    assert!(matches!(
        kev::fetch(&uncached),
        Err(Error::OfflineCacheMiss { .. })
    ));
    assert_eq!(s.requests(), 0);
}

#[test]
fn an_expired_cache_is_not_used_when_the_download_fails() {
    let s = Setup::new();
    s.reply(status(200, &CATALOG));
    s.fetch(false).unwrap();
    s.advance(25 * HOUR);
    for _ in 0..4 {
        s.reply(status(503, ""));
    }
    let err = s.fetch(false).unwrap_err();
    assert!(
        matches!(
            err,
            Error::HttpStatus {
                host: "www.cisa.gov",
                status: 503,
                ..
            }
        ),
        "{err:?}"
    );
    // After an expired entry, a new download replaces it.
    s.reply(status(200, &build("2026.12.02", 1497)));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(
        (catalog.catalog_version.as_deref().unwrap(), fetched.origin),
        ("2026.12.02", Origin::Network)
    );
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.02"));
}

#[test]
fn http_errors_are_reported() {
    let s = Setup::new();
    s.reply(status(404, "<html>Not Found</html>"));
    let err = s.fetch(false).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 404, .. }),
        "{err:?}"
    );
    s.reply(status(301, ""));
    assert!(matches!(
        s.fetch(false),
        Err(Error::HttpStatus { status: 301, .. })
    ));
    s.reply(Err(TransportError::TooLarge));
    let err = s.fetch(false).unwrap_err();
    assert!(
        matches!(
            err,
            Error::ResponseTooLarge {
                limit: MAX_KEV_SIZE,
                ..
            }
        ),
        "{err:?}"
    );
    s.reply(Err(TransportError::Timeout));
    assert!(matches!(s.fetch(false), Err(Error::Network { .. })));
    // Nothing was cached.
    assert!(matches!(s.fetch(true), Err(Error::OfflineCacheMiss { .. })));
}

#[test]
fn an_invalid_catalog_is_not_cached() {
    let s = Setup::new();
    s.reply(status(200, &CATALOG));
    s.fetch(false).unwrap();
    s.advance(25 * HOUR);
    s.reply(status(200, "<html>Access denied</html>"));
    let err = s.fetch(false).unwrap_err();
    assert!(matches!(err, Error::KevInvalid { .. }), "{err:?}");
    // The good catalog is still there, and still expired.
    let (catalog, fetched) = s.fetch(true).unwrap();
    assert_eq!(catalog, expected());
    assert!(matches!(
        fetched.origin,
        Origin::Cache { expired: true, .. }
    ));
}

#[test]
fn a_damaged_cached_catalog_is_downloaded_again() {
    let s = Setup::new();
    // Stored by a plain `get`, which does not check the body.
    s.reply(status(200, r#"{"catalogVersion":"1"}"#));
    let request = Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    s.client(false).get(&request).unwrap();

    let err = s.fetch(true).unwrap_err();
    assert!(matches!(err, Error::KevInvalid { .. }), "{err:?}");

    s.reply(status(200, &CATALOG));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!((catalog, fetched.origin), (expected(), Origin::Network));
    assert_eq!(s.requests(), 2);
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog, expected());

    // A cached catalog that is valid JSON but too short: the same.
    let s = Setup::new();
    s.reply(status(200, FIXTURE));
    s.client(false).get(&request).unwrap();
    let err = s.fetch(true).unwrap_err();
    assert!(err.to_string().contains("only 3 usable entries"), "{err}");
    s.reply(status(200, &CATALOG));
    assert_eq!(s.fetch(false).unwrap().0, expected());
}

#[test]
fn a_damaged_fresh_cached_catalog_is_not_used_when_the_download_fails() {
    let s = Setup::new();
    s.reply(status(200, r#"{"catalogVersion":"1"}"#));
    let request = Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    s.client(false).get(&request).unwrap();
    // The entry is fresh but rejected, so the catalog is downloaded again;
    // that fails, and the network error is reported.
    s.reply(Err(TransportError::Timeout));
    let err = s.fetch(false).unwrap_err();
    assert!(matches!(err, Error::Network { .. }), "{err:?}");
    assert_eq!(s.requests(), 2);
}

#[test]
fn a_short_catalog_is_rejected_and_not_cached() {
    let s = Setup::new();
    s.reply(status(200, &build("2026.12.01", 900)));
    let err = s.fetch(false).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid CISA KEV catalog: only 903 usable entries, fewer than the 1000 expected"
    );
    assert!(matches!(s.fetch(true), Err(Error::OfflineCacheMiss { .. })));
}

const DAY: Duration = Duration::from_secs(24 * 3600);

/// 1,349 entries: fewer than 90 % of the 1,500 in [`CATALOG`].
fn shrunk(version: &str) -> String {
    build(version, 1346)
}

fn pending(first_seen: &str) -> String {
    format!(
        "KEV catalog: a download has only 1349 usable entries, fewer than 90% of the 1500 in the cached copy, so the cached copy is used; a shorter catalog is accepted once downloads have shown it for 3 days (first seen {first_seen})"
    )
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl Setup {
    /// Caches [`CATALOG`] and lets it expire.
    fn cached(&self) {
        self.reply(status(200, &CATALOG));
        self.fetch(false).unwrap();
        self.advance(25 * HOUR);
    }

    /// Downloads `body`, which is much shorter than the cached copy and is
    /// not accepted yet: the cached copy comes back with a warning.
    fn kept(&self, body: &str, warning: &str) {
        self.reply(status(200, body));
        let (catalog, fetched) = self.fetch(false).unwrap();
        assert_eq!(catalog.entries(), expected().entries());
        assert_eq!(catalog.warnings, [warning]);
        assert!(
            matches!(fetched.origin, Origin::Cache { expired: true, .. }),
            "{:?}",
            fetched.origin
        );
        assert!(fetched.cache_error.is_none());
        assert!(fetched.response.body.is_empty());
        // The cached copy is untouched.
        let (catalog, _) = self.fetch(true).unwrap();
        assert_eq!(catalog.entries(), expected().entries());
        assert!(catalog.warnings.is_empty());
    }

    /// The names in the cache directory.
    fn files(&self) -> usize {
        std::fs::read_dir(&self.cache).unwrap().count()
    }
}

#[test]
fn a_much_shorter_download_is_not_used_at_first() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    // The catalog and the note.
    assert_eq!(s.files(), 2);
    // Every run asks again, and the note keeps its first time.
    s.advance(DAY);
    s.kept(&shrunk("2026.12.03"), &pending("24 hours ago"));
    s.advance(DAY);
    s.kept(&shrunk("2026.12.04"), &pending("2 days ago"));
    assert_eq!(s.requests(), 4);
}

#[test]
fn a_catalog_that_stays_shorter_for_3_days_is_accepted() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    s.advance(3 * DAY - Duration::from_secs(1));
    s.kept(&shrunk("2026.12.04"), &pending("2 days ago"));
    s.advance(Duration::from_secs(1));
    s.reply(status(200, &shrunk("2026.12.05")));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog.entries().len(), 1349);
    assert_eq!(
        catalog.warnings,
        [
            "KEV catalog: shrank from 1500 to 1349 entries; accepted after downloads showed the shorter catalog for 3 days"
        ]
    );
    assert_eq!(fetched.origin, Origin::Network);
    assert!(fetched.cache_error.is_none());
    // It replaced the cached copy, and the note is gone.
    assert_eq!(s.files(), 1);
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.05"));
    assert!(catalog.warnings.is_empty());
}

#[test]
fn a_download_that_is_not_much_shorter_ends_the_wait() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    s.advance(DAY);
    // 1,350 entries are accepted at once and remove the note.
    s.reply(status(200, &build("2026.12.03", 1347)));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog.entries().len(), 1350);
    assert!(catalog.warnings.is_empty());
    assert_eq!(fetched.origin, Origin::Network);
    assert_eq!(s.files(), 1);

    // A later shrink waits 3 days from its own first sight.
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    s.advance(DAY);
    s.reply(status(200, &build("2026.12.03", 1497)));
    s.fetch(false).unwrap();
    s.advance(3 * DAY);
    s.kept(&shrunk("2026.12.06"), &pending("just now"));
}

#[test]
fn a_further_shrink_starts_the_wait_again() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    s.advance(3 * DAY);
    // 1,200 entries: fewer than 90 % of the 1,349 noted.
    let shorter = build("2026.12.05", 1197);
    let warning = pending("just now").replace("only 1349", "only 1200");
    s.kept(&shorter, &warning);
    s.advance(3 * DAY);
    s.reply(status(200, &shorter));
    let (catalog, _) = s.fetch(false).unwrap();
    assert_eq!(catalog.entries().len(), 1200);
    assert_eq!(
        catalog.warnings,
        [
            "KEV catalog: shrank from 1500 to 1200 entries; accepted after downloads showed the shorter catalog for 3 days"
        ]
    );
}

#[test]
fn a_note_about_another_cached_copy_is_ignored() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    // Another copy of the same size is cached by a plain `get`, which
    // leaves the note alone.
    let request = Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    s.reply(status(200, &build("2026.12.03", 1497)));
    s.client(false).get(&request).unwrap();
    s.advance(3 * DAY);
    s.reply(status(200, &shrunk("2026.12.06")));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.03"));
    assert_eq!(catalog.warnings, [pending("just now")]);
    assert!(matches!(fetched.origin, Origin::Cache { .. }));
}

#[test]
fn the_lower_limit_applies_however_long_a_short_catalog_is_served() {
    let s = Setup::new();
    s.cached();
    for _ in 0..3 {
        s.reply(status(200, &build("2026.12.02", 996)));
        let err = s.fetch(false).unwrap_err();
        assert!(matches!(err, Error::KevInvalid { .. }), "{err:?}");
        s.advance(2 * DAY);
    }
    // No note was made, and the cached copy is still there.
    assert_eq!(s.files(), 1);
    assert_eq!(s.fetch(true).unwrap().0, expected());
}

#[test]
fn offline_mode_and_fresh_data_do_not_touch_the_note() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("just now"));
    s.advance(3 * DAY);
    // Offline: the cached copy, without a warning and without a request.
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog, expected());
    assert_eq!(s.files(), 2);
    s.reply(status(200, &shrunk("2026.12.06")));
    assert_eq!(s.fetch(false).unwrap().0.entries().len(), 1349);
    assert_eq!(s.requests(), 3);
}

#[cfg(unix)]
#[test]
fn a_note_that_cannot_be_stored_is_a_cache_error() {
    use std::os::unix::fs::PermissionsExt;
    let s = Setup::new();
    s.cached();
    std::fs::set_permissions(&s.cache, std::fs::Permissions::from_mode(0o500)).unwrap();
    // The superuser can write anyway; the case cannot be tested then.
    if std::fs::write(s.cache.join("probe"), "x").is_err() {
        s.reply(status(200, &shrunk("2026.12.02")));
        let (catalog, fetched) = s.fetch(false).unwrap();
        assert_eq!(catalog.warnings, [pending("just now")]);
        assert!(matches!(fetched.origin, Origin::Cache { .. }));
        let err = fetched.cache_error.unwrap();
        assert!(matches!(err, Error::CacheIo { .. }), "{err}");
    } else {
        eprintln!("the directory stays writable (superuser?); skipping");
    }
    std::fs::set_permissions(&s.cache, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn without_a_cache_a_shorter_catalog_is_used() {
    let s = Setup::new();
    s.cached();
    // `--no-cache`: there is nothing to compare with, and the cached copy
    // stays as it was.
    s.reply(status(200, &shrunk("2026.12.02")));
    let client = Client::with_transport(Box::new(s.fake.clone()), false).with_sleep(|_| {});
    let (catalog, fetched) = kev::fetch(&client).unwrap();
    assert_eq!(
        (catalog.entries().len(), fetched.origin),
        (1349, Origin::Network)
    );
    assert!(catalog.warnings.is_empty());
    assert_eq!(s.fetch(true).unwrap().0, expected());
}

#[test]
fn warnings_come_with_cached_data_too() {
    let s = Setup::new();
    let damaged = CATALOG.replace(r#""dueDate": "2021-12-24""#, r#""dueDate": "soon""#);
    s.reply(status(200, &damaged));
    let (online, _) = s.fetch(false).unwrap();
    let (offline, _) = s.fetch(true).unwrap();
    let expected = ["KEV catalog: 1 entries have an invalid dueDate"];
    assert_eq!(
        (online.warnings, offline.warnings),
        (
            expected.map(String::from).to_vec(),
            expected.map(String::from).to_vec()
        )
    );
}

/// Downloads the real catalog: `cargo test -p hullmark-core --test kev --
/// --ignored`.
#[test]
#[ignore = "uses the network"]
fn live_catalog() {
    let (catalog, fetched) = kev::fetch(&Client::new(false)).unwrap();
    assert_eq!(fetched.origin, Origin::Network);
    assert!(catalog.entries().len() > 1000);
    assert!(catalog.warnings.is_empty(), "{:?}", catalog.warnings);
    assert!(catalog.known_exploited(["CVE-2021-44228"]).is_some());
}
