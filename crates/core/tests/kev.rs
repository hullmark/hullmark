//! Downloading the CISA KEV catalog with `kev::fetch`, through the cache,
//! with a fake transport.
#![cfg(feature = "net")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    with_ids(version, 0..extra)
}

/// Like [`build`], with the entries `CVE-2020-<10000 + i>` for `extra`.
fn with_ids(version: &str, extra: impl IntoIterator<Item = usize>) -> String {
    let entries: Vec<String> = (extra.into_iter())
        .map(|i| {
            format!(
                r#"{{"cveID":"CVE-2020-{}","dateAdded":"2020-01-01","knownRansomwareCampaignUse":"Unknown"}}"#,
                10_000 + i
            )
        })
        .collect();
    let count = entries.len() + 3;
    FIXTURE
        .replace("\"count\": 3", &format!("\"count\": {count}"))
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

fn ids(catalog: &KevCatalog) -> BTreeSet<String> {
    (catalog.entries().iter())
        .map(|e| e.cve_id.clone())
        .collect()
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

/// 1,349 entries: 151 fewer than [`CATALOG`], far over the limit of 7.
fn shrunk(version: &str) -> String {
    build(version, 1346)
}

/// The warning about [`shrunk`] while it is held back.
fn pending(cached_age: &str, first_seen: &str) -> String {
    held(
        "151 CVE IDs of the cached copy (CVE-2020-11346, CVE-2020-11347, CVE-2020-11348, CVE-2020-11349, CVE-2020-11350, CVE-2020-11351, CVE-2020-11352, CVE-2020-11353, CVE-2020-11354, CVE-2020-11355 and 141 more)",
        cached_age,
        first_seen,
    )
}

fn held(lacks: &str, cached_age: &str, first_seen: &str) -> String {
    format!(
        "KEV catalog: the download lacks {lacks}; more than 7 are not accepted at once, so the download is used together with the cached copy, which is {cached_age} old, until downloads have lacked them for 3 days (first seen {first_seen}); if hullmark runs less often than every 30 days, clear its cache instead"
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

    /// Downloads `body`, which lacks many IDs of the cached copy and is not
    /// accepted yet: the entries of both come back with a warning.
    fn kept(&self, body: &str, warning: &str) {
        self.reply(status(200, body));
        let (catalog, fetched) = self.fetch(false).unwrap();
        let download = KevCatalog::from_json_bytes(body.as_bytes()).unwrap();
        assert_eq!(ids(&catalog), &ids(&expected()) | &ids(&download));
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

    /// Downloads `body`, which replaces the cached copy, with `warnings`.
    fn accepted(&self, body: &str, warnings: &[&str]) {
        self.reply(status(200, body));
        let (catalog, fetched) = self.fetch(false).unwrap();
        assert_eq!(catalog.warnings, warnings);
        assert_eq!(fetched.origin, Origin::Network);
        assert!(fetched.cache_error.is_none());
        let stored = KevCatalog::from_json_bytes(body.as_bytes()).unwrap();
        assert_eq!(catalog.entries(), stored.entries());
        assert_eq!(self.fetch(true).unwrap().0.entries(), stored.entries());
    }

    /// The names and contents in the cache directory.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        (std::fs::read_dir(&self.cache).unwrap())
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect()
    }

    /// The number of files in the cache directory.
    fn files(&self) -> usize {
        std::fs::read_dir(&self.cache).unwrap().count()
    }
}

#[test]
fn a_download_that_lacks_many_ids_is_not_used_at_first() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    // The catalog and the note.
    assert_eq!(s.files(), 2);
    // Every run asks again, and the note keeps its first time.
    s.advance(DAY);
    s.kept(&shrunk("2026.12.03"), &pending("2 days", "24 hours ago"));
    s.advance(DAY);
    s.kept(&shrunk("2026.12.04"), &pending("3 days", "2 days ago"));
    assert_eq!(s.requests(), 4);
}

#[test]
fn a_download_that_lacks_many_ids_for_3_days_is_accepted() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    s.advance(3 * DAY - Duration::from_secs(1));
    s.kept(&shrunk("2026.12.04"), &pending("4 days", "2 days ago"));
    s.advance(Duration::from_secs(1));
    s.accepted(
        &shrunk("2026.12.05"),
        &["KEV catalog: the download lacks 151 CVE IDs of the cached copy (CVE-2020-11346, CVE-2020-11347, CVE-2020-11348, CVE-2020-11349, CVE-2020-11350, CVE-2020-11351, CVE-2020-11352, CVE-2020-11353, CVE-2020-11354, CVE-2020-11355 and 141 more); it was accepted because such a download was first seen 3 days ago"],
    );
    // It replaced the cached copy, and the note is gone.
    assert_eq!(s.files(), 1);
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.05"));
    assert!(catalog.warnings.is_empty());
}

#[test]
fn a_few_missing_ids_are_accepted_with_a_warning() {
    let s = Setup::new();
    s.cached();
    s.accepted(
        &with_ids("2026.12.02", 1..1497),
        &["KEV catalog: the download lacks 1 CVE ID of the cached copy (CVE-2020-10000); it was accepted"],
    );
    // Only the run that downloads warns.
    assert!(s.fetch(false).unwrap().0.warnings.is_empty());

    // Exactly the limit for 1,500 entries.
    let s = Setup::new();
    s.cached();
    s.accepted(
        &with_ids("2026.12.02", 7..1497),
        &["KEV catalog: the download lacks 7 CVE IDs of the cached copy (CVE-2020-10000, CVE-2020-10001, CVE-2020-10002, CVE-2020-10003, CVE-2020-10004, CVE-2020-10005, CVE-2020-10006); it was accepted"],
    );

    // New IDs alone give no warning and no note.
    let s = Setup::new();
    s.cached();
    s.accepted(&build("2026.12.02", 1600), &[]);
    assert_eq!(s.files(), 1);
}

const LACKS_8: &str = "8 CVE IDs of the cached copy (CVE-2020-10000, CVE-2020-10001, CVE-2020-10002, CVE-2020-10003, CVE-2020-10004, CVE-2020-10005, CVE-2020-10006, CVE-2020-10007)";

#[test]
fn one_more_than_the_limit_is_held_back_also_with_other_ids_added() {
    let s = Setup::new();
    s.cached();
    s.kept(
        &with_ids("2026.12.02", 8..1497),
        &held(LACKS_8, "25 hours", "just now"),
    );

    // Eight made-up entries keep the size of the catalog.
    let s = Setup::new();
    s.cached();
    let swapped = with_ids("2026.12.02", (8..1497).chain(5000..5008));
    s.kept(&swapped, &held(LACKS_8, "25 hours", "just now"));
}

#[test]
fn removals_add_up_over_several_downloads() {
    let s = Setup::new();
    s.cached();
    let mut last = 0;
    for (day, first) in [3, 5, 7].into_iter().enumerate() {
        s.reply(status(
            200,
            &with_ids(&format!("2026.12.0{day}"), first..1498),
        ));
        let (catalog, fetched) = s.fetch(false).unwrap();
        assert_eq!(fetched.origin, Origin::Network);
        assert!(catalog.warnings[0].contains(&format!("lacks {} CVE IDs", first - last)));
        last = first;
        s.advance(DAY);
        // A download without a removal does not reset the count.
        s.accepted(&with_ids("2026.12.09", first..1498), &[]);
        s.advance(DAY);
    }
    // One more: eight in total.
    let next = with_ids("2026.12.10", 8..1498);
    let warning = |first_seen, age| {
        held(
            "1 CVE ID of the cached copy (CVE-2020-10007), after 7 removed by earlier downloads",
            age,
            first_seen,
        )
    };
    let check = |warning: String| {
        s.reply(status(200, &next));
        let (catalog, fetched) = s.fetch(false).unwrap();
        assert_eq!(catalog.warnings, [warning]);
        assert!(catalog.get("CVE-2020-10007").is_some());
        assert!(matches!(fetched.origin, Origin::Cache { .. }));
    };
    check(warning("just now", "24 hours"));
    s.advance(2 * DAY);
    check(warning("2 days ago", "3 days"));
    s.advance(DAY);
    s.accepted(
        &next,
        &["KEV catalog: the download lacks 1 CVE ID of the cached copy (CVE-2020-10007); it was accepted because such a download was first seen 3 days ago"],
    );
    // The count starts again.
    assert_eq!(s.files(), 1);
    s.advance(DAY);
    s.reply(status(200, &with_ids("2026.12.14", 15..1498)));
    assert_eq!(s.fetch(false).unwrap().1.origin, Origin::Network);
}

#[test]
fn removals_that_came_back_or_are_over_30_days_old_do_not_count() {
    // Seven IDs go and come back, then seven others go.
    let s = Setup::new();
    s.cached();
    s.reply(status(200, &with_ids("2026.12.02", 7..1497)));
    s.fetch(false).unwrap();
    s.advance(DAY);
    s.accepted(&CATALOG, &[]);
    assert_eq!(s.files(), 1);
    s.advance(DAY);
    s.reply(status(200, &with_ids("2026.12.04", 0..1490)));
    assert_eq!(s.fetch(false).unwrap().1.origin, Origin::Network);

    // Seven IDs go, and after a while one more.
    for (wait, origin_is_network) in [(30 * DAY, false), (30 * DAY + HOUR, true)] {
        let s = Setup::new();
        s.cached();
        s.reply(status(200, &with_ids("2026.12.02", 7..1497)));
        s.fetch(false).unwrap();
        s.advance(wait);
        s.reply(status(200, &with_ids("2027.01.02", 8..1497)));
        let (_, fetched) = s.fetch(false).unwrap();
        assert_eq!(fetched.origin == Origin::Network, origin_is_network);
    }
}

#[test]
fn downloads_without_a_removal_do_not_prolong_the_count() {
    let s = Setup::new();
    s.cached();
    let seven_gone = with_ids("2026.12.02", 7..1497);
    s.reply(status(200, &seven_gone));
    s.fetch(false).unwrap();
    for _ in 0..4 {
        s.advance(8 * DAY);
        s.accepted(&seven_gone, &[]);
    }
    s.advance(DAY);
    s.accepted(
        &with_ids("2027.01.05", 8..1497),
        &["KEV catalog: the download lacks 1 CVE ID of the cached copy (CVE-2020-10007); it was accepted"],
    );
}

#[test]
fn made_up_entries_do_not_raise_the_limit() {
    let s = Setup::new();
    s.cached();
    let padding = 20_000..68_000;
    s.accepted(
        &with_ids("2026.12.02", (0..1497).chain(padding.clone())),
        &[],
    );
    s.advance(DAY);
    s.reply(status(
        200,
        &with_ids("2026.12.03", (11..1497).chain(padding)),
    ));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert!(matches!(fetched.origin, Origin::Cache { .. }));
    assert!(catalog.warnings[0].contains("lacks 11 CVE IDs"));
    assert!(catalog.warnings[0].contains("more than 10 are not accepted"));
    assert!(ids(&catalog).is_superset(&ids(&expected())));
}

#[test]
fn two_inflated_catalogs_do_not_push_out_real_ids() {
    // Real entries, and 48,500 made-up ones that sort before them.
    let inflated = |year: u16, real: std::ops::Range<usize>| {
        let made_up: String = (10_000..58_500)
            .map(|n| format!(r#"{{"cveID":"CVE-{year}-{n}","dateAdded":"2020-01-01"}},"#))
            .collect();
        with_ids("2026.12.02", real).replacen(
            "\"vulnerabilities\": [",
            &format!("\"vulnerabilities\": [{made_up}"),
            1,
        )
    };
    let parse = |body: &str| ids(&KevCatalog::from_json_bytes(body.as_bytes()).unwrap());
    let s = Setup::new();
    s.cached();
    let first = inflated(1999, 0..1497);
    s.reply(status(200, &first));
    assert_eq!(s.fetch(false).unwrap().1.origin, Origin::Network);
    s.advance(DAY);
    // Other made-up entries, and 242 real ones are gone.
    let second = inflated(1998, 242..1497);
    s.reply(status(200, &second));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert!(matches!(fetched.origin, Origin::Cache { .. }));
    assert_eq!(ids(&catalog), &parse(&first) | &parse(&second));
    assert!(ids(&catalog).is_superset(&ids(&expected())));
}

#[test]
fn a_changed_download_does_not_hide_ids_of_the_next_real_one() {
    let s = Setup::new();
    s.cached();
    // 7 IDs are replaced with 20 made-up ones and accepted.
    s.reply(status(
        200,
        &with_ids("2026.12.02", (7..1497).chain(5000..5020)),
    ));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(fetched.origin, Origin::Network);
    assert!(catalog.get("CVE-2020-10000").is_none());
    // The real catalog, with a new entry, lacks the 20: it is held back,
    // but all its entries are used.
    let real = build("2026.12.03", 1498);
    let real_ids = ids(&KevCatalog::from_json_bytes(real.as_bytes()).unwrap());
    for _ in 0..3 {
        s.advance(DAY);
        let before = s.fetch(true).unwrap().0;
        s.reply(status(200, &real));
        let (catalog, fetched) = s.fetch(false).unwrap();
        assert!(matches!(fetched.origin, Origin::Cache { .. }));
        assert!(ids(&catalog).is_superset(&real_ids));
        assert!(catalog.known_exploited(["CVE-2020-11497"]).is_some());
        // The cached copy is unchanged.
        assert_eq!(s.fetch(true).unwrap().0, before);
    }
    s.advance(DAY);
    s.reply(status(200, &real));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(fetched.origin, Origin::Network);
    assert_eq!(ids(&catalog), real_ids);
}

#[test]
fn a_download_without_a_usable_cached_copy_removes_the_note() {
    for damaged in [false, true] {
        let s = Setup::new();
        s.cached();
        let catalog_file = s.snapshot().into_keys().next().unwrap();
        s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
        assert_eq!(s.files(), 2);
        if damaged {
            let request = Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
            s.reply(status(200, "{}"));
            s.client(false).get(&request).unwrap();
        } else {
            std::fs::remove_file(&catalog_file).unwrap();
        }
        s.accepted(&shrunk("2026.12.03"), &[]);
        assert_eq!(s.snapshot().into_keys().collect::<Vec<_>>(), [catalog_file]);
    }
}

/// Puts a directory in place of the cached catalog while it is being
/// downloaded, so that it cannot be stored but the note can.
struct BlockCatalog {
    catalog_file: PathBuf,
    body: String,
}

// Test helper: a failure here must fail the calling test.
#[allow(clippy::unwrap_used)]
impl Transport for BlockCatalog {
    fn send(&self, _: &Request, _: Duration) -> Reply {
        std::fs::remove_file(&self.catalog_file).unwrap();
        std::fs::create_dir(&self.catalog_file).unwrap();
        status(200, &self.body)
    }
}

#[test]
fn an_accepted_download_that_cannot_be_stored_leaves_the_note() {
    // One download changes the note, the other one would remove it.
    for body in [with_ids("2026.12.03", 7..1497), CATALOG.clone()] {
        let s = Setup::new();
        s.cached();
        let catalog_file = s.snapshot().into_keys().next().unwrap();
        s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
        let mut note = s.snapshot();
        note.remove(&catalog_file);
        assert_eq!(note.len(), 1);

        let clock = Arc::clone(&s.clock);
        let cache = Cache::new(CacheLocation::Flag(s.cache.clone()))
            .with_clock(move || *clock.lock().unwrap());
        let transport = BlockCatalog {
            catalog_file: catalog_file.clone(),
            body,
        };
        let client = Client::with_transport(Box::new(transport), false).with_cache(cache);
        let (_, fetched) = kev::fetch(&client).unwrap();
        assert_eq!(fetched.origin, Origin::Network);
        assert!(matches!(fetched.cache_error, Some(Error::CacheIo { .. })));
        std::fs::remove_dir(&catalog_file).unwrap();
        assert_eq!(s.snapshot(), note);
    }
}

#[test]
fn a_wait_of_more_than_30_days_starts_again() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    s.advance(30 * DAY + Duration::from_secs(1));
    s.kept(&shrunk("2027.01.02"), &pending("31 days", "just now"));
    s.advance(3 * DAY);
    s.reply(status(200, &shrunk("2027.01.05")));
    assert_eq!(s.fetch(false).unwrap().1.origin, Origin::Network);
}

#[test]
fn a_download_with_the_missing_ids_ends_the_wait() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    s.advance(DAY);
    s.accepted(&CATALOG, &[]);
    assert_eq!(s.files(), 1);
    // A later one waits 3 days from its own first sight.
    s.advance(3 * DAY);
    s.kept(&shrunk("2026.12.06"), &pending("3 days", "just now"));
}

#[test]
fn a_wait_that_ends_keeps_the_count_of_earlier_removals() {
    let s = Setup::new();
    s.cached();
    let seven_gone = with_ids("2026.12.02", 7..1497);
    s.reply(status(200, &seven_gone));
    s.fetch(false).unwrap();
    s.advance(DAY);
    let more_gone = with_ids("2026.12.03", 20..1497);
    s.reply(status(200, &more_gone));
    assert!(matches!(
        s.fetch(false).unwrap().1.origin,
        Origin::Cache { .. }
    ));
    s.accepted(&seven_gone, &[]);
    s.advance(DAY);
    s.reply(status(200, &with_ids("2026.12.04", 8..1497)));
    let (catalog, _) = s.fetch(false).unwrap();
    assert!(
        catalog.warnings[0].contains("after 7 removed by earlier downloads"),
        "{:?}",
        catalog.warnings
    );
}

#[test]
fn a_download_that_lacks_many_other_ids_starts_the_wait_again() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    s.advance(3 * DAY);
    // 8 IDs that the first download still had are gone too.
    let further = build("2026.12.05", 1338);
    let warning = held(
        "159 CVE IDs of the cached copy (CVE-2020-11338, CVE-2020-11339, CVE-2020-11340, CVE-2020-11341, CVE-2020-11342, CVE-2020-11343, CVE-2020-11344, CVE-2020-11345, CVE-2020-11346, CVE-2020-11347 and 149 more)",
        "4 days",
        "just now",
    );
    s.kept(&further, &warning);
    s.advance(3 * DAY);
    // 7 others are within the limit.
    s.reply(status(200, &build("2026.12.08", 1331)));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog.entries().len(), 1334);
    assert_eq!(fetched.origin, Origin::Network);
}

#[test]
fn a_note_about_another_cached_copy_is_ignored() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    // Another copy with the same IDs is cached by a plain `get`, which
    // leaves the note alone.
    let request = Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    s.reply(status(200, &build("2026.12.03", 1497)));
    s.client(false).get(&request).unwrap();
    s.advance(3 * DAY);
    s.reply(status(200, &shrunk("2026.12.06")));
    let (catalog, fetched) = s.fetch(false).unwrap();
    assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.03"));
    assert_eq!(catalog.warnings, [pending("3 days", "just now")]);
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
fn offline_mode_and_no_cache_do_not_touch_the_cache() {
    let s = Setup::new();
    s.cached();
    s.kept(&shrunk("2026.12.02"), &pending("25 hours", "just now"));
    s.advance(3 * DAY);
    let before = s.snapshot();
    assert_eq!(before.len(), 2);
    // Offline: the cached copy, without a warning and without a request.
    let (catalog, _) = s.fetch(true).unwrap();
    assert_eq!(catalog, expected());
    assert_eq!(s.snapshot(), before);
    // `--no-cache`: there is nothing to compare with.
    s.reply(status(200, &shrunk("2026.12.05")));
    let client = Client::with_transport(Box::new(s.fake.clone()), false).with_sleep(|_| {});
    let (catalog, fetched) = kev::fetch(&client).unwrap();
    assert_eq!(
        (catalog.entries().len(), fetched.origin),
        (1349, Origin::Network)
    );
    assert!(catalog.warnings.is_empty());
    assert_eq!(s.snapshot(), before);
    // The wait went on meanwhile.
    s.reply(status(200, &shrunk("2026.12.06")));
    assert_eq!(s.fetch(false).unwrap().0.entries().len(), 1349);
    assert_eq!(s.requests(), 4);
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
        assert_eq!(catalog.warnings, [pending("25 hours", "just now")]);
        assert!(matches!(fetched.origin, Origin::Cache { .. }));
        let err = fetched.cache_error.unwrap();
        assert!(matches!(err, Error::CacheIo { .. }), "{err}");
    } else {
        eprintln!("the directory stays writable (superuser?); skipping");
    }
    std::fs::set_permissions(&s.cache, std::fs::Permissions::from_mode(0o700)).unwrap();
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
