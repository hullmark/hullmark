use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::*;

type Reply = std::result::Result<Response, TransportError>;

/// Replays canned replies and records the requests it was given.
#[derive(Default)]
struct Recorded {
    replies: Mutex<VecDeque<Reply>>,
    sent: Mutex<Vec<Request>>,
    timeouts: Mutex<Vec<Duration>>,
}

struct Fake(Arc<Recorded>);

impl Transport for Fake {
    // Test helper: running out of replies must fail the calling test.
    #[allow(clippy::panic)]
    fn send(&self, request: &Request, timeout: Duration) -> Reply {
        self.0.sent.lock().unwrap().push(request.clone());
        self.0.timeouts.lock().unwrap().push(timeout);
        match self.0.replies.lock().unwrap().pop_front() {
            Some(reply) => reply,
            None => panic!("unexpected request to {}", request.url),
        }
    }
}

struct Setup {
    client: Client,
    recorded: Arc<Recorded>,
    sleeps: Arc<Mutex<Vec<Duration>>>,
}

/// A client over [`Fake`] with a fake clock: sleeping moves it forward, and
/// so does every transport call, by `per_call`.
fn setup_timed(replies: Vec<Reply>, offline: bool, per_call: Duration) -> Setup {
    let recorded = Arc::new(Recorded {
        replies: Mutex::new(replies.into()),
        ..Recorded::default()
    });
    let sleeps = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&sleeps);
    let base = Instant::now();
    let (slept, calls) = (Arc::clone(&sleeps), Arc::clone(&recorded));
    let client = Client::with_transport(Box::new(Fake(Arc::clone(&recorded))), offline)
        .with_sleep(move |d| log.lock().unwrap().push(d))
        .with_clock(move || {
            let slept: Duration = slept.lock().unwrap().iter().sum();
            let n = u32::try_from(calls.sent.lock().unwrap().len()).unwrap();
            base + slept + per_call * n
        });
    Setup {
        client,
        recorded,
        sleeps,
    }
}

fn setup(replies: Vec<Reply>, offline: bool) -> Setup {
    setup_timed(replies, offline, Duration::ZERO)
}

fn status(status: u16) -> Reply {
    Ok(Response {
        status,
        headers: Vec::new(),
        body: b"{}".to_vec(),
    })
}

fn with_header(status: u16, name: &str, value: &str) -> Reply {
    Ok(Response {
        status,
        headers: vec![(name.to_owned(), value.to_owned())],
        body: Vec::new(),
    })
}

const OSV: &str = "https://api.osv.dev/v1/querybatch";

#[test]
fn allowed_hosts_only_over_https() {
    for (url, host) in [
        ("https://api.osv.dev/v1/query", "api.osv.dev"),
        ("https://api.osv.dev", "api.osv.dev"),
        ("https://api.osv.dev:443/v1/vulns/X", "api.osv.dev"),
        ("https://api.osv.dev?x=1", "api.osv.dev"),
        (
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "www.cisa.gov",
        ),
        ("https://api.github.com/advisories", "api.github.com"),
    ] {
        assert_eq!(allowed_host(url), Some(host), "{url}");
    }
    for url in [
        "http://api.osv.dev/v1/query",
        "HTTPS://api.osv.dev/",
        "https://API.OSV.DEV/",
        "https://api.osv.dev:8443/",
        "https://api.osv.dev:443:443/",
        "https://api.osv.dev./",
        "https://api.osv.dev.example.com/",
        "https://example.com/api.osv.dev",
        "https://user@api.osv.dev/",
        "https://api.osv.dev@example.com/",
        "https://api.osv.dev\\@example.com/",
        "https://api.osv.dev#@example.com/",
        "https://api.osv.dev /",
        "https://api.osv.dev\n/",
        "https://osv.dev/",
        "https://cisa.gov/",
        "https://[::1]/",
        "file:///etc/passwd",
        "api.osv.dev/v1/query",
        "",
    ] {
        assert_eq!(allowed_host(url), None, "{url:?}");
    }
}

#[test]
fn other_hosts_are_refused_before_sending() {
    let s = setup(Vec::new(), false);
    for url in [
        "https://example.com/",
        "http://api.osv.dev/v1/query",
        "https://api.osv.dev:8080/",
    ] {
        let err = s.client.send(&Request::get(url)).unwrap_err();
        assert!(matches!(err, Error::HostNotAllowed { .. }), "{err}");
    }
    assert!(s.recorded.sent.lock().unwrap().is_empty());
}

#[test]
fn refused_url_is_escaped_and_shortened() {
    let s = setup(Vec::new(), false);
    let url = format!("https://example.com/\u{1b}[2J{}", "a".repeat(10_000));
    let err = s.client.send(&Request::get(url)).unwrap_err();
    let message = err.to_string();
    assert!(!message.contains('\u{1b}'), "{message}");
    assert!(message.len() < 400, "{}", message.len());
}

#[test]
fn success_returns_the_response() {
    let s = setup(vec![status(200)], false);
    let request = Request::post_json(OSV, b"{\"queries\":[]}".to_vec());
    let response = s.client.send(&request).unwrap();
    assert_eq!(response.body, b"{}");
    let sent = s.recorded.sent.lock().unwrap();
    assert_eq!(sent.as_slice(), &[request]);
    assert!(
        sent[0]
            .headers
            .contains(&("content-type", "application/json".to_owned()))
    );
    assert!(s.sleeps.lock().unwrap().is_empty());
}

#[test]
fn offline_sends_nothing() {
    let s = setup(Vec::new(), true);
    assert!(s.client.is_offline());
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(
            err,
            Error::OfflineCacheMiss {
                host: "api.osv.dev"
            }
        ),
        "{err}"
    );
    assert!(s.recorded.sent.lock().unwrap().is_empty());
}

#[test]
fn offline_still_rejects_other_hosts() {
    let s = setup(Vec::new(), true);
    let err = s
        .client
        .send(&Request::get("https://example.com/"))
        .unwrap_err();
    assert!(matches!(err, Error::HostNotAllowed { .. }), "{err}");
}

#[test]
fn timeout_is_a_network_error_without_retry() {
    let s = setup(vec![Err(TransportError::Timeout)], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(&err, Error::Network { host: "api.osv.dev", reason } if reason == "timed out"),
        "{err}"
    );
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 1);
}

#[test]
fn transport_errors_are_escaped_and_shortened() {
    let reason = format!("tls \u{1b}]8;;x\u{7}\n::error::{}", "b".repeat(5000));
    let s = setup(vec![Err(TransportError::Other(reason))], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    let message = err.to_string();
    assert!(!message.chars().any(char::is_control), "{message:?}");
    assert!(message.len() < 400, "{}", message.len());
}

#[test]
fn retries_429_and_5xx_then_succeeds() {
    let s = setup(
        vec![status(429), status(503), status(500), status(200)],
        false,
    );
    assert!(s.client.send(&Request::get(OSV)).is_ok());
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 4);
    let sleeps = s.sleeps.lock().unwrap();
    assert_eq!(sleeps.len(), 3);
    for (i, delay) in sleeps.iter().enumerate() {
        let base = Duration::from_secs(1 << i);
        assert!(*delay >= base && *delay <= base * 3 / 2, "{i}: {delay:?}");
    }
}

#[test]
fn gives_up_after_max_attempts() {
    let s = setup(vec![status(502); MAX_ATTEMPTS as usize], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 502, .. }),
        "{err}"
    );
    assert_eq!(s.recorded.sent.lock().unwrap().len(), MAX_ATTEMPTS as usize);
    assert_eq!(s.sleeps.lock().unwrap().len(), MAX_ATTEMPTS as usize - 1);
}

#[test]
fn honours_retry_after_up_to_the_limit() {
    let s = setup(
        vec![
            with_header(429, "retry-after", "7"),
            with_header(503, "retry-after", "60"),
            with_header(503, "retry-after", "Wed, 21 Oct 2015 07:28:00 GMT"),
            status(200),
        ],
        false,
    );
    assert!(s.client.send(&Request::get(OSV)).is_ok());
    let sleeps = s.sleeps.lock().unwrap();
    assert_eq!(sleeps[0], Duration::from_secs(7));
    assert_eq!(sleeps[1], MAX_RETRY_DELAY);
    // An HTTP date is ignored: the third wait is the backoff (4 s + jitter).
    assert!(
        sleeps[2] >= Duration::from_secs(4) && sleeps[2] <= Duration::from_secs(6),
        "{:?}",
        sleeps[2]
    );
}

#[test]
fn long_retry_after_is_not_waited_for() {
    let s = setup(vec![with_header(429, "retry-after", "61")], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(
            err,
            Error::HttpStatus {
                status: 429,
                retry_after: Some(61),
                ..
            }
        ),
        "{err}"
    );
    assert!(err.to_string().ends_with("asked to retry after 61 seconds"));
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 1);
    assert!(s.sleeps.lock().unwrap().is_empty());
    // On a status that is not retried, Retry-After is not reported.
    let s = setup(vec![with_header(404, "retry-after", "3600")], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(
            err,
            Error::HttpStatus {
                status: 404,
                retry_after: None,
                ..
            }
        ),
        "{err}"
    );
}

#[test]
fn deadline_limits_attempts_and_waits() {
    // Each attempt takes 60 s; after 60 + 1.x + 60 + 2.x + 60 s the
    // deadline has passed, so the fourth attempt is not made.
    let s = setup_timed(vec![status(503); 4], false, Duration::from_secs(60));
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 503, .. }),
        "{err}"
    );
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 3);
    assert_eq!(s.sleeps.lock().unwrap().len(), 2);
    // Each attempt gets at most the time left before the deadline.
    let timeouts = s.recorded.timeouts.lock().unwrap();
    assert_eq!(timeouts[0], REQUEST_TIMEOUT);
    let used = Duration::from_secs(120) + s.sleeps.lock().unwrap().iter().sum::<Duration>();
    assert_eq!(timeouts[2], DEADLINE - used);
}

#[test]
fn no_attempt_starts_after_the_deadline() {
    let s = setup_timed(vec![status(503)], false, DEADLINE);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(err, Error::HttpStatus { status: 503, .. }),
        "{err}"
    );
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 1);
    assert!(s.sleeps.lock().unwrap().is_empty());
}

#[test]
fn connect_errors_are_retried_once() {
    let connect = || Err(TransportError::Connect("connection refused".to_owned()));
    let s = setup(vec![connect(), status(200)], false);
    assert!(s.client.send(&Request::get(OSV)).is_ok());
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 2);
    let sleeps = s.sleeps.lock().unwrap();
    assert_eq!(sleeps.len(), 1);
    assert!(sleeps[0] >= Duration::from_secs(1) && sleeps[0] <= Duration::from_millis(1500));

    let s = setup(vec![connect(), connect()], false);
    let err = s.client.send(&Request::get(OSV)).unwrap_err();
    assert!(
        matches!(&err, Error::Network { reason, .. } if reason == "connection refused"),
        "{err}"
    );
    assert_eq!(s.recorded.sent.lock().unwrap().len(), 2);
}

#[test]
fn errors_after_sending_are_not_retried() {
    for reply in [
        Err(TransportError::Timeout),
        Err(TransportError::Other("connection reset".to_owned())),
    ] {
        let s = setup(vec![reply], false);
        assert!(s.client.send(&Request::get(OSV)).is_err());
        assert_eq!(s.recorded.sent.lock().unwrap().len(), 1);
        assert!(s.sleeps.lock().unwrap().is_empty());
    }
}

#[test]
fn reserved_request_headers_are_dropped() {
    let s = setup(vec![status(200)], false);
    let mut request = Request::get(OSV);
    for name in [
        "User-Agent",
        "host",
        "Authorization",
        "COOKIE",
        "proxy-authorization",
    ] {
        request.headers.push((name, "x".to_owned()));
    }
    request.headers.push(("if-none-match", "\"a\"".to_owned()));
    s.client.send(&request).unwrap();
    let sent = s.recorded.sent.lock().unwrap();
    assert_eq!(
        sent[0].headers,
        vec![
            ("accept", "application/json".to_owned()),
            ("if-none-match", "\"a\"".to_owned()),
        ]
    );
}

#[test]
fn client_errors_and_redirects_are_not_retried() {
    for code in [301, 302, 307, 308, 400, 401, 403, 404, 418] {
        let s = setup(
            vec![with_header(code, "location", "https://example.com/")],
            false,
        );
        let err = s.client.send(&Request::get(OSV)).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { host: "api.osv.dev", status, retry_after: None } if status == code),
            "{code}: {err}"
        );
        assert_eq!(s.recorded.sent.lock().unwrap().len(), 1, "{code}");
        assert!(s.sleeps.lock().unwrap().is_empty(), "{code}");
    }
}

#[test]
fn oversized_responses_are_rejected() {
    let big = Ok(Response {
        status: 200,
        headers: Vec::new(),
        body: vec![b' '; 11],
    });
    let s = setup(vec![big, Err(TransportError::TooLarge)], false);
    let request = Request::get(OSV).with_max_response_size(10);
    for _ in 0..2 {
        let err = s.client.send(&request).unwrap_err();
        assert!(
            matches!(err, Error::ResponseTooLarge { limit: 10, .. }),
            "{err}"
        );
    }
}

#[test]
fn retry_delay_bounds() {
    for attempt in 1..=40 {
        for random in [0, 1, u64::MAX / 2, u64::MAX] {
            let delay = retry_delay(attempt, None, random).unwrap();
            assert!(delay >= Duration::from_secs(1), "{attempt}");
            assert!(delay <= MAX_RETRY_DELAY, "{attempt}");
        }
    }
    assert_eq!(retry_delay(1, Some(60), 0), Some(MAX_RETRY_DELAY));
    assert_eq!(retry_delay(1, Some(61), 0), None);
    assert_eq!(parse_retry_after(Some(" 3 ")), Some(3));
    for bad in ["", "-1", "1.5", "99999999999999999999", "0x10"] {
        assert_eq!(parse_retry_after(Some(bad)), None, "{bad:?}");
    }
}

#[test]
fn only_listed_headers_are_kept_and_cut() {
    assert_eq!(keep_header("Set-Cookie", b"a=b"), None);
    assert_eq!(keep_header("location", b"https://example.com/"), None);
    let (name, value) = keep_header("Retry-After", &[b'9'; 1000]).unwrap();
    assert_eq!(name, "retry-after");
    assert_eq!(value.len(), MAX_HEADER_VALUE);
    let (_, value) = keep_header("etag", b"\xff\"x\"").unwrap();
    assert_eq!(value, "\u{fffd}\"x\"");
}

#[test]
fn user_agent_has_the_version() {
    assert_eq!(USER_AGENT, format!("hullmark/{}", crate::VERSION));
}

/// One live request to OSV without user data: `cargo test -- --ignored`.
#[test]
#[ignore = "uses the network"]
fn live_osv_get() {
    let client = Client::new(false);
    let response = client
        .send(&Request::get("https://api.osv.dev/v1/vulns/OSV-2020-111"))
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(response.header("content-type").is_some());
}

fn fetched(origin: Origin, cache_error: Option<Error>) -> Fetched {
    Fetched {
        response: Response::default(),
        origin,
        cache_error,
    }
}

#[test]
fn cache_warnings_show_age_and_sources_offline_only() {
    let hour = Duration::from_secs(3600);
    let cached = |age, source| Origin::Cache {
        age,
        expired: true,
        source,
    };
    let warnings = cache_warnings(
        "api.osv.dev",
        &fetched(cached(30 * hour, CacheSource::System), None),
        Some(OfflineSource::ConfigFile),
    );
    assert_eq!(
        warnings,
        [
            "using cached data from api.osv.dev that is 30 hours old (offline mode from hullmark.toml; cache directory from the system default)"
        ]
    );
    let warnings = cache_warnings(
        "www.cisa.gov",
        &fetched(cached(72 * hour, CacheSource::Flag), None),
        Some(OfflineSource::Flag),
    );
    assert!(
        warnings[0].ends_with(
            "3 days old (offline mode from --offline; cache directory from --cache-dir)"
        )
    );
    // Fresh cached data online and data from the network: no warning.
    let fresh = Origin::Cache {
        age: hour,
        expired: false,
        source: CacheSource::Flag,
    };
    let offline = Some(OfflineSource::Flag);
    assert_eq!(
        cache_warnings("api.osv.dev", &fetched(fresh, None), offline),
        [
            "using recent cached data from api.osv.dev that is 60 minutes old (offline mode from --offline; cache directory from --cache-dir)"
        ]
    );
    assert!(cache_warnings("api.osv.dev", &fetched(fresh, None), None).is_empty());
    let network = fetched(Origin::Network, None);
    assert!(cache_warnings("api.osv.dev", &network, Some(OfflineSource::Flag)).is_empty());
}

#[test]
fn cache_errors_become_escaped_warnings() {
    let err = Error::CacheIo {
        path: std::path::PathBuf::from("c\u{1b}[2J\n::error::x"),
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    };
    let warnings = cache_warnings("api.osv.dev", &fetched(Origin::Network, Some(err)), None);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].starts_with("could not use or update the cache: cache error at c"));
    assert!(!warnings[0].chars().any(char::is_control), "{warnings:?}");
}

#[test]
fn ages_are_rounded_down() {
    let cases = [
        (0, "0 minutes"),
        (60, "1 minute"),
        (119 * 60 + 59, "119 minutes"),
        (2 * 3600, "2 hours"),
        (47 * 3600 + 3599, "47 hours"),
        (48 * 3600, "2 days"),
        (u64::MAX, "213503982334601 days"),
    ];
    for (secs, text) in cases {
        assert_eq!(format_age(Duration::from_secs(secs)), text, "{secs}");
    }
}
