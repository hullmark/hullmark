use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::TcpListener;
use std::rc::Rc;
use std::time::Instant;

use super::*;

type Reply = std::result::Result<Response, TransportError>;

/// Replays canned replies and records the requests it was given.
#[derive(Default)]
struct Recorded {
    replies: RefCell<VecDeque<Reply>>,
    sent: RefCell<Vec<Request>>,
}

struct Fake(Rc<Recorded>);

impl Transport for Fake {
    // Test helper: running out of replies must fail the calling test.
    #[allow(clippy::panic)]
    fn send(&self, request: &Request) -> Reply {
        self.0.sent.borrow_mut().push(request.clone());
        match self.0.replies.borrow_mut().pop_front() {
            Some(reply) => reply,
            None => panic!("unexpected request to {}", request.url),
        }
    }
}

struct Setup {
    client: Client,
    recorded: Rc<Recorded>,
    sleeps: Rc<RefCell<Vec<Duration>>>,
}

fn setup(replies: Vec<Reply>, offline: bool) -> Setup {
    let recorded = Rc::new(Recorded {
        replies: RefCell::new(replies.into()),
        sent: RefCell::default(),
    });
    let sleeps = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&sleeps);
    let client = Client::with_transport(Box::new(Fake(Rc::clone(&recorded))), offline)
        .with_sleep(move |d| log.borrow_mut().push(d));
    Setup {
        client,
        recorded,
        sleeps,
    }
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
    assert!(s.recorded.sent.borrow().is_empty());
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
    let sent = s.recorded.sent.borrow();
    assert_eq!(sent.as_slice(), &[request]);
    assert!(
        sent[0]
            .headers
            .contains(&("content-type", "application/json".to_owned()))
    );
    assert!(s.sleeps.borrow().is_empty());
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
    assert!(s.recorded.sent.borrow().is_empty());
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
    assert_eq!(s.recorded.sent.borrow().len(), 1);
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
    assert_eq!(s.recorded.sent.borrow().len(), 4);
    let sleeps = s.sleeps.borrow();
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
    assert_eq!(s.recorded.sent.borrow().len(), MAX_ATTEMPTS as usize);
    assert_eq!(s.sleeps.borrow().len(), MAX_ATTEMPTS as usize - 1);
}

#[test]
fn honours_retry_after_up_to_the_limit() {
    let s = setup(
        vec![
            with_header(429, "retry-after", "7"),
            with_header(429, "retry-after", "86400"),
            with_header(503, "retry-after", "Wed, 21 Oct 2015 07:28:00 GMT"),
            status(200),
        ],
        false,
    );
    assert!(s.client.send(&Request::get(OSV)).is_ok());
    let sleeps = s.sleeps.borrow();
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
fn client_errors_and_redirects_are_not_retried() {
    for code in [301, 302, 307, 308, 400, 401, 403, 404, 418] {
        let s = setup(
            vec![with_header(code, "location", "https://example.com/")],
            false,
        );
        let err = s.client.send(&Request::get(OSV)).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { host: "api.osv.dev", status } if status == code),
            "{code}: {err}"
        );
        assert_eq!(s.recorded.sent.borrow().len(), 1, "{code}");
        assert!(s.sleeps.borrow().is_empty(), "{code}");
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
            let delay = retry_delay(attempt, None, random);
            assert!(delay >= Duration::from_secs(1), "{attempt}");
            assert!(delay <= MAX_RETRY_DELAY, "{attempt}");
        }
    }
    assert_eq!(retry_delay(1, Some(" 3 "), 0), Duration::from_secs(3));
    for bad in ["", "-1", "1.5", "99999999999999999999", "0x10"] {
        let delay = retry_delay(1, Some(bad), 0);
        assert_eq!(delay, Duration::from_secs(1), "{bad:?}");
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

/// The real transport times out against a local server that accepts the
/// connection but never answers the TLS handshake. No outside network.
#[test]
fn ureq_transport_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let transport =
        ureq_transport::UreqTransport::new(Duration::from_secs(1), Duration::from_millis(300));
    let started = Instant::now();
    let result = transport.send(&Request::get(format!("https://127.0.0.1:{port}/")));
    assert_eq!(result, Err(TransportError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(listener);
}

/// The real transport refuses plain HTTP even if called directly.
#[test]
fn ureq_transport_refuses_http() {
    let transport = ureq_transport::UreqTransport::new(CONNECT_TIMEOUT, REQUEST_TIMEOUT);
    let result = transport.send(&Request::get("http://127.0.0.1:9/"));
    assert!(
        matches!(result, Err(TransportError::Other(_))),
        "{result:?}"
    );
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
