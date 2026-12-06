//! The only way `hullmark` reaches the network.
//!
//! Every request goes through [`Client::send`], which checks the URL
//! against [`ALLOWED_HOSTS`] (HTTPS on port 443 only) before anything is
//! sent, refuses all requests in offline mode, limits the size of the
//! response, and retries on HTTP 429 and 5xx with exponential backoff.
//! Redirects are never followed: a 3xx response is an error.
//!
//! The HTTP client itself sits behind the [`Transport`] trait, so tests can
//! replay recorded responses without a network.

mod ureq_transport;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::text::snippet;

/// The hosts `hullmark` may contact. See `docs/privacy.md`.
pub const ALLOWED_HOSTS: [&str; 3] = ["api.osv.dev", "www.cisa.gov", "api.github.com"];

/// The `User-Agent` header sent with every request.
pub const USER_AGENT: &str = concat!("hullmark/", env!("CARGO_PKG_VERSION"));

/// Default limit for a response body, in bytes (32 MiB).
pub const DEFAULT_MAX_RESPONSE_SIZE: u64 = 32 * 1024 * 1024;

/// Time allowed to resolve the host and set up the connection, including
/// TLS.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed for one attempt, from connecting to the end of the body.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Attempts per request, including the first one.
pub const MAX_ATTEMPTS: u32 = 4;

/// Longest wait before a retry, also when the server asks for more with
/// `Retry-After`.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Response headers kept in [`Response::headers`]; all others are dropped.
const KEPT_HEADERS: [&str; 4] = ["content-type", "etag", "last-modified", "retry-after"];

/// Longest header value kept, in bytes.
const MAX_HEADER_VALUE: usize = 256;

/// Longest URL or error text quoted in an error message, in characters.
const MAX_QUOTED_CHARS: usize = 200;

/// HTTP request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
}

/// An HTTP request to one of the [`ALLOWED_HOSTS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The method.
    pub method: Method,
    /// The full URL, starting with `https://` and an allowed host.
    pub url: String,
    /// Extra request headers. `User-Agent` is always [`USER_AGENT`].
    pub headers: Vec<(&'static str, String)>,
    /// The request body; empty for `GET`.
    pub body: Vec<u8>,
    /// Largest accepted response body, in bytes.
    pub max_response_size: u64,
}

impl Request {
    /// A `GET` request that accepts JSON.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: vec![("accept", "application/json".to_owned())],
            body: Vec::new(),
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    /// A `POST` request with a JSON body that accepts JSON.
    pub fn post_json(url: impl Into<String>, body: Vec<u8>) -> Self {
        let mut request = Self::get(url);
        request.method = Method::Post;
        request
            .headers
            .push(("content-type", "application/json".to_owned()));
        request.body = body;
        request
    }

    /// Sets the largest accepted response body, in bytes.
    #[must_use]
    pub fn with_max_response_size(mut self, max: u64) -> Self {
        self.max_response_size = max;
        self
    }
}

/// An HTTP response. The body and header values are untrusted input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Selected headers (`content-type`, `etag`, `last-modified`,
    /// `retry-after`) with lowercase names; values are cut to 256 bytes.
    pub headers: Vec<(String, String)>,
    /// The body, at most [`Request::max_response_size`] bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of a header kept in [`Response::headers`]; `name` is
    /// lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Why a [`Transport`] could not complete a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// A connection or request timeout expired.
    Timeout,
    /// The response body is larger than [`Request::max_response_size`].
    TooLarge,
    /// Any other failure (DNS, connection, TLS, protocol), described in a
    /// short text that may quote the server and is escaped before display.
    Other(String),
}

/// Sends one HTTP request without retries or redirects.
///
/// Implementations read at most `max_response_size + 1` bytes of the body
/// and keep only the headers listed in [`Response::headers`]. They are
/// called only by [`Client`], after the URL has been checked.
pub trait Transport {
    /// Sends `request` and returns the response, whatever its status.
    ///
    /// # Errors
    /// See [`TransportError`].
    fn send(&self, request: &Request) -> std::result::Result<Response, TransportError>;
}

/// The network client: allow-list, offline mode, size limit and retries.
pub struct Client {
    transport: Box<dyn Transport>,
    offline: bool,
    sleep: Box<dyn Fn(Duration)>,
}

impl Client {
    /// A client that uses HTTPS with rustls, certificates checked against
    /// the operating system's trust store, the timeouts above and any proxy
    /// set in `HTTPS_PROXY`/`ALL_PROXY`. With `offline`, every request
    /// fails before anything is sent.
    pub fn new(offline: bool) -> Self {
        Self::with_transport(
            Box::new(ureq_transport::UreqTransport::new(
                CONNECT_TIMEOUT,
                REQUEST_TIMEOUT,
            )),
            offline,
        )
    }

    /// A client with another transport, for example recorded responses in
    /// tests.
    pub fn with_transport(transport: Box<dyn Transport>, offline: bool) -> Self {
        Self {
            transport,
            offline,
            sleep: Box::new(std::thread::sleep),
        }
    }

    /// Replaces the function that waits between attempts (by default
    /// [`std::thread::sleep`]), so tests do not wait.
    #[must_use]
    pub fn with_sleep(mut self, sleep: impl Fn(Duration) + 'static) -> Self {
        self.sleep = Box::new(sleep);
        self
    }

    /// Whether the client refuses all requests.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Sends `request` and returns a response with a 2xx status.
    ///
    /// HTTP 429 and 5xx are retried up to [`MAX_ATTEMPTS`] times in total,
    /// waiting 1, 2, 4 ... seconds plus up to 50 % random jitter, or as long
    /// as a numeric `Retry-After` asks, at most [`MAX_RETRY_DELAY`].
    ///
    /// # Errors
    /// - [`Error::HostNotAllowed`] if the URL is not `https://` with an
    ///   allowed host and the default port; nothing is sent.
    /// - [`Error::OfflineCacheMiss`] in offline mode; nothing is sent.
    /// - [`Error::Network`] if the transport fails or times out.
    /// - [`Error::ResponseTooLarge`] if the body exceeds the request's
    ///   limit.
    /// - [`Error::HttpStatus`] for any other status, including redirects,
    ///   and for 429 and 5xx after the last attempt.
    pub fn send(&self, request: &Request) -> Result<Response> {
        let host = allowed_host(&request.url).ok_or_else(|| Error::HostNotAllowed {
            url: snippet(&request.url, MAX_QUOTED_CHARS),
        })?;
        if self.offline {
            return Err(Error::OfflineCacheMiss { host });
        }
        let limit = request.max_response_size;
        let mut attempt = 1;
        loop {
            let response = self.transport.send(request).map_err(|e| match e {
                TransportError::Timeout => Error::Network {
                    host,
                    reason: "timed out".to_owned(),
                },
                TransportError::TooLarge => Error::ResponseTooLarge { host, limit },
                TransportError::Other(reason) => Error::Network {
                    host,
                    reason: snippet(&reason, MAX_QUOTED_CHARS),
                },
            })?;
            if response.body.len() as u64 > limit {
                return Err(Error::ResponseTooLarge { host, limit });
            }
            let status = response.status;
            let retry = status == 429 || (500..=599).contains(&status);
            if (200..=299).contains(&status) {
                return Ok(response);
            } else if retry && attempt < MAX_ATTEMPTS {
                (self.sleep)(retry_delay(
                    attempt,
                    response.header("retry-after"),
                    random(),
                ));
                attempt += 1;
            } else {
                return Err(Error::HttpStatus { host, status });
            }
        }
    }
}

/// The allowed host of `url`, or `None` unless the URL is `https://`, an
/// allowed host in lowercase, optionally `:443`, then the end or `/` or
/// `?`. User info, other ports, fragments, backslashes, whitespace and
/// control characters are rejected.
pub fn allowed_host(url: &str) -> Option<&'static str> {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\' || c == '#')
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    ALLOWED_HOSTS.into_iter().find(|allowed| *allowed == host)
}

/// The wait before attempt `attempt + 1`: a numeric `Retry-After` in
/// seconds if given, otherwise `2^(attempt-1)` seconds plus a jitter of up
/// to half of that taken from `random`; at most [`MAX_RETRY_DELAY`].
fn retry_delay(attempt: u32, retry_after: Option<&str>, random: u64) -> Duration {
    let asked = retry_after
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok());
    let delay = match asked {
        Some(seconds) => Duration::from_secs(seconds),
        None => {
            let base_ms = 1000u64 << attempt.saturating_sub(1).min(16);
            Duration::from_millis(base_ms + random % (base_ms / 2 + 1))
        }
    };
    delay.min(MAX_RETRY_DELAY)
}

/// A random number for jitter, from the hasher keys std seeds per process.
fn random() -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(0);
    hasher.finish()
}

/// Keeps a response header if it is listed in [`KEPT_HEADERS`].
pub(crate) fn keep_header(name: &str, value: &[u8]) -> Option<(String, String)> {
    let name = name.to_ascii_lowercase();
    if !KEPT_HEADERS.contains(&name.as_str()) {
        return None;
    }
    let value = &value[..value.len().min(MAX_HEADER_VALUE)];
    Some((name, String::from_utf8_lossy(value).into_owned()))
}

#[cfg(test)]
mod tests;
