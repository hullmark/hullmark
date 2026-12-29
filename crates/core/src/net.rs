//! The only way `hullmark` reaches the network.
//!
//! Every request goes through [`Client::send`], which checks the URL
//! against [`ALLOWED_HOSTS`] (HTTPS on port 443 only) before anything is
//! sent, refuses all requests in offline mode, limits the size of the
//! response, and retries on HTTP 429 and 5xx with exponential backoff,
//! within an overall [`DEADLINE`]. Redirects are never followed: a 3xx
//! response is an error.
//!
//! [`Client::get`] adds the on-disk [`Cache`]: fresh entries are used
//! without a request, and in offline mode only the cache is used.
//!
//! The HTTP client itself sits behind the [`Transport`] trait, so tests can
//! replay recorded responses without a network.

pub mod cache;
mod ureq_transport;

pub use cache::{Cache, CacheLocation, CacheSource, DEFAULT_TTL};

use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::file::random;
use crate::text::{escape_for_terminal, snippet};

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

/// Longest wait before a retry. If the server asks for more with
/// `Retry-After`, the request is not retried.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Time allowed for one call of [`Client::send`]: all attempts and the
/// waits between them.
pub const DEADLINE: Duration = Duration::from_secs(180);

/// Request headers set only by the transport or never sent; [`Client::send`]
/// drops them from a [`Request`].
const RESERVED_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "host",
    "proxy-authorization",
    "user-agent",
];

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
    /// Extra request headers. `User-Agent`, `Host`, `Authorization`,
    /// `Cookie` and `Proxy-Authorization` are dropped: `User-Agent` is
    /// always [`USER_AGENT`].
    pub headers: Vec<(&'static str, String)>,
    /// The request body; empty for `GET`.
    pub body: Vec<u8>,
    /// Largest accepted response body, in bytes.
    pub max_response_size: u64,
    /// Whether a response with status 400 is returned instead of being an
    /// error, so that the caller can read why. It is never cached.
    pub accept_bad_request: bool,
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
            accept_bad_request: false,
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

    /// Sets [`Request::accept_bad_request`].
    #[must_use]
    pub fn with_bad_request_accepted(mut self) -> Self {
        self.accept_bad_request = true;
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
    /// A resolve, connection or request timeout expired.
    Timeout,
    /// The response body is larger than [`Request::max_response_size`].
    TooLarge,
    /// The connection could not be set up: DNS failure, connection refused
    /// or reset, TLS handshake failure. Retried once.
    Connect(String),
    /// Any other failure, described in a short text that may quote the
    /// server and is escaped before display.
    Other(String),
}

/// Sends one HTTP request without retries or redirects.
///
/// Implementations read at most `max_response_size + 1` bytes of the body
/// and keep only the headers listed in [`Response::headers`]. They are
/// called only by [`Client`], after the URL has been checked. They are
/// `Send + Sync`, so that one [`Client`] can serve several threads.
pub trait Transport: Send + Sync {
    /// Sends `request` and returns the response, whatever its status. The
    /// whole attempt must finish within `timeout`.
    ///
    /// # Errors
    /// See [`TransportError`].
    fn send(
        &self,
        request: &Request,
        timeout: Duration,
    ) -> std::result::Result<Response, TransportError>;
}

/// Where the response returned by [`Client::get`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// From the server just now.
    Network,
    /// From the cache, fetched `age` ago.
    Cache {
        /// Time since the response was fetched.
        age: Duration,
        /// Whether the entry is older than the time to live. It can be set
        /// in offline mode, and after [`Checked::KeepCached`].
        expired: bool,
        /// Where the cache directory came from.
        source: CacheSource,
    },
}

/// What the `parse` function of [`Client::get_checked`] decided about a
/// response.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked<T> {
    /// Use the value; a response from the network is stored in the cache.
    Store(T),
    /// Use the value, but do not store a response from the network: the
    /// cached response it was compared with stays and is returned.
    KeepCached(T),
}

impl<T> Checked<T> {
    /// The value, whatever was decided.
    pub fn into_value(self) -> T {
        match self {
            Self::Store(value) | Self::KeepCached(value) => value,
        }
    }
}

/// A response from [`Client::get`] or [`Client::get_checked`] and where it
/// came from. Its status is 2xx, or 400 with [`Request::accept_bad_request`].
#[derive(Debug)]
pub struct Fetched {
    /// The response.
    pub response: Response,
    /// Network or cache, with the age of cached data.
    pub origin: Origin,
    /// A cache problem that did not stop the request: the cache directory
    /// could not be used or the response could not be stored. The caller
    /// should show it as a warning, for example with [`cache_warnings`].
    pub cache_error: Option<Error>,
}

/// Where offline mode was turned on, for [`cache_warnings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineSource {
    /// `--offline`.
    Flag,
    /// `offline = true` in the configuration file.
    ConfigFile,
}

/// How a warning about [`Fetched::cache_error`] starts.
pub const CACHE_PROBLEM: &str = "could not use or update the cache: ";

/// How the text about cached data starts that a run online would use too,
/// because it has not expired. Show it as a note, not as a warning.
pub const RECENT_CACHE: &str = "using recent cached data from ";

/// Warnings to show for a response from [`Client::get`], escaped for the
/// terminal and without a `warning:` prefix:
/// - in offline mode (`offline` is where it was turned on) with cached
///   data, its age and where offline mode and the cache directory came
///   from, for example `using cached data from api.osv.dev that is 30
///   hours old (offline mode from --offline; cache directory from
///   --cache-dir)`. It starts with [`RECENT_CACHE`] if the data has not
///   expired;
/// - a [`Fetched::cache_error`].
///
/// Cached data outside offline mode is fresh and from a trusted directory,
/// so it gets no warning.
pub fn cache_warnings(
    host: &str,
    fetched: &Fetched,
    offline: Option<OfflineSource>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if let (
        Some(mode),
        Origin::Cache {
            age,
            expired,
            source,
        },
    ) = (offline, fetched.origin)
    {
        let mode = match mode {
            OfflineSource::Flag => "--offline",
            OfflineSource::ConfigFile => "hullmark.toml",
        };
        let source = match source {
            CacheSource::Flag => "--cache-dir",
            CacheSource::System => "the system default",
        };
        let start = if expired {
            "using cached data from "
        } else {
            RECENT_CACHE
        };
        warnings.push(format!(
            "{start}{} that is {} old (offline mode from {mode}; cache directory from {source})",
            escape_for_terminal(host),
            format_age(age)
        ));
    }
    if let Some(err) = &fetched.cache_error {
        let text = format!("{CACHE_PROBLEM}{err}");
        warnings.push(escape_for_terminal(&text));
    }
    warnings
}

/// `N minutes` below 2 hours, `N hours` below 2 days, otherwise `N days`,
/// rounded down.
pub(crate) fn format_age(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    let (n, unit) = match minutes {
        m if m < 120 => (m, "minute"),
        m if m < 48 * 60 => (m / 60, "hour"),
        m => (m / (24 * 60), "day"),
    };
    let plural = if n == 1 { "" } else { "s" };
    format!("{n} {unit}{plural}")
}

/// The network client: allow-list, offline mode, size limit, retries and
/// the optional cache. It is `Sync`: threads can share one client.
pub struct Client {
    transport: Box<dyn Transport>,
    offline: bool,
    cache: Option<Cache>,
    sleep: Box<dyn Fn(Duration) + Send + Sync>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}

impl Client {
    /// A client that uses HTTPS with rustls, certificates checked by the
    /// operating system's verifier, the timeouts above and an HTTP(S)
    /// CONNECT proxy from the first non-empty of `ALL_PROXY`, `all_proxy`,
    /// `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, unless
    /// `NO_PROXY` (or `no_proxy`) exempts the host. If that variable holds a
    /// SOCKS proxy or an invalid URL, requests fail with
    /// [`Error::Network`] without connecting, rather than bypassing the
    /// proxy. With `offline`, every request fails before anything is sent.
    pub fn new(offline: bool) -> Self {
        Self::with_transport(
            Box::new(ureq_transport::UreqTransport::from_env(CONNECT_TIMEOUT)),
            offline,
        )
    }

    /// A client with another transport, for example recorded responses in
    /// tests.
    pub fn with_transport(transport: Box<dyn Transport>, offline: bool) -> Self {
        Self {
            transport,
            offline,
            cache: None,
            sleep: Box::new(std::thread::sleep),
            clock: Box::new(Instant::now),
        }
    }

    /// Replaces the function that waits between attempts (by default
    /// [`std::thread::sleep`]), so tests do not wait.
    #[must_use]
    pub fn with_sleep(mut self, sleep: impl Fn(Duration) + Send + Sync + 'static) -> Self {
        self.sleep = Box::new(sleep);
        self
    }

    /// Replaces the clock used for the [`DEADLINE`] (by default
    /// [`Instant::now`]).
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// Uses `cache` in [`Client::get`].
    #[must_use]
    pub fn with_cache(mut self, cache: Cache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Whether the client refuses all requests.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// The cache used by [`Client::get`], if any.
    pub fn cache(&self) -> Option<&Cache> {
        self.cache.as_ref()
    }

    /// Like [`Client::send`], but through the cache.
    ///
    /// - A cached entry younger than the cache's time to live is returned
    ///   without a request.
    /// - Otherwise the request is sent; a 2xx response replaces the entry.
    ///   If the request fails, the error is returned even when an expired
    ///   entry exists: old data is never used silently.
    /// - If the cache cannot be used or the response cannot be stored, the
    ///   response from the network is still returned, with the problem in
    ///   [`Fetched::cache_error`].
    /// - In offline mode the cache is the only source, and an entry of any
    ///   age is returned with its age.
    ///
    /// Without a cache this is [`Client::send`].
    ///
    /// # Errors
    /// - [`Error::HostNotAllowed`] if the URL is not allowed; neither the
    ///   cache nor the network is used.
    /// - [`Error::OfflineCacheMiss`] in offline mode without a cached entry.
    /// - In offline mode only: [`Error::NoCacheDir`], [`Error::CacheDir`]
    ///   and [`Error::CacheIo`] if the cache directory cannot be used or a
    ///   cache file cannot be read. A damaged, unknown or foreign cache
    ///   file is not an error: it is treated as missing.
    /// - The errors of [`Client::send`].
    pub fn get(&self, request: &Request) -> Result<Fetched> {
        self.get_checked(request, |_, _| Ok(Checked::Store(())))
            .map(|((), fetched)| fetched)
    }

    /// Like [`Client::get`], but the response is checked with `parse`
    /// before it is stored or returned, and the value it returns comes
    /// with the response.
    ///
    /// A response from the network that `parse` rejects is not stored, so
    /// a damaged answer does not replace good cached data. A cached entry
    /// that `parse` rejects is fetched again, except in offline mode,
    /// where the error from `parse` is returned.
    ///
    /// The second argument of `parse` is the cached response that a
    /// response from the network is about to replace (expired, or rejected
    /// by `parse`), so that `parse` can compare the two; it is `None` for
    /// cached data, without a cache and when nothing was cached.
    ///
    /// With [`Checked::KeepCached`] for a response from the network, that
    /// response is not stored, and the returned [`Fetched`] holds the
    /// cached response it was compared with, with its age, as
    /// [`Origin::Cache`]. Without a cached response to keep, it only means
    /// that the response from the network is not stored. For cached data
    /// both variants mean the same.
    ///
    /// # Errors
    /// The errors of [`Client::get`] and those returned by `parse`.
    pub fn get_checked<T>(
        &self,
        request: &Request,
        parse: impl Fn(&Response, Option<&Response>) -> Result<Checked<T>>,
    ) -> Result<(T, Fetched)> {
        let host = allowed_host(&request.url).ok_or_else(|| Error::HostNotAllowed {
            url: snippet(&request.url, MAX_QUOTED_CHARS),
        })?;
        let uncached = |cache_error| {
            let response = self.send(request)?;
            let value = parse(&response, None)?.into_value();
            let fetched = Fetched {
                response,
                origin: Origin::Network,
                cache_error,
            };
            Ok((value, fetched))
        };
        let Some(cache) = &self.cache else {
            if self.offline {
                return Err(Error::OfflineCacheMiss { host });
            }
            return uncached(None);
        };
        let key = cache::key(request);
        let source = cache.location().source();
        let mut previous = None;
        match cache.load(&key, request.max_response_size) {
            Ok(Some((response, age))) => {
                let expired = age >= cache.ttl();
                if self.offline || !expired {
                    match parse(&response, None) {
                        Ok(value) => {
                            let origin = Origin::Cache {
                                age,
                                expired,
                                source,
                            };
                            let fetched = Fetched {
                                response,
                                origin,
                                cache_error: None,
                            };
                            return Ok((value.into_value(), fetched));
                        }
                        Err(e) if self.offline => return Err(e),
                        // Damaged cached data: ask the server again.
                        Err(_) => {}
                    }
                }
                previous = Some((response, age));
            }
            Ok(None) if self.offline => return Err(Error::OfflineCacheMiss { host }),
            Ok(None) => {}
            Err(e) if self.offline => return Err(e),
            // The cache directory is unusable: do not try to write to it.
            Err(e) => return uncached(Some(e)),
        }
        let response = self.send(request)?;
        let checked = parse(&response, previous.as_ref().map(|(p, _)| p))?;
        let (value, fetched) = match (checked, previous) {
            (Checked::KeepCached(value), Some((previous, age))) => {
                let origin = Origin::Cache {
                    age,
                    expired: age >= cache.ttl(),
                    source,
                };
                let fetched = Fetched {
                    response: previous,
                    origin,
                    cache_error: None,
                };
                (value, fetched)
            }
            (checked, _) => {
                let cache_error = match checked {
                    Checked::Store(_) => cache.store(&key, &response).err(),
                    Checked::KeepCached(_) => None,
                };
                let fetched = Fetched {
                    response,
                    origin: Origin::Network,
                    cache_error,
                };
                (checked.into_value(), fetched)
            }
        };
        Ok((value, fetched))
    }

    /// Sends `request` and returns a response with a 2xx status, or 400 with
    /// [`Request::accept_bad_request`].
    ///
    /// HTTP 429 and 5xx are retried up to [`MAX_ATTEMPTS`] times in total,
    /// waiting 1, 2, 4 ... seconds plus up to 50 % random jitter, or as long
    /// as a numeric `Retry-After` asks if that is at most
    /// [`MAX_RETRY_DELAY`]. A connection failure before the request is sent
    /// ([`TransportError::Connect`]) is retried once after about a second.
    /// Timeouts are not retried. All attempts and waits share the
    /// [`DEADLINE`]: a retry that would not start before it is not made,
    /// and each attempt gets at most the time that is left.
    ///
    /// # Errors
    /// - [`Error::HostNotAllowed`] if the URL is not `https://` with an
    ///   allowed host and the default port; nothing is sent.
    /// - [`Error::OfflineCacheMiss`] in offline mode; nothing is sent. This
    ///   method never uses the cache; see [`Client::get`].
    /// - [`Error::Network`] if the transport fails or times out.
    /// - [`Error::ResponseTooLarge`] if the body exceeds the request's
    ///   limit.
    /// - [`Error::HttpStatus`] for any other status, including redirects,
    ///   and for 429 and 5xx when no retry is left.
    pub fn send(&self, request: &Request) -> Result<Response> {
        let host = allowed_host(&request.url).ok_or_else(|| Error::HostNotAllowed {
            url: snippet(&request.url, MAX_QUOTED_CHARS),
        })?;
        if self.offline {
            return Err(Error::OfflineCacheMiss { host });
        }
        let cleaned;
        let request = if request.headers.iter().any(|(n, _)| is_reserved(n)) {
            cleaned = Request {
                headers: (request.headers.iter())
                    .filter(|(n, _)| !is_reserved(n))
                    .cloned()
                    .collect(),
                ..request.clone()
            };
            &cleaned
        } else {
            request
        };
        let limit = request.max_response_size;
        let start = (self.clock)();
        let mut attempt = 1;
        let mut connect_retried = false;
        loop {
            let elapsed = (self.clock)().saturating_duration_since(start);
            let timeout = REQUEST_TIMEOUT.min(DEADLINE.saturating_sub(elapsed));
            if timeout.is_zero() {
                return Err(transport_error(TransportError::Timeout, host, limit));
            }
            let response = match self.transport.send(request, timeout) {
                Ok(response) => response,
                Err(TransportError::Connect(reason)) if !connect_retried => {
                    connect_retried = true;
                    if self.wait(start, retry_delay(1, None, random(1))) {
                        continue;
                    }
                    return Err(transport_error(
                        TransportError::Connect(reason),
                        host,
                        limit,
                    ));
                }
                Err(e) => return Err(transport_error(e, host, limit)),
            };
            if response.body.len() as u64 > limit {
                return Err(Error::ResponseTooLarge { host, limit });
            }
            let status = response.status;
            if (200..=299).contains(&status) || (status == 400 && request.accept_bad_request) {
                return Ok(response);
            }
            let retry_after = parse_retry_after(response.header("retry-after"));
            let retryable = status == 429 || (500..=599).contains(&status);
            if retryable
                && attempt < MAX_ATTEMPTS
                && self.wait(start, retry_delay(attempt, retry_after, random(attempt)))
            {
                attempt += 1;
                continue;
            }
            // Only a wait longer than we are willing to make is reported, so
            // that the hint can tell the user to come back later.
            let too_long = |s: &u64| retryable && Duration::from_secs(*s) > MAX_RETRY_DELAY;
            return Err(Error::HttpStatus {
                host,
                status,
                retry_after: retry_after.filter(too_long),
            });
        }
    }

    /// Sleeps for `delay` and returns `true` if the next attempt can still
    /// start before the [`DEADLINE`]; otherwise returns `false` at once.
    fn wait(&self, start: Instant, delay: Option<Duration>) -> bool {
        let Some(delay) = delay else { return false };
        let elapsed = (self.clock)().saturating_duration_since(start);
        if elapsed.saturating_add(delay) >= DEADLINE {
            return false;
        }
        (self.sleep)(delay);
        true
    }
}

fn is_reserved(name: &str) -> bool {
    RESERVED_HEADERS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
}

fn transport_error(err: TransportError, host: &'static str, limit: u64) -> Error {
    match err {
        TransportError::Timeout => Error::Network {
            host,
            reason: "timed out".to_owned(),
        },
        TransportError::TooLarge => Error::ResponseTooLarge { host, limit },
        TransportError::Connect(reason) | TransportError::Other(reason) => Error::Network {
            host,
            reason: snippet(&reason, MAX_QUOTED_CHARS),
        },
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

/// A numeric `Retry-After` value in seconds; HTTP dates and anything else
/// are ignored.
fn parse_retry_after(value: Option<&str>) -> Option<u64> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
}

/// The wait before attempt `attempt + 1`: `retry_after` seconds if given,
/// otherwise `2^(attempt-1)` seconds plus a jitter of up to half of that
/// taken from `random`, at most [`MAX_RETRY_DELAY`]. `None` if the server
/// asks for a longer wait than that.
fn retry_delay(attempt: u32, retry_after: Option<u64>, random: u64) -> Option<Duration> {
    match retry_after {
        Some(seconds) => Some(Duration::from_secs(seconds)).filter(|d| *d <= MAX_RETRY_DELAY),
        None => {
            let base_ms = 1000u64 << attempt.saturating_sub(1).min(16);
            let delay = Duration::from_millis(base_ms + random % (base_ms / 2 + 1));
            Some(delay.min(MAX_RETRY_DELAY))
        }
    }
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
