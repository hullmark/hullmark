//! [`Transport`] over `ureq`: blocking HTTPS with rustls and the `ring`
//! provider, certificates checked by the operating system's verifier.
//!
//! This is the only module allowed to use `ureq` (see `clippy.toml`).
// Only `disallowed_types` is expected: this module calls none of the
// disallowed methods (the agent is built from `Agent::config_builder`).
#![expect(
    clippy::disallowed_types,
    reason = "ureq is banned everywhere else so that the network is reached only \
              through `Client::send` and this transport; `expect` fails the build \
              if a renamed ureq path stops matching `clippy.toml`"
)]

use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Proxy, ProxyProtocol};

use super::{
    Method, REQUEST_TIMEOUT, Request, Response, Transport, TransportError, USER_AGENT, keep_header,
};

const SOCKS_UNSUPPORTED: &str = "SOCKS proxies are not supported; use an HTTP(S) CONNECT proxy in HTTPS_PROXY or ALL_PROXY, or unset them";

/// The proxy variables in the order `ureq::Proxy::try_from_env` reads them.
const PROXY_VARS: [&str; 6] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

pub(crate) struct UreqTransport {
    agent: Agent,
    /// Why requests are refused before connecting, if they are.
    refusal: Option<Refusal>,
}

enum Refusal {
    /// A SOCKS proxy. `ureq` without its `socks-proxy` feature would
    /// connect directly instead, so requests it would handle are refused.
    Socks(Proxy),
    /// The first proxy variable that is set cannot be parsed or is not
    /// Unicode. `ureq` would skip it and use a later one or none, so all
    /// requests are refused.
    Invalid(&'static str),
}

impl UreqTransport {
    /// A transport with the proxy from `ALL_PROXY`, `HTTPS_PROXY`,
    /// `HTTP_PROXY` (and lowercase forms) and `NO_PROXY`.
    pub(crate) fn from_env(connect_timeout: Duration) -> Self {
        match invalid_proxy_var(|name| std::env::var_os(name)) {
            Some(name) => Self::build(connect_timeout, None, Some(Refusal::Invalid(name))),
            None => Self::with_proxy(connect_timeout, Proxy::try_from_env()),
        }
    }

    /// A transport with the given proxy, or none.
    pub(crate) fn with_proxy(connect_timeout: Duration, proxy: Option<Proxy>) -> Self {
        match proxy {
            Some(p) if is_socks(p.protocol()) => {
                Self::build(connect_timeout, None, Some(Refusal::Socks(p)))
            }
            other => Self::build(connect_timeout, other, None),
        }
    }

    fn build(connect_timeout: Duration, proxy: Option<Proxy>, refusal: Option<Refusal>) -> Self {
        // rustls 0.23.48 deprecates the ring provider because it lacks
        // post-quantum key exchange. We keep ring on purpose: the only
        // alternative, aws-lc-rs, needs cmake and a much larger C build,
        // and we only fetch public data. Revisit this choice when moving
        // to rustls 0.24, which may drop the ring provider.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = Agent::config_builder()
            .tls_config(tls)
            .proxy(proxy)
            .https_only(true)
            // Redirects are returned as responses and become errors in
            // `Client::send`; following them could leave the allow-list.
            .max_redirects(0)
            // Statuses are handled in `Client::send`, with retries.
            .http_status_as_error(false)
            .user_agent(USER_AGENT)
            .timeout_resolve(Some(connect_timeout))
            .timeout_connect(Some(connect_timeout))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .build()
            .new_agent();
        Self { agent, refusal }
    }
}

/// The first proxy variable with a non-empty value, if that value is not
/// Unicode or not a proxy URL that `ureq` accepts. `get` reads a variable.
fn invalid_proxy_var(get: impl Fn(&str) -> Option<OsString>) -> Option<&'static str> {
    let (name, value) = PROXY_VARS.into_iter().find_map(|name| {
        get(name)
            .filter(|v| v.to_str().is_none_or(|v| !v.trim().is_empty()))
            .map(|v| (name, v))
    })?;
    // `ureq` reads the variables with `std::env::var` and silently skips a
    // value that is not Unicode, which would bypass the proxy.
    match value.into_string() {
        Ok(value) => Proxy::new(&value).is_err().then_some(name),
        Err(_) => Some(name),
    }
}

fn is_socks(protocol: ProxyProtocol) -> bool {
    !matches!(protocol, ProxyProtocol::Http | ProxyProtocol::Https)
}

/// Whether a request to `url` would go through the SOCKS proxy, that is,
/// `NO_PROXY` does not exempt it.
fn needs_socks(socks: &Proxy, url: &str) -> bool {
    url.parse::<ureq::http::Uri>()
        .map_or(true, |uri| !socks.is_no_proxy(&uri))
}

impl Transport for UreqTransport {
    fn send(&self, request: &Request, timeout: Duration) -> Result<Response, TransportError> {
        match &self.refusal {
            Some(Refusal::Socks(socks)) if needs_socks(socks, &request.url) => {
                return Err(TransportError::Other(SOCKS_UNSUPPORTED.to_owned()));
            }
            Some(Refusal::Invalid(name)) => {
                return Err(TransportError::Other(format!(
                    "{name} is not a valid proxy URL; fix or unset it"
                )));
            }
            _ => {}
        }
        let result = match request.method {
            Method::Get => {
                let mut builder = self.agent.get(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(*name, value);
                }
                builder
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .call()
            }
            Method::Post => {
                let mut builder = self.agent.post(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(*name, value);
                }
                builder
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .send(&request.body[..])
            }
        };
        let mut response = result.map_err(convert)?;
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| keep_header(name.as_str(), value.as_bytes()))
            .collect();
        let limit = request.max_response_size;
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(limit.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| after_sending(convert(ureq::Error::from(e))))?;
        if body.len() as u64 > limit {
            return Err(TransportError::TooLarge);
        }
        Ok(Response {
            status: response.status().as_u16(),
            headers,
            body,
        })
    }
}

fn convert(err: ureq::Error) -> TransportError {
    match err {
        ureq::Error::Timeout(_) => TransportError::Timeout,
        ureq::Error::Io(e) if e.kind() == ErrorKind::TimedOut => TransportError::Timeout,
        ureq::Error::BodyExceedsLimit(_) => TransportError::TooLarge,
        ureq::Error::RequireHttpsOnly(_) => {
            TransportError::Other("plain HTTP is not allowed (https only)".to_owned())
        }
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            TransportError::Connect(err.to_string())
        }
        // Errors that usually mean the connection was never set up. ureq
        // reports the same `Io` error from connect and from reading or
        // writing an open connection, so an unreachable host after a long
        // stall on an open connection is retried too; errors while reading
        // the body never are (`after_sending`). A reset or abort may come
        // during the TLS handshake or after the request was sent, so those
        // are not retried.
        ureq::Error::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::NetworkDown
                    | ErrorKind::AddrNotAvailable
            ) || is_lookup_failure(&e) =>
        {
            TransportError::Connect(e.to_string())
        }
        other => TransportError::Other(other.to_string()),
    }
}

/// An error while reading the body comes after the request was sent, so it
/// is never retried, whatever its kind.
fn after_sending(err: TransportError) -> TransportError {
    match err {
        TransportError::Connect(reason) => TransportError::Other(reason),
        other => other,
    }
}

/// Whether `e` is a failed DNS lookup. std has no `ErrorKind` for it: it
/// reports the `getaddrinfo` failure with this text on Unix and with a
/// `WSAHOST_NOT_FOUND`..`WSANO_DATA` code (11001-11004) on Windows.
fn is_lookup_failure(e: &std::io::Error) -> bool {
    match e.raw_os_error() {
        Some(code) => cfg!(windows) && (11001..=11004).contains(&code),
        None => e
            .to_string()
            .starts_with("failed to lookup address information"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;
    use crate::net::CONNECT_TIMEOUT;

    #[test]
    fn agent_configuration() {
        let transport = UreqTransport::with_proxy(CONNECT_TIMEOUT, None);
        let config = transport.agent.config();
        assert_eq!(config.max_redirects(), 0);
        assert!(config.https_only());
        assert!(!config.http_status_as_error());
        assert!(config.proxy().is_none());
        assert!(
            matches!(config.user_agent(), ureq::config::AutoHeaderValue::Provided(ua) if ua.as_str() == USER_AGENT)
        );
        let timeouts = config.timeouts();
        assert_eq!(timeouts.resolve, Some(CONNECT_TIMEOUT));
        assert_eq!(timeouts.connect, Some(CONNECT_TIMEOUT));
        assert_eq!(timeouts.global, Some(REQUEST_TIMEOUT));
    }

    /// A local server that accepts the connection but never answers the
    /// TLS handshake. No outside network.
    #[test]
    fn times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let transport = UreqTransport::with_proxy(Duration::from_secs(1), None);
        let started = Instant::now();
        let request = Request::get(format!("https://127.0.0.1:{port}/"));
        let result = transport.send(&request, Duration::from_millis(300));
        assert_eq!(result, Err(TransportError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(listener);
    }

    #[test]
    fn refuses_plain_http() {
        let transport = UreqTransport::with_proxy(CONNECT_TIMEOUT, None);
        let result = transport.send(&Request::get("http://127.0.0.1:9/"), REQUEST_TIMEOUT);
        assert!(
            matches!(&result, Err(TransportError::Other(reason)) if reason.contains("https only")),
            "{result:?}"
        );
    }

    #[test]
    fn refuses_socks_proxies_without_connecting() {
        for url in [
            "socks5://127.0.0.1:9",
            "socks5h://127.0.0.1:9",
            "socks4://127.0.0.1:9",
        ] {
            let proxy = Proxy::new(url).unwrap();
            let transport = UreqTransport::with_proxy(CONNECT_TIMEOUT, Some(proxy));
            assert!(transport.agent.config().proxy().is_none(), "{url}");
            let result = transport.send(
                &Request::get("https://api.osv.dev/v1/query"),
                REQUEST_TIMEOUT,
            );
            assert_eq!(
                result,
                Err(TransportError::Other(SOCKS_UNSUPPORTED.to_owned())),
                "{url}"
            );
        }
    }

    #[test]
    fn no_proxy_exempts_hosts_from_socks() {
        let proxy = Proxy::builder(ProxyProtocol::Socks5)
            .host("127.0.0.1")
            .port(9)
            .no_proxy("api.osv.dev")
            .build()
            .unwrap();
        assert!(!needs_socks(&proxy, "https://api.osv.dev/v1/query"));
        assert!(needs_socks(&proxy, "https://www.cisa.gov/"));
    }

    /// An HTTP proxy receives a CONNECT for the target host; the target is
    /// not resolved or contacted directly. No outside network.
    #[test]
    fn uses_http_connect_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            tx.send(line).unwrap();
        });
        let proxy = Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let transport = UreqTransport::with_proxy(Duration::from_secs(2), Some(proxy));
        let result = transport.send(
            &Request::get("https://api.osv.dev/v1/query"),
            Duration::from_secs(2),
        );
        assert!(result.is_err());
        let line = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(line.starts_with("CONNECT api.osv.dev:443 "), "{line:?}");
        server.join().unwrap();
    }

    #[test]
    fn invalid_proxy_settings_are_detected() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                (pairs.iter())
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| OsString::from(*v))
            }
        };
        assert_eq!(invalid_proxy_var(env(&[])), None);
        assert_eq!(
            invalid_proxy_var(env(&[("HTTPS_PROXY", "http://127.0.0.1:3128")])),
            None
        );
        assert_eq!(
            invalid_proxy_var(env(&[("https_proxy", "proxy.example:3128")])),
            None
        );
        // An empty variable is skipped, as ureq does.
        assert_eq!(
            invalid_proxy_var(env(&[("ALL_PROXY", " "), ("HTTP_PROXY", "ftp://x")])),
            Some("HTTP_PROXY")
        );
        // ureq would skip the broken ALL_PROXY and use HTTPS_PROXY.
        assert_eq!(
            invalid_proxy_var(env(&[
                ("ALL_PROXY", "socks6://127.0.0.1:9"),
                ("HTTPS_PROXY", "http://127.0.0.1:3128"),
            ])),
            Some("ALL_PROXY")
        );
    }

    /// `ureq` would skip a value that is not Unicode and go around the proxy.
    #[cfg(unix)]
    #[test]
    fn non_unicode_proxy_is_invalid() {
        use std::os::unix::ffi::OsStringExt;
        let get = |name: &str| {
            (name == "HTTPS_PROXY").then(|| OsString::from_vec(b"http://proxy\xff:3128".to_vec()))
        };
        assert_eq!(invalid_proxy_var(get), Some("HTTPS_PROXY"));
    }

    #[test]
    fn body_errors_are_not_retried() {
        let err = std::io::Error::new(ErrorKind::HostUnreachable, "unreachable");
        assert!(matches!(
            convert(ureq::Error::Io(err)),
            TransportError::Connect(_)
        ));
        let err = std::io::Error::new(ErrorKind::HostUnreachable, "unreachable");
        assert!(matches!(
            after_sending(convert(ureq::Error::from(err))),
            TransportError::Other(_)
        ));
        let err = std::io::Error::new(ErrorKind::TimedOut, "slow");
        assert_eq!(
            after_sending(convert(ureq::Error::from(err))),
            TransportError::Timeout
        );
    }

    #[test]
    fn invalid_proxy_refuses_every_request() {
        let transport =
            UreqTransport::build(CONNECT_TIMEOUT, None, Some(Refusal::Invalid("ALL_PROXY")));
        let result = transport.send(&Request::get("https://api.osv.dev/"), REQUEST_TIMEOUT);
        assert!(
            matches!(&result, Err(TransportError::Other(r)) if r.starts_with("ALL_PROXY is not a valid proxy URL")),
            "{result:?}"
        );
    }

    /// A closed local port refuses the connection: retried by the client.
    #[test]
    fn refused_connection_is_a_connect_error() {
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let transport = UreqTransport::with_proxy(CONNECT_TIMEOUT, None);
        let request = Request::get(format!("https://127.0.0.1:{port}/"));
        let result = transport.send(&request, Duration::from_secs(5));
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
    }

    #[test]
    fn errors_before_sending_are_told_apart() {
        let io = |kind, text: &str| ureq::Error::Io(std::io::Error::new(kind, text.to_owned()));
        let lookup = std::io::Error::other(
            "failed to lookup address information: Name or service not known",
        );
        for err in [
            ureq::Error::HostNotFound,
            ureq::Error::Io(lookup),
            io(ErrorKind::ConnectionRefused, "refused"),
            io(ErrorKind::NetworkUnreachable, "unreachable"),
        ] {
            assert!(matches!(convert(err), TransportError::Connect(_)));
        }
        for err in [
            io(ErrorKind::ConnectionReset, "reset"),
            io(ErrorKind::ConnectionAborted, "aborted"),
            io(ErrorKind::UnexpectedEof, "eof"),
            io(ErrorKind::Other, "something else"),
        ] {
            assert!(matches!(convert(err), TransportError::Other(_)));
        }
        assert_eq!(
            convert(io(ErrorKind::TimedOut, "slow")),
            TransportError::Timeout
        );
    }
}
