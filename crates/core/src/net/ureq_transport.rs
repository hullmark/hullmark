//! [`Transport`] over `ureq`: blocking HTTPS with rustls and the `ring`
//! provider, certificates checked by the operating system's verifier.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::{Method, Request, Response, Transport, TransportError, USER_AGENT, keep_header};

pub(crate) struct UreqTransport {
    agent: Agent,
}

impl UreqTransport {
    pub(crate) fn new(connect_timeout: Duration, request_timeout: Duration) -> Self {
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
            .https_only(true)
            // Redirects are returned as responses and become errors in
            // `Client::send`; following them could leave the allow-list.
            .max_redirects(0)
            // Statuses are handled in `Client::send`, with retries.
            .http_status_as_error(false)
            .user_agent(USER_AGENT)
            .timeout_connect(Some(connect_timeout))
            .timeout_global(Some(request_timeout))
            .build()
            .new_agent();
        Self { agent }
    }
}

impl Transport for UreqTransport {
    fn send(&self, request: &Request) -> Result<Response, TransportError> {
        let result = match request.method {
            Method::Get => {
                let mut builder = self.agent.get(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(*name, value);
                }
                builder.call()
            }
            Method::Post => {
                let mut builder = self.agent.post(&request.url);
                for (name, value) in &request.headers {
                    builder = builder.header(*name, value);
                }
                builder.send(&request.body[..])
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
            .map_err(|e| convert(ureq::Error::from(e)))?;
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
        ureq::Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => TransportError::Timeout,
        ureq::Error::BodyExceedsLimit(_) => TransportError::TooLarge,
        other => TransportError::Other(other.to_string()),
    }
}
