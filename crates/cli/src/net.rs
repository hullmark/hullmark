//! The network client for commands that need data from the network, and
//! the one way they fetch data: [`fetch`], which prints the warnings about
//! cached data and cache problems.

use std::io::Write;

use hullmark_core::net::{Cache, Client, Request, Response, allowed_host, cache_warnings};

use crate::error::CliError;
use crate::settings::Settings;

/// A client that follows offline mode and uses the cache from the settings
/// (none with `--no-cache`).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by `vulns` and `check` once they exist")
)]
pub fn client(settings: &Settings) -> Client {
    let client = Client::new(settings.offline);
    match &settings.cache {
        Some(location) => client.with_cache(Cache::new(location.clone())),
        None => client,
    }
}

/// Fetches `request` through `client` (and its cache) and prints the
/// warnings about cached data in offline mode and about cache problems to
/// standard error, also with `--quiet`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by `vulns` and `check` once they exist")
)]
pub fn fetch(
    client: &Client,
    request: &Request,
    settings: &Settings,
) -> Result<Response, CliError> {
    fetch_to(client, request, settings, &mut std::io::stderr())
}

/// [`fetch`] with the warnings written to `out`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by `vulns` and `check` once they exist")
)]
fn fetch_to(
    client: &Client,
    request: &Request,
    settings: &Settings,
    out: &mut dyn Write,
) -> Result<Response, CliError> {
    let fetched = client.get(request)?;
    // `get` has already refused URLs without an allowed host.
    let host = allowed_host(&request.url).unwrap_or("the service");
    for warning in cache_warnings(host, &fetched, settings.offline_source) {
        // A closed standard error must not fail the command.
        let _ = writeln!(out, "warning: {warning}");
    }
    Ok(fetched.response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GlobalArgs;
    use crate::settings::resolve;
    use hullmark_core::Config;
    use hullmark_core::net::{CacheLocation, Transport, TransportError};
    use std::path::PathBuf;
    use std::time::Duration;

    const URL: &str = "https://api.osv.dev/v1/vulns/GHSA-cli";

    /// Answers every request with HTTP 200 and `{}`.
    struct Ok200;

    impl Transport for Ok200 {
        fn send(&self, _: &Request, _: Duration) -> Result<Response, TransportError> {
            Ok(Response {
                status: 200,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            })
        }
    }

    fn settings(args: GlobalArgs, file: &Config) -> Settings {
        resolve(&args, file, None).unwrap()
    }

    #[test]
    fn client_follows_the_settings() {
        let args = GlobalArgs {
            offline: true,
            cache_dir: Some(PathBuf::from("from-flag")),
            ..GlobalArgs::default()
        };
        let offline = client(&settings(args, &Config::default()));
        assert!(offline.is_offline());
        let cache = offline.cache().unwrap();
        assert_eq!(
            cache.location(),
            &CacheLocation::Flag(PathBuf::from("from-flag"))
        );
        assert_eq!(cache.ttl(), hullmark_core::net::DEFAULT_TTL);

        let args = GlobalArgs {
            no_cache: true,
            ..GlobalArgs::default()
        };
        let uncached = client(&settings(args, &Config::default()));
        assert!(uncached.cache().is_none());
        assert!(!uncached.is_offline());
    }

    #[test]
    fn fetch_prints_cache_warnings() {
        // CARGO_TARGET_TMPDIR exists only for integration tests.
        let dir = std::env::temp_dir().join(format!("hullmark-cli-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = || Cache::new(CacheLocation::Flag(dir.clone()));

        // Online, fresh data: no warning.
        let online = Client::with_transport(Box::new(Ok200), false).with_cache(cache());
        let mut out = Vec::new();
        let plain = settings(GlobalArgs::default(), &Config::default());
        let response = fetch_to(&online, &Request::get(URL), &plain, &mut out).unwrap();
        assert_eq!(response.body, b"{}");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        // The same through `fetch`, which writes to standard error.
        let response = fetch(&online, &Request::get(URL), &plain).unwrap();
        assert_eq!(response.body, b"{}");

        // Offline from the file: the age and both sources.
        let file = Config {
            offline: Some(true),
            ..Config::default()
        };
        let offline = Client::with_transport(Box::new(Ok200), true).with_cache(cache());
        let mut out = Vec::new();
        fetch_to(
            &offline,
            &Request::get(URL),
            &settings(GlobalArgs::default(), &file),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "warning: using cached data from api.osv.dev that is 0 minutes old (offline mode from hullmark.toml; cache directory from --cache-dir)\n"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // A cache problem online: the response and a warning.
        let unusable = Cache::new(CacheLocation::System).with_env(|_| None);
        let online = Client::with_transport(Box::new(Ok200), false).with_cache(unusable);
        let mut out = Vec::new();
        fetch_to(&online, &Request::get(URL), &plain, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with("warning: could not use or update the cache: cannot find"),
            "{text}"
        );
        assert_eq!(text.lines().count(), 1, "{text}");
    }
}
