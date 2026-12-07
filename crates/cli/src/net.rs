//! The network client for commands that need data from the network, and
//! the warning printed when they use cached data.

// `vulns` and `check` will be the first callers; until then only the tests
// use this module. `expect` fails the build once that changes.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "used by `vulns` and `check` once they exist")
)]

use std::time::Duration;

use hullmark_core::net::{Cache, CacheLocation, Client, Origin};

use crate::settings::Settings;

/// A client that follows `--offline` and uses the cache from the settings.
pub fn client(settings: &Settings) -> Client {
    Client::new(settings.offline).with_cache(Cache::new(settings.cache.clone()))
}

/// The warning to print when a response came from the cache in offline
/// mode or is older than the cache's time to live, for example
/// `warning: using cached data from api.osv.dev that is 30 hours old
/// (offline mode; cache directory from hullmark.toml)`. `None` for data from
/// the network and for fresh cached data outside offline mode.
pub fn cache_warning(
    host: &str,
    origin: Origin,
    offline: bool,
    location: &CacheLocation,
) -> Option<String> {
    let Origin::Cache { age, expired } = origin else {
        return None;
    };
    if !offline && !expired {
        return None;
    }
    let mode = if offline { "offline mode" } else { "expired" };
    let source = match location {
        CacheLocation::Flag(_) => "--cache-dir",
        CacheLocation::ConfigFile { .. } => "hullmark.toml",
        CacheLocation::System => "the system default",
    };
    Some(format!(
        "warning: using cached data from {host} that is {} old ({mode}; cache directory from {source})",
        format_age(age)
    ))
}

/// `N minutes` below 2 hours, `N hours` below 2 days, otherwise `N days`,
/// rounded down.
fn format_age(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    let (n, unit) = match minutes {
        m if m < 120 => (m, "minute"),
        m if m < 48 * 60 => (m / 60, "hour"),
        m => (m / (24 * 60), "day"),
    };
    let plural = if n == 1 { "" } else { "s" };
    format!("{n} {unit}{plural}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GlobalArgs;
    use hullmark_core::Config;
    use std::path::PathBuf;

    const HOUR: Duration = Duration::from_secs(3600);

    fn cached(age: Duration, expired: bool) -> Origin {
        Origin::Cache { age, expired }
    }

    #[test]
    fn warns_about_cached_data_offline_and_when_expired() {
        let system = CacheLocation::System;
        let warning = cache_warning("api.osv.dev", cached(30 * HOUR, true), true, &system);
        assert_eq!(
            warning.as_deref(),
            Some(
                "warning: using cached data from api.osv.dev that is 30 hours old (offline mode; cache directory from the system default)"
            )
        );
        let from_file = CacheLocation::ConfigFile {
            dir: PathBuf::from("c"),
            base: PathBuf::new(),
        };
        let fresh_offline = cache_warning("www.cisa.gov", cached(HOUR, false), true, &from_file);
        assert!(
            fresh_offline
                .unwrap()
                .ends_with("60 minutes old (offline mode; cache directory from hullmark.toml)")
        );
        let flag = CacheLocation::Flag(PathBuf::from("c"));
        let expired = cache_warning("api.osv.dev", cached(72 * HOUR, true), false, &flag);
        assert!(
            expired
                .unwrap()
                .ends_with("3 days old (expired; cache directory from --cache-dir)")
        );
        assert_eq!(
            cache_warning("api.osv.dev", cached(HOUR, false), false, &flag),
            None
        );
        assert_eq!(
            cache_warning("api.osv.dev", Origin::Network, true, &flag),
            None
        );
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

    #[test]
    fn client_follows_the_settings() {
        let args = GlobalArgs {
            offline: true,
            cache_dir: Some(PathBuf::from("from-flag")),
            ..GlobalArgs::default()
        };
        let settings = crate::settings::resolve(&args, &Config::default(), None);
        let client = client(&settings);
        assert!(client.is_offline());
        let cache = client.cache().unwrap();
        assert_eq!(
            cache.location(),
            &CacheLocation::Flag(PathBuf::from("from-flag"))
        );
        assert_eq!(cache.ttl(), hullmark_core::net::DEFAULT_TTL);
    }
}
