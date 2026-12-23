//! The network client for commands that need data from the network.

use hullmark_core::net::{Cache, Client};

use crate::settings::Settings;

/// A client that follows offline mode and uses the cache from the settings
/// (none with `--no-cache`).
pub fn client(settings: &Settings) -> Client {
    let client = Client::new(settings.offline);
    match &settings.cache {
        Some(location) => client.with_cache(Cache::new(location.clone())),
        None => client,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GlobalArgs;
    use crate::settings::resolve;
    use hullmark_core::Config;
    use hullmark_core::net::CacheLocation;
    use std::path::PathBuf;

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
}
