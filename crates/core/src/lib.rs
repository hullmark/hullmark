//! Core library for Hullmark.
//!
//! Domain logic lives here: SBOM model and parsers, vulnerability lookups,
//! the readiness checklist and reports. This crate has no terminal code.

/// The version of this crate, taken from `Cargo.toml` at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_matches_package_version() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(!VERSION.is_empty());
    }
}
