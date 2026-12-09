//! Core library for Hullmark.
//!
//! Domain logic lives here: SBOM model and parsers, vulnerability lookups,
//! the readiness checklist and reports. This crate has no terminal code.

pub mod config;
mod error;
pub mod file;
pub mod kev;
#[cfg(feature = "net")]
pub mod net;
pub mod osv;
pub mod policy;
pub mod purl;
pub mod rules;
pub mod sbom;
pub mod security_txt;
mod text;
pub mod vulns;

pub use config::{Config, OutputFormat};
pub use error::{Error, Result};
pub use purl::{Purl, PurlError};
pub use rules::{Rule, RuleSet};
pub use text::{
    escape_for_log_line, escape_for_markdown, escape_for_terminal, escape_json_for_terminal,
};

/// The version of this crate, taken from `Cargo.toml` at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_major_minor_patch() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "unexpected version format: {VERSION}");
        for part in parts {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "unexpected version format: {VERSION}"
            );
        }
    }
}
