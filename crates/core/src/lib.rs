//! Core library for Hullmark.
//!
//! Domain logic lives here: SBOM model and parsers, vulnerability lookups,
//! the readiness checklist, reporting deadlines and reports. This crate has
//! no terminal code.

pub mod config;
pub mod deadlines;
mod error;
pub mod file;
pub mod kev;
pub mod manifests;
#[cfg(feature = "net")]
pub mod net;
pub mod osv;
pub mod policy;
pub mod purl;
pub mod readiness;
pub mod rules;
pub mod sbom;
pub mod security_txt;
mod shown;
mod text;
mod time;
pub mod vulns;

pub use config::{Config, OutputFormat};
pub use error::{Error, Result};
pub use purl::{Purl, PurlError};
pub use rules::{Rule, RuleSet};
pub use shown::{component_name, shown_name, shown_version};
pub use text::{
    escape_for_log_line, escape_for_markdown, escape_for_markdown_prose, escape_for_terminal,
    escape_json_for_terminal, markdown_code_span,
};
pub use time::{Date, Timestamp};

/// The version of this crate, taken from `Cargo.toml` at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
