//! Reading SBOM documents: format detection, limits and warnings.

use std::fmt;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::{Component, Ecosystem, Hash, HashAlgorithm, Sbom, cyclonedx};
use crate::error::{Error, Result};
use crate::purl::Purl;
use crate::text::snippet;

/// Default maximum size of an SBOM document in bytes (50 MiB).
pub const MAX_SBOM_SIZE: usize = 50 * 1024 * 1024;

/// Default maximum number of components in an SBOM.
pub const MAX_COMPONENTS: usize = 1_000_000;

/// Default maximum nesting depth of CycloneDX `components`.
pub const MAX_NESTING: usize = 32;

/// Maximum length in bytes of a name, version, license or hash value.
/// Longer values are dropped with a warning; a component whose name is
/// longer is skipped.
pub const MAX_FIELD_LEN: usize = 4096;

/// Maximum number of warnings returned; further ones are counted in a
/// final warning.
pub const MAX_WARNINGS: usize = 100;

/// Characters of untrusted text quoted in warnings and errors.
const SNIPPET_CHARS: usize = 80;

/// Characters of a JSON parser message quoted in [`Error::SbomInvalid`].
const MESSAGE_CHARS: usize = 200;

/// Safety limits for reading an SBOM. SBOMs are untrusted input.
///
/// Memory use while reading grows with the input size, so `max_bytes` is
/// the main bound; the other limits bound the work done afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of the document in bytes.
    pub max_bytes: usize,
    /// Maximum number of components kept.
    pub max_components: usize,
    /// Maximum nesting depth of CycloneDX `components` (top level is 1).
    pub max_nesting: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_SBOM_SIZE,
            max_components: MAX_COMPONENTS,
            max_nesting: MAX_NESTING,
        }
    }
}

/// A problem in an SBOM that did not stop reading it, such as an invalid
/// package URL or a component without a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    message: String,
}

impl Warning {
    /// The message. Text from the SBOM in it is shortened and escaped, so
    /// it is safe to print to a terminal; escape it again for Markdown or
    /// HTML.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Sbom {
    /// Reads a CycloneDX JSON document with the default [`Limits`].
    /// See [`Sbom::from_json_bytes_with_limits`].
    ///
    /// # Errors
    ///
    /// As for [`Sbom::from_json_bytes_with_limits`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<(Sbom, Vec<Warning>)> {
        Self::from_json_bytes_with_limits(bytes, &Limits::default())
    }

    /// Reads a CycloneDX JSON (1.4 to 1.6) document.
    ///
    /// The format is detected from the content: a top-level `bomFormat` of
    /// `CycloneDX` with a `specVersion`. SPDX documents (`spdxVersion`) are
    /// recognised but not supported yet. Unknown fields
    /// are ignored. Components that cannot be used (no name, name too long)
    /// are skipped and invalid package URLs, versions, licenses and hashes
    /// are dropped; each such problem gives a [`Warning`]. The result is
    /// sorted with [`Sbom::sort`].
    ///
    /// # Errors
    ///
    /// - [`Error::SbomTooLarge`] if the document is larger than
    ///   `limits.max_bytes`, has more than `limits.max_components`
    ///   components, or CycloneDX components are nested deeper than
    ///   `limits.max_nesting`;
    /// - [`Error::SbomInvalid`] if the document is not valid JSON, is
    ///   nested deeper than the JSON parser allows (128 levels), or a field
    ///   has the wrong type;
    /// - [`Error::SbomUnsupported`] if the format or version is not one of
    ///   the above.
    pub fn from_json_bytes_with_limits(
        bytes: &[u8],
        limits: &Limits,
    ) -> Result<(Sbom, Vec<Warning>)> {
        if bytes.len() > limits.max_bytes {
            return Err(Error::SbomTooLarge {
                what: "bytes",
                limit: limits.max_bytes,
            });
        }
        let probe: Probe = from_json(bytes)?;
        let mut builder = Builder::new(*limits);
        match (probe.bom_format, probe.spdx_version) {
            (Some(format), None) if format == "CycloneDX" => {
                let version = probe.spec_version.ok_or_else(|| Error::SbomInvalid {
                    message: "CycloneDX document without `specVersion`".to_owned(),
                })?;
                if !matches!(version.as_str(), "1.4" | "1.5" | "1.6") {
                    return Err(unsupported("CycloneDX", &version));
                }
                cyclonedx::read(from_json(bytes)?, &mut builder)?;
            }
            (Some(format), None) => return Err(unsupported("bomFormat", &format)),
            (None, Some(version)) => return Err(unsupported("spdxVersion", &version)),
            (Some(_), Some(_)) => {
                return Err(Error::SbomInvalid {
                    message: "document has both `bomFormat` and `spdxVersion`".to_owned(),
                });
            }
            (None, None) => {
                return Err(Error::SbomUnsupported {
                    what: "neither `bomFormat` (CycloneDX) nor `spdxVersion` (SPDX) found"
                        .to_owned(),
                });
            }
        }
        Ok(builder.finish())
    }
}

/// The top-level fields that identify the format.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Probe {
    bom_format: Option<String>,
    spec_version: Option<String>,
    spdx_version: Option<String>,
}

fn from_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    // The parser's default recursion limit (128) stays on: it keeps
    // deeply nested input from overflowing the stack.
    serde_json::from_slice(bytes).map_err(|err| Error::SbomInvalid {
        message: snippet(&err.to_string(), MESSAGE_CHARS),
    })
}

fn unsupported(what: &str, value: &str) -> Error {
    Error::SbomUnsupported {
        what: format!("{what} `{}`", snippet(value, SNIPPET_CHARS)),
    }
}

/// A component as found in the document, before validation.
#[derive(Default)]
pub(super) struct RawComponent {
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub licenses: Vec<String>,
    /// Algorithm and value.
    pub hashes: Vec<(String, String)>,
    pub direct: Option<bool>,
}

/// Validates components and collects warnings.
pub(super) struct Builder {
    limits: Limits,
    components: Vec<Component>,
    warnings: Vec<Warning>,
    suppressed: usize,
}

impl Builder {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            components: Vec::new(),
            warnings: Vec::new(),
            suppressed: 0,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Records a warning; `message` must already be escaped.
    pub fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(Warning { message });
        } else {
            self.suppressed += 1;
        }
    }

    /// Validates and adds a component.
    pub fn add(&mut self, raw: RawComponent) -> Result<()> {
        if self.components.len() >= self.limits.max_components {
            return Err(Error::SbomTooLarge {
                what: "components",
                limit: self.limits.max_components,
            });
        }
        let Some(name) = raw.name.filter(|n| !n.trim().is_empty()) else {
            let purl = raw.purl.as_deref().unwrap_or("none");
            let purl = snippet(purl, SNIPPET_CHARS);
            self.warn(format!(
                "skipped a component without a name (package URL: {purl})"
            ));
            return Ok(());
        };
        let label = snippet(&name, SNIPPET_CHARS);
        if name.len() > MAX_FIELD_LEN {
            self.warn(format!(
                "skipped component `{label}`: name longer than {MAX_FIELD_LEN} bytes"
            ));
            return Ok(());
        }
        let mut component = Component::new(name);
        if let Some(purl) = raw.purl.filter(|p| !p.is_empty()) {
            match Purl::parse(&purl) {
                Ok(purl) => {
                    component.ecosystem = Ecosystem::from_purl_type(purl.ty());
                    component.version = purl.version().map(str::to_owned);
                    component.purl = Some(purl);
                }
                Err(err) => self.warn(format!("component `{label}`: {err}")),
            }
        }
        if let Some(version) = self.field(&label, "version", raw.version) {
            component.version = Some(version);
        }
        for license in raw.licenses {
            if license == "NOASSERTION" || license == "NONE" {
                continue;
            }
            if let Some(license) = self.field(&label, "license", Some(license)) {
                component.licenses.push(license);
            }
        }
        for (alg, value) in raw.hashes {
            if alg.len() > MAX_FIELD_LEN {
                self.warn(format!(
                    "component `{label}`: dropped a hash with a long name"
                ));
            } else if let Some(value) = self.field(&label, "hash", Some(value)) {
                component.hashes.push(Hash {
                    alg: HashAlgorithm::from_name(&alg),
                    value,
                });
            }
        }
        component.direct = raw.direct;
        self.components.push(component);
        Ok(())
    }

    /// Returns a non-empty value of at most [`MAX_FIELD_LEN`] bytes, or
    /// `None` with a warning if it is longer.
    fn field(&mut self, label: &str, what: &str, value: Option<String>) -> Option<String> {
        let value = value.filter(|v| !v.trim().is_empty())?;
        if value.len() > MAX_FIELD_LEN {
            self.warn(format!(
                "component `{label}`: dropped a {what} longer than {MAX_FIELD_LEN} bytes"
            ));
            return None;
        }
        Some(value)
    }

    fn finish(mut self) -> (Sbom, Vec<Warning>) {
        if self.components.is_empty() {
            self.warn("the SBOM lists no components".to_owned());
        }
        if self.suppressed > 0 {
            self.warnings.push(Warning {
                message: format!("{} more warnings not shown", self.suppressed),
            });
        }
        let mut sbom = Sbom {
            components: self.components,
        };
        sbom.sort();
        (sbom, self.warnings)
    }
}
