//! Reading SBOM documents: format detection, limits and warnings.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeOwned};

use super::{Component, Ecosystem, Hash, HashAlgorithm, Sbom, cyclonedx};
use crate::error::{Error, Result};
use crate::purl::Purl;
use crate::text::snippet;

/// Default maximum size of an SBOM document in bytes (50 MiB).
pub const MAX_SBOM_SIZE: usize = 50 * 1024 * 1024;

/// Default maximum number of components in an SBOM.
///
/// A kept component takes about 0.5 to 1 KiB of memory (strings, package
/// URL, licenses, hashes), so this bounds the model to a few hundred MiB
/// even when the input packs components into a few bytes each. Real SBOMs,
/// including large container images, list far fewer components.
pub const MAX_COMPONENTS: usize = 250_000;

/// Default maximum nesting depth of CycloneDX `components`.
pub const MAX_NESTING: usize = 32;

/// Maximum number of licenses and of hashes kept per component. Further
/// entries are skipped with one warning per component: they are not
/// needed to look up vulnerabilities, and rejecting the whole SBOM would
/// be out of proportion.
pub const MAX_LIST_ITEMS: usize = 64;

/// Dependency references (entries of the dependency graph and the
/// references in them) allowed per allowed component.
pub const REFERENCES_PER_COMPONENT: usize = 10;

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
/// A JSON document can describe many objects in few bytes (`{},` is three
/// bytes), so the size limit alone does not bound memory. Array elements
/// are counted while the document is read, and only a compact form of
/// each component is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of the document in bytes.
    pub max_bytes: usize,
    /// Maximum number of components, counting every element of every
    /// component list, including ones that are skipped. Dependency
    /// references are limited to [`REFERENCES_PER_COMPONENT`] times this.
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

    /// Reads a CycloneDX JSON (1.4 to 1.7) document.
    ///
    /// The format is detected from the content: a top-level `bomFormat` of
    /// `CycloneDX` with a `specVersion`. SPDX documents, CycloneDX XML and
    /// other formats are recognised but not supported yet. Unknown fields
    /// are ignored. Components that cannot be used (no name, name too long)
    /// are skipped and invalid package URLs, versions, licenses and hashes
    /// are dropped; each such problem gives a [`Warning`]. The result is
    /// sorted with [`Sbom::sort`].
    ///
    /// # Errors
    ///
    /// - [`Error::SbomTooLarge`] if the document is larger than
    ///   `limits.max_bytes`, has more than `limits.max_components`
    ///   components or too many dependency references, or components are
    ///   nested deeper than `limits.max_nesting`;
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
        if let Some(format) = non_json_format(bytes) {
            return Err(Error::SbomUnsupported {
                what: format!("{format}; export the SBOM as JSON"),
            });
        }
        let probe: Probe = from_json(bytes)?;
        let mut builder = Builder::new(*limits);
        match (probe.bom_format, probe.spdx_version) {
            (Some(format), None) if format == "CycloneDX" => {
                let version = probe.spec_version.ok_or_else(|| Error::SbomInvalid {
                    message: "CycloneDX document without `specVersion`".to_owned(),
                })?;
                if !matches!(version.as_str(), "1.4" | "1.5" | "1.6" | "1.7") {
                    return Err(unsupported("CycloneDX", &version));
                }
                cyclonedx::read(bytes, &mut builder)?;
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

/// Recognises common SBOM formats that are not JSON.
fn non_json_format(bytes: &[u8]) -> Option<&'static str> {
    let start = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let start = start.trim_ascii_start();
    if start.starts_with(b"<?xml") || start.starts_with(b"<bom") {
        Some("XML (CycloneDX XML is not supported)")
    } else if start.starts_with(b"SPDXVersion:") {
        Some("SPDX tag-value is not supported")
    } else {
        None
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

/// Deserializes a whole document into `T`. Only for small types: unknown
/// fields are skipped without being stored.
pub(super) fn from_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    // The parser's default recursion limit (128) stays on: it keeps
    // deeply nested input from overflowing the stack.
    serde_json::from_slice(bytes).map_err(invalid)
}

/// Runs `read` over the document, which streams components into `builder`
/// with the seeds in [`super::stream`]. A limit error recorded with
/// [`Builder::fail`] takes precedence over the parser error it caused.
pub(super) fn stream<F>(bytes: &[u8], builder: &mut Builder, read: F) -> Result<()>
where
    F: FnOnce(
        &mut serde_json::Deserializer<serde_json::de::SliceRead<'_>>,
        &mut Builder,
    ) -> serde_json::Result<()>,
{
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let result = read(&mut deserializer, builder).and_then(|()| deserializer.end());
    match (result, builder.fatal.take()) {
        (_, Some(err)) => Err(err),
        (Ok(()), None) => Ok(()),
        (Err(err), None) => Err(invalid(err)),
    }
}

fn invalid(err: serde_json::Error) -> Error {
    Error::SbomInvalid {
        message: snippet(&err.to_string(), MESSAGE_CHARS),
    }
}

fn unsupported(what: &str, value: &str) -> Error {
    Error::SbomUnsupported {
        what: format!("{what} `{}`", snippet(value, SNIPPET_CHARS)),
    }
}

/// A component as found in the document, before validation.
#[derive(Default)]
pub(super) struct RawComponent {
    /// Identifier within the document (CycloneDX `bom-ref`, SPDX
    /// `SPDXID`), used to mark direct dependencies.
    pub key: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub licenses: Vec<String>,
    /// Algorithm and value.
    pub hashes: Vec<(String, String)>,
    /// Licenses and hashes skipped beyond [`MAX_LIST_ITEMS`].
    pub skipped_items: usize,
}

/// Counts elements against the [`Limits`], validates components and
/// collects warnings while a document is read.
pub(super) struct Builder {
    limits: Limits,
    components: Vec<Component>,
    /// The key of each component, in the same order.
    keys: Vec<Option<String>>,
    direct_keys: Option<BTreeSet<String>>,
    warnings: Vec<Warning>,
    suppressed: usize,
    elements: usize,
    references: usize,
    fatal: Option<Error>,
}

impl Builder {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            components: Vec::new(),
            keys: Vec::new(),
            direct_keys: None,
            warnings: Vec::new(),
            suppressed: 0,
            elements: 0,
            references: 0,
            fatal: None,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Records a limit error and returns a parser error that stops reading.
    /// [`stream`] returns the recorded error instead of the parser error.
    pub fn fail<E: de::Error>(&mut self, err: Error) -> E {
        let message = err.to_string();
        self.fatal.get_or_insert(err);
        E::custom(message)
    }

    /// Counts one element of a component list at nesting `depth` (top
    /// level is 1), before it is read.
    pub fn count_component<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.limits.max_nesting {
            return Err(self.fail(Error::SbomTooLarge {
                what: "levels of nested components",
                limit: self.limits.max_nesting,
            }));
        }
        self.elements += 1;
        if self.elements > self.limits.max_components {
            return Err(self.fail(Error::SbomTooLarge {
                what: "components",
                limit: self.limits.max_components,
            }));
        }
        Ok(())
    }

    /// Counts one dependency reference, before it is read.
    pub fn count_reference<E: de::Error>(&mut self) -> Result<(), E> {
        let limit = self
            .limits
            .max_components
            .saturating_mul(REFERENCES_PER_COMPONENT);
        self.references += 1;
        if self.references > limit {
            return Err(self.fail(Error::SbomTooLarge {
                what: "dependency references",
                limit,
            }));
        }
        Ok(())
    }

    /// Marks components whose key is in `keys` as direct dependencies and
    /// all other components with a key as not direct.
    pub fn set_direct(&mut self, keys: BTreeSet<String>) {
        self.direct_keys = Some(keys);
    }

    /// Records a warning; `message` must already be escaped.
    pub fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(Warning { message });
        } else {
            self.suppressed += 1;
        }
    }

    /// Validates and adds a component; problems give warnings.
    pub fn add(&mut self, raw: RawComponent) {
        let Some(name) = raw.name.filter(|n| !n.trim().is_empty()) else {
            let purl = raw.purl.as_deref().unwrap_or("none");
            let purl = snippet(purl, SNIPPET_CHARS);
            self.warn(format!(
                "skipped a component without a name (package URL: {purl})"
            ));
            return;
        };
        let label = snippet(&name, SNIPPET_CHARS);
        if name.len() > MAX_FIELD_LEN {
            self.warn(format!(
                "skipped component `{label}`: name longer than {MAX_FIELD_LEN} bytes"
            ));
            return;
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
            if let Some(purl_version) = component.version.as_deref()
                && purl_version != version
            {
                self.warn(format!(
                    "component `{label}`: version `{}` differs from the package URL version `{}`",
                    snippet(&version, SNIPPET_CHARS),
                    snippet(purl_version, SNIPPET_CHARS)
                ));
            }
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
        if raw.skipped_items > 0 {
            self.warn(format!(
                "component `{label}`: skipped {} licenses or hashes beyond {MAX_LIST_ITEMS} each",
                raw.skipped_items
            ));
        }
        let key = raw.key.filter(|k| k.len() <= MAX_FIELD_LEN);
        self.components.push(component);
        self.keys.push(key);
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
        if let Some(direct_keys) = &self.direct_keys {
            for (component, key) in self.components.iter_mut().zip(&self.keys) {
                // A component without a key cannot be in the graph.
                component.direct = key.as_ref().map(|k| direct_keys.contains(k));
            }
        }
        let mut sbom = Sbom {
            components: self.components,
        };
        sbom.sort();
        (sbom, self.warnings)
    }
}
