//! Reading SBOM documents: format detection, limits and warnings.

use std::collections::BTreeSet;
use std::fmt;
use std::ops::Range;
use std::path::Path;

use serde::Deserialize;
use serde::de::{self, DeserializeOwned};

use super::graph::{self, Graph};
use super::mentions::{Mentions, Pattern};
use super::{Component, Ecosystem, Hash, HashAlgorithm, Origin, Sbom, SbomFormat, cyclonedx, spdx};
use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited};
use crate::purl::{Purl, PurlError};
use crate::shown::{quoted_name, version_for};
use crate::text::snippet;

/// Default maximum size of an SBOM document in bytes (50 MiB).
pub const MAX_SBOM_SIZE: usize = 50 * 1024 * 1024;

/// Default maximum number of components in an SBOM.
///
/// Real SBOMs, including large container images, list far fewer
/// components. Memory is bounded separately by [`MAX_RETAINED_BYTES`].
pub const MAX_COMPONENTS: usize = 250_000;

/// Default budget for the data kept while an SBOM is read, in bytes.
///
/// Each kept component is charged 1.5 times its fixed size (272 bytes,
/// plus its key) for list growth and sorting, and for every string in it
/// (name, version, package URL parts, licenses, hashes, the `bom-ref`) its
/// length and [`STRING_COST`]; list entries are charged their size, and
/// package URL qualifiers whole B-tree nodes. Kept dependency references
/// and direct dependency keys are charged the same way. When direct
/// dependencies are found from the graph between components, each
/// component with a key is charged 9 bytes more, and references buffered
/// while an entry of the graph is read 16 bytes each (sizes on 64-bit
/// targets). If that does not fit, direct dependencies stay unknown with
/// a warning; the SBOM is still read.
///
/// Measured with hostile 5 to 50 MiB inputs, peak memory stayed below the
/// input size plus 130 MB. The budget holds about 190,000 components with
/// a name, version, `bom-ref` and package URL, or about 85,000 that also
/// have a license, a hash and a package URL qualifier.
pub const MAX_RETAINED_BYTES: usize = 128 * 1024 * 1024;

/// Charge for one kept string on top of its length: the minimum
/// allocation and allocator overhead. Strings in lists are also
/// charged the size of a `String`.
pub const STRING_COST: usize = 32;

/// Default maximum nesting depth of CycloneDX `components`.
pub const MAX_NESTING: usize = 32;

/// Maximum number of licenses, of hashes and of package URL references
/// kept per component. Further entries are skipped with one warning per
/// component: they are not needed to look up vulnerabilities, and
/// rejecting the whole SBOM would be out of proportion.
pub const MAX_LIST_ITEMS: usize = 64;

/// Dependency references (entries of the dependency graph and the
/// references in them) allowed per allowed component.
pub const REFERENCES_PER_COMPONENT: usize = 10;

/// Maximum length in bytes of a name, version, license or hash value.
/// Longer values are dropped with a warning; a longer name is treated like a
/// missing one.
pub const MAX_FIELD_LEN: usize = 4096;

/// Maximum number of warnings about single components. Up to three more sum
/// up: one counts the warnings beyond the limit and all skipped components.
pub const MAX_WARNINGS: usize = 100;

/// Characters of untrusted text quoted in warnings and errors.
pub(super) const SNIPPET_CHARS: usize = 80;

/// Characters of a JSON parser message quoted in [`Error::SbomInvalid`].
const MESSAGE_CHARS: usize = 200;

/// Safety limits for reading an SBOM. SBOMs are untrusted input.
///
/// A JSON document can describe many objects in few bytes (`{},` is three
/// bytes), so the size limit alone does not bound memory. Array elements
/// are counted while the document is read, only a compact form of each
/// component is kept, and the kept data is charged to a memory budget.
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
    /// Budget for the data kept while reading (see [`MAX_RETAINED_BYTES`]).
    pub max_retained_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_SBOM_SIZE,
            max_components: MAX_COMPONENTS,
            max_nesting: MAX_NESTING,
            max_retained_bytes: MAX_RETAINED_BYTES,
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
    /// HTML. It holds no package URL, and no part of a name or version that
    /// looks like a local path or an address.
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
    /// Reads an SBOM file passed by the user (symbolic links are followed)
    /// and parses it with [`Sbom::from_json_bytes_with_limits`].
    ///
    /// The file must be a regular file; at most `limits.max_bytes + 1`
    /// bytes are read.
    ///
    /// # Errors
    ///
    /// [`Error::SbomFile`] if the file does not exist, is not a regular
    /// file or was replaced while it was opened; [`Error::SbomTooLarge`]
    /// if it is larger than `limits.max_bytes`; [`Error::Io`] if reading
    /// fails; otherwise as for [`Sbom::from_json_bytes_with_limits`].
    pub fn read_file(path: &Path, limits: &Limits) -> Result<(Sbom, Vec<Warning>)> {
        let unusable = |reason| Error::SbomFile {
            path: path.to_path_buf(),
            reason,
        };
        let max = u64::try_from(limits.max_bytes).unwrap_or(u64::MAX);
        let bytes = match read_limited(path, max, true) {
            Ok(bytes) => bytes,
            // A dangling symbolic link is reported as not found.
            Err(ReadError::NotFound) => return Err(unusable("file not found")),
            // `Symlink` cannot occur when links are followed; it is grouped
            // here only to keep the match exhaustive.
            Err(ReadError::Symlink | ReadError::NotRegular) => {
                return Err(unusable("not a regular file"));
            }
            Err(ReadError::Changed) => {
                return Err(unusable("the file changed while it was being opened"));
            }
            Err(ReadError::TooLarge) => {
                return Err(Error::SbomTooLarge {
                    what: "bytes",
                    limit: limits.max_bytes,
                });
            }
            Err(ReadError::Io(source)) => {
                return Err(Error::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        Self::from_json_bytes_with_limits(&bytes, limits)
    }

    /// Reads a CycloneDX or SPDX JSON document with the default [`Limits`].
    /// See [`Sbom::from_json_bytes_with_limits`].
    ///
    /// # Errors
    ///
    /// As for [`Sbom::from_json_bytes_with_limits`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<(Sbom, Vec<Warning>)> {
        Self::from_json_bytes_with_limits(bytes, &Limits::default())
    }

    /// Reads a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) document.
    ///
    /// A UTF-8 byte order mark at the start is ignored. The format is
    /// detected from the content: a top-level `bomFormat` of `CycloneDX`
    /// with a `specVersion`, or an `spdxVersion`. CycloneDX XML, SPDX
    /// tag-value, SPDX 3 and other formats are recognised but not
    /// supported. Unknown fields are ignored. The parts of a CycloneDX
    /// product (`metadata.component.components`) are components too, except
    /// those with the product's own package URL (qualifiers and subpath
    /// aside), unless they state another version. A component whose name
    /// is missing or too long is named after its package URL; if that is
    /// missing or invalid too, it is skipped. Invalid package URLs,
    /// versions, licenses and hashes are dropped. Each such problem gives a
    /// [`Warning`]. The result is sorted with [`Sbom::sort`].
    ///
    /// Direct dependencies are those the SBOM's subject (CycloneDX
    /// `metadata.component`, the only described SPDX package) declares. If
    /// there is no subject, or the subject is a directory (CycloneDX type
    /// `file`, an SPDX `FILE` package or an element that is not a package,
    /// as in Syft SBOMs of a directory) and declares no dependencies, they
    /// are inferred from the dependency graph between the components: the
    /// components no component depends on are taken as roots (usually the
    /// project itself) and left unknown, what they depend on is direct and
    /// the rest of the graph is not. Packages of operating system package
    /// managers (`deb`, `rpm`, `apk`, `alpm`, `opkg`) are never roots and
    /// stay unknown. Components outside the graph stay unknown, and so
    /// does everything if the graph has no root (every component is in a
    /// cycle), no edges, or does not fit in the memory budget. This is a
    /// heuristic: with an incomplete graph, transitive dependencies can be
    /// marked direct.
    ///
    /// # Errors
    ///
    /// - [`Error::SbomTooLarge`] if the document is larger than
    ///   `limits.max_bytes`, has more than `limits.max_components`
    ///   components (CycloneDX components or SPDX packages), too many
    ///   dependency references (CycloneDX `dependencies`, SPDX
    ///   `relationships` and `documentDescribes`), direct dependencies or
    ///   described packages,
    ///   components nested deeper than `limits.max_nesting`, or more data
    ///   to keep than `limits.max_retained_bytes`;
    /// - [`Error::SbomInvalid`] if the document is not valid JSON, is
    ///   nested deeper than the JSON parser allows (128 levels), a field
    ///   has the wrong type, or a key is repeated in a component or
    ///   package, in CycloneDX `metadata.component`, in an entry of
    ///   `dependencies` or `relationships`, or at the top level;
    /// - [`Error::SbomUtf16`] if the document starts with a UTF-16 byte
    ///   order mark;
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
        if bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") {
            return Err(Error::SbomUtf16);
        }
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        if let Some(format) = non_json_format(bytes) {
            return Err(Error::SbomUnsupported {
                what: format!("{format}; export the SBOM as JSON"),
            });
        }
        let probe: Probe = from_json(bytes)?;
        let mut builder = Builder::new(*limits);
        let mut product = None;
        let format = match (probe.bom_format, probe.spdx_version) {
            (Some(format), None) if format == "CycloneDX" => {
                let version = probe.spec_version.ok_or_else(|| Error::SbomInvalid {
                    message: "CycloneDX document without `specVersion`".to_owned(),
                })?;
                let version = match version.as_str() {
                    "1.4" => "1.4",
                    "1.5" => "1.5",
                    "1.6" => "1.6",
                    "1.7" => "1.7",
                    _ => return Err(unsupported("CycloneDX", &version)),
                };
                product = cyclonedx::read(bytes, &mut builder)?;
                SbomFormat::CycloneDx(version)
            }
            (Some(format), None) => return Err(unsupported("bomFormat", &format)),
            (None, Some(version)) => {
                let version = match version.as_str() {
                    "SPDX-2.2" => "2.2",
                    "SPDX-2.3" => "2.3",
                    _ => return Err(unsupported("spdxVersion", &version)),
                };
                spdx::read(bytes, &mut builder)?;
                SbomFormat::Spdx(version)
            }
            (Some(_), Some(_)) => {
                return Err(Error::SbomInvalid {
                    message: "document has both `bomFormat` and `spdxVersion`".to_owned(),
                });
            }
            (None, None) => {
                // Only now, so that `@context` cannot affect other formats.
                if names_spdx3(bytes)? {
                    return Err(Error::SbomUnsupported {
                        what: "SPDX 3 (JSON-LD); export the SBOM as SPDX 2.3 JSON".to_owned(),
                    });
                }
                return Err(Error::SbomUnsupported {
                    what: "neither `bomFormat` (CycloneDX) nor `spdxVersion` (SPDX) found"
                        .to_owned(),
                });
            }
        };
        let (mut sbom, warnings) = builder.finish(format);
        sbom.product = product;
        Ok((sbom, warnings))
    }
}

/// Recognises common SBOM formats that are not JSON.
fn non_json_format(bytes: &[u8]) -> Option<&'static str> {
    let start = bytes.trim_ascii_start();
    if start.starts_with(b"<?xml") || start.starts_with(b"<bom") {
        Some("XML")
    } else if start.starts_with(b"SPDXVersion:") {
        Some("SPDX tag-value")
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

/// Whether a JSON document has the JSON-LD context of SPDX 3, alone or in a
/// list.
pub(crate) fn names_spdx3(bytes: &[u8]) -> Result<bool> {
    let probe: ContextProbe = from_json(bytes)?;
    Ok(probe.context.is_some_and(|c| c.0 != 0))
}

/// The JSON-LD context, as in SPDX 3; read only for documents that are
/// neither CycloneDX nor SPDX 2.
#[derive(Deserialize)]
struct ContextProbe {
    #[serde(rename = "@context")]
    context: Option<Mentions<Spdx3Url>>,
}

/// A string starting with an SPDX 3 URL.
struct Spdx3Url;

impl Pattern for Spdx3Url {
    fn matches(text: &str) -> u16 {
        let starts = ["https://spdx.org/rdf/3.", "http://spdx.org/rdf/3."];
        u16::from(starts.iter().any(|start| text.starts_with(start)))
    }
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
    /// Licenses, hashes and package URL references skipped beyond
    /// [`MAX_LIST_ITEMS`].
    pub skipped_items: usize,
    /// What Syft notes about the origin, not yet compared with the package
    /// URL.
    pub origin: Origin,
}

/// The origin that Syft (1.57) writes into CycloneDX `properties`: the type
/// of the metadata and, for the Dart project itself and for Go programs in
/// `node_modules`, the location. Both the name and the value of a property
/// must be the ones of Syft. A package in a `pubspec.lock` has another type.
pub(super) struct SyftProperties;

impl SyftProperties {
    // The strings of a property.
    const TYPE: u16 = 1;
    const DART: u16 = 1 << 1;
    const ACTION: u16 = 1 << 2;
    const LOCATION: u16 = 1 << 3;
    const ROOT: u16 = 1 << 4;
    // A name with its value.
    const IS_DART: u16 = 1 << 5;
    const IS_ACTION: u16 = 1 << 6;
    const AT_ROOT: u16 = 1 << 7;
    // Another value, and the name with it.
    const NODE_MODULES: u16 = 1 << 8;
    const IN_NODE_MODULES: u16 = 1 << 9;

    pub fn origin(found: &Mentions<Self>) -> Origin {
        let has = |bit| found.0 & bit != 0;
        match (has(Self::IS_ACTION), has(Self::IS_DART)) {
            (true, _) => Origin::CiStep,
            (_, true) if has(Self::AT_ROOT) => Origin::Project,
            (_, true) => Origin::DartPackage,
            _ if has(Self::IN_NODE_MODULES) => Origin::NodeModules,
            _ => Origin::Other,
        }
    }
}

impl Pattern for SyftProperties {
    fn matches(text: &str) -> u16 {
        match text {
            "syft:package:metadataType" => Self::TYPE,
            "dart-pubspec" => Self::DART,
            "github-actions-use-statement" => Self::ACTION,
            "syft:location:0:path" => Self::LOCATION,
            "/pubspec.yaml" => Self::ROOT,
            _ if is_in_node_modules(text) => Self::NODE_MODULES,
            _ => 0,
        }
    }

    fn object(values: u16) -> u16 {
        let is = |pair, bit| if values & pair == pair { bit } else { 0 };
        is(Self::TYPE | Self::DART, Self::IS_DART)
            | is(Self::TYPE | Self::ACTION, Self::IS_ACTION)
            | is(Self::LOCATION | Self::ROOT, Self::AT_ROOT)
            | is(Self::LOCATION | Self::NODE_MODULES, Self::IN_NODE_MODULES)
    }
}

/// Whether Syft found something in a package that npm installed.
fn is_in_node_modules(path: &str) -> bool {
    path.starts_with('/') && path.split('/').any(|part| part == "node_modules")
}

/// The origin that Syft (1.57) writes into the SPDX `sourceInfo`.
pub(super) struct SyftSourceInfo;

impl SyftSourceInfo {
    pub fn origin(found: &Mentions<Self>) -> Origin {
        match found.0 {
            0 => Origin::Other,
            1 => Origin::Project,
            2 => Origin::DartPackage,
            3 => Origin::CiStep,
            _ => Origin::NodeModules,
        }
    }
}

impl Pattern for SyftSourceInfo {
    fn matches(text: &str) -> u16 {
        let Some(info) = text.strip_prefix("acquired package info from ") else {
            return 0;
        };
        // Also written for a `pubspec.lock`.
        let is_manifest = |files: &str| files.split(", ").all(|f| f.ends_with("/pubspec.yaml"));
        match info.strip_prefix("pubspec manifest: ") {
            Some("/pubspec.yaml") => 1,
            Some(files) if is_manifest(files) => 2,
            _ if info.starts_with("GitHub Actions workflow file or composite action file: ") => 3,
            _ if (info.strip_prefix("go module information: "))
                .is_some_and(|files| files.split(", ").all(is_in_node_modules)) =>
            {
                4
            }
            _ => 0,
        }
    }
}

/// Counts elements against the [`Limits`], validates components and
/// collects warnings while a document is read.
pub(super) struct Builder {
    limits: Limits,
    components: Vec<Component>,
    /// The key of each component, in the same order.
    keys: Vec<Option<String>>,
    /// The key of the product (CycloneDX `metadata.component.bom-ref`, the
    /// SPDXID of the only package an SPDX document describes): the
    /// first component with this key is marked [`Component::is_product`].
    pub(super) product_key: Option<String>,
    /// Which `components` are parts of the product (CycloneDX
    /// `metadata.component.components`): they are never the product.
    pub(super) product_parts: Range<usize>,
    /// Whether an element with the product's key was skipped. Then no later
    /// one with this key is the product: it would not be checked.
    pub(super) product_skipped: bool,
    /// Whether the SBOM is about a directory that was scanned.
    pub(super) of_directory: bool,
    /// Keys of direct dependencies; empty if the SBOM does not say.
    direct_keys: BTreeSet<String>,
    /// The graph between components, if it is read (see [`graph`]).
    graph: Option<Graph>,
    /// Bytes charged with [`Builder::retain`].
    retained: usize,
    warnings: Vec<Warning>,
    suppressed: usize,
    /// Components left out because nothing identifies them.
    skipped: usize,
    elements: usize,
    references: usize,
    /// Bytes charged for the graph, returned if it is dropped.
    graph_charged: usize,
    /// Whether the graph did not fit in the budget and was dropped.
    graph_dropped: bool,
    fatal: Option<Error>,
}

impl Builder {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            components: Vec::new(),
            keys: Vec::new(),
            product_key: None,
            product_parts: 0..0,
            product_skipped: false,
            of_directory: false,
            direct_keys: BTreeSet::new(),
            graph: None,
            retained: 0,
            warnings: Vec::new(),
            suppressed: 0,
            skipped: 0,
            elements: 0,
            references: 0,
            graph_charged: 0,
            graph_dropped: false,
            fatal: None,
        }
    }

    /// The number of components added so far.
    pub fn len(&self) -> usize {
        self.components.len()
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

    /// Charges `bytes` to the memory budget.
    pub fn retain<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        self.retained = self.retained.saturating_add(bytes);
        if self.retained > self.limits.max_retained_bytes {
            return Err(self.fail(Error::SbomTooLarge {
                what: "bytes of data kept in memory",
                limit: self.limits.max_retained_bytes,
            }));
        }
        Ok(())
    }

    /// Returns `bytes` charged with [`Builder::retain`] to the budget.
    pub fn release(&mut self, bytes: usize) {
        self.retained = self.retained.saturating_sub(bytes);
    }

    /// Records `key` as a direct dependency of the SBOM's subject. If any
    /// is recorded, components whose key is recorded are marked direct and
    /// all other components with a key are marked not direct. Keys longer
    /// than [`MAX_FIELD_LEN`] are ignored, as for components.
    pub fn add_direct<E: de::Error>(&mut self, key: String) -> Result<(), E> {
        if key.len() > MAX_FIELD_LEN || self.direct_keys.contains(&key) {
            return Ok(());
        }
        if self.direct_keys.len() >= self.limits.max_components {
            return Err(self.fail(Error::SbomTooLarge {
                what: "direct dependencies",
                limit: self.limits.max_components,
            }));
        }
        self.retain(str_cost(&key) + 2 * size_of::<String>())?;
        self.direct_keys.insert(key);
        Ok(())
    }

    /// Whether direct dependencies should be found from the graph between
    /// components: there is no root or it is a directory
    /// (`directory_root`), it declared no dependencies, and the document
    /// has dependency references and components with a key.
    pub fn wants_graph(&self, directory_root: bool) -> bool {
        directory_root
            && self.direct_keys.is_empty()
            && self.references > 0
            && self.keys.iter().any(Option::is_some)
    }

    /// Indexes the components for [`Builder::edge`] before the first graph
    /// pass, and starts the second on the next call. Returns `false` if
    /// the graph was dropped: the pass is not needed.
    pub fn start_graph_pass(&mut self) -> bool {
        if self.graph_dropped {
            return false;
        }
        if let Some(graph) = &mut self.graph {
            graph.start_marking();
            return true;
        }
        let nodes = self.keys.iter().filter(|k| k.is_some()).count();
        if !self.charge_graph(nodes.saturating_mul(graph::NODE_COST)) {
            return false;
        }
        self.graph = Some(Graph::new(&self.keys, &self.components));
        true
    }

    /// Charges `bytes` for the graph to the memory budget. If they do not
    /// fit, the graph is dropped with a warning, its charges are returned
    /// and `false` is returned: reading goes on without it.
    pub fn charge_graph(&mut self, bytes: usize) -> bool {
        if self.graph_dropped {
            return false;
        }
        let retained = self.retained.saturating_add(bytes);
        if retained > self.limits.max_retained_bytes {
            self.graph = None;
            self.graph_dropped = true;
            self.retained = self.retained.saturating_sub(self.graph_charged);
            self.graph_charged = 0;
            self.warn(
                "the dependency graph does not fit in the memory budget; direct dependencies are unknown"
                    .to_owned(),
            );
            return false;
        }
        self.retained = retained;
        self.graph_charged = self.graph_charged.saturating_add(bytes);
        true
    }

    /// Returns `bytes` charged with [`Builder::charge_graph`].
    pub fn release_graph(&mut self, bytes: usize) {
        if !self.graph_dropped {
            self.retained = self.retained.saturating_sub(bytes);
            self.graph_charged = self.graph_charged.saturating_sub(bytes);
        }
    }

    /// The graph node of the component with key `key`, if the graph is
    /// being read and there is such a component.
    pub fn node(&self, key: &str) -> Option<usize> {
        self.graph.as_ref()?.node(&self.keys, key)
    }

    /// Records that node `from` depends on node `to`.
    pub fn edge(&mut self, from: usize, to: usize) {
        if let Some(graph) = &mut self.graph {
            graph.edge(from, to);
        }
    }

    /// Records a warning; `message` must already be escaped.
    pub fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(Warning { message });
        } else {
            self.suppressed += 1;
        }
    }

    /// Notes that the element with the key `key` is not a component.
    pub fn skip(&mut self, key: Option<&str>) {
        self.product_skipped |= key.is_some() && key == self.product_key.as_deref();
    }

    /// Validates and adds a component; problems give warnings.
    ///
    /// Fails with [`Error::SbomTooLarge`] (through [`Builder::fail`]) if the
    /// component does not fit in the memory budget.
    pub fn add<E: de::Error>(&mut self, raw: RawComponent) -> Result<(), E> {
        let purl = (raw.purl.filter(|p| !p.is_empty())).map(|p| Purl::parse(&p));
        let name = raw.name.filter(|n| !n.trim().is_empty());
        let name = match name {
            Some(name) if name.len() <= MAX_FIELD_LEN => name,
            unusable => {
                let problem = match unusable {
                    Some(_) => format!("with a name longer than {MAX_FIELD_LEN} bytes"),
                    None => "without a name".to_owned(),
                };
                let Some(Ok(purl)) = &purl else {
                    self.skipped += 1;
                    self.skip(raw.key.as_deref());
                    self.warn(format!(
                        "skipped a component {problem} and without a valid package URL"
                    ));
                    return Ok(());
                };
                // Without the namespace, which can be a local path.
                self.warn(format!(
                    "a component {problem} is listed as `{}`, the name in its package URL",
                    quoted_name(purl.name(), Some(purl), SNIPPET_CHARS)
                ));
                purl.name().to_owned()
            }
        };
        let valid = purl.as_ref().and_then(|p| p.as_ref().ok());
        let label = quoted_name(&name, valid, SNIPPET_CHARS);
        let mut component = Component::new(name);
        match purl {
            Some(Ok(purl)) => {
                component.ecosystem = Ecosystem::from_purl_type(purl.ty());
                component.version = purl.version().map(str::to_owned);
                component.purl = Some(purl);
            }
            Some(Err(err)) => self.warn(invalid_purl(&label, &err)),
            None => {}
        }
        if let Some(version) = self.field(&label, "version", raw.version) {
            // Compared after the type's normalisation (pypi versions are
            // lowercase in the package URL).
            if let Some(purl) = component.purl.as_ref()
                && let Some(purl_version) = purl.version()
                && !purl.same_version(&version)
                && !super::is_unknown_version(&version)
                // Syft writes `go1.22.5` for the Go standard library.
                && !(purl.ty() == "golang"
                    && (version.strip_prefix("go")).is_some_and(|v| purl.same_version(v)))
            {
                let shown = (version_for(&version, purl), version_for(purl_version, purl));
                self.warn(match shown {
                    (Some(version), Some(purl_version)) => format!(
                        "component `{label}`: version `{}` differs from the package URL version `{}`",
                        snippet(version, SNIPPET_CHARS),
                        snippet(purl_version, SNIPPET_CHARS)
                    ),
                    _ => format!(
                        "component `{label}`: the version differs from the package URL version"
                    ),
                });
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
                "component `{label}`: skipped {} list entries (licenses, hashes, references) beyond {MAX_LIST_ITEMS} per list",
                raw.skipped_items
            ));
        }
        let fits = match raw.origin {
            Origin::Other | Origin::NpmPackage => false,
            Origin::Project | Origin::DartPackage => {
                self.of_directory && component.ecosystem == Ecosystem::Pub
            }
            Origin::NodeModules => component.ecosystem == Ecosystem::Go,
            // A local action has no package URL.
            Origin::CiStep => matches!(component.ecosystem.purl_type(), None | Some("github")),
        };
        if fits {
            component.origin = raw.origin;
        }
        // Up to 64 entries were pushed one by one; keep only what is used.
        component.licenses.shrink_to_fit();
        component.hashes.shrink_to_fit();
        let key = raw.key.filter(|k| k.len() <= MAX_FIELD_LEN);
        self.retain(component_cost(&component, key.as_deref()))?;
        self.components.push(component);
        self.keys.push(key);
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

    fn finish(mut self, format: SbomFormat) -> (Sbom, Vec<Warning>) {
        // These sum up, so the limit in `warn` does not hide them.
        let mut last = Vec::new();
        if self.components.is_empty() {
            last.push(match self.skipped {
                0 => "the SBOM lists no components".to_owned(),
                1 => "the SBOM lists 1 component, which was skipped".to_owned(),
                n => format!("the SBOM lists {n} components, which were all skipped"),
            });
        }
        // Only the first component with the product's key, in document
        // order, is the product; others are checked, and so are parts of the
        // product with its key.
        let mut sharing = 0usize;
        if let Some(product) = &self.product_key {
            let mut marked = self.product_skipped;
            for (i, (component, key)) in self.components.iter_mut().zip(&self.keys).enumerate() {
                if key.as_ref() == Some(product) {
                    component.is_product = !marked && !self.product_parts.contains(&i);
                    sharing += usize::from(!component.is_product);
                    marked |= component.is_product;
                }
            }
        }
        if sharing > 0 {
            last.push(match (format, sharing) {
                (SbomFormat::CycloneDx(_), 1) => {
                    "1 component shares the bom-ref of the product; this does not exclude it from checks".to_owned()
                }
                (SbomFormat::CycloneDx(_), _) => format!(
                    "{sharing} components share the bom-ref of the product; this does not exclude them from checks"
                ),
                (SbomFormat::Spdx(_), 1) => {
                    "1 other package shares the SPDXID of the product; it is not treated as the product".to_owned()
                }
                (SbomFormat::Spdx(_), _) => format!(
                    "{sharing} other packages share the SPDXID of the product; they are not treated as the product"
                ),
            });
        }
        if self.suppressed > 0 {
            let s = if self.suppressed == 1 { "" } else { "s" };
            let mut message = format!("{} more warning{s} not shown", self.suppressed);
            if self.skipped > 0 {
                message.push_str(&format!(
                    "; components skipped in total (no usable name or package URL): {}",
                    self.skipped
                ));
            }
            last.push(message);
        }
        (self.warnings).extend(last.into_iter().map(|message| Warning { message }));
        let mut direct_estimated = false;
        if !self.direct_keys.is_empty() {
            for (component, key) in self.components.iter_mut().zip(&self.keys) {
                // A component without a key cannot be in the graph.
                // The product can name itself as a dependency.
                component.direct =
                    (key.as_ref()).map(|k| self.direct_keys.contains(k) && !component.is_product);
            }
        } else if let Some(graph) = &self.graph {
            graph.mark(&self.keys, &mut self.components);
            direct_estimated = self.components.iter().any(|c| c.direct.is_some());
        }
        let mut sbom = Sbom {
            format: Some(format),
            components: self.components,
            product: None,
            direct_estimated,
            of_directory: self.of_directory,
        };
        sbom.sort();
        (sbom, self.warnings)
    }
}

/// The warning about an invalid package URL, without its text.
pub(super) fn invalid_purl(label: &str, err: &PurlError) -> String {
    format!("component `{label}`: invalid package URL: {}", err.kind())
}

/// The budget charge for keeping `text` in a field of a struct already
/// charged (see [`MAX_RETAINED_BYTES`]): its heap allocation.
pub(super) fn str_cost(text: &str) -> usize {
    text.len() + STRING_COST
}

/// The budget charge for keeping `text` as an entry of a list: the
/// allocation and the `String` in the list.
pub(super) fn entry_cost(text: &str) -> usize {
    str_cost(text) + size_of::<String>()
}

/// The budget charge for keeping `component` and its `key`.
fn component_cost(component: &Component, key: Option<&str>) -> usize {
    let optional = |text: Option<&str>| text.map_or(0, str_cost);
    // The component and its key are charged 1.5 times: the component list
    // grows by doubling (unused capacity is not touched, so it costs little
    // real memory) and sorting in `finish` takes a buffer of up to half the
    // list.
    let mut cost = (size_of::<Component>() + size_of::<Option<String>>()) * 3 / 2
        + str_cost(&component.name)
        + optional(component.version.as_deref())
        + optional(key);
    if let Some(purl) = &component.purl {
        cost += str_cost(purl.ty())
            + str_cost(purl.name())
            + optional(purl.namespace())
            + optional(purl.version())
            + optional(purl.subpath());
        // A B-tree node holds up to 11 entries and, after splits, at least
        // 5; a map with one entry already allocates a whole node.
        let qualifiers = purl.qualifiers();
        cost += qualifiers.len().div_ceil(5) * (11 * size_of::<(String, String)>() + 16);
        cost += qualifiers
            .iter()
            .map(|(key, value)| str_cost(key) + str_cost(value))
            .sum::<usize>();
    }
    if let Ecosystem::Other(ty) = &component.ecosystem {
        cost += str_cost(ty);
    }
    // The list allocations themselves (lists are shrunk to their length).
    let lists = [component.licenses.len(), component.hashes.len()];
    cost += lists.iter().filter(|len| **len > 0).count() * STRING_COST;
    cost += component
        .licenses
        .iter()
        .map(|l| entry_cost(l))
        .sum::<usize>();
    cost += component
        .hashes
        .iter()
        .map(|hash| {
            let alg = match &hash.alg {
                HashAlgorithm::Other(name) => str_cost(name),
                _ => 0,
            };
            size_of::<Hash>() + str_cost(&hash.value) + alg
        })
        .sum::<usize>();
    cost
}
