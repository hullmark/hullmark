//! SPDX JSON (2.2 and 2.3) reader.
//!
//! Each package becomes a component, with these exceptions:
//! - If the document describes exactly one package (`SPDXRef-DOCUMENT
//!   DESCRIBES x`, `x DESCRIBED_BY SPDXRef-DOCUMENT` or
//!   `documentDescribes`), that package is the product the SBOM is about,
//!   not a dependency: it is marked as the product
//!   ([`super::Component::is_product`]). If several packages are
//!   described, none is marked. Only the first package with the product's
//!   SPDXID is marked; others are counted in a warning.
//! - Packages with `primaryPackagePurpose` `FILE` describe files, not
//!   packages, and are skipped, like CycloneDX components of type `file`.
//!   So is the package that Syft writes for the scanned directory, which has
//!   no purpose in SPDX 2.2 (see [`is_syft_directory`]).
//!
//! `licenseConcluded` and `licenseDeclared` are both kept, except
//! `NOASSERTION` and `NONE`; `checksums` become hashes. The package URL is
//! the first valid external reference of type `purl`; invalid ones give a
//! warning, and so do further valid ones that differ from it. Only purl
//! references count towards the limit of [`MAX_LIST_ITEMS`]; other
//! references are read and dropped.
//!
//! Direct dependencies: if exactly one package is described and
//! relationships declare at least one dependency of it, those packages are
//! direct and all others are not; otherwise see below. A
//! declared dependency is `product DEPENDS_ON x` or `x *_DEPENDENCY_OF
//! product` in any scope (plain, `BUILD_`, `DEV_`, `OPTIONAL_`,
//! `PROVIDED_`, `RUNTIME_`, `TEST_`): direct means declared by the product,
//! whatever the scope. `CONTAINS` is not a dependency: SBOMs of a
//! directory use it for every package found, direct or not.
//!
//! If nothing is described, or the only described element is a directory
//! and declares no dependencies (in Syft SBOMs of a directory it is a
//! `FILE` package that only `CONTAINS` the packages; an element that is
//! not a package counts the same), direct dependencies are found from the
//! dependency relationships between the packages with the rule in
//! [`super::graph`]: what a package that no package depends on depends on
//! is direct. Other relationship types, including `CONTAINS`, are not
//! part of that graph. A described package without dependencies, or
//! several described packages, leave `direct` unknown; `product
//! DEPENDS_ON NONE` declares that there are none, so every package is not
//! direct.
//!
//! Packages are streamed as in the CycloneDX reader. The document is read
//! three times: the format probe; the described packages, from
//! `documentDescribes` and `relationships` (which may come after
//! `packages`); then the packages and the direct dependencies; twice more
//! for the graph between packages if needed. Repeated keys in a package,
//! a relationship or at the top level are errors.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::read::{
    Builder, MAX_FIELD_LEN, MAX_LIST_ITEMS, RawComponent, SNIPPET_CHARS, SyftSourceInfo,
    entry_cost, invalid_purl, stream,
};
use super::stream::{BoundedList, Each, Element, MapElement, OrNull, SeenFields};
use crate::error::{Error, Result};
use crate::purl::Purl;
use crate::shown::quoted_name;

/// The SPDX identifier of the document itself.
const DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";

/// Whether `id` is the SPDXID that Syft gives the scanned directory or file.
/// SPDX 2.2 has no `primaryPackagePurpose` to tell it from a package.
fn is_syft_directory(id: &str) -> bool {
    [
        "SPDXRef-DocumentRoot-Directory-",
        "SPDXRef-DocumentRoot-File-",
    ]
    .iter()
    .any(|start| id.starts_with(start))
}

/// Relationship types that declare that the related element is a
/// dependency of the element (`x DEPENDENCY_OF product`).
const DEPENDENCY_OF: [&str; 7] = [
    "DEPENDENCY_OF",
    "BUILD_DEPENDENCY_OF",
    "DEV_DEPENDENCY_OF",
    "OPTIONAL_DEPENDENCY_OF",
    "PROVIDED_DEPENDENCY_OF",
    "RUNTIME_DEPENDENCY_OF",
    "TEST_DEPENDENCY_OF",
];

/// Adds the packages of the SPDX document in `bytes` to `builder`.
pub(super) fn read(bytes: &[u8], builder: &mut Builder) -> Result<()> {
    let mut described = BTreeSet::new();
    let mut root_package = false;
    stream(bytes, builder, |deserializer, builder| {
        let mut document = Document {
            builder,
            described: &mut described,
            root: None,
            first_pass: true,
            graph: false,
            root_package: &mut root_package,
        };
        deserializer.deserialize_map(Element(&mut document))
    })?;
    let root = match described.first() {
        Some(root) if described.len() == 1 => Some(root.clone()),
        _ => None,
    };
    builder.product_key.clone_from(&root);
    builder.of_directory = root.as_deref().is_some_and(is_syft_directory);
    stream(bytes, builder, |deserializer, builder| {
        let mut document = Document {
            builder,
            described: &mut described,
            root: root.as_deref(),
            first_pass: false,
            graph: false,
            root_package: &mut root_package,
        };
        deserializer.deserialize_map(Element(&mut document))
    })?;
    // No subject, or one that is a `FILE` package or not a package.
    let directory_root = described.is_empty() || (root.is_some() && !root_package);
    if builder.wants_graph(directory_root) {
        // The first pass finds the edges, the second marks direct ones.
        for _ in 0..2 {
            if !builder.start_graph_pass() {
                break;
            }
            stream(bytes, builder, |deserializer, builder| {
                let mut document = Document {
                    builder,
                    described: &mut described,
                    root: None,
                    first_pass: false,
                    graph: true,
                    root_package: &mut root_package,
                };
                deserializer.deserialize_map(Element(&mut document))
            })?;
        }
    }
    Ok(())
}

/// The top-level object, read in two passes.
struct Document<'a> {
    builder: &'a mut Builder,
    described: &'a mut BTreeSet<String>,
    /// The only described package, in the second pass.
    root: Option<&'a str>,
    first_pass: bool,
    /// Whether only the graph between packages is read, after the
    /// packages.
    graph: bool,
    /// Set if the only described element is a package, not of purpose
    /// `FILE`.
    root_package: &'a mut bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum TopField {
    DocumentDescribes,
    Packages,
    Relationships,
    #[serde(other)]
    Other,
}

const TOP_FIELDS: [&str; 3] = ["documentDescribes", "packages", "relationships"];

impl Document<'_> {
    /// Records `id` as a described package.
    fn describe<E: de::Error>(&mut self, id: String) -> Result<(), E> {
        if id == DOCUMENT_ID || id.len() > MAX_FIELD_LEN || self.described.contains(&id) {
            return Ok(());
        }
        let limit = self.builder.limits().max_components;
        if self.described.len() >= limit {
            return Err(self.builder.fail(Error::SbomTooLarge {
                what: "described packages",
                limit,
            }));
        }
        self.builder.retain(entry_cost(&id) + size_of::<String>())?;
        self.described.insert(id);
        Ok(())
    }
}

impl MapElement for Document<'_> {
    fn before<E: de::Error>(&mut self) -> Result<(), E> {
        Ok(())
    }

    fn visit<'de, A: MapAccess<'de>>(&mut self, mut map: A) -> Result<(), A::Error> {
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != TopField::Other {
                seen.check(key as usize, &TOP_FIELDS)?;
            }
            match key {
                TopField::DocumentDescribes if self.first_pass => {
                    map.next_value_seed(OrNull(Described(&mut *self)))?;
                }
                TopField::Packages if !self.first_pass && !self.graph => {
                    let mut packages = Packages {
                        builder: &mut *self.builder,
                        root: self.root,
                        product_seen: false,
                    };
                    map.next_value_seed(OrNull(Each(&mut packages)))?;
                    *self.root_package |= packages.product_seen;
                }
                TopField::Relationships => {
                    map.next_value_seed(OrNull(Each(&mut Relationships(&mut *self))))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// The `documentDescribes` array: each identifier is counted as a
/// reference and recorded as it is read. Wrap in [`OrNull`].
struct Described<'b, 'a>(&'b mut Document<'a>);

impl<'de> DeserializeSeed<'de> for Described<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Described<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of SPDX identifiers")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(id) = seq.next_element::<String>()? {
            self.0.builder.count_reference()?;
            self.0.describe(id)?;
        }
        Ok(())
    }
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum RelationshipField {
    SpdxElementId,
    RelatedSpdxElement,
    RelationshipType,
    #[serde(other)]
    Other,
}

const RELATIONSHIP_FIELDS: [&str; 3] = ["spdxElementId", "relatedSpdxElement", "relationshipType"];

/// The elements of `relationships`: the described packages in the first
/// pass, the dependencies of the root in the second, the dependencies
/// between packages in graph passes.
struct Relationships<'b, 'a>(&'b mut Document<'a>);

impl MapElement for Relationships<'_, '_> {
    fn before<E: de::Error>(&mut self) -> Result<(), E> {
        if self.0.first_pass {
            self.0.builder.count_reference()?;
        }
        Ok(())
    }

    fn visit<'de, A: MapAccess<'de>>(&mut self, mut map: A) -> Result<(), A::Error> {
        let (mut from, mut to, mut ty) = (None::<String>, None::<String>, None::<String>);
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != RelationshipField::Other {
                seen.check(key as usize, &RELATIONSHIP_FIELDS)?;
            }
            match key {
                RelationshipField::SpdxElementId => from = map.next_value()?,
                RelationshipField::RelatedSpdxElement => to = map.next_value()?,
                RelationshipField::RelationshipType => ty = map.next_value()?,
                RelationshipField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(from), Some(to), Some(ty)) = (from, to, ty) else {
            return Ok(());
        };
        let document = &mut *self.0;
        let ty = ty.as_str();
        if document.first_pass {
            return match ty {
                "DESCRIBES" if from == DOCUMENT_ID => document.describe(to),
                "DESCRIBED_BY" if to == DOCUMENT_ID => document.describe(from),
                _ => Ok(()),
            };
        }
        if document.graph {
            let builder = &mut *document.builder;
            let (from, to) = if ty == "DEPENDS_ON" {
                (from, to)
            } else if DEPENDENCY_OF.contains(&ty) {
                (to, from)
            } else {
                return Ok(());
            };
            if let (Some(from), Some(to)) = (builder.node(&from), builder.node(&to)) {
                builder.edge(from, to);
            }
            return Ok(());
        }
        if ty == "DEPENDS_ON" && Some(from.as_str()) == document.root {
            document.builder.add_direct(to)
        } else if DEPENDENCY_OF.contains(&ty) && Some(to.as_str()) == document.root {
            document.builder.add_direct(from)
        } else {
            Ok(())
        }
    }
}

/// The elements of `packages`.
struct Packages<'a> {
    builder: &'a mut Builder,
    /// The only described package: the product.
    root: Option<&'a str>,
    product_seen: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum PackageField {
    #[serde(rename = "SPDXID")]
    SpdxId,
    Name,
    VersionInfo,
    ExternalRefs,
    LicenseConcluded,
    LicenseDeclared,
    Checksums,
    PrimaryPackagePurpose,
    SourceInfo,
    #[serde(other)]
    Other,
}

/// The fields that must not be repeated; `sourceInfo` may be.
const PACKAGE_FIELDS: [&str; 8] = [
    "SPDXID",
    "name",
    "versionInfo",
    "externalRefs",
    "licenseConcluded",
    "licenseDeclared",
    "checksums",
    "primaryPackagePurpose",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalRef {
    reference_type: Option<String>,
    reference_locator: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Checksum {
    algorithm: Option<String>,
    checksum_value: Option<String>,
}

impl MapElement for Packages<'_> {
    fn before<E: de::Error>(&mut self) -> Result<(), E> {
        self.builder.count_component(1)
    }

    fn visit<'de, A: MapAccess<'de>>(&mut self, mut map: A) -> Result<(), A::Error> {
        let mut raw = RawComponent::default();
        let (mut purls, mut purpose) = (Vec::new(), None::<String>);
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if !matches!(key, PackageField::SourceInfo | PackageField::Other) {
                seen.check(key as usize, &PACKAGE_FIELDS)?;
            }
            match key {
                PackageField::SpdxId => raw.key = map.next_value()?,
                PackageField::Name => raw.name = map.next_value()?,
                PackageField::VersionInfo => raw.version = map.next_value()?,
                PackageField::ExternalRefs => {
                    let skipped;
                    (purls, skipped) = map.next_value_seed(OrNull(PurlRefs))?;
                    raw.skipped_items += skipped;
                }
                PackageField::LicenseConcluded | PackageField::LicenseDeclared => {
                    if let Some(license) = map.next_value::<Option<String>>()? {
                        raw.licenses.push(license);
                    }
                }
                PackageField::Checksums => {
                    let (checksums, skipped) =
                        map.next_value_seed(BoundedList::new(MAX_LIST_ITEMS))?;
                    raw.hashes = checksums
                        .into_iter()
                        .filter_map(|c: Checksum| Some((c.algorithm?, c.checksum_value?)))
                        .collect();
                    raw.skipped_items += skipped;
                }
                PackageField::PrimaryPackagePurpose => purpose = map.next_value()?,
                PackageField::SourceInfo => {
                    raw.origin = SyftSourceInfo::origin(&map.next_value()?);
                }
                PackageField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        // Only the package that the document describes: another one with such
        // an ID would vanish from the report.
        let is_directory = purpose.is_none()
            && purls.is_empty()
            && self.root.is_some_and(is_syft_directory)
            && raw.key.as_deref() == self.root;
        if purpose.as_deref() == Some("FILE") || is_directory {
            self.builder.skip(raw.key.as_deref());
            return Ok(());
        }
        self.product_seen |= self.root.is_some() && raw.key.as_deref() == self.root;
        let valid = purls.iter().find_map(|p| Purl::parse(p).ok());
        let name = raw.name.as_deref().unwrap_or("");
        let label = quoted_name(name, valid.as_ref(), SNIPPET_CHARS);
        raw.purl = if raw.name.as_deref().is_some_and(|n| !n.trim().is_empty()) {
            self.choose_purl(&label, purls)
        } else {
            // The warning about the missing name is enough.
            purls.into_iter().find(|p| Purl::parse(p).is_ok())
        };
        self.builder.add(raw)
    }
}

impl Packages<'_> {
    /// The first valid package URL; warns about invalid ones and about
    /// further valid ones that differ from it.
    fn choose_purl(&mut self, label: &str, purls: Vec<String>) -> Option<String> {
        let mut chosen: Option<(String, Purl)> = None;
        let mut different = 0;
        for text in purls {
            match Purl::parse(&text) {
                Err(err) => self.builder.warn(invalid_purl(label, &err)),
                Ok(purl) => match &chosen {
                    None => chosen = Some((text, purl)),
                    Some((_, first)) if *first != purl => different += 1,
                    Some(_) => {}
                },
            }
        }
        if different > 0 {
            self.builder.warn(format!(
                "component `{label}`: using its first valid package URL; ignored {different} other package URL(s)"
            ));
        }
        chosen.map(|(text, _)| text)
    }
}

/// `referenceType` of a package URL: the short name and the URI.
const PURL_TYPES: [&str; 2] = ["purl", "http://spdx.org/rdf/references/purl"];

/// The `externalRefs` array. Every entry is read; only the locators of
/// `purl` references are kept, at most [`MAX_LIST_ITEMS`], so that other
/// references listed first (such as CPEs) cannot push the purl out. The
/// value is the kept locators and the number of purl references skipped.
/// Wrap in [`OrNull`].
struct PurlRefs;

impl<'de> DeserializeSeed<'de> for PurlRefs {
    type Value = (Vec<String>, usize);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for PurlRefs {
    type Value = (Vec<String>, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of external references")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let (mut kept, mut skipped) = (Vec::new(), 0);
        while let Some(reference) = seq.next_element::<ExternalRef>()? {
            if !(reference.reference_type.as_deref()).is_some_and(|ty| PURL_TYPES.contains(&ty)) {
                continue;
            }
            match reference.reference_locator {
                Some(locator) if kept.len() < MAX_LIST_ITEMS => kept.push(locator),
                Some(_) => skipped += 1,
                None => {}
            }
        }
        Ok((kept, skipped))
    }
}
