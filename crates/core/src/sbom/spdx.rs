//! SPDX JSON (2.2 and 2.3) reader.
//!
//! Each package becomes a component, except the packages the document
//! describes (`SPDXRef-DOCUMENT DESCRIBES x`, `x DESCRIBED_BY
//! SPDXRef-DOCUMENT` or `documentDescribes`). Those are the subject of the
//! SBOM, such as the product itself or the scanned directory, not its
//! dependencies; CycloneDX keeps the same subject in `metadata.component`,
//! outside the component list. `licenseConcluded` and `licenseDeclared`
//! are both kept, except `NOASSERTION` and `NONE`; `checksums` become
//! hashes. The package URL is the first external reference of type
//! `purl`; if a package has several different ones, a warning says so.
//!
//! Direct dependencies: if the document describes exactly one package and
//! `DEPENDS_ON` or `DEPENDENCY_OF` relationships give it at least one
//! dependency, those packages are direct and all others are not.
//! Otherwise `direct` is unknown. `CONTAINS` is not a dependency: SBOMs of
//! a directory use it for every package found, direct or not.
//!
//! Packages are streamed as in the CycloneDX reader. The document is read
//! three times: the format probe; the described packages, from
//! `documentDescribes` and `relationships` (which may come after
//! `packages`); then the packages and the direct dependencies. Repeated
//! keys in a package, a relationship or at the top level are errors.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess};

use super::read::{Builder, MAX_FIELD_LEN, MAX_LIST_ITEMS, RawComponent, entry_cost, stream};
use super::stream::{BoundedList, Each, Element, MapElement, OrNull, References, SeenFields};
use crate::error::{Error, Result};
use crate::text::snippet;

/// The SPDX identifier of the document itself.
const DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";

/// Adds the packages of the SPDX document in `bytes` to `builder`.
pub(super) fn read(bytes: &[u8], builder: &mut Builder) -> Result<()> {
    let mut described = BTreeSet::new();
    stream(bytes, builder, |deserializer, builder| {
        let mut document = Document {
            builder,
            described: &mut described,
            root: None,
            first_pass: true,
        };
        deserializer.deserialize_map(Element(&mut document))
    })?;
    let root = match described.first() {
        Some(root) if described.len() == 1 => Some(root.clone()),
        _ => None,
    };
    stream(bytes, builder, |deserializer, builder| {
        let mut document = Document {
            builder,
            described: &mut described,
            root: root.as_deref(),
            first_pass: false,
        };
        deserializer.deserialize_map(Element(&mut document))
    })
}

/// The top-level object, read in two passes.
struct Document<'a> {
    builder: &'a mut Builder,
    described: &'a mut BTreeSet<String>,
    /// The only described package, in the second pass.
    root: Option<&'a str>,
    first_pass: bool,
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
        if id.len() > MAX_FIELD_LEN || self.described.contains(&id) {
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
                    let ids = map.next_value_seed(OrNull(References {
                        builder: &mut *self.builder,
                        keep: true,
                    }))?;
                    let buffered: usize = ids.iter().map(|id| entry_cost(id)).sum();
                    self.builder.release(buffered);
                    for id in ids {
                        self.describe(id)?;
                    }
                }
                TopField::Packages if !self.first_pass => {
                    let mut packages = Packages {
                        builder: &mut *self.builder,
                        described: self.described,
                    };
                    map.next_value_seed(OrNull(Each(&mut packages)))?;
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
/// pass, the dependencies of the root in the second.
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
        match (document.first_pass, ty.as_str()) {
            (true, "DESCRIBES") if from == DOCUMENT_ID => document.describe(to),
            (true, "DESCRIBED_BY") if to == DOCUMENT_ID => document.describe(from),
            (false, "DEPENDS_ON") if Some(from.as_str()) == document.root => {
                document.builder.add_direct(to)
            }
            (false, "DEPENDENCY_OF") if Some(to.as_str()) == document.root => {
                document.builder.add_direct(from)
            }
            _ => Ok(()),
        }
    }
}

/// The elements of `packages`.
struct Packages<'a> {
    builder: &'a mut Builder,
    described: &'a BTreeSet<String>,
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
    #[serde(other)]
    Other,
}

const PACKAGE_FIELDS: [&str; 7] = [
    "SPDXID",
    "name",
    "versionInfo",
    "externalRefs",
    "licenseConcluded",
    "licenseDeclared",
    "checksums",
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
        let mut purls = Vec::new();
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != PackageField::Other {
                seen.check(key as usize, &PACKAGE_FIELDS)?;
            }
            match key {
                PackageField::SpdxId => raw.key = map.next_value()?,
                PackageField::Name => raw.name = map.next_value()?,
                PackageField::VersionInfo => raw.version = map.next_value()?,
                PackageField::ExternalRefs => {
                    let (refs, skipped) = map.next_value_seed(BoundedList::new(MAX_LIST_ITEMS))?;
                    purls = refs
                        .into_iter()
                        .filter(|r: &ExternalRef| r.reference_type.as_deref() == Some("purl"))
                        .filter_map(|r| r.reference_locator)
                        .collect();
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
                PackageField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if raw
            .key
            .as_ref()
            .is_some_and(|id| self.described.contains(id))
        {
            return Ok(());
        }
        let mut purls = purls.into_iter();
        raw.purl = purls.next();
        let others = purls.filter(|p| Some(p) != raw.purl.as_ref()).count();
        if others > 0 {
            let label = snippet(raw.name.as_deref().unwrap_or(""), 80);
            self.builder.warn(format!(
                "component `{label}`: {others} more package URLs ignored, using the first"
            ));
        }
        self.builder.add(raw)
    }
}
