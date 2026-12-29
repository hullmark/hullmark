//! CycloneDX JSON (1.4 to 1.7) reader.
//!
//! Reads `components` (including nested `components`), skipping components
//! of type `file`: they describe files such as lockfiles, not packages.
//! `metadata.component.components`, the parts of the product, are read the
//! same way and with the same limits, except for those that are the product
//! itself (see [`ComponentList::product`]).
//! A `group` is joined to the name with `/` (`org.slf4j/slf4j-api`), as in
//! [`Component::from_purl`](super::Component::from_purl). A key repeated
//! in a component, or in an entry of `dependencies`, is an error, as with
//! derived `Deserialize`: tools that keep the first or the last value
//! would otherwise read different packages from the same file.
//!
//! Direct dependencies: if `metadata.component` has a `bom-ref` and the
//! `dependencies` graph lists at least one dependency for it, components
//! it depends on are direct and all other components with a `bom-ref` are
//! not. If there is no `metadata.component`, or it is of type `file` (a
//! directory, as in Syft SBOMs of a directory) and lists no dependencies,
//! direct dependencies are found from the graph between the components
//! with the rule in [`super::graph`]: what a component that nothing
//! depends on depends on is direct. Otherwise `direct` is unknown, also
//! for a root package (`application`, `container`, `firmware`, ...)
//! without dependencies: an empty `dependsOn` says it has none, and with
//! no entry the SBOM does not say.
//!
//! Components and dependencies are streamed: each list element is counted
//! and reduced to a [`RawComponent`] as it is read (see [`super::stream`]).
//! With the format probe, the document is read three times: the probe,
//! the root `bom-ref` (which may come after the graph), and the components
//! and graph; twice more for the graph between components if needed.
//! The fields of `metadata.component` that are used (`type`, `bom-ref`,
//! `name`, `version`, `purl`) are read with derived `Deserialize` in the
//! first pass: a repeated key or a wrong type there is an error.

use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::graph::BUFFERED_COST;
use super::mentions::Mentions;
use super::read::{
    Builder, MAX_FIELD_LEN, MAX_LIST_ITEMS, RawComponent, SyftOrigin, entry_cost, from_json, stream,
};
use super::stream::{BoundedList, OrNull, References, SeenFields};
use super::{Product, is_unknown_version};
use crate::error::Result;
use crate::purl::Purl;

/// The parts of the document read in the first pass.
#[derive(Deserialize)]
struct Head {
    metadata: Option<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    component: Option<Root>,
}

#[derive(Deserialize)]
struct Root {
    #[serde(rename = "bom-ref")]
    bom_ref: Option<String>,
    #[serde(rename = "type")]
    ty: Option<String>,
    name: Option<String>,
    version: Option<String>,
    purl: Option<String>,
}

impl Root {
    /// The product, without over-long values; an invalid package URL is
    /// noted in [`Product::invalid_purl`].
    fn product(&self) -> Option<Product> {
        let field = |v: &Option<String>| v.clone().filter(|v| v.len() <= MAX_FIELD_LEN);
        let purl = self.purl.as_deref().map(Purl::parse);
        let product = Product {
            name: field(&self.name),
            version: field(&self.version),
            invalid_purl: purl.as_ref().is_some_and(Result::is_err),
            purl: purl.and_then(Result::ok),
        };
        (product != Product::default()).then_some(product)
    }
}

#[derive(Deserialize)]
struct LicenseChoice {
    license: Option<License>,
    expression: Option<String>,
}

#[derive(Deserialize)]
struct License {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct CdxHash {
    alg: Option<String>,
    content: Option<String>,
}

/// Adds the components of the CycloneDX document in `bytes` to `builder`
/// and returns the product from `metadata.component`, if any.
pub(super) fn read(bytes: &[u8], builder: &mut Builder) -> Result<Option<Product>> {
    let head: Head = from_json(bytes)?;
    let root = head.metadata.and_then(|m| m.component);
    // Syft describes the scanned directory as a component of type `file`.
    let directory_root = root
        .as_ref()
        .is_none_or(|r| r.ty.as_deref() == Some("file"));
    let of_directory = root.is_some() && directory_root;
    let product = root.as_ref().and_then(Root::product);
    // An empty `bom-ref` identifies nothing: it is treated as missing.
    let root = root.and_then(|r| r.bom_ref).filter(|r| !r.is_empty());
    builder.product_key.clone_from(&root);
    builder.of_directory = of_directory;
    stream(bytes, builder, |deserializer, builder| {
        deserializer.deserialize_map(Document {
            builder,
            product: product.as_ref(),
            root: root.as_deref(),
            graph: false,
        })
    })?;
    if builder.wants_graph(directory_root) {
        // The first pass finds the edges, the second marks direct ones.
        for _ in 0..2 {
            if !builder.start_graph_pass() {
                break;
            }
            stream(bytes, builder, |deserializer, builder| {
                deserializer.deserialize_map(Document {
                    builder,
                    product: None,
                    root: None,
                    graph: true,
                })
            })?;
        }
    }
    Ok(product)
}

/// Visits the top-level object.
struct Document<'a> {
    builder: &'a mut Builder,
    product: Option<&'a Product>,
    root: Option<&'a str>,
    /// Whether only the graph between components is read, after the
    /// components.
    graph: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum TopField {
    Metadata,
    Components,
    Dependencies,
    #[serde(other)]
    Other,
}

const TOP_FIELDS: [&str; 3] = ["metadata", "components", "dependencies"];

impl<'de> Visitor<'de> for Document<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a CycloneDX document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != TopField::Other {
                seen.check(key as usize, &TOP_FIELDS)?;
            }
            match key {
                TopField::Metadata if !self.graph => map.next_value_seed(OrNull(ProductParts {
                    builder: &mut *self.builder,
                    product: self.product,
                    in_component: false,
                }))?,
                TopField::Components if !self.graph => {
                    map.next_value_seed(OrNull(ComponentList {
                        builder: &mut *self.builder,
                        product: None,
                        depth: 1,
                    }))?
                }
                TopField::Dependencies => map.next_value_seed(OrNull(DependencyList {
                    builder: &mut *self.builder,
                    root: self.root,
                    graph: self.graph,
                }))?,
                TopField::Metadata | TopField::Components | TopField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// Reads `metadata.component.components`. Visits `metadata`, then, with
/// `in_component`, the `component` in it. Wrap in [`OrNull`].
struct ProductParts<'a> {
    builder: &'a mut Builder,
    product: Option<&'a Product>,
    in_component: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum MetadataField {
    Component,
    Components,
    #[serde(other)]
    Other,
}

const METADATA_FIELDS: [&str; 2] = ["component", "components"];

impl<'de> DeserializeSeed<'de> for ProductParts<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ProductParts<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a metadata object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            match (key, self.in_component) {
                (MetadataField::Component, false) => {
                    seen.check(key as usize, &METADATA_FIELDS)?;
                    map.next_value_seed(OrNull(ProductParts {
                        builder: &mut *self.builder,
                        product: self.product,
                        in_component: true,
                    }))?;
                }
                (MetadataField::Components, true) => {
                    seen.check(key as usize, &METADATA_FIELDS)?;
                    let start = self.builder.len();
                    let skipped = self.builder.product_skipped;
                    map.next_value_seed(OrNull(ComponentList {
                        builder: &mut *self.builder,
                        product: self.product,
                        depth: 1,
                    }))?;
                    self.builder.product_parts = start..self.builder.len();
                    // A part is never the product, also if it was skipped.
                    self.builder.product_skipped = skipped;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// A list of components at nesting `depth`. Wrap in [`OrNull`].
struct ComponentList<'a> {
    builder: &'a mut Builder,
    /// Set for the parts of the product: parts with its package URL, apart
    /// from qualifiers and subpath, are the product itself and left out,
    /// unless they state another version. cargo-cyclonedx lists the
    /// binaries and libraries of a crate this way
    /// (`pkg:cargo/app@1.0.0#src/main.rs`).
    product: Option<&'a Product>,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ComponentList<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ComponentList<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of components")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(()) = seq.next_element_seed(ComponentSeed {
            builder: &mut *self.builder,
            product: self.product,
            depth: self.depth,
        })? {}
        Ok(())
    }
}

/// One component at nesting `depth`. It is counted, and the depth
/// checked, before its content is read.
struct ComponentSeed<'a> {
    builder: &'a mut Builder,
    /// As in [`ComponentList`].
    product: Option<&'a Product>,
    depth: usize,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum Field {
    #[serde(rename = "type")]
    Type,
    #[serde(rename = "bom-ref")]
    BomRef,
    Name,
    Group,
    Version,
    Purl,
    Licenses,
    Hashes,
    Components,
    Properties,
    #[serde(other)]
    Other,
}

/// The fields that must not be repeated. `properties` may be: they only say
/// where Syft found a component.
const FIELDS: [&str; 9] = [
    "type",
    "bom-ref",
    "name",
    "group",
    "version",
    "purl",
    "licenses",
    "hashes",
    "components",
];

impl<'de> DeserializeSeed<'de> for ComponentSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.builder.count_component(self.depth)?;
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ComponentSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a component object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut raw = RawComponent::default();
        let (mut ty, mut group) = (None::<String>, None::<String>);
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if !matches!(key, Field::Properties | Field::Other) {
                seen.check(key as usize, &FIELDS)?;
            }
            match key {
                Field::Type => ty = map.next_value()?,
                Field::BomRef => raw.key = map.next_value()?,
                Field::Name => raw.name = map.next_value()?,
                Field::Group => group = map.next_value()?,
                Field::Version => raw.version = map.next_value()?,
                Field::Purl => raw.purl = map.next_value()?,
                Field::Licenses => {
                    let (licenses, skipped) =
                        map.next_value_seed(BoundedList::new(MAX_LIST_ITEMS))?;
                    raw.licenses = licenses
                        .into_iter()
                        .filter_map(|choice: LicenseChoice| {
                            choice
                                .expression
                                .or_else(|| choice.license.and_then(|l| l.id.or(l.name)))
                        })
                        .collect();
                    raw.skipped_items += skipped;
                }
                Field::Hashes => {
                    let (hashes, skipped) =
                        map.next_value_seed(BoundedList::new(MAX_LIST_ITEMS))?;
                    raw.hashes = hashes
                        .into_iter()
                        .filter_map(|h: CdxHash| Some((h.alg?, h.content?)))
                        .collect();
                    raw.skipped_items += skipped;
                }
                Field::Components => map.next_value_seed(OrNull(ComponentList {
                    builder: &mut *self.builder,
                    product: self.product,
                    depth: self.depth + 1,
                }))?,
                Field::Properties => {
                    raw.has_origin |= map.next_value::<Mentions<SyftOrigin>>()?.0;
                }
                Field::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if ty.as_deref() == Some("file") {
            self.builder.skip(raw.key.as_deref());
            return Ok(());
        }
        if let (Some(product), Some(purl)) = (self.product, &raw.purl)
            && Purl::parse(purl).is_ok_and(|purl| {
                let agrees =
                    |v: &str| v.trim().is_empty() || is_unknown_version(v) || purl.same_version(v);
                product.is_package(&purl) && raw.version.as_deref().is_none_or(agrees)
            })
        {
            return Ok(());
        }
        if let (Some(group), Some(name)) = (group, &mut raw.name)
            && !group.is_empty()
            && !name.trim().is_empty()
        {
            *name = format!("{group}/{name}");
        }
        self.builder.add(raw)
    }
}

/// The `dependencies` list. Entries and the references in them are
/// counted; only the dependencies of `root` are kept. In a graph pass
/// (`graph`), nothing is counted again and the edges between components
/// go to the builder. Wrap in [`OrNull`].
struct DependencyList<'a> {
    builder: &'a mut Builder,
    root: Option<&'a str>,
    graph: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(field_identifier, rename_all = "camelCase")]
enum DependencyField {
    Ref,
    DependsOn,
    #[serde(other)]
    Other,
}

const DEPENDENCY_FIELDS: [&str; 2] = ["ref", "dependsOn"];

impl<'de> DeserializeSeed<'de> for DependencyList<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for DependencyList<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of dependencies")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(()) = seq.next_element_seed(Dependency {
            builder: &mut *self.builder,
            root: self.root,
            graph: self.graph,
        })? {}
        Ok(())
    }
}

/// One entry of `dependencies`.
struct Dependency<'a> {
    builder: &'a mut Builder,
    root: Option<&'a str>,
    graph: bool,
}

impl<'de> DeserializeSeed<'de> for Dependency<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if !self.graph {
            self.builder.count_reference()?;
        }
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Dependency<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a dependency object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.graph {
            return self.visit_edges(map);
        }
        let mut reference = None::<String>;
        let mut depends_on = Vec::new();
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != DependencyField::Other {
                seen.check(key as usize, &DEPENDENCY_FIELDS)?;
            }
            match key {
                DependencyField::Ref => reference = map.next_value()?,
                DependencyField::DependsOn => {
                    // Kept if this may be the root: `ref` may come later.
                    let keep = self.root.is_some()
                        && reference.as_deref().is_none_or(|r| Some(r) == self.root);
                    depends_on = map.next_value_seed(OrNull(References {
                        builder: &mut *self.builder,
                        keep,
                    }))?;
                }
                DependencyField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        // The buffer was charged to the budget; direct keys are charged
        // again when they are recorded.
        let buffered: usize = depends_on.iter().map(|r| entry_cost(r)).sum();
        self.builder.release(buffered);
        if self.root.is_some() && reference.as_deref() == self.root {
            for key in depends_on {
                self.builder.add_direct(key)?;
            }
        }
        Ok(())
    }
}

impl Dependency<'_> {
    /// Reads an entry in a graph pass. If `ref` comes first, edges are
    /// recorded as the references are read; otherwise the components they
    /// resolve to are buffered until `ref` is known.
    fn visit_edges<'de, A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut reference = None::<String>;
        let mut buffered = Vec::new();
        // Keys were checked in the first pass; checked again so that the
        // passes read the same entry.
        let mut seen = SeenFields::default();
        while let Some(key) = map.next_key()? {
            if key != DependencyField::Other {
                seen.check(key as usize, &DEPENDENCY_FIELDS)?;
            }
            match key {
                DependencyField::Ref => reference = map.next_value()?,
                DependencyField::DependsOn => {
                    let from = reference.as_deref().map(|r| self.builder.node(r));
                    buffered = map.next_value_seed(OrNull(Targets {
                        builder: &mut *self.builder,
                        from,
                    }))?;
                }
                DependencyField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        self.builder
            .release_graph(buffered.len().saturating_mul(BUFFERED_COST));
        if let Some(from) = reference.and_then(|r| self.builder.node(&r)) {
            for to in buffered {
                self.builder.edge(from, to);
            }
        }
        Ok(())
    }
}

/// The `dependsOn` array in a graph pass. With `from` known (`ref` came
/// first), edges from it are recorded at once and nothing is kept;
/// otherwise the graph nodes of the references are returned, charged with
/// [`Builder::charge_graph`] (the caller releases them). Wrap in
/// [`OrNull`].
struct Targets<'b> {
    builder: &'b mut Builder,
    /// The node of `ref`, if `ref` was read; `Some(None)` if it is not a
    /// component.
    from: Option<Option<usize>>,
}

impl<'de> DeserializeSeed<'de> for Targets<'_> {
    type Value = Vec<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Targets<'_> {
    type Value = Vec<usize>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<usize>, A::Error> {
        let mut nodes = Vec::new();
        while let Some(node) = seq.next_element_seed(Lookup(&*self.builder))? {
            match (node, self.from) {
                (None, _) | (_, Some(None)) => {}
                (Some(to), Some(Some(from))) => self.builder.edge(from, to),
                (Some(to), None) => {
                    if self.builder.charge_graph(BUFFERED_COST) {
                        nodes.push(to);
                    }
                }
            }
        }
        Ok(nodes)
    }
}

/// A string looked up as a component key, without being stored: its graph
/// node, if any.
struct Lookup<'b>(&'b Builder);

impl<'de> DeserializeSeed<'de> for Lookup<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Lookup<'_> {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<Option<usize>, E> {
        Ok(self.0.node(key))
    }
}
