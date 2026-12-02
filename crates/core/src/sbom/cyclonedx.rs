//! CycloneDX JSON (1.4 to 1.6) reader.
//!
//! Reads `components` (including nested `components`), skipping components
//! of type `file`: they describe files such as lockfiles, not packages.
//! A `group` is joined to the name with `/` (`org.slf4j/slf4j-api`), as in
//! [`Component::from_purl`](super::Component::from_purl).
//!
//! Direct dependencies: if `metadata.component` has a `bom-ref` and the
//! `dependencies` graph lists at least one dependency for it, components
//! it depends on are direct and all other components with a `bom-ref` are
//! not. Otherwise
//! (no root, no graph, or the root has no listed dependencies, as in SBOMs
//! of a directory) `direct` is unknown.

use std::collections::BTreeSet;

use serde::Deserialize;

use super::read::{Builder, RawComponent};
use crate::error::{Error, Result};

#[derive(Deserialize)]
pub(super) struct Bom {
    metadata: Option<Metadata>,
    #[serde(default)]
    components: Vec<CdxComponent>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Metadata {
    component: Option<Root>,
}

#[derive(Deserialize)]
struct Root {
    #[serde(rename = "bom-ref")]
    bom_ref: Option<String>,
}

#[derive(Deserialize)]
struct CdxComponent {
    #[serde(rename = "type")]
    ty: Option<String>,
    #[serde(rename = "bom-ref")]
    bom_ref: Option<String>,
    name: Option<String>,
    group: Option<String>,
    version: Option<String>,
    purl: Option<String>,
    #[serde(default)]
    licenses: Vec<LicenseChoice>,
    #[serde(default)]
    hashes: Vec<CdxHash>,
    #[serde(default)]
    components: Vec<CdxComponent>,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dependency {
    #[serde(rename = "ref")]
    reference: Option<String>,
    #[serde(default)]
    depends_on: Vec<String>,
}

/// Adds the components of `bom` to `builder`.
pub(super) fn read(bom: Bom, builder: &mut Builder) -> Result<()> {
    let direct = direct_refs(bom.metadata.as_ref(), &bom.dependencies);
    let max_nesting = builder.limits().max_nesting;
    // Depth-first with an explicit stack, so nesting cannot overflow the
    // call stack here; the JSON parser already bounds the depth.
    let mut stack: Vec<(CdxComponent, usize)> =
        bom.components.into_iter().rev().map(|c| (c, 1)).collect();
    while let Some((mut component, depth)) = stack.pop() {
        if depth > max_nesting {
            return Err(Error::SbomTooLarge {
                what: "levels of nested components",
                limit: max_nesting,
            });
        }
        let children = std::mem::take(&mut component.components);
        stack.extend(children.into_iter().rev().map(|c| (c, depth + 1)));
        if component.ty.as_deref() == Some("file") {
            continue;
        }
        builder.add(raw_component(component, direct.as_ref()))?;
    }
    Ok(())
}

/// The `bom-ref`s the root component depends on, if the graph says.
fn direct_refs<'a>(
    metadata: Option<&Metadata>,
    dependencies: &'a [Dependency],
) -> Option<BTreeSet<&'a str>> {
    let root = metadata?.component.as_ref()?.bom_ref.as_deref()?;
    let refs: BTreeSet<&str> = dependencies
        .iter()
        .filter(|d| d.reference.as_deref() == Some(root))
        .flat_map(|d| d.depends_on.iter().map(String::as_str))
        .collect();
    (!refs.is_empty()).then_some(refs)
}

fn raw_component(component: CdxComponent, direct: Option<&BTreeSet<&str>>) -> RawComponent {
    let name = match (component.group, component.name) {
        (Some(group), Some(name)) if !group.is_empty() && !name.is_empty() => {
            Some(format!("{group}/{name}"))
        }
        (_, name) => name,
    };
    let licenses = component
        .licenses
        .into_iter()
        .filter_map(|choice| {
            choice
                .expression
                .or_else(|| choice.license.and_then(|l| l.id.or(l.name)))
        })
        .collect();
    let hashes = component
        .hashes
        .into_iter()
        .filter_map(|h| Some((h.alg?, h.content?)))
        .collect();
    RawComponent {
        name,
        version: component.version,
        purl: component.purl,
        licenses,
        hashes,
        // A component without a `bom-ref` cannot be in the graph.
        direct: direct.and_then(|refs| component.bom_ref.as_deref().map(|r| refs.contains(r))),
    }
}
