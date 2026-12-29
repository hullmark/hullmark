//! A summary of an SBOM for `hullmark sbom inspect`.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{Ecosystem, Sbom, Warning};
use crate::shown::{component_name, shown_name};
use crate::text::to_json_for_terminal;

/// Version of the JSON form of [`Summary`]. It changes when fields are
/// removed or change meaning; new fields may be added without a change.
pub const SUMMARY_SCHEMA_VERSION: u32 = 1;

/// Number of component names kept as examples in [`Examples`].
pub const SUMMARY_EXAMPLES: usize = 10;

/// What an SBOM contains, in numbers. Names are taken from the SBOM and
/// are not escaped; escape them before rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// [`SUMMARY_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// `CycloneDX` or `SPDX`, if known.
    pub format: Option<&'static str>,
    /// The specification version, such as `1.6`, if known.
    pub format_version: Option<&'static str>,
    /// Number of components.
    pub components: usize,
    /// Components per ecosystem, most common first, then by name.
    pub ecosystems: Vec<EcosystemCount>,
    /// Components without a valid package URL.
    pub without_purl: Examples,
    /// Components without a version (see
    /// [`Component::known_version`](super::Component::known_version)).
    pub without_version: Examples,
    /// Components without any license.
    pub without_license: Examples,
    /// Number of direct dependencies, or `None` if the SBOM does not say.
    pub direct_dependencies: Option<usize>,
    /// Whether that number is an estimate (see [`Sbom::direct_estimated`]).
    pub direct_dependencies_estimated: bool,
    /// Problems found while reading the SBOM (already escaped for a
    /// terminal).
    pub warnings: Vec<String>,
}

/// Number of components in one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EcosystemCount {
    /// The purl type, or `None` for components without a package URL.
    pub ecosystem: Option<String>,
    /// Number of components.
    pub components: usize,
}

/// A count of components and the first few of their names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Examples {
    /// Number of components.
    pub count: usize,
    /// Names of the first [`SUMMARY_EXAMPLES`] components, in the
    /// SBOM's sorted order, without local paths and addresses.
    pub names: Vec<String>,
}

impl Examples {
    fn add(&mut self, name: &str) {
        self.count += 1;
        if self.names.len() < SUMMARY_EXAMPLES {
            self.names.push(name.to_owned());
        }
    }
}

impl Summary {
    /// Summarises a sorted SBOM (see [`Sbom::sort`]) and the warnings from
    /// reading it. The result does not depend on the input order.
    pub fn new(sbom: &Sbom, warnings: &[Warning]) -> Self {
        let mut ecosystems: BTreeMap<&Ecosystem, usize> = BTreeMap::new();
        let mut without_purl = Examples::default();
        let mut without_version = Examples::default();
        let mut without_license = Examples::default();
        let mut direct = None;
        for component in &sbom.components {
            *ecosystems.entry(&component.ecosystem).or_default() += 1;
            if component.purl.is_none() {
                without_purl.add(shown_name(&component.name));
            }
            if component.known_version().is_none() {
                without_version.add(component_name(&component.name, component.purl.as_ref()));
            }
            if component.licenses.is_empty() {
                without_license.add(component_name(&component.name, component.purl.as_ref()));
            }
            if let Some(is_direct) = component.direct {
                *direct.get_or_insert(0) += usize::from(is_direct);
            }
        }
        let mut ecosystems: Vec<EcosystemCount> = ecosystems
            .into_iter()
            .map(|(ecosystem, components)| EcosystemCount {
                ecosystem: ecosystem.purl_type().map(str::to_owned),
                components,
            })
            .collect();
        // Most common first; ties by name, components without a package
        // URL last.
        ecosystems.sort_by(|a, b| {
            b.components
                .cmp(&a.components)
                .then_with(|| a.ecosystem.is_none().cmp(&b.ecosystem.is_none()))
                .then_with(|| a.ecosystem.cmp(&b.ecosystem))
        });
        Self {
            schema_version: SUMMARY_SCHEMA_VERSION,
            format: sbom.format.map(|f| f.name()),
            format_version: sbom.format.map(|f| f.version()),
            components: sbom.components.len(),
            ecosystems,
            without_purl,
            without_version,
            without_license,
            direct_dependencies: direct,
            direct_dependencies_estimated: sbom.direct_estimated,
            warnings: warnings.iter().map(|w| w.message().to_owned()).collect(),
        }
    }

    /// The summary as pretty-printed JSON with a final newline.
    ///
    /// Control and invisible characters in names are written as `\uXXXX`
    /// escapes, so the output is safe to print to a terminal and parses to
    /// the same values.
    pub fn to_json(&self) -> String {
        to_json_for_terminal(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::{Component, SbomFormat};

    fn component(name: &str, purl: Option<&str>, direct: Option<bool>) -> Component {
        let mut c = match purl {
            Some(p) => Component::from_purl(crate::Purl::parse(p).unwrap()),
            None => Component::new(name),
        };
        c.direct = direct;
        c
    }

    #[test]
    fn counts_and_examples() {
        let mut sbom = Sbom {
            format: Some(SbomFormat::Spdx("2.3")),
            components: vec![
                component("", Some("pkg:npm/a@1"), Some(true)),
                component("", Some("pkg:npm/b"), Some(false)),
                component("", Some("pkg:cargo/c@1"), None),
                component("d", None, None),
            ],
            ..Sbom::default()
        };
        sbom.components[0].licenses.push("MIT".to_owned());
        sbom.sort();
        let s = Summary::new(&sbom, &[]);
        assert_eq!((s.format, s.format_version), (Some("SPDX"), Some("2.3")));
        assert_eq!(s.components, 4);
        let eco: Vec<_> = s.ecosystems.iter().map(|e| e.ecosystem.clone()).collect();
        assert_eq!(eco, [Some("npm".into()), Some("cargo".into()), None]);
        assert_eq!(s.without_purl.names, ["d"]);
        assert_eq!(s.without_version.count, 2);
        sbom.components[0].version = Some("UNKNOWN".to_owned());
        assert_eq!(sbom.components[0].name, "a");
        // The package URL still names version 1.
        assert_eq!(Summary::new(&sbom, &[]).without_version.count, 2);
        sbom.components[3].version = Some("UNKNOWN".to_owned());
        assert_eq!(Summary::new(&sbom, &[]).without_version.count, 2);
        assert_eq!(s.without_license.count, 3);
        assert_eq!(s.without_license.names, ["b", "c", "d"]);
        assert_eq!(s.direct_dependencies, Some(1));
    }

    #[test]
    fn direct_unknown_and_examples_bounded() {
        let sbom = Sbom {
            components: (0..25)
                .map(|i| Component::new(format!("c{i:02}")))
                .collect(),
            ..Sbom::default()
        };
        let s = Summary::new(&sbom, &[]);
        assert_eq!(s.direct_dependencies, None);
        assert_eq!(s.without_purl.count, 25);
        assert_eq!(s.without_purl.names.len(), SUMMARY_EXAMPLES);
    }

    #[test]
    fn json_escapes_invisible_characters() {
        let sbom = Sbom {
            components: vec![Component::new(
                "a\u{1b}[2J\u{9b}\u{202e}\u{e0001}\n::error::x ##[add-mask]s",
            )],
            ..Sbom::default()
        };
        let json = Summary::new(&sbom, &[]).to_json();
        assert!(!json.chars().any(|c| c.is_control() && c != '\n'), "{json}");
        assert!(!json.contains('\u{202e}') && !json.contains('\u{e0001}'));
        assert!(!json.contains("##["), "{json}");
        let expected = "a\\u001b[2J\\u009b\\u202e\\udb40\\udc01\\n::error::x ##\\u005badd-mask]s";
        assert!(json.contains(expected), "{json}");
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back["without_purl"]["names"][0],
            "a\u{1b}[2J\u{9b}\u{202e}\u{e0001}\n::error::x ##[add-mask]s"
        );
    }
}
