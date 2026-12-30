//! Internal SBOM model shared by the CycloneDX and SPDX readers.
//!
//! Values in the model come from untrusted files: escape them with
//! [`crate::escape_for_terminal`] (or the Markdown/HTML equivalent) before
//! rendering.
//!
//! [`Sbom::from_json_bytes`] reads CycloneDX and SPDX JSON documents.

mod cyclonedx;
mod graph;
mod mentions;
mod read;
mod spdx;
mod stream;
mod summary;

pub use mentions::count_components_with_login;
pub(crate) use read::names_spdx3;
pub use read::{
    Limits, MAX_COMPONENTS, MAX_FIELD_LEN, MAX_LIST_ITEMS, MAX_NESTING, MAX_RETAINED_BYTES,
    MAX_SBOM_SIZE, MAX_WARNINGS, REFERENCES_PER_COMPONENT, STRING_COST, Warning,
};
pub use summary::{EcosystemCount, Examples, SUMMARY_EXAMPLES, SUMMARY_SCHEMA_VERSION, Summary};

use std::collections::BTreeSet;

use crate::purl::Purl;

/// A software bill of materials reduced to what Hullmark needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sbom {
    /// The document format and version; `None` if the SBOM was not read
    /// from a document.
    pub format: Option<SbomFormat>,
    /// Components listed in the SBOM.
    pub components: Vec<Component>,
    /// The product the SBOM is about, if the SBOM names it outside the
    /// component list (CycloneDX `metadata.component`). In SPDX it is one of
    /// `components` instead: see [`Component::is_product`].
    pub product: Option<Product>,
    /// Whether [`Component::direct`] was inferred from the dependency graph
    /// between the components, because the SBOM does not say what the
    /// product depends on. It can then be wrong.
    pub direct_estimated: bool,
    /// Whether the SBOM is about a scanned directory (or file), as those of
    /// Syft, and not about a package.
    pub of_directory: bool,
}

/// The product an SBOM describes. Values come from the SBOM and are
/// untrusted; over-long values are dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Product {
    /// The name as written in the SBOM.
    pub name: Option<String>,
    /// The version as written in the SBOM.
    pub version: Option<String>,
    /// The package URL, if the SBOM has a valid one.
    pub purl: Option<Purl>,
    /// Whether the SBOM gives a package URL that is not valid. Then
    /// [`Product::matches`] does not fall back to the name.
    pub invalid_purl: bool,
}

impl Product {
    /// Whether `component` is this product listed again as a component.
    ///
    /// Matching must not hide a real dependency, because a matching
    /// component is not looked up. So a component matches only if:
    /// - the SBOM marks it as the product ([`Component::is_product`]); or
    /// - the product has a valid package URL and a version (from the
    ///   package URL, else [`Product::version`]), and the component's
    ///   package URL has the same type, namespace, name and version; or
    /// - the product has no package URL at all, the component has none
    ///   either, and name and version are the same. Such a component is
    ///   not looked up anyway; it is reported as the product rather than
    ///   as a component without a package URL. A name never matches a
    ///   component with a package URL: names do not say which ecosystem
    ///   they belong to.
    pub fn matches(&self, component: &Component) -> bool {
        if component.is_product {
            return true;
        }
        if self.purl.is_some() {
            return (component.purl.as_ref()).is_some_and(|purl| self.is_package(purl));
        }
        !self.invalid_purl
            && component.purl.is_none()
            && self.version.is_some()
            && self.name.as_deref() == Some(component.name.as_str())
            && self.version == component.version
    }

    /// Whether `purl` has the type, namespace, name and version of the
    /// product. `false` if the product has no valid package URL or no
    /// version.
    fn is_package(&self, purl: &Purl) -> bool {
        let Some(product) = &self.purl else {
            return false;
        };
        let Some(version) = product.version().or(self.version.as_deref()) else {
            return false;
        };
        purl.ty() == product.ty()
            && purl.namespace() == product.namespace()
            && purl.name() == product.name()
            && purl.same_version(version)
    }
}

/// The format of an SBOM document and its specification version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    /// CycloneDX JSON; the version is `1.4` to `1.7`.
    CycloneDx(&'static str),
    /// SPDX JSON; the version is `2.2` or `2.3`.
    Spdx(&'static str),
}

impl SbomFormat {
    /// The format name: `CycloneDX` or `SPDX`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::CycloneDx(_) => "CycloneDX",
            Self::Spdx(_) => "SPDX",
        }
    }

    /// The specification version, such as `1.6` or `2.3`.
    pub fn version(&self) -> &'static str {
        match self {
            Self::CycloneDx(version) | Self::Spdx(version) => version,
        }
    }
}

impl Sbom {
    /// Whether `component` is the product itself, not a dependency: the SBOM
    /// marks it ([`Component::is_product`]), it matches the product
    /// ([`Product::matches`]), or it is the project in the scanned directory
    /// ([`Origin::Project`]).
    pub fn is_product(&self, component: &Component) -> bool {
        component.is_product
            || component.origin == Origin::Project
            || (self.product.as_ref()).is_some_and(|product| product.matches(component))
    }

    /// Whether `component` can be a dependency of the product: not the product
    /// itself, a package of the scanned directory ([`Origin::DartPackage`],
    /// [`Origin::NpmPackage`]), a Go program that npm installed
    /// ([`Origin::NodeModules`]), or a step of the build.
    pub fn may_be_dependency(&self, component: &Component) -> bool {
        !self.is_product(component)
            && !matches!(
                component.origin,
                Origin::DartPackage | Origin::NpmPackage | Origin::NodeModules | Origin::CiStep
            )
    }

    /// Marks the components with one of `purls` as npm packages of the
    /// scanned directory ([`Origin::NpmPackage`]). Syft lists them like
    /// dependencies; [`crate::manifests::Search::npm_own`] finds them.
    pub fn mark_npm_packages(&mut self, purls: &BTreeSet<Purl>) {
        for component in &mut self.components {
            if component.origin == Origin::Other
                && (component.purl.as_ref()).is_some_and(|purl| purls.contains(purl))
            {
                component.origin = Origin::NpmPackage;
            }
        }
    }

    /// Whether the SBOM lists npm packages of the scanned directory
    /// ([`Origin::NpmPackage`]) but no other npm package.
    pub fn lacks_npm_dependencies(&self) -> bool {
        let npm = || (self.components.iter()).filter(|c| c.ecosystem == Ecosystem::Npm);
        npm().any(|c| c.origin == Origin::NpmPackage) && !npm().any(|c| self.may_be_dependency(c))
    }

    /// Whether the SBOM lists Go modules, except those of programs in
    /// `node_modules` ([`Origin::NodeModules`]).
    pub fn lists_go_modules(&self) -> bool {
        self.go_modules().next().is_some()
    }

    fn go_modules(&self) -> impl Iterator<Item = &Component> {
        (self.components.iter())
            .filter(|c| c.ecosystem == Ecosystem::Go && c.origin != Origin::NodeModules)
    }

    /// Whether one of these modules ([`Sbom::lists_go_modules`]) is the Go
    /// standard library, which some tools call `std`. Syft finds it only in
    /// compiled programs, not in a `go.mod`.
    pub fn lists_go_standard_library(&self) -> bool {
        self.go_modules().any(|c| {
            (c.purl.as_ref()).is_some_and(|purl| {
                purl.namespace().is_none() && matches!(purl.name(), "std" | "stdlib")
            })
        })
    }

    /// Whether the SBOM lists Dart projects but no package from a
    /// `pubspec.lock`.
    pub fn lacks_dart_dependencies(&self) -> bool {
        let is_project = |c: &Component| matches!(c.origin, Origin::Project | Origin::DartPackage);
        (self.components.iter()).any(is_project)
            && !(self.components.iter()).any(|c| c.ecosystem == Ecosystem::Pub && !is_project(c))
    }

    /// Whether the SBOM of a directory lists only one package that can be a
    /// dependency ([`Sbom::may_be_dependency`]), without telling whether it is
    /// one or a project of its own: Syft lists an npm project itself like its
    /// dependencies, for example. Dart projects are marked ([`Origin`]), so
    /// any other Dart package is a dependency. So is any other npm package
    /// after [`Sbom::mark_npm_packages`] has marked one. Syft never lists the
    /// project of a `Podfile`, and only the project of a `vcpkg.json`, which
    /// has no lock file to look for.
    pub fn may_list_only_the_product(&self) -> bool {
        let mut packages = (self.components.iter()).filter(|c| self.may_be_dependency(c));
        let only = packages.next().filter(|_| packages.next().is_none());
        let is_told_apart = |c: &Component| match c.ecosystem {
            Ecosystem::Pub | Ecosystem::CocoaPods => true,
            Ecosystem::Npm => (self.components.iter()).any(|c| c.origin == Origin::NpmPackage),
            _ => c.purl.as_ref().is_some_and(|purl| purl.ty() == "vcpkg"),
        };
        self.of_directory && only.is_some_and(|c| c.purl.is_some() && !is_told_apart(c))
    }

    /// Sorts components, and the licenses and hashes of each component,
    /// and removes duplicate licenses and hashes, so that output does not
    /// depend on the order of the input file.
    pub fn sort(&mut self) {
        for component in &mut self.components {
            component.licenses.sort();
            component.licenses.dedup();
            component.hashes.sort();
            component.hashes.dedup();
        }
        self.components.sort();
    }
}

/// A component (package) listed in an SBOM.
///
/// Components are ordered by name, then version, purl and the other fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Component {
    /// Package name as written in the SBOM.
    pub name: String,
    /// Package version as written in the SBOM, else from the package URL.
    /// It can be a placeholder: see [`Component::known_version`].
    pub version: Option<String>,
    /// Normalised package URL, if the SBOM has a valid one.
    pub purl: Option<Purl>,
    /// Package ecosystem, derived from the purl type.
    pub ecosystem: Ecosystem,
    /// License identifiers or expressions as written in the SBOM.
    pub licenses: Vec<String>,
    /// Hashes of the package.
    pub hashes: Vec<Hash>,
    /// `Some(true)` for a direct dependency, `Some(false)` for a transitive
    /// one, `None` if the SBOM does not say. Taken from the dependencies of
    /// the SBOM's subject or, if it declares none (as in Syft SBOMs of a
    /// directory), inferred from the graph between components: see
    /// [`Sbom::from_json_bytes_with_limits`].
    pub direct: Option<bool>,
    /// Whether the SBOM marks this component as the product itself: the
    /// first CycloneDX component, in document order, with the `bom-ref` of
    /// `metadata.component`, except the parts listed inside
    /// `metadata.component`, or the only package an SPDX document
    /// describes. Further components with that `bom-ref` or SPDXID are not
    /// marked, and a reading warning counts them.
    pub is_product: bool,
    /// What Syft notes about where it found the component.
    pub origin: Origin,
}

/// Where Syft found a component, if that shows that it is no dependency of
/// the product, or a tool from npm. Taken from the CycloneDX `properties` and the SPDX
/// `sourceInfo` that Syft writes, except [`Origin::NpmPackage`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// Anywhere else, or another tool made the SBOM.
    #[default]
    Other,
    /// The `pubspec.yaml` at the root of the scanned directory: the Dart or
    /// Flutter project itself.
    Project,
    /// A `pubspec.yaml` further down: a local package of the project, or a
    /// copy of a published one, so it is looked up. It says nothing about
    /// dependencies: Syft lists those of a `pubspec.lock` with another type.
    DartPackage,
    /// An npm package with a `package.json` in the scanned directory: the
    /// project itself, a package of its workspace, or a copy of a published
    /// one, so it is looked up. Set by [`Sbom::mark_npm_packages`]: Syft does
    /// not tell it from a dependency.
    NpmPackage,
    /// A Go program in `node_modules`, or a module in it: npm installs such
    /// tools, for example esbuild. It is looked up, but says nothing about the
    /// Go version or the dependencies of the product.
    NodeModules,
    /// A GitHub Actions workflow or a composite action: a step of the build.
    CiStep,
}

impl Component {
    /// Creates a component with only a name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: None,
            purl: None,
            ecosystem: Ecosystem::Unknown,
            licenses: Vec::new(),
            hashes: Vec::new(),
            direct: None,
            is_product: false,
            origin: Origin::Other,
        }
    }

    /// Creates a component from a package URL: name, version and ecosystem
    /// are taken from it. The name includes the namespace, joined with `/`
    /// (for example `@angular/core` for npm, `org.slf4j/slf4j-api` for
    /// Maven).
    pub fn from_purl(purl: Purl) -> Self {
        let name = purl.full_name();
        Self {
            version: purl.version().map(str::to_owned),
            ecosystem: Ecosystem::from_purl_type(purl.ty()),
            purl: Some(purl),
            ..Self::new(name)
        }
    }

    /// The version, or the one in the package URL if the SBOM gives the
    /// placeholder `UNKNOWN`, which Syft writes when it finds no version;
    /// `None` if neither names a version.
    pub fn known_version(&self) -> Option<&str> {
        let from_purl = self.purl.as_ref().and_then(Purl::version);
        [self.version.as_deref(), from_purl]
            .into_iter()
            .flatten()
            .find(|v| !is_unknown_version(v))
    }
}

/// Whether `version` is the placeholder `UNKNOWN`, in any letter case.
pub(crate) fn is_unknown_version(version: &str) -> bool {
    version.eq_ignore_ascii_case("UNKNOWN")
}

/// A hash of a component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash {
    /// The hash algorithm.
    pub alg: HashAlgorithm,
    /// The hash value as written in the SBOM (usually hex).
    pub value: String,
}

/// A hash algorithm used in CycloneDX or SPDX.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// BLAKE2b-256.
    Blake2b256,
    /// BLAKE2b-384.
    Blake2b384,
    /// BLAKE2b-512.
    Blake2b512,
    /// BLAKE3.
    Blake3,
    /// Any other algorithm, with the name as written in the SBOM.
    Other(String),
}

impl HashAlgorithm {
    /// Recognises an algorithm name in CycloneDX (`SHA-256`, `SHA3-256`,
    /// `BLAKE2b-256`) or SPDX (`SHA256`, `BLAKE2b-256`) spelling, ignoring
    /// case, `-` and `_`. Unknown names give [`HashAlgorithm::Other`].
    pub fn from_name(name: &str) -> Self {
        let key: String = name
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect::<String>()
            .to_ascii_uppercase();
        match key.as_str() {
            "MD5" => Self::Md5,
            "SHA1" => Self::Sha1,
            "SHA256" => Self::Sha256,
            "SHA384" => Self::Sha384,
            "SHA512" => Self::Sha512,
            "SHA3256" => Self::Sha3_256,
            "SHA3384" => Self::Sha3_384,
            "SHA3512" => Self::Sha3_512,
            "BLAKE2B256" => Self::Blake2b256,
            "BLAKE2B384" => Self::Blake2b384,
            "BLAKE2B512" => Self::Blake2b512,
            "BLAKE3" => Self::Blake3,
            _ => Self::Other(name.to_owned()),
        }
    }
}

/// The package ecosystem of a component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Rust crates (purl type `cargo`).
    Cargo,
    /// npm (`npm`).
    Npm,
    /// Python Package Index (`pypi`).
    PyPI,
    /// Maven (`maven`).
    Maven,
    /// Go modules (`golang`).
    Go,
    /// NuGet (`nuget`).
    NuGet,
    /// RubyGems (`gem`).
    RubyGems,
    /// Packagist / Composer (`composer`).
    Packagist,
    /// Swift Package Manager (`swift`).
    SwiftPM,
    /// CocoaPods (`cocoapods`).
    CocoaPods,
    /// Dart and Flutter packages (`pub`).
    Pub,
    /// Erlang and Elixir packages (`hex`).
    Hex,
    /// Debian-style packages (`deb`).
    Deb,
    /// RPM packages (`rpm`).
    Rpm,
    /// Alpine packages (`apk`).
    Apk,
    /// Another purl type, lowercase.
    Other(String),
    /// The component has no purl.
    Unknown,
}

impl Ecosystem {
    /// Maps a purl type (case-insensitive) to an ecosystem.
    pub fn from_purl_type(ty: &str) -> Self {
        match ty.to_ascii_lowercase().as_str() {
            "cargo" => Self::Cargo,
            "npm" => Self::Npm,
            "pypi" => Self::PyPI,
            "maven" => Self::Maven,
            "golang" => Self::Go,
            "nuget" => Self::NuGet,
            "gem" => Self::RubyGems,
            "composer" => Self::Packagist,
            "swift" => Self::SwiftPM,
            "cocoapods" => Self::CocoaPods,
            "pub" => Self::Pub,
            "hex" => Self::Hex,
            "deb" => Self::Deb,
            "rpm" => Self::Rpm,
            "apk" => Self::Apk,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The purl type of the ecosystem, lowercase (`cargo`, `golang`, ...),
    /// or `None` for [`Ecosystem::Unknown`].
    pub fn purl_type(&self) -> Option<&str> {
        Some(match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::PyPI => "pypi",
            Self::Maven => "maven",
            Self::Go => "golang",
            Self::NuGet => "nuget",
            Self::RubyGems => "gem",
            Self::Packagist => "composer",
            Self::SwiftPM => "swift",
            Self::CocoaPods => "cocoapods",
            Self::Pub => "pub",
            Self::Hex => "hex",
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Apk => "apk",
            Self::Other(ty) => ty,
            Self::Unknown => return None,
        })
    }

    /// The ecosystem name used by the OSV API, if it does not depend on
    /// more than the purl type.
    ///
    /// Returns `None` for CocoaPods, which OSV does not cover, for other
    /// purl types, which hullmark does not look up (OSV covers some of
    /// them), and for Linux distributions: OSV names those by vendor and
    /// release (`Debian:12`, `Ubuntu:22.04:LTS`, `Alpine:v3.20`, `Red Hat`,
    /// ...), which needs the purl namespace and `distro` qualifier; the OSV
    /// client skips them for now. The OSV client looks components up by
    /// purl and uses this only to decide which ones to send; the live test
    /// `live_ecosystems` in `tests/osv.rs` checks that OSV accepts each of
    /// these purl types.
    pub fn osv_name(&self) -> Option<&'static str> {
        match self {
            Self::Cargo => Some("crates.io"),
            Self::Npm => Some("npm"),
            Self::PyPI => Some("PyPI"),
            Self::Maven => Some("Maven"),
            Self::Go => Some("Go"),
            Self::NuGet => Some("NuGet"),
            Self::RubyGems => Some("RubyGems"),
            Self::Packagist => Some("Packagist"),
            Self::SwiftPM => Some("SwiftURL"),
            Self::Pub => Some("Pub"),
            Self::Hex => Some("Hex"),
            Self::CocoaPods
            | Self::Deb
            | Self::Rpm
            | Self::Apk
            | Self::Other(_)
            | Self::Unknown => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Component, Ecosystem, Hash, HashAlgorithm, Product, Sbom};
    use crate::purl::Purl;

    #[test]
    fn product_matches_only_with_an_exact_identity() {
        let c = |purl: &str| Component::from_purl(Purl::parse(purl).unwrap());
        let purl = |p: &str| Some(Purl::parse(p).unwrap());
        // Package URL with a version: same type, namespace, name, version.
        let versioned = Product {
            purl: purl("pkg:npm/%40acme/app@2.0.0"),
            ..Product::default()
        };
        assert!(versioned.matches(&c("pkg:npm/%40acme/app@2.0.0?arch=x")));
        assert!(!versioned.matches(&c("pkg:npm/%40acme/app@1.0.0")));
        assert!(!versioned.matches(&c("pkg:npm/app@2.0.0")));
        assert!(!versioned.matches(&c("pkg:cargo/%40acme/app@2.0.0")));
        assert!(!versioned.matches(&Component::new("@acme/app")));
        // Without a version in the package URL, `version` is used.
        let with_version = Product {
            version: Some("2.0.0".to_owned()),
            purl: purl("pkg:npm/lodash"),
            ..Product::default()
        };
        assert!(with_version.matches(&c("pkg:npm/lodash@2.0.0")));
        assert!(!with_version.matches(&c("pkg:npm/lodash@4.17.20")));
        // No version anywhere: nothing matches.
        let unversioned = Product {
            purl: purl("pkg:npm/lodash"),
            ..Product::default()
        };
        assert!(!unversioned.matches(&c("pkg:npm/lodash@4.17.20")));
        // A name never matches a component with a package URL.
        let by_name = Product {
            name: Some("log4j-core".to_owned()),
            version: Some("2.14.1".to_owned()),
            ..Product::default()
        };
        assert!(!by_name.matches(&c("pkg:maven/log4j-core@2.14.1")));
        let mut no_purl = Component::new("log4j-core");
        assert!(!by_name.matches(&no_purl));
        no_purl.version = Some("2.14.1".to_owned());
        assert!(by_name.matches(&no_purl));
        let name_only = Product {
            name: Some("lodash".to_owned()),
            ..Product::default()
        };
        assert!(!name_only.matches(&Component::new("lodash")));
        // An invalid package URL does not fall back to the name.
        let garbage = Product {
            invalid_purl: true,
            ..by_name.clone()
        };
        assert!(!garbage.matches(&no_purl));
        // The SBOM's own mark always matches.
        let mut marked = c("pkg:npm/anything@1.0.0");
        marked.is_product = true;
        assert!(Product::default().matches(&marked));
        assert!(!Product::default().matches(&Component::new("app")));
    }

    #[test]
    fn component_from_purl() {
        let Ok(purl) = Purl::parse("pkg:npm/%40Angular/core@17.0.0") else {
            unreachable!("valid purl");
        };
        let component = Component::from_purl(purl);
        // npm names keep their case (ECMA-427 npm type definition).
        assert_eq!(component.name, "@Angular/core");
        assert_eq!(component.version.as_deref(), Some("17.0.0"));
        assert_eq!(component.ecosystem, Ecosystem::Npm);
        assert_eq!(component.ecosystem.osv_name(), Some("npm"));
    }

    #[test]
    fn unknown_is_not_a_version() {
        let with = |purl: Option<&str>, version: Option<&str>| {
            let mut c = match purl {
                Some(purl) => Component::from_purl(Purl::parse(purl).unwrap()),
                None => Component::new("a"),
            };
            if let Some(version) = version {
                c.version = Some(version.to_owned());
            }
            c.known_version().map(str::to_owned)
        };
        assert_eq!(with(None, None), None);
        assert_eq!(with(None, Some("UNKNOWN")), None);
        assert_eq!(with(None, Some("1.0")).as_deref(), Some("1.0"));
        assert_eq!(with(Some("pkg:npm/a"), Some("UNKNOWN")), None);
        assert_eq!(with(Some("pkg:npm/a@UNKNOWN"), None), None);
        // PyPI versions are lowercase in the package URL.
        assert_eq!(with(Some("pkg:pypi/a@UNKNOWN"), None), None);
        let from_purl = with(Some("pkg:npm/a@1.0"), Some("UNKNOWN"));
        assert_eq!(from_purl.as_deref(), Some("1.0"));
    }

    #[test]
    fn ecosystems_from_purl_types() {
        assert_eq!(Ecosystem::from_purl_type("PyPI").osv_name(), Some("PyPI"));
        assert_eq!(
            Ecosystem::from_purl_type("cargo").osv_name(),
            Some("crates.io")
        );
        assert_eq!(Ecosystem::from_purl_type("golang"), Ecosystem::Go);
        assert_eq!(Ecosystem::from_purl_type("deb").osv_name(), None);
        assert_eq!(
            Ecosystem::from_purl_type("Conan"),
            Ecosystem::Other("conan".to_owned())
        );
    }

    #[test]
    fn purl_types_round_trip() {
        for ty in [
            "cargo",
            "npm",
            "pypi",
            "maven",
            "golang",
            "nuget",
            "gem",
            "composer",
            "swift",
            "cocoapods",
            "pub",
            "hex",
            "deb",
            "rpm",
            "apk",
            "conan",
        ] {
            assert_eq!(Ecosystem::from_purl_type(ty).purl_type(), Some(ty));
        }
        assert_eq!(Ecosystem::Unknown.purl_type(), None);
    }

    #[test]
    fn hash_algorithm_names() {
        assert_eq!(HashAlgorithm::from_name("SHA-256"), HashAlgorithm::Sha256);
        assert_eq!(HashAlgorithm::from_name("sha256"), HashAlgorithm::Sha256);
        assert_eq!(
            HashAlgorithm::from_name("SHA3-512"),
            HashAlgorithm::Sha3_512
        );
        assert_eq!(
            HashAlgorithm::from_name("BLAKE2b-256"),
            HashAlgorithm::Blake2b256
        );
        assert_eq!(
            HashAlgorithm::from_name("ADLER32"),
            HashAlgorithm::Other("ADLER32".to_owned())
        );
    }

    #[test]
    fn sort_is_deterministic() {
        let hash = |v: &str| Hash {
            alg: HashAlgorithm::Sha1,
            value: v.to_owned(),
        };
        let mut b = Component::new("b");
        b.licenses = vec!["MIT".into(), "Apache-2.0".into(), "MIT".into()];
        b.hashes = vec![hash("2"), hash("1")];
        let mut sbom = Sbom {
            components: vec![b, Component::new("a")],
            ..Sbom::default()
        };
        sbom.sort();
        let names: Vec<&str> = sbom.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(sbom.components[1].licenses, ["Apache-2.0", "MIT"]);
        assert_eq!(sbom.components[1].hashes, [hash("1"), hash("2")]);
    }
}
