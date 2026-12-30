//! Package URL (purl) parsing and normalisation.
//!
//! Follows ECMA-427 (1st edition, December 2025) and the type definitions
//! in `types/<type>-definition.json` of
//! <https://github.com/package-url/purl-spec>:
//! `pkg:type/namespace/name@version?qualifiers#subpath`.
//!
//! [`Purl::parse`] and [`Purl::new`] normalise their input, and `Display`
//! prints the canonical form, so `Purl::parse(&p.to_string()) == Ok(p)`.
//!
//! We read SBOMs written by other tools, so parsing is lenient where the
//! meaning is clear (the "validate" behaviour of the specification tests):
//! - `pkg:` is matched case-insensitively and slashes after it are ignored;
//!   the type and qualifier keys are lowercased;
//! - empty namespace and subpath segments are dropped, and so are `.` and
//!   `..` in the subpath; qualifiers with an empty value are dropped
//!   before duplicate keys are checked; an empty version means no version.
//!
//! Type-specific rules (ASCII lowercasing):
//!
//! | Type | Namespace | Name | Version |
//! |---|---|---|---|
//! | `alpm`, `apk`, `bitbucket`, `brew`, `composer`, `deb`, `github`, `hex`, `luarocks` | lowercase | lowercase | as is |
//! | `vscode-extension` | lowercase | lowercase | lowercase |
//! | `bitnami`, `chrome-extension`, `oci`, `otp` | as is | lowercase | as is |
//! | `pypi` | as is | lowercase, runs of `-_.` -> `-` | lowercase |
//! | `pub` | as is | lowercase, other than `[a-z0-9_]` -> `_`; `:`, `\`, `@`, `%` and non-ASCII are errors | as is |
//! | `qpkg`, `rpm`, `yocto` | lowercase | as is | as is |
//! | `huggingface` | as is | as is | lowercase |
//! | others (`npm`, `golang`, `maven`, `cargo`, `nuget`, `gem`, `swift`, ...) | as is | as is | as is |
//!
//! For `git`, the namespace is the host and the name is the rest of the
//! path, which may contain `/` (`pkg:git/codeberg.org/forgejo/forgejo` has
//! the name `forgejo/forgejo`); [`Purl::new`] splits it the same way.
//!
//! For `cocoapods`, a subspec belongs in the subpath
//! (`pkg:cocoapods/AFNetworking@4.0.1#NSURLSession`). Syft writes it in the
//! name (`pkg:cocoapods/AFNetworking%2FNSURLSession@4.0.1`);
//! [`Purl::parse`] reads that as the same package URL.
//!
//! Rules of a type definition that would make a package URL invalid (a
//! required or prohibited namespace, a required qualifier, the form of a
//! name or version) are reported by [`Purl::type_warnings`] instead.
//!
//! Deliberate deviations (the purl-spec test cases we knowingly fail are
//! listed in `tests/fixtures/purl-spec/README.md`):
//! - `golang` keeps case: its definition says `case_sensitive: true` but a
//!   note asks for lowercase; Go module paths and OSV are case-sensitive.
//! - An unencoded `@` at the start of a path segment that is followed by
//!   another segment begins an npm scope (`pkg:npm/@angular/core` has no
//!   version). Otherwise the last `@` separates the version, which may
//!   contain `/` (`pkg:github/org/repo@feature/branch`), as in the parsing
//!   guide; if that `@` starts a segment, the name is empty (an error).
//! - Only ASCII letters, digits and `.-_~:` are left unencoded; hex digits
//!   are uppercase.
//!
//! Package URLs come from untrusted SBOMs. At most [`MAX_QUALIFIERS`]
//! qualifiers are kept. Input and canonical form are
//! limited to [`MAX_PURL_LEN`] bytes; components whose total length is
//! already over the limit are rejected before normalisation, even if it
//! would shorten them (pypi names). Control, format (bidirectional,
//! invisible) and other blank-looking characters are rejected after
//! decoding. A decoded `/` in a namespace segment, the name or a subpath
//! segment, and `.` or `..` as the name or a namespace segment, are
//! errors, except for a `cocoapods` subspec as above. Error messages quote a
//! shortened, escaped copy of the input.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::osv::names::is_plain;
use crate::text::{is_invisible_or_control as is_forbidden, snippet};

/// Maximum length in bytes of a package URL, both as input to
/// [`Purl::parse`] and in canonical form.
pub const MAX_PURL_LEN: usize = 4096;

/// Maximum number of qualifiers with non-empty values. Real package URLs
/// have a few (`arch`, `distro`, `repository_url`, ...); each kept
/// qualifier costs memory, so many short ones are rejected.
pub const MAX_QUALIFIERS: usize = 32;

/// Number of characters of the input quoted in a [`PurlError`].
const SNIPPET_CHARS: usize = 80;

/// A package URL that could not be parsed or built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid package URL `{input}`: {kind}")]
pub struct PurlError {
    kind: PurlErrorKind,
    input: String,
}

impl PurlError {
    fn new(kind: PurlErrorKind, input: &str) -> Self {
        Self {
            kind,
            input: snippet(input, SNIPPET_CHARS),
        }
    }

    /// What is wrong.
    pub fn kind(&self) -> PurlErrorKind {
        self.kind
    }

    /// The input with control and invisible characters escaped, shortened
    /// to 80 characters. Safe to print to a terminal; escape it again for Markdown
    /// or HTML.
    pub fn input(&self) -> &str {
        &self.input
    }
}

/// The reason a package URL was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PurlErrorKind {
    /// The input or the canonical form is longer than [`MAX_PURL_LEN`].
    #[error("longer than {} bytes", MAX_PURL_LEN)]
    TooLong,
    /// The input does not start with `pkg:`.
    #[error("it must start with `pkg:`")]
    MissingScheme,
    /// The type is empty, does not start with an ASCII letter or has
    /// characters other than ASCII letters, digits, `.` and `-`.
    #[error("invalid type")]
    InvalidType,
    /// The name is missing or empty.
    #[error("missing name")]
    MissingName,
    /// A `%` is not followed by two hex digits, or decoded bytes are not
    /// valid UTF-8.
    #[error("invalid percent-encoding")]
    InvalidEncoding,
    /// A namespace segment, the name (except for a `cocoapods` subspec) or
    /// a subpath segment contains `/` after decoding, the name or a
    /// namespace segment is `.` or `..`, or a `pub` name contains `:`, `\`,
    /// `@`, `%` or a non-ASCII character.
    #[error("invalid path segment")]
    InvalidSegment,
    /// A qualifier has no `=` or its key is not made of ASCII letters,
    /// digits, `.`, `-` and `_` starting with a letter.
    #[error("invalid qualifier")]
    InvalidQualifier,
    /// Two qualifiers with non-empty values have the same key.
    #[error("duplicate qualifier")]
    DuplicateQualifier,
    /// More than [`MAX_QUALIFIERS`] qualifiers have non-empty values.
    #[error("more than {} qualifiers", MAX_QUALIFIERS)]
    TooManyQualifiers,
    /// A component contains a control, bidirectional or invisible
    /// formatting character after decoding.
    #[error("control or invisible character")]
    ForbiddenCharacter,
}

/// A rule of the package type's definition that a package URL breaks.
///
/// The type definitions make these errors; we report them as warnings so
/// that one unusual package URL in an SBOM written by another tool does not
/// hide the package. See [`Purl::type_warnings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, thiserror::Error)]
pub enum TypeWarning {
    /// The type requires a namespace (for example `swift` or `golang`).
    #[error("the `{0}` type requires a namespace")]
    MissingNamespace(&'static str),
    /// The type does not allow a namespace (for example `vcpkg` or `otp`).
    #[error("the `{0}` type does not allow a namespace")]
    ProhibitedNamespace(&'static str),
    /// The type requires a qualifier (`uuid` for `julia`, `tag_id` for
    /// `swid`); holds the qualifier key.
    #[error("the `{0}` qualifier is required for this type")]
    MissingQualifier(&'static str),
    /// The name does not have the form the type requires (a `cpan` name
    /// with `::`, a `chrome-extension` ID that is not 32 letters `a`-`p`).
    #[error("the name does not have the form the `{0}` type requires")]
    InvalidName(&'static str),
    /// The version does not have the form the type requires (a
    /// `chrome-extension` version is one to four dot-separated numbers).
    #[error("the version does not have the form the `{0}` type requires")]
    InvalidVersion(&'static str),
}

/// Per-type rules: `(type, namespace rule, required qualifier)`, from the
/// `types/<type>-definition.json` files of the purl-spec repository.
const TYPE_RULES: &[(&str, Namespace, Option<&str>)] = {
    use Namespace::{Optional, Prohibited, Required};
    &[
        ("alpm", Required, None),
        ("apk", Required, None),
        ("bazel", Prohibited, None),
        ("bitbucket", Required, None),
        ("bitnami", Prohibited, None),
        ("cargo", Prohibited, None),
        ("chrome-extension", Prohibited, None),
        ("cocoapods", Prohibited, None),
        ("composer", Required, None),
        ("conda", Prohibited, None),
        ("cpan", Optional, None),
        ("cran", Prohibited, None),
        ("deb", Required, None),
        ("gem", Prohibited, None),
        ("git", Required, None),
        ("github", Required, None),
        ("golang", Required, None),
        ("hackage", Prohibited, None),
        ("huggingface", Required, None),
        ("julia", Prohibited, Some("uuid")),
        ("maven", Required, None),
        ("mlflow", Prohibited, None),
        ("nuget", Prohibited, None),
        ("oci", Prohibited, None),
        ("opam", Prohibited, None),
        ("otp", Prohibited, None),
        ("pub", Prohibited, None),
        ("pypi", Prohibited, None),
        ("qpkg", Required, None),
        ("rpm", Required, None),
        ("swid", Optional, Some("tag_id")),
        ("swift", Required, None),
        ("vcpkg", Prohibited, None),
        ("vscode-extension", Required, None),
    ]
};

/// Whether a type requires, allows or prohibits a namespace.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Namespace {
    Required,
    Optional,
    Prohibited,
}

/// A normalised package URL. See the [module documentation](self).
///
/// All components are decoded, untrusted input: never use them as path
/// components, and escape them before printing (also for Markdown and HTML).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Purl {
    ty: String,
    namespace: Option<String>,
    name: String,
    version: Option<String>,
    qualifiers: BTreeMap<String, String>,
    subpath: Option<String>,
}

impl Purl {
    /// Parses and normalises a package URL.
    ///
    /// # Errors
    ///
    /// Returns a [`PurlError`] if the input or its canonical form is longer
    /// than [`MAX_PURL_LEN`], the input does not start with `pkg:`, has an
    /// invalid type, qualifier, path segment or percent-encoding, has no
    /// name, or contains forbidden characters.
    pub fn parse(input: &str) -> Result<Self, PurlError> {
        Self::parse_inner(input).map_err(|kind| PurlError::new(kind, input))
    }

    fn parse_inner(input: &str) -> Result<Self, PurlErrorKind> {
        if input.len() > MAX_PURL_LEN {
            return Err(PurlErrorKind::TooLong);
        }
        let (rest, subpath) = split_last(input, '#');
        let (rest, qualifiers) = split_last(rest, '?');
        let (scheme, rest) = rest.split_once(':').ok_or(PurlErrorKind::MissingScheme)?;
        if !scheme.eq_ignore_ascii_case("pkg") {
            return Err(PurlErrorKind::MissingScheme);
        }
        let rest = rest.trim_start_matches('/');
        let (ty, rest) = rest.split_once('/').unwrap_or((rest, ""));
        // An `@` at the start of a segment that is followed by another
        // segment is an npm scope; any other `@` may separate the version.
        let at_segment_start = |i: usize| i == 0 || rest[..i].ends_with('/');
        let at = rest
            .rmatch_indices('@')
            .map(|(i, _)| i)
            .find(|&i| !(at_segment_start(i) && rest[i..].contains('/')));
        let (path, version) = match at {
            Some(i) if at_segment_start(i) => return Err(PurlErrorKind::MissingName),
            Some(i) => (&rest[..i], Some(decode(&rest[i + 1..])?)),
            None => (rest, None),
        };
        let (namespace, name) = split_last(path.trim_matches('/'), '/');
        let (namespace, name) = match name {
            Some(name) => (Some(decode_segments(namespace)?), name),
            None => (None, namespace),
        };
        let mut name = decode(name)?;
        let mut subpath = subpath.map(decode_segments).transpose()?;
        if namespace.is_none()
            && subpath.as_deref().is_none_or(str::is_empty)
            && let Some((pod, subspec)) = split_subspec(ty, &name)
        {
            subpath = Some(subspec.to_owned());
            name = pod.to_owned();
        }
        // Checked here because `build` treats `/` in a `git` name as a separator.
        if name.contains('/') {
            return Err(PurlErrorKind::InvalidSegment);
        }
        let qualifiers = qualifiers
            .into_iter()
            .flat_map(|q| q.split('&'))
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair
                    .split_once('=')
                    .ok_or(PurlErrorKind::InvalidQualifier)?;
                Ok((key.to_owned(), decode(value)?))
            })
            .collect::<Result<Vec<_>, PurlErrorKind>>()?;
        Self::build(
            ty,
            namespace.as_deref(),
            &name,
            version.as_deref(),
            qualifiers,
            subpath.as_deref(),
        )
    }

    /// Builds a package URL from decoded components and normalises it.
    ///
    /// `namespace` and `subpath` are `/`-separated. Qualifier keys must be
    /// unique after lowercasing.
    ///
    /// # Errors
    ///
    /// Returns a [`PurlError`] if the type, the name, a namespace segment
    /// or a qualifier is invalid, a component contains forbidden
    /// characters, or the canonical form is longer than [`MAX_PURL_LEN`].
    pub fn new(
        ty: &str,
        namespace: Option<&str>,
        name: &str,
        version: Option<&str>,
        qualifiers: impl IntoIterator<Item = (String, String)>,
        subpath: Option<&str>,
    ) -> Result<Self, PurlError> {
        Self::build(ty, namespace, name, version, qualifiers, subpath).map_err(|kind| {
            // Shorten before copying: `name` may be very long.
            let input = ty.chars().chain(['/']).chain(name.chars());
            let input: String = input.take(SNIPPET_CHARS + 1).collect();
            PurlError::new(kind, &input)
        })
    }

    fn build(
        ty: &str,
        namespace: Option<&str>,
        name: &str,
        version: Option<&str>,
        qualifiers: impl IntoIterator<Item = (String, String)>,
        subpath: Option<&str>,
    ) -> Result<Self, PurlErrorKind> {
        // Cheap early limit: the canonical form is at least this long,
        // unless normalisation shortens a component (such as a pypi name).
        let mut total = [Some(ty), namespace, Some(name), version, subpath]
            .into_iter()
            .flatten()
            .map(str::len)
            .sum::<usize>();
        if total > MAX_PURL_LEN {
            return Err(PurlErrorKind::TooLong);
        }
        let ty = ty.to_ascii_lowercase();
        let valid_type = ty.starts_with(|c: char| c.is_ascii_alphabetic())
            && ty
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b));
        if !valid_type {
            return Err(PurlErrorKind::InvalidType);
        }
        let is_dot = |s: &str| s.split('/').any(|seg| seg == "." || seg == "..");
        let (mut namespace, mut name) = if ty == "git" {
            // A host alone is not a name.
            if clean_segments(name, false).is_empty() {
                return Err(PurlErrorKind::MissingName);
            }
            // The namespace is the host and the name is the rest of the path.
            let path = clean_segments(&[namespace.unwrap_or_default(), name].join("/"), false);
            match path.split_once('/') {
                Some((host, rest)) => (Some(host.to_owned()), rest.to_owned()),
                None => (None, path),
            }
        } else {
            if name.contains('/') {
                return Err(PurlErrorKind::InvalidSegment);
            }
            let namespace = namespace.map(|ns| clean_segments(ns, false));
            (namespace.filter(|ns| !ns.is_empty()), name.to_owned())
        };
        if namespace.as_deref().is_some_and(is_dot) || is_dot(&name) {
            return Err(PurlErrorKind::InvalidSegment);
        }
        let mut version = version.filter(|v| !v.is_empty()).map(str::to_owned);
        let (lower_ns, lower_name, lower_version) = case_rules(&ty);
        if lower_ns && let Some(ns) = namespace.as_mut() {
            ns.make_ascii_lowercase();
        }
        if lower_name {
            name.make_ascii_lowercase();
        }
        if lower_version && let Some(v) = version.as_mut() {
            v.make_ascii_lowercase();
        }
        if ty == "pypi" {
            name = pypi_name(&name);
        } else if ty == "pub" {
            // A local path or an address: as `c__users_name`, it could no
            // longer be told from a package name.
            if !name.is_ascii() || name.contains([':', '\\', '@', '%']) {
                return Err(PurlErrorKind::InvalidSegment);
            }
            name = name
                .chars()
                .map(|c| match c {
                    'a'..='z' | '0'..='9' | '_' => c,
                    _ => '_',
                })
                .collect();
        }
        if name.is_empty() {
            return Err(PurlErrorKind::MissingName);
        }
        let mut map = BTreeMap::new();
        for (key, value) in qualifiers {
            total += key.len() + value.len();
            if total > MAX_PURL_LEN {
                return Err(PurlErrorKind::TooLong);
            }
            let key = key.to_ascii_lowercase();
            let valid_key = key.starts_with(|c: char| c.is_ascii_alphabetic())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
            if !valid_key {
                return Err(PurlErrorKind::InvalidQualifier);
            }
            if value.is_empty() {
                continue;
            }
            if map.contains_key(&key) {
                return Err(PurlErrorKind::DuplicateQualifier);
            }
            if map.len() >= MAX_QUALIFIERS {
                return Err(PurlErrorKind::TooManyQualifiers);
            }
            map.insert(key, value);
        }
        let purl = Self {
            ty,
            namespace,
            name,
            version,
            qualifiers: map,
            subpath: subpath
                .map(|sp| clean_segments(sp, true))
                .filter(|sp| !sp.is_empty()),
        };
        let forbidden = [&purl.namespace, &purl.version, &purl.subpath]
            .into_iter()
            .flatten()
            .chain([&purl.name])
            .chain(purl.qualifiers.values())
            .any(|s| s.chars().any(is_forbidden));
        if forbidden {
            return Err(PurlErrorKind::ForbiddenCharacter);
        }
        if purl.to_string().len() > MAX_PURL_LEN {
            return Err(PurlErrorKind::TooLong);
        }
        Ok(purl)
    }

    /// The package type, lowercase (for example `npm` or `pypi`).
    pub fn ty(&self) -> &str {
        &self.ty
    }

    /// The namespace with `/` between segments, if any. Decoded, untrusted.
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The package name. Decoded, untrusted.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The namespace and the name, joined with `/` (for example
    /// `@angular/core`), or the name alone. Decoded, untrusted.
    pub fn full_name(&self) -> String {
        match &self.namespace {
            Some(namespace) => format!("{namespace}/{}", self.name),
            None => self.name.clone(),
        }
    }

    /// The version, if any. Decoded, untrusted.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Qualifiers with lowercase keys and non-empty values. Decoded, untrusted.
    pub fn qualifiers(&self) -> &BTreeMap<String, String> {
        &self.qualifiers
    }

    /// The subpath with `/` between segments, if any. Decoded, untrusted.
    pub fn subpath(&self) -> Option<&str> {
        self.subpath.as_deref()
    }

    /// Whether `version` (from another field, such as an SBOM component's
    /// version) is this package URL's version after the type's
    /// normalisation: pypi, huggingface and vscode-extension versions are
    /// compared case-insensitively, others exactly. An rpm version may have
    /// the epoch in front (`0:5.1-2.el9`), where the package URL has it as
    /// the qualifier `epoch` (none means 0); the epochs must be the same.
    /// `false` if this package URL has no version.
    pub fn same_version(&self, version: &str) -> bool {
        self.version.as_deref().is_some_and(|own| {
            if self.ty == "rpm"
                && own != version
                && let Some((epoch, version)) = version.split_once(':')
            {
                let own_epoch = self.qualifiers.get("epoch").map_or("0", String::as_str);
                return own == version && own_epoch == epoch;
            }
            let (_, _, lower_version) = case_rules(&self.ty);
            if lower_version {
                own.eq_ignore_ascii_case(version)
            } else {
                own == version
            }
        })
    }

    /// Rules of the type's definition that this package URL breaks: a
    /// missing or prohibited namespace, a missing required qualifier, or a
    /// name or version of the wrong form (a `cpan` name with `::`, a
    /// `chrome-extension` ID or version). Empty for valid package URLs and
    /// for types without such rules. `pkg:golang/stdlib`, which Syft writes
    /// for the Go standard library, gets no namespace warning.
    pub fn type_warnings(&self) -> Vec<TypeWarning> {
        let Some(&(ty, namespace, qualifier)) = TYPE_RULES.iter().find(|r| r.0 == self.ty) else {
            return Vec::new();
        };
        let mut warnings = Vec::new();
        let go_stdlib = ty == "golang" && self.name == "stdlib";
        match (namespace, self.namespace.is_some()) {
            (Namespace::Required, false) if !go_stdlib => {
                warnings.push(TypeWarning::MissingNamespace(ty));
            }
            (Namespace::Prohibited, true) => warnings.push(TypeWarning::ProhibitedNamespace(ty)),
            _ => {}
        }
        if let Some(key) = qualifier.filter(|key| !self.qualifiers.contains_key(*key)) {
            warnings.push(TypeWarning::MissingQualifier(key));
        }
        let (name_ok, version_ok) = match ty {
            // An extension ID is 32 letters `a` to `p`; a version is one to
            // four dot-separated numbers.
            "chrome-extension" => (
                self.name.len() == 32 && self.name.bytes().all(|b| (b'a'..=b'p').contains(&b)),
                self.version.as_deref().is_none_or(|v| {
                    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
                    v.split('.').count() <= 4 && v.split('.').all(number)
                }),
            ),
            // A distribution name, not a module name (`URI-PackageURL`).
            "cpan" => (!self.name.contains("::"), true),
            _ => (true, true),
        };
        if !name_ok {
            warnings.push(TypeWarning::InvalidName(ty));
        }
        if !version_ok {
            warnings.push(TypeWarning::InvalidVersion(ty));
        }
        warnings
    }
}

impl FromStr for Purl {
    type Err = PurlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Purl {
    /// Writes the canonical form of the package URL.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pkg:{}/", self.ty)?;
        if let Some(namespace) = &self.namespace {
            for segment in namespace.split('/') {
                encode(f, segment)?;
                f.write_str("/")?;
            }
        }
        for (i, segment) in self.name.split('/').enumerate() {
            // Only a `git` name has more than one segment.
            if i > 0 {
                f.write_str("/")?;
            }
            encode(f, segment)?;
        }
        if let Some(version) = &self.version {
            f.write_str("@")?;
            encode(f, version)?;
        }
        for (i, (key, value)) in self.qualifiers.iter().enumerate() {
            write!(f, "{}{key}=", if i == 0 { '?' } else { '&' })?;
            encode(f, value)?;
        }
        if let Some(subpath) = &self.subpath {
            for (i, segment) in subpath.split('/').enumerate() {
                f.write_str(if i == 0 { "#" } else { "/" })?;
                encode(f, segment)?;
            }
        }
        Ok(())
    }
}

/// The pod and the subspec in a CocoaPods name such as
/// `AFNetworking/NSURLSession`. `None` for other types, and if a part is not
/// like a name: it can be a path or an address.
fn split_subspec<'a>(ty: &str, name: &'a str) -> Option<(&'a str, &'a str)> {
    let is_name = |part: &str| is_plain(part) && !matches!(part, "." | "..");
    (ty.eq_ignore_ascii_case("cocoapods") && name.split('/').all(is_name))
        .then(|| name.split_once('/'))
        .flatten()
}

/// Which components of a type are lowercased: `(namespace, name, version)`.
fn case_rules(ty: &str) -> (bool, bool, bool) {
    match ty {
        "alpm" | "apk" | "bitbucket" | "brew" | "composer" | "deb" | "github" | "hex"
        | "luarocks" => (true, true, false),
        "vscode-extension" => (true, true, true),
        "bitnami" | "chrome-extension" | "oci" | "otp" | "pub" => (false, true, false),
        "pypi" => (false, true, true),
        "qpkg" | "rpm" | "yocto" => (true, false, false),
        "huggingface" => (false, false, true),
        _ => (false, false, false),
    }
}

/// Splits at the last `sep`; the part after it is `None` if there is none.
fn split_last(s: &str, sep: char) -> (&str, Option<&str>) {
    match s.rsplit_once(sep) {
        Some((head, tail)) => (head, Some(tail)),
        None => (s, None),
    }
}

/// Decodes each `/`-separated segment and joins them with `/` again.
/// A decoded segment must not contain `/`.
fn decode_segments(s: &str) -> Result<String, PurlErrorKind> {
    let segments = s.split('/').map(decode).collect::<Result<Vec<_>, _>>()?;
    if segments.iter().any(|seg| seg.contains('/')) {
        return Err(PurlErrorKind::InvalidSegment);
    }
    Ok(segments.join("/"))
}

/// Drops empty segments (and `.` and `..` if `is_subpath`).
fn clean_segments(s: &str, is_subpath: bool) -> String {
    s.split('/')
        .filter(|seg| !seg.is_empty() && !(is_subpath && (*seg == "." || *seg == "..")))
        .collect::<Vec<_>>()
        .join("/")
}

/// Replaces every run of `-`, `_` and `.` with a single `-`.
fn pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '-' | '_' | '.' if out.ends_with('-') => {}
            '-' | '_' | '.' => out.push('-'),
            _ => out.push(c),
        }
    }
    out
}

/// Percent-decodes `s`. `+` is kept as it is.
fn decode(s: &str) -> Result<String, PurlErrorKind> {
    let hex = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16));
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let (Some(hi), Some(lo)) = (hex(bytes.next()), hex(bytes.next())) else {
                return Err(PurlErrorKind::InvalidEncoding);
            };
            out.push(u8::try_from(hi * 16 + lo).map_err(|_| PurlErrorKind::InvalidEncoding)?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| PurlErrorKind::InvalidEncoding)
}

/// Writes `s` percent-encoded: everything except ASCII letters, digits and
/// `.-_~:` is encoded.
fn encode(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b".-_~:".contains(&b) {
            write!(f, "{}", char::from(b))?;
        } else {
            write!(f, "%{b:02X}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_PURL_LEN, MAX_QUALIFIERS, Purl, PurlErrorKind};

    fn canonical(input: &str) -> String {
        match Purl::parse(input) {
            Ok(purl) => purl.to_string(),
            Err(err) => format!("error: {err}"),
        }
    }

    #[test]
    fn canonical_forms() {
        let cases = [
            (
                "pkg:maven/org.apache.commons/io",
                "pkg:maven/org.apache.commons/io",
            ),
            (
                "pkg:GOLANG/google.golang.org/genproto@abcdedf#/googleapis/api/annotations/",
                "pkg:golang/google.golang.org/genproto@abcdedf#googleapis/api/annotations",
            ),
            (
                "pkg:github/Package-url/Purl-Spec@244fd47e07d1004#everybody/./loves/../dogs",
                "pkg:github/package-url/purl-spec@244fd47e07d1004#everybody/loves/dogs",
            ),
            (
                "pkg:PYPI/Django_package@1.11.1.dev1",
                "pkg:pypi/django-package@1.11.1.dev1",
            ),
            (
                "pkg:pypi/My.PyPI_.--._Package@1.0",
                "pkg:pypi/my-pypi-package@1.0",
            ),
            ("pkg:pypi/friendly.bard", "pkg:pypi/friendly-bard"),
            ("pkg:pypi/friendly__bard", "pkg:pypi/friendly-bard"),
            (
                "pkg:npm/@Angular/Animation@12.3.1",
                "pkg:npm/%40Angular/Animation@12.3.1",
            ),
            ("pkg:npm/%40angular/core", "pkg:npm/%40angular/core"),
            ("pkg:npm/%40angular", "pkg:npm/%40angular"),
            ("pkg:npm/@angular/core@1.0", "pkg:npm/%40angular/core@1.0"),
            ("pkg:npm/@angular/core", "pkg:npm/%40angular/core"),
            ("pkg:npm/JSONStream@1.3.5", "pkg:npm/JSONStream@1.3.5"),
            ("pkg:npm/foo@1.0/x", "pkg:npm/foo@1.0%2Fx"),
            ("pkg:npm/foo@1.0.0+build", "pkg:npm/foo@1.0.0%2Bbuild"),
            (
                "pkg:github/org/repo@feature/branch",
                "pkg:github/org/repo@feature%2Fbranch",
            ),
            ("pkg:brew/node@20@20.10.0", "pkg:brew/node%4020@20.10.0"),
            (
                "pkg:brew/Homebrew/Core/SQLite@3.43.2",
                "pkg:brew/homebrew/core/sqlite@3.43.2",
            ),
            (
                "pkg:huggingface/EleutherAI/gpt@79AE",
                "pkg:huggingface/EleutherAI/gpt@79ae",
            ),
            ("pkg:pub/Flutter-Lints@1.0", "pkg:pub/flutter_lints@1.0"),
            (
                "pkg:deb/Debian/curl@7.50.3-1?distro=jessie&ARCH=i386",
                "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
            ),
            (
                "pkg:docker/customer/dockerimage@sha256%3A244fd47e07d10?repository_url=gcr.io",
                "pkg:docker/customer/dockerimage@sha256:244fd47e07d10?repository_url=gcr.io",
            ),
            (
                "pkg:maven/org.apache/batik-anim@1.9.1?classifier=&repository_url=repo.spring.io/release",
                "pkg:maven/org.apache/batik-anim@1.9.1?repository_url=repo.spring.io%2Frelease",
            ),
            (
                "pkg:composer/Laravel/Laravel@5.5.0",
                "pkg:composer/laravel/laravel@5.5.0",
            ),
            ("pkg:rpm/FEDORA/Curl@7.50.3", "pkg:rpm/fedora/Curl@7.50.3"),
            (
                "pkg:golang/github.com/Masterminds/semver",
                "pkg:golang/github.com/Masterminds/semver",
            ),
            ("pkg:pypi/Django@1.0RC1", "pkg:pypi/django@1.0rc1"),
            (
                "pkg:git/codeberg.org//forgejo/forgejo@a72d#docs",
                "pkg:git/codeberg.org/forgejo/forgejo@a72d#docs",
            ),
            ("pkg:git/Host/Org/Repo", "pkg:git/Host/Org/Repo"),
            (
                "PKG://generic//a//b/my%20file@",
                "pkg:generic/a/b/my%20file",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(canonical(input), expected, "input: {input}");
        }
    }

    #[test]
    fn decodes_components() {
        let purl = Purl::parse("pkg:generic/a%20b/n%C3%A9@1%3A2?k=v%26w#s%20p/q").ok();
        let purl = purl.as_ref();
        assert_eq!(purl.and_then(Purl::namespace), Some("a b"));
        assert_eq!(purl.map(Purl::name), Some("n\u{e9}"));
        assert_eq!(purl.and_then(Purl::version), Some("1:2"));
        assert_eq!(
            purl.and_then(|p| p.qualifiers().get("k"))
                .map(String::as_str),
            Some("v&w")
        );
        assert_eq!(purl.and_then(Purl::subpath), Some("s p/q"));
        let scoped = Purl::parse("pkg:npm/@angular/core@1.0").ok();
        assert_eq!(scoped.as_ref().and_then(Purl::namespace), Some("@angular"));
        assert_eq!(scoped.as_ref().and_then(Purl::version), Some("1.0"));
    }

    #[test]
    fn rejects_invalid_input() {
        let long_input = format!("pkg:npm/{}", "a".repeat(MAX_PURL_LEN));
        let long_canonical = format!("pkg:generic/{}", " a".repeat(2000));
        let long_unicode = format!("pkg:generic/{}", "\u{e9}".repeat(2000));
        let pairs: Vec<String> = (0..=MAX_QUALIFIERS).map(|i| format!("k{i}=v")).collect();
        let many_qualifiers = format!("pkg:npm/foo?{}", pairs.join("&"));
        let too_long = PurlErrorKind::TooLong;
        let cases = [
            ("npm/foo", PurlErrorKind::MissingScheme),
            ("pkg%3Anpm/foo", PurlErrorKind::MissingScheme),
            ("pkg://", PurlErrorKind::InvalidType),
            ("pkg:npm", PurlErrorKind::MissingName),
            ("pkg:npm/", PurlErrorKind::MissingName),
            ("pkg:npm//?a=b", PurlErrorKind::MissingName),
            ("pkg:npm/@1.0", PurlErrorKind::MissingName),
            ("pkg:npm/@angular", PurlErrorKind::MissingName),
            ("pkg:npm/@", PurlErrorKind::MissingName),
            (
                "pkg:swift/github.com/Alamofire/@5.4.3",
                PurlErrorKind::MissingName,
            ),
            ("pkg:generic/a/..", PurlErrorKind::InvalidSegment),
            (
                "pkg:pub/C%3A%5CUsers%5Csomeone@1",
                PurlErrorKind::InvalidSegment,
            ),
            ("pkg:pub/a%40b@1", PurlErrorKind::InvalidSegment),
            ("pkg:generic/%2E@1", PurlErrorKind::InvalidSegment),
            ("pkg:1npm/foo", PurlErrorKind::InvalidType),
            ("pkg:c++/foo", PurlErrorKind::InvalidType),
            ("pkg:git/host/a%2Fb", PurlErrorKind::InvalidSegment),
            ("pkg:git/host/../b", PurlErrorKind::InvalidSegment),
            ("pkg:n%70m/foo", PurlErrorKind::InvalidType),
            ("pkg:npm/foo%zz", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/foo%4", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/%FF", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/%40angular%2Fcore", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/%2Fhome%2Fa@1", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/a%2F..%2Fb@1", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/a%2F", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/a%2Fb%3Ac", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/a%2Fb#c", PurlErrorKind::InvalidSegment),
            ("pkg:cocoapods/n/a%2Fb", PurlErrorKind::InvalidSegment),
            ("pkg:generic/a%2Fb/n", PurlErrorKind::InvalidSegment),
            ("pkg:generic/n#a%2Fb", PurlErrorKind::InvalidSegment),
            ("pkg:generic/../n", PurlErrorKind::InvalidSegment),
            ("pkg:npm/foo?bare", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?1a=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?_a=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?.a=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?a%62=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?a=1&A=2", PurlErrorKind::DuplicateQualifier),
            (&many_qualifiers, PurlErrorKind::TooManyQualifiers),
            ("pkg:npm/foo%0A", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/foo?a=%1B[31m", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/foo%E2%80%AEcod", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/foo@1%E2%80%8B", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/f\u{2028}oo", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/a%F3%A0%81%81b", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/a%EF%B8%8Fb", PurlErrorKind::ForbiddenCharacter),
            ("pkg:npm/a%E3%85%A4b", PurlErrorKind::ForbiddenCharacter),
            (long_input.as_str(), too_long),
            (long_canonical.as_str(), too_long),
            (long_unicode.as_str(), too_long),
        ];
        for (input, kind) in cases {
            assert_eq!(
                Purl::parse(input).map_err(|e| e.kind()),
                Err(kind),
                "input: {input}"
            );
        }
        let huge = Purl::new("generic", None, &"x".repeat(5000), None, [], None);
        assert_eq!(huge.as_ref().map_err(|e| e.kind()), Err(too_long));
        assert!(huge.is_err_and(|e| e.input().len() < 100));
        let dot = Purl::new("generic", None, "..", None, [], None);
        assert_eq!(
            dot.map_err(|e| e.kind()),
            Err(PurlErrorKind::InvalidSegment)
        );
    }

    #[test]
    fn length_limit_boundaries() {
        let kind = |s: &str| {
            Purl::parse(s)
                .map(|p| p.to_string().len())
                .map_err(|e| e.kind())
        };
        // "pkg:generic/" is 12 bytes; a space is encoded as 3 bytes.
        let input = |spaces: usize, letters: usize| {
            format!("pkg:generic/{}{}", " ".repeat(spaces), "a".repeat(letters))
        };
        assert_eq!(kind(&input(0, MAX_PURL_LEN - 12)), Ok(MAX_PURL_LEN));
        assert_eq!(
            kind(&input(0, MAX_PURL_LEN - 11)),
            Err(PurlErrorKind::TooLong)
        );
        assert_eq!(kind(&input(1360, 4)), Ok(MAX_PURL_LEN));
        assert_eq!(kind(&input(1360, 5)), Err(PurlErrorKind::TooLong));
    }

    #[test]
    fn error_messages_are_escaped_and_short() {
        let input = format!("pkg:npm/\u{1b}]0;x\u{7}\n::error::{}", "a".repeat(200));
        let message = Purl::parse(&input).map(|_| ()).map_err(|e| e.to_string());
        let Err(message) = message else {
            unreachable!("control characters must be rejected");
        };
        assert!(!message.chars().any(char::is_control), "{message}");
        assert!(message.contains("\\u{1b}") && message.contains("\\n::error::"));
        assert!(message.len() < 200, "{message}");
    }
}

#[cfg(test)]
mod type_tests {
    use super::{Purl, PurlErrorKind, TypeWarning};

    #[test]
    fn versions_compare_by_type() {
        let pypi = Purl::parse("pkg:pypi/django@1.0RC1").ok();
        let npm = Purl::parse("pkg:npm/foo@1.0RC1").ok();
        let none = Purl::parse("pkg:pypi/django").ok();
        let same = |p: &Option<Purl>, v: &str| p.as_ref().is_some_and(|p| p.same_version(v));
        assert!(same(&pypi, "1.0RC1") && same(&pypi, "1.0rc1"));
        assert!(!same(&pypi, "1.0rc2"));
        assert!(same(&npm, "1.0RC1") && !same(&npm, "1.0rc1"));
        assert!(!same(&none, "1.0"));
    }

    #[test]
    fn rpm_versions_may_have_the_epoch_in_front() {
        let same = |purl: &str, version: &str| {
            Purl::parse(&format!("pkg:rpm/redhat/bash@{purl}"))
                .is_ok_and(|p| p.same_version(version))
        };
        assert!(same("5.1-2.el9?epoch=0", "0:5.1-2.el9"));
        assert!(same("5.1-2.el9?arch=x86_64&epoch=1", "1:5.1-2.el9"));
        assert!(same("5.1-2.el9", "0:5.1-2.el9"));
        assert!(same("5.1-2.el9?epoch=1", "5.1-2.el9"));
        assert!(same("1:5.1-2.el9", "1:5.1-2.el9"));
        assert!(!same("5.1-2.el9?epoch=1", "0:5.1-2.el9"));
        assert!(!same("5.1-2.el9", "1:5.1-2.el9"));
        assert!(!same("5.1-2.el9?epoch=0", "0:5.1-3.el9"));
        // Only rpm has the epoch apart from the version.
        let deb = Purl::parse("pkg:deb/debian/bash@5.1?epoch=1");
        assert!(deb.is_ok_and(|p| !p.same_version("1:5.1")));
    }

    #[test]
    fn cocoapods_subspecs_in_the_name_go_to_the_subpath() {
        for (input, canonical) in [
            (
                "pkg:cocoapods/AFNetworking%2FNSURLSession@4.0.1",
                "pkg:cocoapods/AFNetworking@4.0.1#NSURLSession",
            ),
            (
                "pkg:CocoaPods/GoogleUtilities%2FNSData%2Bzlib%2Fa@7.5.2",
                "pkg:cocoapods/GoogleUtilities@7.5.2#NSData%2Bzlib/a",
            ),
            // An empty subpath is no subpath.
            ("pkg:cocoapods/a%2Fb@1.0#", "pkg:cocoapods/a@1.0#b"),
        ] {
            let purl = Purl::parse(input).unwrap();
            assert_eq!(purl.to_string(), canonical);
            assert_eq!(Purl::parse(canonical), Ok(purl));
        }
    }

    #[test]
    fn git_namespace_is_the_host() {
        let parsed = Purl::parse("pkg:git/codeberg.org/forgejo/forgejo@a72d").ok();
        let built = Purl::new(
            "git",
            Some("codeberg.org/forgejo"),
            "forgejo",
            None,
            [],
            None,
        );
        let from_name = Purl::new("git", None, "codeberg.org/forgejo/forgejo", None, [], None);
        for purl in [
            parsed.as_ref(),
            built.as_ref().ok(),
            from_name.as_ref().ok(),
        ] {
            assert_eq!(purl.and_then(Purl::namespace), Some("codeberg.org"));
            assert_eq!(purl.map(Purl::name), Some("forgejo/forgejo"));
        }
        assert_eq!(built, from_name);
        for name in ["", "/"] {
            let empty = Purl::new("git", Some("h"), name, None, [], None);
            assert_eq!(empty.map_err(|e| e.kind()), Err(PurlErrorKind::MissingName));
        }
        let host_only = Purl::parse("pkg:git/codeberg.org").ok();
        assert_eq!(host_only.as_ref().and_then(Purl::namespace), None);
        assert_eq!(
            host_only.map(|p| p.type_warnings()),
            Some(vec![TypeWarning::MissingNamespace("git")])
        );
    }

    #[test]
    fn type_rules_are_warnings() {
        let cases: [(&str, &[TypeWarning]); 14] = [
            ("pkg:golang/stdlib@1.22.1", &[]),
            (
                "pkg:golang/uuid@1.0",
                &[TypeWarning::MissingNamespace("golang")],
            ),
            (
                "pkg:swift/Alamofire@5.4.3",
                &[TypeWarning::MissingNamespace("swift")],
            ),
            ("pkg:swift/github.com/Alamofire/Alamofire@5.4.3", &[]),
            (
                "pkg:vcpkg/boost/asio@1.84.0",
                &[TypeWarning::ProhibitedNamespace("vcpkg")],
            ),
            (
                "pkg:otp/namespace/hex@2.1.1",
                &[TypeWarning::ProhibitedNamespace("otp")],
            ),
            (
                "pkg:vscode-extension/java@1.0",
                &[TypeWarning::MissingNamespace("vscode-extension")],
            ),
            (
                "pkg:julia/ns/Dates",
                &[
                    TypeWarning::ProhibitedNamespace("julia"),
                    TypeWarning::MissingQualifier("uuid"),
                ],
            ),
            (
                "pkg:julia/Dates?uuid=ade2ca70-3891-5945-98fb-dc099432e06a",
                &[],
            ),
            (
                "pkg:swid/Acme/example.com/Enterprise+Server@1.0.0?tag_id=x",
                &[],
            ),
            (
                "pkg:cpan/LWP::UserAgent@6.7.6",
                &[TypeWarning::InvalidName("cpan")],
            ),
            (
                "pkg:chrome-extension/dogs@1.2.3-beta",
                &[
                    TypeWarning::InvalidName("chrome-extension"),
                    TypeWarning::InvalidVersion("chrome-extension"),
                ],
            ),
            (
                "pkg:chrome-extension/dlpngalgnefjeiefhmpklpfiohadpglk@1.2.3.4",
                &[],
            ),
            ("pkg:unregistered/a/b@1", &[]),
        ];
        for (input, expected) in cases {
            let warnings = Purl::parse(input).map(|p| p.type_warnings());
            assert_eq!(warnings.as_deref(), Ok(expected), "input: {input}");
        }
        assert_eq!(
            TypeWarning::MissingQualifier("uuid").to_string(),
            "the `uuid` qualifier is required for this type"
        );
    }
}
