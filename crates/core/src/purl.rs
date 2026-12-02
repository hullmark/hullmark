//! Package URL (purl) parsing and normalisation.
//!
//! Follows the purl specification (`PURL-SPECIFICATION.rst` and
//! `PURL-TYPES.rst` in <https://github.com/package-url/purl-spec>):
//! `pkg:type/namespace/name@version?qualifiers#subpath`.
//!
//! [`Purl::parse`] and [`Purl::new`] normalise their input, and
//! [`Purl`]'s `Display` prints the canonical form, so
//! `Purl::parse(&purl.to_string()) == Ok(purl)` for every value.
//!
//! Normalisation for all types:
//! - the scheme `pkg:` is matched case-insensitively and slashes after it
//!   are ignored; the type is lowercased;
//! - namespace and subpath segments are percent-decoded; empty segments are
//!   dropped, and `.` and `..` segments are dropped from the subpath;
//! - qualifier keys are lowercased and sorted; qualifiers with an empty
//!   value are dropped; an empty version is treated as no version.
//!
//! Type-specific rules (lowercasing is ASCII-only):
//!
//! | Type                                       | Namespace | Name                    |
//! |--------------------------------------------|-----------|-------------------------|
//! | `alpm`, `apk`, `bitbucket`, `composer`, `deb`, `github`, `hex`, `npm` | lowercase | lowercase |
//! | `pub`                                      | as is     | lowercase               |
//! | `pypi`                                     | as is     | lowercase, `_` -> `-`   |
//! | `rpm`                                      | lowercase | as is                   |
//! | `golang`                                   | as is     | as is (see below)       |
//! | others (`cargo`, `maven`, `nuget`, `gem`, `swift`, `cocoapods`, `generic`, ...) | as is | as is |
//!
//! Points where the specification is ambiguous or has changed over time:
//! - `golang`: older texts ask to lowercase namespace and name, but Go
//!   module paths are case-sensitive (and so are OSV lookups), so case is
//!   kept.
//! - `npm`: names are lowercased as the specification asks, although a few
//!   old npm packages have uppercase names.
//! - Encoding: only ASCII letters, digits and `.-_~:` are left unencoded;
//!   everything else (including `+` in versions and `/` in qualifier
//!   values) is percent-encoded with uppercase hex digits. Older test
//!   suites left some of these characters unencoded.
//!
//! Package URLs come from untrusted SBOMs, so input is limited to
//! [`MAX_PURL_LEN`] bytes and control characters (after percent-decoding)
//! are rejected anywhere in the purl. Error messages contain a shortened
//! copy of the input with control characters escaped.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::text::escape_for_terminal;

/// Maximum length of a package URL accepted by [`Purl::parse`], in bytes.
pub const MAX_PURL_LEN: usize = 4096;

/// Number of characters of the input quoted in a [`PurlError`].
const SNIPPET_CHARS: usize = 80;

/// A package URL that could not be parsed or built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid package URL `{input}`: {kind}")]
pub struct PurlError {
    /// What is wrong.
    pub kind: PurlErrorKind,
    /// The input, shortened to 80 characters, with control characters
    /// escaped. Safe to print to a terminal.
    pub input: String,
}

/// The reason a package URL was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PurlErrorKind {
    /// The input is longer than [`MAX_PURL_LEN`].
    #[error("longer than {limit} bytes")]
    TooLong {
        /// The limit in bytes.
        limit: usize,
    },
    /// The input does not start with `pkg:`.
    #[error("it must start with `pkg:`")]
    MissingScheme,
    /// The type is empty, starts with a digit or has characters other
    /// than ASCII letters, digits, `.`, `+` and `-`.
    #[error("invalid type")]
    InvalidType,
    /// The name is missing or empty.
    #[error("missing name")]
    MissingName,
    /// A `%` is not followed by two hex digits, or decoded bytes are not
    /// valid UTF-8.
    #[error("invalid percent-encoding")]
    InvalidEncoding,
    /// A qualifier has no `=` or its key is not made of ASCII letters,
    /// digits, `.`, `-` and `_` starting with a non-digit.
    #[error("invalid qualifier")]
    InvalidQualifier,
    /// Two qualifiers have the same key.
    #[error("duplicate qualifier")]
    DuplicateQualifier,
    /// A component contains a control character after decoding.
    #[error("control character")]
    ControlCharacter,
}

/// A normalised package URL. See the [module documentation](self) for the
/// normalisation rules.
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
    /// Returns a [`PurlError`] if the input is longer than
    /// [`MAX_PURL_LEN`], does not start with `pkg:`, has an invalid type,
    /// qualifier or percent-encoding, has no name, or contains control
    /// characters.
    pub fn parse(input: &str) -> Result<Self, PurlError> {
        Self::parse_inner(input).map_err(|kind| PurlError::new(kind, input))
    }

    fn parse_inner(input: &str) -> Result<Self, PurlErrorKind> {
        if input.len() > MAX_PURL_LEN {
            return Err(PurlErrorKind::TooLong {
                limit: MAX_PURL_LEN,
            });
        }
        let (rest, subpath) = split_last(input, '#');
        let (rest, qualifiers) = split_last(rest, '?');
        let (scheme, rest) = rest.split_once(':').ok_or(PurlErrorKind::MissingScheme)?;
        if !scheme.eq_ignore_ascii_case("pkg") {
            return Err(PurlErrorKind::MissingScheme);
        }
        let (ty, rest) = rest
            .trim_start_matches('/')
            .split_once('/')
            .ok_or(PurlErrorKind::MissingName)?;
        // An `@` is the version separator only after the last `/`, so an
        // unencoded npm scope (`@angular/core`) is not taken for a version.
        let (path, version) = match rest.rsplit_once('@') {
            Some((path, version)) if !version.contains('/') => (path, Some(version)),
            _ => (rest, None),
        };
        let path = path.trim_end_matches('/');
        let (namespace, name) = split_last(path, '/');
        let (namespace, name) = match name {
            Some(name) => (Some(decode_segments(namespace)?), name),
            None => (None, namespace),
        };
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
            &decode(name)?,
            version.map(decode).transpose()?.as_deref(),
            qualifiers,
            subpath.map(decode_segments).transpose()?.as_deref(),
        )
    }

    /// Builds a package URL from decoded components and normalises it.
    ///
    /// `namespace` and `subpath` are `/`-separated. Qualifier keys must be
    /// unique after lowercasing.
    ///
    /// # Errors
    ///
    /// Returns a [`PurlError`] if the type, a qualifier key or the name is
    /// invalid, or a component contains control characters.
    pub fn new(
        ty: &str,
        namespace: Option<&str>,
        name: &str,
        version: Option<&str>,
        qualifiers: impl IntoIterator<Item = (String, String)>,
        subpath: Option<&str>,
    ) -> Result<Self, PurlError> {
        Self::build(ty, namespace, name, version, qualifiers, subpath)
            .map_err(|kind| PurlError::new(kind, &format!("{ty}/{name}")))
    }

    fn build(
        ty: &str,
        namespace: Option<&str>,
        name: &str,
        version: Option<&str>,
        qualifiers: impl IntoIterator<Item = (String, String)>,
        subpath: Option<&str>,
    ) -> Result<Self, PurlErrorKind> {
        let ty = ty.to_ascii_lowercase();
        let valid_type = ty.starts_with(|c: char| c.is_ascii_alphabetic())
            && ty
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b));
        if !valid_type {
            return Err(PurlErrorKind::InvalidType);
        }
        let mut namespace = namespace
            .map(|ns| clean_segments(ns, false))
            .filter(|ns| !ns.is_empty());
        let mut name = name.to_owned();
        let (lower_namespace, lower_name) = match ty.as_str() {
            "alpm" | "apk" | "bitbucket" | "composer" | "deb" | "github" | "hex" | "npm" => {
                (true, true)
            }
            "pub" | "pypi" => (false, true),
            "rpm" => (true, false),
            _ => (false, false),
        };
        if lower_namespace && let Some(ns) = namespace.as_mut() {
            ns.make_ascii_lowercase();
        }
        if lower_name {
            name.make_ascii_lowercase();
        }
        if ty == "pypi" {
            name = name.replace('_', "-");
        }
        if name.is_empty() {
            return Err(PurlErrorKind::MissingName);
        }
        let mut map = BTreeMap::new();
        for (key, value) in qualifiers {
            let key = key.to_ascii_lowercase();
            let valid_key = key.starts_with(|c: char| !c.is_ascii_digit())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
            if !valid_key {
                return Err(PurlErrorKind::InvalidQualifier);
            }
            if !value.is_empty() && map.insert(key, value).is_some() {
                return Err(PurlErrorKind::DuplicateQualifier);
            }
        }
        let purl = Self {
            ty,
            namespace,
            name,
            version: version.filter(|v| !v.is_empty()).map(str::to_owned),
            qualifiers: map,
            subpath: subpath
                .map(|sp| clean_segments(sp, true))
                .filter(|sp| !sp.is_empty()),
        };
        let has_control = [&purl.namespace, &purl.version, &purl.subpath]
            .into_iter()
            .flatten()
            .chain([&purl.name])
            .chain(purl.qualifiers.values())
            .any(|s| s.chars().any(char::is_control));
        if has_control {
            return Err(PurlErrorKind::ControlCharacter);
        }
        Ok(purl)
    }

    /// The package type, lowercase (for example `npm` or `pypi`).
    pub fn ty(&self) -> &str {
        &self.ty
    }

    /// The decoded namespace with `/` between segments, if any.
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The decoded package name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The decoded version, if any.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Qualifiers with lowercase keys and decoded, non-empty values.
    pub fn qualifiers(&self) -> &BTreeMap<String, String> {
        &self.qualifiers
    }

    /// The decoded subpath with `/` between segments, if any.
    pub fn subpath(&self) -> Option<&str> {
        self.subpath.as_deref()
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
        encode(f, &self.name)?;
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

impl PurlError {
    fn new(kind: PurlErrorKind, input: &str) -> Self {
        let mut snippet: String = input.chars().take(SNIPPET_CHARS).collect();
        if snippet.len() < input.len() {
            snippet.push_str("...");
        }
        Self {
            kind,
            input: escape_for_terminal(&snippet),
        }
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
fn decode_segments(s: &str) -> Result<String, PurlErrorKind> {
    let segments = s.split('/').map(decode).collect::<Result<Vec<_>, _>>()?;
    Ok(segments.join("/"))
}

/// Drops empty segments (and `.` and `..` if `is_subpath`).
fn clean_segments(s: &str, is_subpath: bool) -> String {
    s.split('/')
        .filter(|seg| !seg.is_empty() && !(is_subpath && (*seg == "." || *seg == "..")))
        .collect::<Vec<_>>()
        .join("/")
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
    use super::{MAX_PURL_LEN, Purl, PurlErrorKind};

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
                "pkg:npm/@Angular/Animation@12.3.1",
                "pkg:npm/%40angular/animation@12.3.1",
            ),
            ("pkg:npm/%40angular/core", "pkg:npm/%40angular/core"),
            ("pkg:npm/foo@1.0.0+build", "pkg:npm/foo@1.0.0%2Bbuild"),
            (
                "pkg:deb/Debian/curl@7.50.3-1?distro=jessie&ARCH=i386",
                "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
            ),
            (
                "pkg:docker/customer/dockerimage@sha256:244fd47e07d10?repository_url=gcr.io",
                "pkg:docker/customer/dockerimage@sha256:244fd47e07d10?repository_url=gcr.io",
            ),
            (
                "pkg:maven/org.apache/batik-anim@1.9.1?classifier=&repository_url=repo.spring.io/release",
                "pkg:maven/org.apache/batik-anim@1.9.1?repository_url=repo.spring.io%2Frelease",
            ),
            (
                "pkg:nuget/EnterpriseLibrary.Common@6.0.1304",
                "pkg:nuget/EnterpriseLibrary.Common@6.0.1304",
            ),
            ("pkg:cargo/rand@0.7.2", "pkg:cargo/rand@0.7.2"),
            (
                "pkg:composer/Laravel/Laravel@5.5.0",
                "pkg:composer/laravel/laravel@5.5.0",
            ),
            ("pkg:rpm/FEDORA/Curl@7.50.3", "pkg:rpm/fedora/Curl@7.50.3"),
            (
                "pkg:golang/github.com/Masterminds/semver",
                "pkg:golang/github.com/Masterminds/semver",
            ),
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
        let purl = Purl::parse("pkg:generic/a%2Fb/n%C3%A9@1%3A2?k=v%26w#s%20p").ok();
        let purl = purl.as_ref();
        assert_eq!(purl.and_then(Purl::namespace), Some("a/b"));
        assert_eq!(purl.map(Purl::name), Some("n\u{e9}"));
        assert_eq!(purl.and_then(Purl::version), Some("1:2"));
        assert_eq!(
            purl.and_then(|p| p.qualifiers().get("k"))
                .map(String::as_str),
            Some("v&w")
        );
        assert_eq!(purl.and_then(Purl::subpath), Some("s p"));
    }

    #[test]
    fn rejects_invalid_input() {
        let too_long = format!("pkg:npm/{}", "a".repeat(MAX_PURL_LEN));
        let cases = [
            ("npm/foo", PurlErrorKind::MissingScheme),
            ("http:npm/foo", PurlErrorKind::MissingScheme),
            ("pkg:npm", PurlErrorKind::MissingName),
            ("pkg:npm/", PurlErrorKind::MissingName),
            ("pkg:npm/@1.0", PurlErrorKind::MissingName),
            ("pkg:1npm/foo", PurlErrorKind::InvalidType),
            ("pkg:n%70m/foo", PurlErrorKind::InvalidType),
            ("pkg:npm/foo%zz", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/foo%4", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/%FF", PurlErrorKind::InvalidEncoding),
            ("pkg:npm/foo?bare", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?1a=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?a%62=b", PurlErrorKind::InvalidQualifier),
            ("pkg:npm/foo?a=1&A=2", PurlErrorKind::DuplicateQualifier),
            ("pkg:npm/foo%0A", PurlErrorKind::ControlCharacter),
            ("pkg:npm/foo?a=%1B[31m", PurlErrorKind::ControlCharacter),
            (
                too_long.as_str(),
                PurlErrorKind::TooLong {
                    limit: MAX_PURL_LEN,
                },
            ),
        ];
        for (input, kind) in cases {
            assert_eq!(
                Purl::parse(input).map_err(|e| e.kind),
                Err(kind),
                "input: {input}"
            );
        }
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
