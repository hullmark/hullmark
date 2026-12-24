//! What tables, Markdown and warnings show of the names, versions and
//! package URLs in an SBOM.
//!
//! SBOM tools can write an address with a password, or a path of the machine
//! that made the SBOM, into any of them (Syft names a pnpm package
//! `lib@https://user:password`). Reports and warnings end up in public CI
//! logs, so these parts are left out. JSON reports keep the values of the SBOM,
//! except in warnings. The results are not escaped.

use crate::osv::names::is_published_name;
use crate::purl::Purl;
use crate::sbom::{Ecosystem, is_unknown_version};
use crate::text::snippet;

/// Shown instead of a name that is only an address.
const HIDDEN: &str = "(name not shown: it is an address)";

/// `name` up to where an address starts, or the last part of a local path.
pub fn shown_name(name: &str) -> &str {
    let kept = match address_start(name) {
        Some(start) => name[..start].trim_end_matches(['@', ' ', '(', '/', '"', '\'']),
        None => name,
    };
    let path = kept.contains('\\')
        || kept.starts_with("~/")
        || kept.starts_with("../")
        || (kept.strip_prefix('/')).is_some_and(|rest| rest.contains('/'));
    let shown = if path { last_part(kept) } else { kept };
    if shown.trim().is_empty() && !name.trim().is_empty() {
        return HIDDEN;
    }
    shown
}

/// `version`, or `None` if it can be a path or an address.
pub fn shown_version(version: &str) -> Option<&str> {
    // `1:2.3-4` has an epoch, as in Debian packages.
    let rest = version.split_once(':').map_or(version, |(epoch, rest)| {
        let digits = !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit());
        if digits { rest } else { version }
    });
    (!rest.contains(['/', '\\', ':', '@', '%'])).then_some(version)
}

/// How to refer to a component: its package URL without qualifiers and
/// subpath, else its name and, if known, version. Only the name if the
/// package URL, the name or the version can hold a path or an address.
pub(crate) fn label(name: &str, version: Option<&str>, purl: Option<&Purl>) -> String {
    let shown = shown_name(name);
    let Some(purl) = purl else {
        let version = version.filter(|v| shown == name && !is_unknown_version(v));
        return match version.and_then(shown_version) {
            Some(version) => format!("{shown} {version}"),
            None => shown.to_owned(),
        };
    };
    let ecosystem = Ecosystem::from_purl_type(purl.ty());
    if is_published_name(purl, &ecosystem)
        && purl.version().is_none_or(|v| shown_version(v).is_some())
    {
        return without_qualifiers(purl);
    }
    // Some tools use the namespace and name of the package URL as the name.
    if shown == name && !name.starts_with('@') {
        return last_part(shown).to_owned();
    }
    shown.to_owned()
}

/// The canonical form of `purl` without qualifiers and subpath.
pub(crate) fn without_qualifiers(purl: &Purl) -> String {
    // It encodes `?` and `#` inside components, so the first of them starts
    // the qualifiers or the subpath.
    let mut canonical = purl.to_string();
    canonical.truncate(canonical.find(['?', '#']).unwrap_or(canonical.len()));
    canonical
}

/// [`shown_name`], shortened to `max_chars` and escaped for the terminal.
pub(crate) fn quoted_name(name: &str, max_chars: usize) -> String {
    snippet(shown_name(name), max_chars)
}

fn last_part(path: &str) -> &str {
    (path
        .rsplit(['/', '\\'])
        .find(|part| !part.trim().is_empty()))
    .unwrap_or(path)
}

/// The index where an address or a path after a name starts in `text`:
/// - `scheme:` before `/`, `\`, `~`, `./` or `../`, also a drive letter;
/// - `@` before a scheme or a path (`lib@npm:other@1`, `lib@../lib`);
/// - `user:password@`, with or without a scheme;
/// - a percent-encoded character, which can hide any of these.
fn address_start(text: &str) -> Option<usize> {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let last_at = text.rfind('@').unwrap_or(0);
    for (i, c) in text.char_indices() {
        let rest = &text[i + c.len_utf8()..];
        let is_path = |rest: &str| {
            rest.starts_with(['/', '\\', '~']) || rest.starts_with("./") || rest.starts_with("../")
        };
        let found = match c {
            ':' if is_path(rest) => {
                let before = text[..i].trim_end_matches(is_scheme);
                return Some(before.len());
            }
            ':' => i < last_at,
            '@' => {
                let scheme = rest.trim_start_matches(is_scheme);
                is_path(rest) || (scheme.starts_with(':') && scheme.len() < rest.len())
            }
            '%' => (rest.as_bytes().get(..2)).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)),
            _ => false,
        };
        if found {
            return Some(i);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_are_shown_as_they_are() {
        for name in [
            "lodash",
            "@babel/core",
            "org.slf4j:slf4j-api",
            "org.slf4j/slf4j-api",
            "github.com/apple/swift-nio",
            "./action",
            "actions/checkout",
            "libstdc++6",
            "Newtonsoft.Json 12",
            "100% wool",
            "::error::a",
            "/package-lock.json",
            "",
        ] {
            assert_eq!(shown_name(name), name);
        }
    }

    #[test]
    fn addresses_and_paths_are_cut_from_names() {
        for (name, expected) in [
            ("b@https://someone:s3cretpw", "b"),
            ("c@git+ssh://someone:s3cretpw", "c"),
            ("@acme/d@https://someone:s3cret/pw@h.example/d", "@acme/d"),
            ("e@file:../someone/e", "e"),
            ("f@../someone/f", "f"),
            ("g@npm:other@1.0.0", "g"),
            ("h (https://someone:s3cretpw@h.example)", "h"),
            ("git@github.com:acme/x.git", "git"),
            ("someone%3As3cretpw%40h.example", "someone"),
            ("lib someone:s3cretpw@h.example/lib", "lib someone"),
            ("https://someone:s3cretpw@h.example/lib", HIDDEN),
            ("file:/opt/someone/lib", HIDDEN),
            ("C:\\Users\\someone\\lib", HIDDEN),
            ("Users\\someone\\lib", "lib"),
            ("/Users/someone/lib/", "lib"),
            ("~/someone/lib", "lib"),
            ("../someone/lib", "lib"),
        ] {
            assert_eq!(shown_name(name), expected, "{name}");
        }
    }

    #[test]
    fn versions_with_an_address_are_not_shown() {
        for version in ["1.0.0", "1:2.3-4", "1!2.0", "v1+incompatible", "(devel)"] {
            assert_eq!(shown_version(version), Some(version));
        }
        for version in [
            "https://someone:s3cretpw@h.example/x",
            "someone:s3cretpw",
            "npm.example.com/b.tgz",
            "file:..",
            "C:\\Users\\someone",
            "git%2Bssh%3A%2F%2Fsomeone",
            "someone@h.example",
        ] {
            assert_eq!(shown_version(version), None, "{version}");
        }
    }

    #[test]
    fn labels() {
        for (purl, expected) in [
            (
                "pkg:npm/%40acme/a@1.0.0?download_url=https://someone:s3cretpw@h.example#sub/x",
                "pkg:npm/%40acme/a@1.0.0",
            ),
            (
                "pkg:deb/debian/curl@1:7.88?distro=x",
                "pkg:deb/debian/curl@1:7.88",
            ),
            (
                "pkg:github/actions/checkout@v7",
                "pkg:github/actions/checkout@v7",
            ),
            (
                "pkg:swift/mona.linkedlist@1.2.0",
                "pkg:swift/mona.linkedlist@1.2.0",
            ),
            ("pkg:swift/Users/someone/lib@1.0.0", "lib"),
            ("pkg:generic/opt/someone/lib@1.0.0", "lib"),
            (
                "pkg:npm/lib@https:%2F%2Fsomeone:s3cretpw%40h.example",
                "lib",
            ),
            ("pkg:github/a/b@feature%2Fsomeone", "lib"),
        ] {
            let parsed = Purl::parse(purl).unwrap();
            for name in ["lib", "Users/someone/lib"] {
                assert_eq!(label(name, Some("1"), Some(&parsed)), expected, "{purl}");
            }
        }
        assert_eq!(label("a", Some("1.0"), None), "a 1.0");
        assert_eq!(label("a", Some("UNKNOWN"), None), "a");
        assert_eq!(label("a", Some("h.example/x"), None), "a");
        // Syft splits `b@https://someone:s3cretpw@h.example` at the last `@`.
        assert_eq!(label("b@https://someone:s3", Some("h.example"), None), "b");
    }
}
