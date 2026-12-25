//! What tables, Markdown and warnings show of the names, versions and
//! package URLs in an SBOM.
//!
//! SBOM tools can write an address with a password, or a path of the machine
//! that made the SBOM, into any of them (Syft names a pnpm package
//! `lib@https://user:password`). Reports and warnings end up in public CI
//! logs, so these parts are left out. JSON reports keep the values of the SBOM,
//! except in warnings. The results are not escaped.

use crate::osv::names::{is_host, is_plain, is_published_name};
use crate::purl::Purl;
use crate::sbom::{Ecosystem, is_unknown_version};
use crate::text::snippet;

/// Shown instead of a name of which nothing is left.
const HIDDEN: &str = "(name not shown: it is a path or an address)";

/// First parts of absolute paths, in lowercase. Some tools drop the leading
/// `/` (Syft names a local Swift package `Users/name/lib`).
const ROOTS: [&str; 12] = [
    "users",
    "home",
    "root",
    "opt",
    "var",
    "tmp",
    "private",
    "mnt",
    "media",
    "srv",
    "volumes",
    "documents",
];

/// `name` up to where an address starts, or the last part of a local path.
pub fn shown_name(name: &str) -> &str {
    let kept = match address_start(name) {
        Some(start) => {
            name[..start].trim_end_matches(['@', ' ', '(', '/', '"', '\'', '=', '#', '?'])
        }
        None => name,
    };
    let path = kept.contains('\\')
        || kept.starts_with("~/")
        || kept.starts_with("../")
        || (kept.strip_prefix('/')).is_some_and(|rest| rest.contains('/'))
        || (kept.split_once('/')).is_some_and(|(first, rest)| {
            rest.contains('/') && ROOTS.contains(&first.to_ascii_lowercase().as_str())
        });
    let shown = if path { last_part(kept) } else { kept };
    if shown.trim().is_empty() && !name.trim().is_empty() {
        return HIDDEN;
    }
    shown
}

/// `version`, or `None` if it can be a path or an address.
pub fn shown_version(version: &str) -> Option<&str> {
    // The digest of a container image.
    let digest = version.strip_prefix("sha256:");
    if digest.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Some(version);
    }
    // `1:2.3-4` has an epoch, as in Debian packages.
    let rest = version.split_once(':').map_or(version, |(epoch, rest)| {
        let digits = !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit());
        if digits { rest } else { version }
    });
    (!rest.contains(['/', '\\', ':', '@', '%', '?', '#', '='])).then_some(version)
}

/// [`shown_name`] of a component with the package URL `purl`. If that does
/// not name a published package, the name can be the same local path: only
/// its last part is shown.
pub(crate) fn component_name<'a>(name: &'a str, purl: Option<&Purl>) -> &'a str {
    let shown = shown_name(name);
    let local = purl.is_some_and(|p| !is_published_name(p, &Ecosystem::from_purl_type(p.ty())));
    if local && shown == name && !name.starts_with('@') {
        return last_part(shown);
    }
    shown
}

/// How to refer to a component: its package URL without qualifiers and
/// subpath, else its name and, if known, version. The version is left out if
/// it can hold a path or an address, and so is the package URL if its name
/// can.
pub(crate) fn label(name: &str, version: Option<&str>, purl: Option<&Purl>) -> String {
    let shown = shown_name(name);
    let Some(purl) = purl else {
        let version = version.filter(|v| shown == name && !is_unknown_version(v));
        return match version.and_then(shown_version) {
            Some(version) => format!("{shown} {version}"),
            None => shown.to_owned(),
        };
    };
    if !is_published_name(purl, &Ecosystem::from_purl_type(purl.ty())) {
        return component_name(name, Some(purl)).to_owned();
    }
    if purl.version().is_none_or(|v| shown_version(v).is_some()) {
        return without_qualifiers(purl);
    }
    Purl::new(purl.ty(), purl.namespace(), purl.name(), None, [], None)
        .map_or_else(|_| shown.to_owned(), |purl| purl.to_string())
}

/// The canonical form of `purl` without qualifiers and subpath.
pub(crate) fn without_qualifiers(purl: &Purl) -> String {
    // It encodes `?` and `#` inside components, so the first of them starts
    // the qualifiers or the subpath.
    let mut canonical = purl.to_string();
    canonical.truncate(canonical.find(['?', '#']).unwrap_or(canonical.len()));
    canonical
}

/// [`component_name`], shortened to `max_chars` and escaped for the terminal.
pub(crate) fn quoted_name(name: &str, purl: Option<&Purl>, max_chars: usize) -> String {
    snippet(component_name(name, purl), max_chars)
}

fn last_part(path: &str) -> &str {
    (path
        .rsplit(['/', '\\'])
        .find(|part| !part.trim().is_empty()))
    .unwrap_or(path)
}

/// The index where an address or a path after a name starts in `text`:
/// - `scheme:` before `/`, `\`, `~`, `./` or `../`, also a drive letter;
/// - `/` after a space, `(`, `=` or `#`;
/// - `@`, unless it starts a scope or a version follows (`lib@1.0`); if a
///   host follows, what is before the `@` can be a token and belongs to the
///   address;
/// - `user:password@`, with or without a scheme, unless a version follows the
///   last `@` (`org.slf4j:slf4j-api@1.7.36`);
/// - `?` before a query (`?token=...`);
/// - a percent-encoded character, which can hide any of these.
fn address_start(text: &str) -> Option<usize> {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let is_path = |rest: &str| {
        rest.starts_with(['/', '\\', '~']) || rest.starts_with("./") || rest.starts_with("../")
    };
    let last_at = text.rfind('@').unwrap_or(0);
    for (i, c) in text.char_indices() {
        let (before, rest) = (&text[..i], &text[i + c.len_utf8()..]);
        let found = match c {
            ':' if is_path(rest) => return Some(before.trim_end_matches(is_scheme).len()),
            ':' if rest.starts_with(char::is_whitespace) => false,
            ':' => i < last_at && !is_version(&text[last_at + 1..]),
            '/' => {
                before.ends_with([' ', '(', '=', '#'])
                    && rest.starts_with(|c: char| !c.is_whitespace())
            }
            '@' if before.is_empty() || before.ends_with('/') => false,
            '@' if rest.starts_with(char::is_whitespace) => false,
            '@' => {
                let host = rest.split(['/', ':', '?', '#', ' ']).next();
                if !is_version(rest) && host.is_some_and(is_host) {
                    // A token has no `/`: `actions/checkout@some.branch`.
                    let user = before.rfind([' ', '(', '=', '#']).map_or(0, |i| i + 1);
                    return Some(if before[user..].contains('/') {
                        i
                    } else {
                        user
                    });
                }
                !is_version(rest)
            }
            '?' => rest.contains('='),
            '%' => (rest.as_bytes().get(..2)).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)),
            _ => false,
        };
        if found {
            return Some(i);
        }
    }
    None
}

/// Whether `text` after a name and `@` is a version, such as `v4`,
/// `1.0.0-rc.1` or `1.0.Final`, not a host such as `163.com` or `10.0.0.5`.
fn is_version(text: &str) -> bool {
    let starts_with_digit = |s: &str| s.starts_with(|c: char| c.is_ascii_digit());
    let is_number = |s: &&str| s.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = text.strip_prefix('v').unwrap_or(text).split('.').collect();
    let numbered = match parts.as_slice() {
        [major] => starts_with_digit(major),
        [major, minor, ..] => {
            starts_with_digit(major) && is_number(major) && starts_with_digit(minor)
        }
        [] => false,
    };
    let is_ip = parts.len() == 4 && parts.iter().all(is_number);
    numbered && !is_ip && is_plain(text)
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
            "lodash@4.17.20",
            "@babel/core@7.0.0-beta.1+build.5",
            "actions/checkout@v4",
            "github/codeql-action/init",
            "gitlab.com/group/sub-group/lib",
            "gopkg.in/yaml.v3",
            "git.sr.ht/~sircmpwn/getopt",
            "k8s.io/api",
            "com.squareup.okhttp3:okhttp",
            "org.slf4j:slf4j-api@1.7.36",
            "org.hibernate:hibernate-core@5.6.0.Final",
            "Foo: a library",
            "group/@scope/name",
            "symfony/http-kernel",
            "scala-library_2.12",
            "Tool @ Home",
            "TCP/IP stack",
            "read / write",
            "what?",
            "C# runtime",
            "a=b",
            "home/lib",
            "var",
            "optional/a/b",
            "Users guide",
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
            ("git@github.com:acme/x.git", HIDDEN),
            ("lib@s3cretpw@h.example", "lib"),
            ("@acme/lib@s3cretpw@h.example/x", "@acme/lib"),
            ("lib@0s3cretpw@h.example", "lib"),
            ("s3cretpw@h.example", HIDDEN),
            ("ghp_s3cretpw@github.com/acme/x", HIDDEN),
            ("lib s3cretpw@github.com/acme/x", "lib"),
            ("lib (s3cretpw@github.com/acme/x)", "lib"),
            ("actions/checkout@some.branch", "actions/checkout"),
            ("actions/checkout@main", "actions/checkout"),
            ("lib?token=s3cretpw", "lib"),
            ("lib (/Users/someone/lib)", "lib"),
            ("lib /Users/someone/lib", "lib"),
            ("lib=/Users/someone/lib", "lib"),
            ("lib#/Users/someone/lib", "lib"),
            ("Users/someone/lib", "lib"),
            ("HOME/someone/src/lib", "lib"),
            ("Volumes/someone/lib", "lib"),
            ("someone:s3cretpw@163.example", "someone"),
            ("someone:s3cretpw@10.0.0.5", "someone"),
            ("someone:s3cret@1.0@h.example", "someone"),
            ("s3cretpw@163.example", HIDDEN),
            // Known: an e-mail address cannot be told from `token@host`.
            ("Foo: a library by a@b.example", "Foo: a library by"),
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
        for version in [
            "1.0.0",
            "1:2.3-4",
            "sha256:244fd4",
            "1!2.0",
            "v1+incompatible",
            "(devel)",
        ] {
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
            "1.0.0?token=s3cretpw",
            "1.0.0#s3cretpw",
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
                "pkg:npm/lib",
            ),
            ("pkg:npm/lib@1.0.0%3Ftoken=s3cretpw", "pkg:npm/lib"),
            ("pkg:github/a/b@feature%2Fsomeone", "pkg:github/a/b"),
            ("pkg:oci/debian@sha256:244fd4%2Fx", "pkg:oci/debian"),
            (
                "pkg:oci/alpine@sha256:244fd4",
                "pkg:oci/alpine@sha256:244fd4",
            ),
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
