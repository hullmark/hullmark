//! What tables, Markdown and warnings show of the names, versions and
//! package URLs in an SBOM.
//!
//! SBOM tools can write an address with a password, or a path of the machine
//! that made the SBOM, into any of them (Syft names a pnpm package
//! `lib@https://user:password`). Reports and warnings end up in public CI
//! logs, so these parts are left out. Of the JSON output, only that of `vulns`
//! keeps the values of the SBOM, except in warnings; `sbom inspect` leaves
//! these parts out in every format. The results are not escaped.

use std::net::Ipv4Addr;

use crate::osv::names::{
    has_token, has_version_form, is_host, is_lowercase, is_plain, is_published_name, token_at,
};
use crate::purl::Purl;
use crate::sbom::{Ecosystem, MAX_FIELD_LEN, is_unknown_version};
use crate::text::snippet;

/// Shown instead of a name of which nothing is left.
const HIDDEN: &str = "(name not shown: it is a path, an address or a token)";

/// Shown in warnings instead of a name over [`MAX_FIELD_LEN`], which no
/// component keeps.
const TOO_LONG: &str = "(name not shown)";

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

/// What names a kind of package before a `:`, as in `npm:lodash@4.17.21`:
/// `pkg` and package URL types.
const PACKAGE_TYPES: [&str; 16] = [
    "pkg", "cargo", "composer", "conan", "docker", "gem", "generic", "github", "golang", "hex",
    "maven", "npm", "nuget", "perl", "pub", "pypi",
];

/// What can come before a path or an address in a name.
const SEPARATORS: [char; 10] = [' ', '(', '=', '#', '&', ',', '[', '<', '"', '\''];

/// `name` up to where an address starts, or the last part of a local path.
pub fn shown_name(name: &str) -> &str {
    let kept = match address_start(name) {
        Some(start) => {
            (name[..start]).trim_end_matches(|c| SEPARATORS.contains(&c) || "@/?".contains(c))
        }
        None => name,
    };
    let path = kept.contains('\\')
        || kept.starts_with("~/")
        || kept.starts_with("../")
        || (kept.strip_prefix('/')).is_some_and(|rest| rest.contains('/'))
        || (kept.strip_prefix("./").unwrap_or(kept).split_once('/')).is_some_and(
            |(first, rest)| {
                rest.contains('/') && ROOTS.contains(&first.to_ascii_lowercase().as_str())
            },
        );
    let shown = if path { last_part(kept) } else { kept };
    if shown.trim().is_empty() && !name.trim().is_empty() {
        return HIDDEN;
    }
    shown
}

/// `version`, or `None` if it can be a path or an address, or has an access
/// token in a known form.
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
    let hidden = rest.contains(['/', '\\', ':', '@', '%', '?', '#', '=']) || has_token(rest);
    (!hidden).then_some(version)
}

/// [`shown_name`] of a component with the package URL `purl`. If that does
/// not name a published package, the name can be the same local path: only
/// its last part is shown. If it does, a name that repeats it with the
/// version is shown as it is (`rexml@3.1.7.3`): without the package URL, such
/// a version could be a host.
pub fn component_name<'a>(name: &'a str, purl: Option<&Purl>) -> &'a str {
    let shown = shown_name(name);
    let local = purl.is_some_and(|p| !is_published_name(p, &Ecosystem::from_purl_type(p.ty())));
    if !local && purl.is_some_and(|purl| repeats_purl(name, purl)) {
        return name;
    }
    if local && shown == name && !is_scoped(name) {
        return last_part(shown);
    }
    shown
}

/// Whether `name` is the name and version of `purl`, with or without the
/// namespace, and the version can be shown. The version starts with a number:
/// `h.example` can be the host in `token@h.example`.
fn repeats_purl(name: &str, purl: &Purl) -> bool {
    let Some(version) = purl.version().and_then(shown_version) else {
        return false;
    };
    let number = version.strip_prefix('v').unwrap_or(version);
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return false;
    }
    let base = (name.strip_suffix(version)).and_then(|rest| rest.strip_suffix('@'));
    base.is_some_and(|base| match base.rsplit_once(['/', ':']) {
        Some((namespace, name)) => purl.namespace() == Some(namespace) && purl.name() == name,
        None => purl.name() == base,
    })
}

/// How to refer to a component: its package URL without qualifiers and
/// subpath, else its name and, if known, version. The version is left out if
/// it can hold a path, an address or a token, and so is the package URL if its
/// name can.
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
    if !is_published_name(purl, &ecosystem) {
        return component_name(name, Some(purl)).to_owned();
    }
    if purl
        .version()
        .is_none_or(|v| version_for(v, purl).is_some())
    {
        return without_qualifiers(purl);
    }
    Purl::new(purl.ty(), purl.namespace(), purl.name(), None, [], None)
        .map_or_else(|_| shown.to_owned(), |purl| purl.to_string())
}

/// [`shown_version`] of a component with the package URL `purl`, or `None` if
/// the form of `version` makes it look like a token (see
/// [`has_version_form`]). Placeholders do not.
pub(crate) fn version_for<'a>(version: &'a str, purl: &Purl) -> Option<&'a str> {
    let ecosystem = Ecosystem::from_purl_type(purl.ty());
    let has_form = ecosystem.osv_name().is_none()
        || is_unknown_version(version)
        || has_version_form(version, &ecosystem);
    shown_version(version).filter(|_| has_form)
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
    if name.len() > MAX_FIELD_LEN {
        return TOO_LONG.to_owned();
    }
    snippet(component_name(name, purl), max_chars)
}

/// Whether `text` starts with an npm scope and a name: `@scope/name`. pnpm
/// names can start with `@user:password@host` or `@token@host`.
fn is_scoped(text: &str) -> bool {
    (text.strip_prefix('@').and_then(|t| t.split_once('/')))
        .is_some_and(|(scope, name)| is_plain(scope) && !name.is_empty())
}

fn last_part(path: &str) -> &str {
    (path
        .rsplit(['/', '\\'])
        .find(|part| !part.trim().is_empty()))
    .unwrap_or(path)
}

/// The index where an address or a path after a name starts in `text`:
/// - `//` at the start;
/// - `scheme:` before `/`, `\`, `~`, `./` or `../`, also a drive letter;
/// - `/`, `./`, `../` or `~/` after one of [`SEPARATORS`];
/// - `@`, unless it starts a scope or a version follows (`lib@1.0`);
/// - `user:password@`, unless a version follows the last `@` and what is
///   before the `:` has a dot (`org.slf4j:slf4j-api@1.7.36`) or is a package type;
/// - `?` or `&` before a query (`?token=...`);
/// - an access token in a known form (see [`token_at`]);
/// - a percent-encoded character, which can hide any of these.
///
/// If a host follows the `@`, what is before it can be a user name or a token
/// and belongs to the address. After a `/`, it does only if more than the host
/// follows: `actions/checkout@some.branch` names a branch.
///
/// The time is linear in the length of `text`: what needs the rest of the
/// text is found once, before the loop, or ends it.
fn address_start(text: &str) -> Option<usize> {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let is_path = |rest: &str| {
        rest.starts_with(['/', '\\', '~']) || rest.starts_with("./") || rest.starts_with("../")
    };
    // Where the user name or token before the host in `after` starts. `=` can
    // end a token, and `&`, `,` and `'` can be part of it.
    let user_start = |before: &str, after: &str| {
        let start = (before.trim_end_matches('=').char_indices().rev())
            .find(|(i, c)| match c {
                '&' => false,
                ',' | '\'' => before[..*i].ends_with([' ', '(', '[', '<']),
                _ => SEPARATORS.contains(c),
            })
            .map_or(0, |(i, _)| i + 1);
        let user = &before[start..];
        match user.rfind('/') {
            None => start,
            // No branch or action has a comma or a quote in its name.
            Some(slash)
                if after[host_end(after)..].starts_with(['/', ':'])
                    || user[slash..].contains([',', '\'']) =>
            {
                let package = is_scoped(user) && user.find('/') == Some(slash);
                if package { before.len() } else { start + slash }
            }
            Some(_) => before.len(),
        }
    };
    if text.starts_with("//") {
        return Some(0);
    }
    let last_equals = text.rfind('=').unwrap_or(0);
    let last_at = text.rfind('@').unwrap_or(0);
    let after_last_at = text.get(last_at + 1..).unwrap_or_default();
    let version_is_last = is_version(after_last_at);
    let host_is_last = starts_with_host(after_last_at);
    let mut is_group = false;
    let lowercase = is_lowercase(text);
    for (i, c) in text.char_indices() {
        let (before, rest) = (&text[..i], &text[i + c.len_utf8()..]);
        if token_at(text, i, lowercase) {
            return Some(i);
        }
        let found = match c {
            ':' if is_path(rest) => return Some(before.trim_end_matches(is_scheme).len()),
            ':' if rest.starts_with(char::is_whitespace) => false,
            ':' if i < last_at && !version_is_last => {
                return Some(if host_is_last {
                    user_start(before, after_last_at)
                } else {
                    i
                });
            }
            // `Foo::Bar@1.0` is a Perl module.
            ':' if i < last_at && !is_group && !rest.starts_with(':') && !before.ends_with(':') => {
                let (_, after) = rest.split_once('@').unwrap_or_default();
                // Unless this is the version after the last `@`.
                if after.len() > after_last_at.len() && starts_with_host(after) {
                    return Some(user_start(before, after));
                }
                let start = before.rfind(SEPARATORS).map_or(0, |i| i + 1);
                is_group = is_host(&before[start..]) || PACKAGE_TYPES.contains(&before);
                !is_group
            }
            // `</b>` is an HTML tag.
            '/' if before.ends_with('<') => {
                (rest.find(['/', '>'])).is_some_and(|end| rest[end..].starts_with('/'))
            }
            '/' => before.ends_with(SEPARATORS) && rest.starts_with(|c: char| !c.is_whitespace()),
            '.' | '~' => {
                before.ends_with(SEPARATORS)
                    && (rest.starts_with('/') || (c == '.' && rest.starts_with("./")))
            }
            '@' if i == 0 => !is_scoped(text),
            '@' if before.ends_with('/') && is_scoped(&text[i..]) => false,
            '@' if rest.starts_with(char::is_whitespace) => false,
            // A version has no `@`, so this is the last one.
            '@' if i == last_at && version_is_last => false,
            '@' => {
                return Some(if starts_with_host(rest) {
                    user_start(before, rest)
                } else {
                    i
                });
            }
            '&' => (rest
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "-_.".contains(c)))
            .starts_with('='),
            '?' => i < last_equals,
            '%' => (rest.as_bytes().get(..2)).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)),
            _ => false,
        };
        if found {
            return Some(i);
        }
    }
    None
}

/// Whether `text` after `@` starts with a host: a name with a domain,
/// `localhost`, an IPv4 address, or any name with a port.
fn starts_with_host(text: &str) -> bool {
    let (host, rest) = text.split_at(host_end(text));
    let port = rest
        .strip_prefix(':')
        .is_some_and(|rest| rest[..host_end(rest)].parse::<u16>().is_ok());
    is_host(host)
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<Ipv4Addr>().is_ok()
        || (port && is_plain(host))
}

/// Where a host, or a port, at the start of `text` ends.
fn host_end(text: &str) -> usize {
    text.find(|c| SEPARATORS.contains(&c) || "/:?@)]>".contains(c))
        .unwrap_or(text.len())
}

/// Whether `text` after a name and `@` is a version, such as `v4`,
/// `1.0.0-rc.1` or `1.0.Final`, not a host such as `163.com` or `10.0.0.5`.
fn is_version(text: &str) -> bool {
    let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = text.strip_prefix('v').unwrap_or(text).split('.');
    let major = parts.next().unwrap_or_default();
    let numbered = match parts.next() {
        None => major.split(['-', '+']).next().is_some_and(is_number),
        Some(minor) => is_number(major) && minor.starts_with(|c: char| c.is_ascii_digit()),
    };
    numbered && is_plain(text) && text.parse::<Ipv4Addr>().is_err()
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
            "actions/checkout@v4-beta",
            "github/codeql-action/init",
            "gitlab.com/group/sub-group/lib",
            "gopkg.in/yaml.v3",
            "git.sr.ht/~sircmpwn/getopt",
            "k8s.io/api",
            "com.squareup.okhttp3:okhttp",
            "org.slf4j:slf4j-api@1.7.36",
            "EnterpriseLibrary@6.0.1304.0",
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
            "./.github/actions/setup",
            "Foo::Bar@1.0",
            "pkg:npm/lib@1.0.0",
            "npm:lodash@4.17.21",
            "hex:phoenix@1.7.0",
            "perl:Foo::Bar@1.0",
            "org.apache.lucene:lucene-core:jar@8.0.0",
            "R&D tools",
            "a&b",
            "Fast, small <xml> parser",
            "a <b>c</b>",
            "lib [beta]",
            "\"quoted\"",
            "zope.interface[test]",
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
            ("lib@0s3cretpw", "lib"),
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
            ("someone:s3cretpw@163.example", HIDDEN),
            ("someone:s3cretpw@10.0.0.5", HIDDEN),
            ("someone:s3cret@1.0@h.example", HIDDEN),
            ("someone:s3cretpw@localhost/x@1.0.0", HIDDEN),
            ("someone:s3cretpw@10.0.0.5:8080/x@1.0", HIDDEN),
            ("s3cretpw@localhost/x", HIDDEN),
            ("s3cretpw@10.0.0.5", HIDDEN),
            ("s3cretpw@buildhost:8080/x", HIDDEN),
            ("s3cretpw@h.example@1.0.0", HIDDEN),
            ("//s3cretpw@h.example/x", HIDDEN),
            ("//someone:s3cretpw@h.example", HIDDEN),
            // pnpm 6, and what is left when Syft splits it at the last `@`.
            ("@someone:s3cretpw@npm.example.com/x", HIDDEN),
            ("@s3cretpw@npm.example.com/b.tgz", HIDDEN),
            ("@someone:s3cretpw", HIDDEN),
            ("@s3cretpw", HIDDEN),
            ("acme/@s3cretpw", "acme"),
            ("debian@sha256:244fd4", "debian"),
            ("s3cretpw@163.example", HIDDEN),
            // Known: a version of four numbers cannot be told from an IPv4
            // address without the package URL.
            ("Foo.Bar@1.2.3.4", HIDDEN),
            // Known: an e-mail address cannot be told from `token@host`.
            ("Foo: a library by a@b.example", "Foo: a library by"),
            ("someone%3As3cretpw%40h.example", "someone"),
            ("lib someone:s3cretpw@h.example/lib", "lib"),
            ("https://someone:s3cretpw@h.example/lib", HIDDEN),
            ("file:/opt/someone/lib", HIDDEN),
            ("C:\\Users\\someone\\lib", HIDDEN),
            ("Users\\someone\\lib", "lib"),
            ("/Users/someone/lib/", "lib"),
            ("~/someone/lib", "lib"),
            ("../someone/lib", "lib"),
            ("./Users/someone/lib", "lib"),
            ("./Users/someone/lib", "lib"),
            ("lib ./Users/someone/lib", "lib"),
            ("lib=~/someone/lib", "lib"),
            ("lib,/Users/someone/x", "lib"),
            ("lib[/Users/someone/x]", "lib"),
            ("lib</Users/someone/x>", "lib"),
            ("lib \"/Users/someone/x\"", "lib"),
            ("lib'../someone/x'", "lib"),
            ("\"/Users/someone/x\"", HIDDEN),
            ("lib&token=s3cretpw", "lib"),
            ("lib&a&token=s3cretpw&b", "lib&a"),
            ("someone:s3cretpw@1.0", "someone"),
            ("someone:s3cret@pw@1.0", "someone"),
            ("lib,someone:s3cretpw@1.0", "lib,someone"),
            ("a/s3cretpw@h.example/x", "a"),
            ("a/b/s3cretpw@buildhost:8080", "a/b"),
            ("a/someone:s3cretpw@h.example/x", "a"),
            ("@acme/lib@h.example/x", "@acme/lib"),
            ("lib (s3cretpw@h.example)", "lib"),
            ("lib[s3cretpw@h.example]", "lib"),
            ("a/b,s3cretpw@h.example", "a"),
            ("s3cr,etpw@h.example/x", HIDDEN),
            ("s3cr'etpw@h.example/x", HIDDEN),
            ("lib ('s3cretpw@h.example')", "lib"),
            ("s3cretpw==@h.example/x", HIDDEN),
            // Without the package URL, `junit` can be a user name.
            ("junit:junit@4.13.2", "junit"),
            // Known: these have the form of `org.slf4j:slf4j-api@1.7.36` and
            // `actions/checkout@some.branch`.
            ("some.one:pw@1.0", "some.one:pw@1.0"),
            ("a/token@h.example", "a/token"),
        ] {
            assert_eq!(shown_name(name), expected, "{name}");
        }
    }

    #[test]
    fn tokens_in_a_known_form_are_not_shown() {
        for token in tokens() {
            for text in [token.clone(), token.to_ascii_lowercase()] {
                assert_eq!(shown_name(&text), HIDDEN);
                assert_eq!(shown_name(&format!("lib {text}")), "lib");
                assert_eq!(shown_name(&format!("acme/{text}")), "acme");
                assert_eq!(shown_name(&format!("lib-{text}@1.0")), "lib-");
                assert_eq!(shown_version(&text), None);
                assert_eq!(shown_version(&format!("1.0-{text}")), None);
                assert_eq!(label("lib", Some(&text), None), "lib");
                for ty in ["github/a", "pypi", "maven/a", "npm", "cocoapods"] {
                    let purl = Purl::parse(&format!("pkg:{ty}/lib@{text}")).unwrap();
                    let shown = label("lib", Some(&text), Some(&purl));
                    assert_eq!(shown, format!("pkg:{ty}/lib"));
                    let purl = Purl::parse(&format!("pkg:{ty}/{text}@1.0.0")).unwrap();
                    assert_eq!(label(&text, None, Some(&purl)), HIDDEN);
                }
            }
        }
        // Shorter, longer or other text after the start is no token.
        for name in [
            "npm-package-json-lint",
            "npm_lifecycle",
            "npm-paleoclimatology-changelog-pino",
            "ghp-import",
            "pypi-simple",
            "pypi-agent-with-quite-a-long-name",
            "eyjafjallajokull-volcano-monitor",
            "asiapacificregionmap",
            "ASIAPACIFICREGIONALMAPS",
            "akia",
            "xoxb-lib",
            "glpat-tools",
        ] {
            assert_eq!(shown_name(name), name);
            assert_eq!(shown_version(name), Some(name));
        }
        // Names of tools for tokens: long, but words without a digit. Joined
        // here so that secret scanners do not report this file.
        for (start, words) in [
            ("glpat", "rotation-tool-for-gitlab"),
            ("xoxb", "client-library-for-slack"),
        ] {
            let name = format!("{start}-{words}");
            assert_eq!(shown_name(&name), name);
            assert_eq!(shown_name(&format!("{name}-2")), HIDDEN);
        }
    }

    /// Made-up tokens, one in each known form.
    fn tokens() -> Vec<String> {
        let long = "a1B2".repeat(9);
        let mut tokens: Vec<String> = [
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "glpat-",
            "npm_",
            "pypi-AgE",
            "xoxa-",
            "xoxb-",
            "xoxp-",
            "xoxr-",
            "xoxs-",
            "eyJ",
        ]
        .map(|start| format!("{start}{long}"))
        .into();
        tokens.extend(["AKIA", "ASIA"].map(|start| format!("{start}{}", "A1B2".repeat(4))));
        tokens
    }

    #[test]
    fn local_names_keep_only_a_real_scope() {
        let purl = Purl::parse("pkg:npm/packages/ui@1.0.0").unwrap();
        for (name, expected) in [
            ("packages/ui", "ui"),
            ("@acme/ui", "@acme/ui"),
            ("@someone:s3cretpw", HIDDEN),
            ("@s3cretpw", HIDDEN),
        ] {
            assert_eq!(component_name(name, Some(&purl)), expected, "{name}");
        }
    }

    #[test]
    fn a_version_in_the_package_url_is_no_host() {
        for (name, purl, expected) in [
            ("rexml@3.1.7.3", "pkg:gem/rexml@3.1.7.3", "rexml@3.1.7.3"),
            (
                "junit:junit@4.13.2",
                "pkg:maven/junit/junit@4.13.2",
                "junit:junit@4.13.2",
            ),
            (
                "org.apache.derby:derby@10.14.2.0",
                "pkg:maven/org.apache.derby/derby@10.14.2.0",
                "org.apache.derby:derby@10.14.2.0",
            ),
            (
                "file-parameters@110.vbe06c86f5235",
                "pkg:maven/io.jenkins.plugins/file-parameters@110.vbe06c86f5235",
                "file-parameters@110.vbe06c86f5235",
            ),
            ("s3cretpw@h.example", "pkg:npm/s3cretpw@h.example", HIDDEN),
            ("s3cretpw@vh.example", "pkg:npm/s3cretpw@vh.example", HIDDEN),
            // Another name or version, or a package URL with an address.
            ("s3cretpw@10.0.0.5", "pkg:gem/rexml@10.0.0.5", HIDDEN),
            ("s3cretpw@10.0.0.5", "pkg:gem/s3cretpw@1.0.0", HIDDEN),
            (
                "someone:s3cretpw@10.0.0.5",
                "pkg:gem/someone:s3cretpw@10.0.0.5",
                HIDDEN,
            ),
            (
                "someone:s3cretpw@10.0.0.5",
                "pkg:gem/s3cretpw@10.0.0.5",
                HIDDEN,
            ),
            (
                "someone:s3cretpw@h.example",
                "pkg:npm/someone:s3cretpw@h.example",
                HIDDEN,
            ),
        ] {
            let purl = Purl::parse(purl).unwrap();
            assert_eq!(component_name(name, Some(&purl)), expected, "{name}");
        }
    }

    /// Quadratic time would keep this test running for many minutes.
    #[test]
    fn very_long_names_take_linear_time() {
        let n = 400_000;
        let digits = "1.".repeat(n / 2);
        for unit in [
            ":", "?", "@", "/", "/@a", "&", "&a", "a.b:", "</", "-", "-npm-",
        ] {
            let text = unit.repeat(n / unit.len());
            for name in [
                format!("{text}@{digits}1"),
                format!("{text}@{digits}1:"),
                format!("a{text}="),
            ] {
                assert!(shown_name(&name).len() <= name.len().max(HIDDEN.len()));
                assert_eq!(quoted_name(&name, None, 80), TOO_LONG);
            }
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
            ("pkg:npm/lib@ghp_s3cretpw", "pkg:npm/lib"),
            ("pkg:cargo/lib@s3cretpw", "pkg:cargo/lib"),
            ("pkg:npm/lib@UNKNOWN", "pkg:npm/lib@UNKNOWN"),
            ("pkg:pypi/keystone@folsom-1", "pkg:pypi/keystone@folsom-1"),
            ("pkg:golang/std@(devel)", "pkg:golang/std@%28devel%29"),
            (
                "pkg:golang/std@devel%20go1.23-abc",
                "pkg:golang/std@devel%20go1.23-abc",
            ),
            (
                "pkg:golang/k8s.io/api@devels3cretpw",
                "pkg:golang/k8s.io/api",
            ),
            ("pkg:golang/std@go1.22.5", "pkg:golang/std@go1.22.5"),
            (
                "pkg:golang/k8s.io/api@v1.0.0",
                "pkg:golang/k8s.io/api@v1.0.0",
            ),
            ("pkg:golang/k8s.io/api@s3cretpw", "pkg:golang/k8s.io/api"),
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
