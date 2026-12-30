//! Which package URLs can name a published package, and what OSV is asked
//! about them.
//!
//! SBOM tools write local paths and repository addresses, some with a user
//! name or password, where a package URL has its name or version. These must
//! not be sent, so only characters that names of published packages have are
//! accepted. Of the registries, only NuGet has names with letters outside
//! ASCII; malicious packages use them to look like others.

use std::ops::RangeInclusive;

#[cfg(feature = "net")]
use serde_json::Value;

#[cfg(feature = "net")]
use super::SkipReason;
use crate::purl::Purl;
use crate::sbom::Ecosystem;

/// Longest name (with namespace) or version, in bytes. No registry has longer
/// ones, and OSV answers some with a server error.
const MAX_PART_LEN: usize = 1000;

/// The package URLs to ask OSV about for `purl`, which has the version
/// `version`: usually one, without qualifiers and subpath ([`query_fields`]
/// is what is sent for it). These are not asked for as they are, or not
/// only, because OSV would answer that nothing is known:
/// - the Go standard library is `stdlib` in OSV (some tools write `std`),
///   with a version such as `1.22.5`, not `go1.22.5`;
/// - a Swift name has no `.git` at the end;
/// - OSV compares Go and Swift names with case, and has records in both
///   spellings. A Go name with capitals, or a Swift name on `github.com`
///   (which ignores case), is asked for as it is and in lowercase.
///
/// # Errors
/// The [`SkipReason`] if `purl` does not name a published package.
#[cfg(feature = "net")]
pub(super) fn queries(
    purl: &Purl,
    version: &str,
    ecosystem: &Ecosystem,
) -> Result<Vec<String>, SkipReason> {
    let (namespace, name) = (purl.namespace(), purl.name());
    let is_std = is_go_std(purl, ecosystem);
    let version = if is_std {
        std_version(version)
    } else {
        version
    };
    if !is_published_name(purl, ecosystem) || !is_published_version(version, ecosystem) {
        // `devel`, `(devel)` or `devel +1a2b3c`: built from a working copy.
        let word = version.split(' ').next().unwrap_or_default();
        let devel = *ecosystem == Ecosystem::Go && word.trim_matches(['(', ')']) == "devel";
        return Err(if devel {
            SkipReason::NoVersion
        } else {
            SkipReason::NotPublished
        });
    }
    if *ecosystem == Ecosystem::Go {
        let number = version.strip_prefix('v').unwrap_or(version);
        if !number.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(SkipReason::NoVersion);
        }
    }
    if !has_version_form(version, ecosystem) {
        return Err(SkipReason::InvalidVersion);
    }
    if *ecosystem == Ecosystem::SwiftPM && namespace.is_none() {
        return Err(SkipReason::NoNamespace);
    }
    let name = match name {
        "std" if is_std => "stdlib",
        name if *ecosystem == Ecosystem::SwiftPM => name.strip_suffix(".git").unwrap_or(name),
        name => name,
    };
    // Fails if nothing is left of the name.
    let canonical = |namespace: Option<&str>, name: &str| {
        Purl::new(purl.ty(), namespace, name, Some(version), [], None)
            .map(|purl| purl.to_string())
            .map_err(|_| SkipReason::NotPublished)
    };
    let mut queries = vec![canonical(namespace, name)?];
    let host = namespace.and_then(|ns| ns.split('/').next());
    let either_case = match ecosystem {
        Ecosystem::Go => true,
        Ecosystem::SwiftPM => host.is_some_and(|host| host.eq_ignore_ascii_case("github.com")),
        _ => false,
    };
    if either_case {
        let namespace = namespace.map(str::to_ascii_lowercase);
        let lowercase = canonical(namespace.as_deref(), &name.to_ascii_lowercase())?;
        if !queries.contains(&lowercase) {
            queries.push(lowercase);
        }
    }
    Ok(queries)
}

/// The JSON fields that ask OSV about `purl`, one of [`queries`]:
/// `"package":{"purl":"..."}`, or for Go
/// `"package":{"ecosystem":"Go","name":"..."},"version":"..."`. OSV converts
/// the name in a Go purl to lowercase, so with a purl it does not find
/// records of modules with capitals, such as `github.com/Masterminds/vcs`.
#[cfg(feature = "net")]
pub(super) fn query_fields(purl: &str) -> String {
    // `Value`'s `Display` writes a JSON string with escapes.
    if let Ok(parsed) = Purl::parse(purl)
        && Ecosystem::from_purl_type(parsed.ty()) == Ecosystem::Go
        && let Some(version) = parsed.version()
    {
        return format!(
            r#""package":{{"ecosystem":"Go","name":{}}},"version":{}"#,
            Value::from(parsed.full_name()),
            Value::from(version)
        );
    }
    format!(r#""package":{{"purl":{}}}"#, Value::from(purl))
}

/// Whether `purl` is the Go standard library or toolchain, which OSV has
/// under names without a host.
fn is_go_std(purl: &Purl, ecosystem: &Ecosystem) -> bool {
    *ecosystem == Ecosystem::Go
        && purl.namespace().is_none()
        && matches!(purl.name(), "std" | "stdlib" | "toolchain")
}

/// The Go version in `go1.22.5`, `v1.22.5`, `1.22.5 X:name` or
/// `1.25.0-X:name` (experiments), `1.21.13 (Red Hat 1.21.13-4.el9_4)` or
/// `v0.0.1-go1.21.0.linux-amd64` (the module version of a toolchain).
#[cfg(feature = "net")]
fn std_version(version: &str) -> &str {
    let version = version.split(' ').next().unwrap_or_default();
    if let Some((_, toolchain)) = version.split_once("-go")
        && toolchain.starts_with(|c: char| c.is_ascii_digit())
    {
        // The version ends before the first part that is not a number.
        let end = (toolchain.match_indices('.').map(|(i, _)| i))
            .find(|i| !toolchain[i + 1..].starts_with(|c: char| c.is_ascii_digit()));
        return &toolchain[..end.unwrap_or(toolchain.len())];
    }
    let version = version.split("-X:").next().unwrap_or_default();
    (version.strip_prefix("go"))
        .or_else(|| version.strip_prefix('v'))
        .unwrap_or(version)
}

/// Whether the namespace and the name of `purl` can be those of a published
/// package. For a type that OSV does not have, the namespace has at most one
/// part.
pub(crate) fn is_published_name(purl: &Purl, ecosystem: &Ecosystem) -> bool {
    let (namespace, name) = (purl.namespace().unwrap_or_default(), purl.name());
    let is_name = |part: &str| match ecosystem {
        Ecosystem::NuGet => {
            !part.is_empty() && part.chars().all(|c| c.is_alphanumeric() || is_mark(c))
        }
        _ => is_plain(part),
    };
    if namespace.len() + name.len() > MAX_PART_LEN
        || !name.split('/').all(is_name)
        || has_token(namespace)
        || has_token(name)
    {
        return false;
    }
    let parts: Vec<&str> = namespace.split('/').filter(|p| !p.is_empty()).collect();
    match (ecosystem, parts.as_slice()) {
        // An npm namespace is a scope; Syft writes the directory of a
        // workspace package (`packages/ui`) in its place.
        (Ecosystem::Npm, [scope]) => scope.strip_prefix('@').is_some_and(is_plain),
        (Ecosystem::Go, []) => is_go_std(purl, ecosystem) || is_host(name),
        (Ecosystem::Go | Ecosystem::SwiftPM, [host, rest @ ..]) => {
            is_host(host) && rest.iter().all(|part| is_plain(part))
        }
        (_, []) => true,
        // These have no namespaces.
        (
            Ecosystem::Cargo
            | Ecosystem::PyPI
            | Ecosystem::NuGet
            | Ecosystem::RubyGems
            | Ecosystem::Pub,
            _,
        ) => false,
        (_, [part]) => is_plain(part),
        _ => false,
    }
}

/// Whether `version` can be the version of a published package, whatever its
/// type (see [`has_version_form`]).
#[cfg(feature = "net")]
fn is_published_version(version: &str, ecosystem: &Ecosystem) -> bool {
    // Maven has a few versions such as `.1` and `-SNAPSHOT`.
    let number = match ecosystem {
        Ecosystem::Maven => version.strip_prefix(['.', '-']).unwrap_or(version),
        _ => version,
    };
    version.len() <= MAX_PART_LEN
        && number.starts_with(|c: char| c.is_ascii_alphanumeric())
        && is_plain(version)
}

/// Whether `version` has the form of published versions of `ecosystem`: how it
/// starts, no [`has_token`], and no word of 32 or more characters without a
/// `.`, such as a token of hexadecimal digits. PyPI has such versions, and a
/// branch in Composer can be as long.
///
/// Where all versions start with a number, other text can be a token that an SBOM
/// tool took from an address (`pkg:npm/lib@ghp_...`). OSV ignores a `v`
/// before a version, but tokens can start with `v1.` too, so it needs a whole
/// version after it. PyPI and Maven have versions such as `folsom-1` and
/// `r239`.
pub(crate) fn has_version_form(version: &str, ecosystem: &Ecosystem) -> bool {
    let is_number = |text: &str| text.starts_with(|c: char| c.is_ascii_digit());
    let is_tag = || is_number(version.strip_prefix(['v', 'V']).unwrap_or(version));
    let is_branch = (version.get(..4)).is_some_and(|start| start.eq_ignore_ascii_case("dev-"));
    let may_be_long = match ecosystem {
        Ecosystem::PyPI | Ecosystem::Maven => true,
        Ecosystem::Packagist => is_branch,
        // `1.21 (vendor text)` of the standard library.
        Ecosystem::Go => version.contains([' ', '(']),
        _ => false,
    };
    if has_token(version) || (!may_be_long && version.len() >= 32 && !version.contains('.')) {
        return false;
    }
    match ecosystem {
        Ecosystem::Cargo | Ecosystem::Npm | Ecosystem::Pub | Ecosystem::Hex => {
            is_number(version) || is_v_version(version, 3..=3, &['-', '+'])
        }
        Ecosystem::NuGet => {
            is_number(version) || is_v_version(version, 2..=usize::MAX, &['-', '+'])
        }
        Ecosystem::RubyGems => {
            is_number(version) || is_v_version(version, 2..=usize::MAX, &['-', '+', '.'])
        }
        Ecosystem::SwiftPM => is_tag(),
        // `go1.22.5`, and `devel` or `(devel)` for a working copy.
        Ecosystem::Go => {
            is_tag()
                || (version.strip_prefix("go")).is_some_and(is_number)
                || version
                    .split(' ')
                    .next()
                    .map(|word| word.trim_matches(['(', ')']))
                    == Some("devel")
        }
        // `dev-main` is a branch.
        Ecosystem::Packagist => is_tag() || is_branch,
        // Maven has a few versions such as `.1` and `-SNAPSHOT`.
        Ecosystem::Maven => (version.strip_prefix(['.', '-']).unwrap_or(version))
            .starts_with(|c: char| c.is_ascii_alphanumeric()),
        _ => version.starts_with(|c: char| c.is_ascii_alphanumeric()),
    }
}

/// How known access tokens start, in lowercase with `-` for `_`, and how many
/// characters must follow at least; the last field says whether `-` and `_`
/// can be among them. Then a digit or a capital must be among the first 60,
/// because the name of a tool can go on with words too. No name or version in the OSV data has
/// this form.
const TOKENS: [(&str, usize, bool); 14] = [
    ("ghp-", 30, false),
    ("gho-", 30, false),
    ("ghu-", 30, false),
    ("ghs-", 30, false),
    ("ghr-", 30, false),
    ("github-pat-", 20, true),
    ("glpat-", 20, true),
    ("npm-", 30, false),
    ("pypi-age", 20, true),
    ("xoxa-", 20, true),
    ("xoxb-", 20, true),
    ("xoxp-", 20, true),
    ("xoxr-", 20, true),
    ("xoxs-", 20, true),
];

/// Whether [`token_at`] finds a token anywhere in `text`.
pub(crate) fn has_token(text: &str) -> bool {
    let lowercase = is_lowercase(text);
    (text.char_indices()).any(|(i, _)| token_at(text, i, lowercase))
}

/// Whether `text` has no capitals, as the names and versions of types that
/// ignore case. Tokens can have lost their capitals there.
pub(crate) fn is_lowercase(text: &str) -> bool {
    !text.bytes().any(|b| b.is_ascii_uppercase())
}

/// Whether an access token in a known form (GitHub, GitLab, npm, PyPI, Slack,
/// AWS, or a JSON Web Token) starts at `start` in `text`, for which
/// `lowercase` is [`is_lowercase`]. It takes a constant time.
pub(crate) fn token_at(text: &str, start: usize, lowercase: bool) -> bool {
    let (before, rest) = text.as_bytes().split_at(start);
    // Most characters start no token.
    let first = (rest.first()).is_some_and(|b| b"aeghnpx".contains(&b.to_ascii_lowercase()));
    if !first || before.last().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    let same = |a: u8, b: u8| a.eq_ignore_ascii_case(&b) || (a == b'_' && b == b'-');
    let starts = |prefix: &str| {
        rest.len() > prefix.len() && rest.iter().zip(prefix.bytes()).all(|(a, b)| same(*a, b))
    };
    // How many of the next characters, at most `max`, can be in a token.
    let run = |skip: usize, max: usize, marks: bool| {
        (rest.iter().skip(skip).take(max))
            .take_while(|b| b.is_ascii_alphanumeric() || (marks && matches!(b, b'-' | b'_')))
            .count()
    };
    let digit = |n: usize| rest.iter().take(n).any(u8::is_ascii_digit);
    // Names of packages are words in lowercase; about one GitLab token in 30
    // has no digit, but hardly any has neither a digit nor a capital.
    let random_in_run = |skip: usize| {
        (rest.iter().skip(skip).take(run(skip, 60, true)))
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    };
    if starts("akia") || starts("asia") {
        let capitals = (rest.iter().take(20)).all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        return run(0, 21, false) == 20 && (capitals || (lowercase && digit(20)));
    }
    if starts("eyj") {
        return run(3, 20, true) == 20 && (rest.starts_with(b"eyJ") || (lowercase && digit(23)));
    }
    TOKENS.iter().any(|(prefix, min, marks)| {
        let n = prefix.len();
        starts(prefix) && run(n, *min, *marks) == *min && (!marks || random_in_run(n))
    })
}

/// Whether `version` is `v` or `V` and `parts` numbers joined by `.`,
/// alone or before one of `ends`.
fn is_v_version(version: &str, parts: RangeInclusive<usize>, ends: &[char]) -> bool {
    let Some(mut rest) = version.strip_prefix(['v', 'V']) else {
        return false;
    };
    for n in 1.. {
        let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if after.len() == rest.len() {
            return false;
        }
        let next = after.strip_prefix('.');
        match next.filter(|next| next.starts_with(|c: char| c.is_ascii_digit())) {
            Some(next) => rest = next,
            None => return parts.contains(&n) && (after.is_empty() || after.starts_with(ends)),
        }
    }
    false
}

/// Whether `part` has only ASCII letters, digits and `.-_+~!` (`~user` on
/// sourcehut, `1!2.0` on PyPI, build metadata after `+`).
pub(crate) fn is_plain(part: &str) -> bool {
    !part.is_empty()
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || is_mark(c))
}

fn is_mark(c: char) -> bool {
    matches!(c, '.' | '-' | '_' | '+' | '~' | '!')
}

/// Whether `part` looks like a host name with a domain: ASCII letters, digits
/// and `-` in at least two parts joined by `.`, the last not a number, so no
/// IP address.
pub(crate) fn is_host(part: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty() && (label.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    part.contains('.')
        && part.split('.').all(is_label)
        && !(part.rsplit('.').next()).is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}
