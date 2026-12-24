//! Which package URLs are sent to OSV, and in which form.

use super::SkipReason;
use crate::purl::Purl;
use crate::sbom::Ecosystem;

/// The package URLs to ask OSV about for `purl`, which has the version
/// `version`: usually one, without qualifiers and subpath. Three kinds are
/// not sent as they are, because OSV would answer that nothing is known:
/// - the Go standard library is `stdlib` in OSV (some tools write `std`),
///   with a version such as `1.22.5`, not `go1.22.5`;
/// - a Swift name has no `.git` at the end;
/// - OSV compares Swift names with case. GitHub does not, and records exist
///   in both spellings, so a name on `github.com` with capitals is asked for
///   as it is and in lowercase.
///
/// # Errors
/// A [`SkipReason`] if the name or version is not one of a published
/// package. SBOM tools write local paths and repository addresses, some
/// with a user name or password, in their place. These must not be sent.
pub(super) fn queries(
    purl: &Purl,
    version: &str,
    ecosystem: &Ecosystem,
) -> Result<Vec<String>, SkipReason> {
    let (namespace, name) = (purl.namespace(), purl.name());
    let is_address = |text: &str| text.contains([':', '\\']);
    let go_std = *ecosystem == Ecosystem::Go
        && namespace.is_none()
        && matches!(name, "std" | "stdlib" | "toolchain");
    if go_std {
        // Builds with experiments: `1.22.5 X:name` or `1.25.0-X:name`.
        let version = version.split(' ').next().unwrap_or_default();
        let version = version.split("-X:").next().unwrap_or_default();
        let version = (version.strip_prefix("go"))
            .or_else(|| version.strip_prefix('v'))
            .unwrap_or(version);
        if is_address(version) || version.contains('/') {
            return Err(SkipReason::NotPublished);
        }
        let name = if name == "std" { "stdlib" } else { name };
        return Ok(vec![canonical(purl, None, name, version)?]);
    }
    if *ecosystem == Ecosystem::SwiftPM && namespace.is_none() {
        return Err(SkipReason::NoNamespace);
    }
    let segments = namespace.map_or(0, |ns| ns.split('/').count());
    let first = namespace.unwrap_or(name).split('/').next();
    let published = match ecosystem {
        Ecosystem::Go | Ecosystem::SwiftPM => first.is_some_and(is_host),
        // An npm namespace is a scope; Syft writes the directory of a
        // workspace package (`packages/ui`) in its place.
        Ecosystem::Npm => {
            segments == 0 || (segments == 1 && first.is_some_and(|s| s.starts_with('@')))
        }
        Ecosystem::Maven | Ecosystem::Packagist | Ecosystem::Hex => segments <= 1,
        // Cargo, PyPI, NuGet, RubyGems and Pub have no namespaces.
        _ => segments == 0,
    };
    if !published
        || is_address(name)
        || namespace.is_some_and(is_address)
        || is_address(version)
        || version.contains('/')
    {
        return Err(SkipReason::NotPublished);
    }
    if *ecosystem != Ecosystem::SwiftPM {
        return Ok(vec![canonical(purl, namespace, name, version)?]);
    }
    let name = name.strip_suffix(".git").unwrap_or(name);
    let mut queries = vec![canonical(purl, namespace, name, version)?];
    if first.is_some_and(|host| host.eq_ignore_ascii_case("github.com")) {
        let namespace = namespace.map(str::to_ascii_lowercase);
        let name = name.to_ascii_lowercase();
        let lowercase = canonical(purl, namespace.as_deref(), &name, version)?;
        if !queries.contains(&lowercase) {
            queries.push(lowercase);
        }
    }
    Ok(queries)
}

fn canonical(
    purl: &Purl,
    namespace: Option<&str>,
    name: &str,
    version: &str,
) -> Result<String, SkipReason> {
    // Fails if nothing is left of a name or version.
    Purl::new(purl.ty(), namespace, name, Some(version), [], None)
        .ok()
        .filter(|purl| purl.version().is_some())
        .map(|purl| purl.to_string())
        .ok_or(SkipReason::NotPublished)
}

/// Whether `segment` looks like a host name: ASCII letters, digits, `-` and
/// `.`, with a `.` inside.
fn is_host(segment: &str) -> bool {
    segment.contains('.')
        && !segment.starts_with('.')
        && !segment.ends_with('.')
        && (segment.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}
