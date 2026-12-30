//! Known vulnerabilities from [OSV](https://osv.dev).
//!
//! `query` (feature `net`) looks up the components of an SBOM with the
//! OSV API and returns a [`Report`]. Responses are parsed by
//! [`parse_batch`] and [`parse_vulnerability`], which need no network.
//!
//! OSV responses are untrusted input. Every list is limited while it is
//! read (see the `MAX_*` constants), so a hostile response cannot make
//! memory use grow far beyond its size; unknown fields are ignored.
//! Missing required fields, repeated keys, invalid vulnerability IDs and a
//! record for another ID are errors rather than silently dropped data.
//! Values that only add detail (an invalid alias, a CVSS vector that does
//! not follow the CVSS grammar) are dropped with a warning.
//!
//! Everything else from OSV is kept as given and must be escaped before
//! display: summaries, versions, package names, URLs, reference types,
//! and the scores of severity entries that are not CVSS (such as
//! `Ubuntu`), for the terminal with [`crate::escape_for_terminal`] and for
//! Markdown or HTML with the escaping for that format. Only IDs, aliases,
//! upstream IDs and CVSS vectors are checked to contain no special
//! characters. [`Report::warnings`] are escaped for the terminal only.

#[cfg(feature = "net")]
mod client;
pub(crate) mod names;
#[cfg(test)]
mod tests;

#[cfg(feature = "net")]
pub use client::{
    DEFAULT_DEADLINE, MAX_PAGES, MAX_PARALLEL, MAX_REJECTED, Options, QUERYBATCH_URL, VULNS_URL,
    count_lookups, query,
};

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

use crate::error::{Error, Result};
use crate::text::{is_invisible_or_control, snippet};

/// Most queries in one `querybatch` request. OSV documents a limit of
/// 1000 queries per batch: <https://google.github.io/osv.dev/post-v1-querybatch/>.
pub const MAX_BATCH_QUERIES: usize = 1000;

/// Most vulnerability IDs accepted for one query on one page.
pub const MAX_IDS_PER_RESULT: usize = 5000;

/// Most different vulnerabilities in one `query`.
pub const MAX_VULNERABILITIES: usize = 10_000;

/// Most pairs of a vulnerability ID and a package URL that it affects in
/// one `query`, counted before duplicates are removed.
///
/// Measured: with hostile responses at this limit, the peak resident
/// memory of the process (`VmHWM`, release build, Linux) grew by about 20
/// to 100 MiB during the lookup, beyond the responses themselves (test
/// `memory_matches` in `tests/osv.rs`, which serves them from memory).
/// This is the lookup only: the report made from it copies the record for
/// each pair and has its own limit, [`crate::vulns::MAX_REPORT_BYTES`].
pub const MAX_MATCHES: usize = 2_000_000;

/// Most aliases or upstream IDs of a vulnerability.
pub const MAX_ALIASES: usize = 256;

/// Most severity entries of a vulnerability.
pub const MAX_SEVERITIES: usize = 16;

/// Most affected packages of a vulnerability.
pub const MAX_AFFECTED: usize = 1024;

/// Most ranges of an affected package.
pub const MAX_RANGES: usize = 64;

/// Most events of a range.
pub const MAX_EVENTS: usize = 1024;

/// Most warnings about dropped values of one record; more are counted.
pub const MAX_RECORD_WARNINGS: usize = 20;

/// Most references of a vulnerability.
pub const MAX_REFERENCES: usize = 1024;

/// Longest vulnerability ID or alias, in bytes.
pub const MAX_ID_LEN: usize = 128;

/// Longest page token, in bytes.
pub const MAX_TOKEN_LEN: usize = 4096;

/// Longest CVSS vector, in bytes.
pub const MAX_VECTOR_LEN: usize = 256;

/// Largest data kept from all vulnerabilities of one `query`, in bytes
/// (64 MiB), as counted by [`Vulnerability::retained_bytes`].
///
/// Measured: with records of almost 4 MiB up to this limit, the peak
/// resident memory grew by about 130 MiB during the lookup: the kept data
/// plus up to eight records being fetched and parsed (test
/// `memory_large_records` in `tests/osv.rs`, same method as for
/// [`MAX_MATCHES`]). The report is not included; see
/// [`crate::vulns::MAX_REPORT_BYTES`].
pub const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;

/// The version Yarn gives local packages in `yarn.lock`: those of a
/// workspace and those linked with `link:`.
pub const YARN_LOCAL_VERSION: &str = "0.0.0-use.local";

/// Characters of a response quoted in an error message or warning.
const QUOTED_CHARS: usize = 120;

/// The result of a lookup of SBOM components in OSV.
///
/// There is one [`Finding`] per OSV record. Records that are aliases of
/// each other (for example a GHSA and a PYSEC record for one CVE) are not
/// merged yet. Withdrawn records are included (see
/// [`Vulnerability::withdrawn`]); callers mark or drop them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The package URLs that were looked up, sorted, each with its components,
    /// including those that OSV rejected ([`SkipReason::Rejected`]).
    pub packages: Vec<LookedUp>,
    /// Vulnerabilities, sorted by ID.
    pub findings: Vec<Finding>,
    /// Components that were not looked up, in input order.
    pub skipped: Vec<Skipped>,
    /// How many components were looked up; `0` means nothing was checked,
    /// which is not the same as no vulnerabilities.
    pub checked: usize,
    /// Warnings about dropped values, cached data and cache problems,
    /// already escaped for the terminal.
    pub warnings: Vec<String>,
}

/// A package URL that was looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookedUp {
    /// The purl from the SBOM: canonical, without qualifiers and subpath. If
    /// its version can hold a path, the purl that was sent.
    pub purl: String,
    /// What OSV was asked about, as package URLs: usually only
    /// [`LookedUp::purl`], but OSV names the Go standard library and some
    /// Swift packages differently, and Go and Swift names with capitals can
    /// be asked for in lowercase too.
    pub queries: Vec<String>,
    /// Indices of the components with this purl, sorted.
    pub components: Vec<usize>,
}

/// A vulnerability and the packages it affects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The OSV record.
    pub vulnerability: Vulnerability,
    /// Indices into [`Report::packages`], which list the components; sorted.
    pub packages: Vec<usize>,
}

/// A component that was not looked up, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skipped {
    /// Index into the components of the SBOM passed to `query`.
    pub component: usize,
    /// Why it was not looked up.
    pub reason: SkipReason,
}

/// Why a component was not looked up in OSV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Deserialize))] // lets a test list all variants
pub enum SkipReason {
    /// It is the product the SBOM describes (see
    /// [`crate::sbom::Sbom::is_product`]).
    Product,
    /// It has no valid package URL.
    NoPurl,
    /// Its package URL has no version (or `UNKNOWN`); OSV would list the
    /// vulnerabilities of every version.
    NoVersion,
    /// An npm package with [`YARN_LOCAL_VERSION`]: a local
    /// package (workspace or link) whose real version is not known. OSV
    /// would treat it as a very old published version.
    LocalPackage,
    /// Its name or version is not one of a published package but, for
    /// example, a local path, a URL or a token. It is not sent, so that OSV
    /// does not learn paths, user names or passwords.
    NotPublished,
    /// Its version does not start as versions of its package type do, such as
    /// `latest` for npm. It can be a token, so it is not sent.
    InvalidVersion,
    /// A Swift package URL without a namespace, as Syft writes it for
    /// packages from a registry. OSV identifies Swift packages by repository.
    NoNamespace,
    /// OSV rejected the package URL.
    Rejected,
    /// A Linux distribution package (`deb`, `rpm`, `apk`): OSV needs the
    /// distribution release, which hullmark does not derive yet.
    DistroNotSupportedYet,
    /// Hullmark does not look up this package URL type yet. OSV may cover
    /// it (it does cover GitHub Actions, `pkg:github`).
    TypeNotSupportedYet,
    /// OSV has no ecosystem for its package URL type (CocoaPods).
    UnsupportedEcosystem,
}

/// An OSV vulnerability record, reduced to what hullmark uses. See the
/// OSV schema: <https://ossf.github.io/osv-schema/>.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Vulnerability {
    /// The OSV ID, such as `GHSA-35jh-r3h4-6jhm`. Checked by
    /// [`is_valid_id`].
    pub id: String,
    /// Other IDs of the same vulnerability, such as CVE IDs; sorted,
    /// without duplicates, each checked by [`is_valid_id`].
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_ALIASES>")]
    pub aliases: Vec<String>,
    /// IDs of the records this one was derived from, such as the CVE of a
    /// distribution advisory; sorted, without duplicates, each checked by
    /// [`is_valid_id`].
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_ALIASES>")]
    pub upstream: Vec<String>,
    /// A one-line summary, if the record has one.
    #[serde(default)]
    pub summary: Option<String>,
    /// Severity scores. CVSS entries follow the CVSS grammar (see
    /// [`Vulnerability::cvss`]); others are kept as given.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_SEVERITIES>")]
    pub severity: Vec<Severity>,
    /// Affected packages and their version ranges.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_AFFECTED>")]
    pub affected: Vec<Affected>,
    /// Links to advisories, fixes and reports.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_REFERENCES>")]
    pub references: Vec<Reference>,
    /// When the record was last changed (RFC 3339), as given.
    #[serde(default)]
    pub modified: Option<String>,
    /// When the record was withdrawn (RFC 3339), if it was.
    #[serde(default)]
    pub withdrawn: Option<String>,
}

/// A severity score of a vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Severity {
    /// The scoring system: `CVSS_V2`, `CVSS_V3`, `CVSS_V4`, `Ubuntu`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// The score; for CVSS a vector string.
    pub score: String,
}

/// A CVSS vector from [`Vulnerability::cvss`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cvss<'a> {
    /// The CVSS version: `2.0`, `3.0`, `3.1` or `4.0`.
    pub version: &'static str,
    /// The whole vector string, which contains only ASCII letters, digits,
    /// `:`, `/` and `.`.
    pub vector: &'a str,
}

/// A package affected by a vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Affected {
    /// The package, if the record names one.
    #[serde(default)]
    pub package: Option<Package>,
    /// Severity scores for this package, given instead of
    /// [`Vulnerability::severity`] if they differ between packages; checked
    /// the same way.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_SEVERITIES>")]
    pub severity: Vec<Severity>,
    /// Affected version ranges.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_RANGES>")]
    pub ranges: Vec<Range>,
}

/// A package in an OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Package {
    /// The OSV ecosystem, such as `npm` or `crates.io`.
    pub ecosystem: String,
    /// The package name in that ecosystem.
    pub name: String,
    /// The package URL, if given.
    #[serde(default)]
    pub purl: Option<String>,
}

/// A range of affected versions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Range {
    /// `SEMVER`, `ECOSYSTEM` or `GIT`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Where affected versions start and end, in order.
    #[serde(default, deserialize_with = "bounded::<_, _, MAX_EVENTS>")]
    pub events: Vec<Event>,
}

/// An event of a [`Range`]. Each event has exactly one of these keys.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The first affected version (`0` for all earlier versions).
    Introduced(String),
    /// The first version that is no longer affected.
    Fixed(String),
    /// The last affected version.
    LastAffected(String),
    /// An upper limit of the range.
    Limit(String),
}

/// A link in an OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Reference {
    /// `ADVISORY`, `FIX`, `REPORT`, `WEB`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// The URL; only `https://` and `http://` URLs without whitespace,
    /// control or invisible characters, `<`, `>` and `"` are kept.
    pub url: String,
}

/// A parsed record and the warnings about values that were dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The record.
    pub vulnerability: Vulnerability,
    /// What was dropped, escaped for the terminal: up to
    /// [`MAX_RECORD_WARNINGS`] and the number of the others.
    pub warnings: Vec<String>,
}

impl Vulnerability {
    /// The CVSS vector of the highest CVSS version in
    /// [`Vulnerability::severity`], if there is one. The version comes from
    /// the type (`CVSS_V2`, `CVSS_V3`, `CVSS_V4`) and, for CVSS 3, from the
    /// `CVSS:3.0/` or `CVSS:3.1/` prefix, which must match; see
    /// [`cvss_version`].
    pub fn cvss(&self) -> Option<Cvss<'_>> {
        highest_cvss(self.severity.iter())
    }

    /// An estimate of the memory this record holds, in bytes: the length of
    /// every string plus 32 bytes for every string and list entry.
    pub fn retained_bytes(&self) -> usize {
        let s = |text: &str| text.len() + 32;
        let o = |text: &Option<String>| text.as_deref().map_or(0, s);
        let ids = |list: &[String]| list.iter().map(|a| s(a)).sum::<usize>();
        let package = |p: &Package| s(&p.ecosystem) + s(&p.name) + o(&p.purl);
        let event = |e: &Event| match e {
            Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v) => {
                s(v)
            }
        };
        let range = |r: &Range| s(&r.kind) + r.events.iter().map(event).sum::<usize>();
        let severity = |list: &[Severity]| {
            (list.iter())
                .map(|v| s(&v.kind) + s(&v.score))
                .sum::<usize>()
        };
        let affected = |a: &Affected| {
            32 + a.package.as_ref().map_or(0, package)
                + severity(&a.severity)
                + a.ranges.iter().map(range).sum::<usize>()
        };
        s(&self.id)
            + o(&self.summary)
            + o(&self.modified)
            + o(&self.withdrawn)
            + ids(&self.aliases)
            + ids(&self.upstream)
            + severity(&self.severity)
            + self.affected.iter().map(affected).sum::<usize>()
            + (self.references.iter())
                .map(|r| s(&r.kind) + s(&r.url))
                .sum::<usize>()
    }
}

/// The CVSS vector of the highest CVSS version in `entries`.
pub(crate) fn highest_cvss<'a>(entries: impl Iterator<Item = &'a Severity>) -> Option<Cvss<'a>> {
    entries
        .filter_map(|s| {
            cvss_version(&s.kind, &s.score).map(|version| Cvss {
                version,
                vector: &s.score,
            })
        })
        .max_by_key(|c| c.version)
}

/// The CVSS version of a severity entry, or `None` if `kind` is not a CVSS
/// type or `score` does not follow the grammar of that type:
/// - `CVSS_V2`: metrics without a prefix, `AV:N/AC:L/Au:N/...`;
/// - `CVSS_V3`: `CVSS:3.0/` or `CVSS:3.1/`, then metrics;
/// - `CVSS_V4`: `CVSS:4.0/`, then metrics;
///
/// where metrics are one or more `name:value` pairs joined by `/`, a name
/// is 1 to 3 ASCII letters and a value 1 to 5 ASCII letters or digits
/// (CVSS 2 has `Au` and `E:POC`, CVSS 4 has `U:Amber`), and the whole
/// vector is at most [`MAX_VECTOR_LEN`] bytes. Metric names and values are
/// not checked against the specification.
pub fn cvss_version(kind: &str, score: &str) -> Option<&'static str> {
    if score.len() > MAX_VECTOR_LEN {
        return None;
    }
    let (version, metrics) = match kind {
        "CVSS_V2" => ("2.0", score),
        "CVSS_V3" => match score.strip_prefix("CVSS:3.1/") {
            Some(metrics) => ("3.1", metrics),
            None => ("3.0", score.strip_prefix("CVSS:3.0/")?),
        },
        "CVSS_V4" => ("4.0", score.strip_prefix("CVSS:4.0/")?),
        _ => return None,
    };
    let metric = |pair: &str| {
        pair.split_once(':').is_some_and(|(name, value)| {
            (1..=3).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphabetic())
                && (1..=5).contains(&value.len())
                && value.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    };
    metrics.split('/').all(metric).then_some(version)
}

/// Whether `id` can be an OSV ID or alias: 1 to [`MAX_ID_LEN`] ASCII
/// letters, digits and `-._:`, starting with a letter or digit. Such an ID
/// is safe in a URL path.
pub fn is_valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_LEN
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && (id.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
}

/// One query's part of a `querybatch` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchResult {
    /// IDs of the vulnerabilities on this page, sorted, without
    /// duplicates; each checked by [`is_valid_id`].
    pub ids: Vec<String>,
    /// The token for the next page, if there is one.
    pub next_page_token: Option<String>,
}

/// Parses a `querybatch` response for `queries` queries.
///
/// # Errors
/// [`Error::OsvResponse`] if the body is not JSON of the expected shape,
/// the number of results is not `queries`, an ID is invalid, a page token
/// is longer than [`MAX_TOKEN_LEN`], or a list exceeds its limit.
pub fn parse_batch(body: &[u8], queries: usize) -> Result<Vec<BatchResult>> {
    #[derive(Deserialize)]
    struct Body {
        #[serde(deserialize_with = "bounded::<_, _, MAX_BATCH_QUERIES>")]
        results: Vec<Raw>,
    }
    #[derive(Deserialize)]
    struct Raw {
        #[serde(default, deserialize_with = "bounded::<_, _, MAX_IDS_PER_RESULT>")]
        vulns: Vec<Id>,
        #[serde(default)]
        next_page_token: Option<String>,
    }
    #[derive(Deserialize)]
    struct Id {
        id: String,
    }
    let body: Body = serde_json::from_slice(body).map_err(|e| invalid("querybatch", &e))?;
    if body.results.len() != queries {
        return Err(osv_error(format!(
            "querybatch returned {} results for {queries} queries",
            body.results.len()
        )));
    }
    let mut results = Vec::with_capacity(queries);
    for raw in body.results {
        let mut ids: Vec<String> = raw.vulns.into_iter().map(|v| v.id).collect();
        if let Some(bad) = ids.iter().find(|id| !is_valid_id(id)) {
            return Err(osv_error(format!(
                "invalid vulnerability ID {}",
                quote(bad)
            )));
        }
        ids.sort_unstable();
        ids.dedup();
        let token = raw.next_page_token.filter(|t| !t.is_empty());
        if token.as_ref().is_some_and(|t| t.len() > MAX_TOKEN_LEN) {
            return Err(osv_error(format!(
                "page token longer than {MAX_TOKEN_LEN} bytes"
            )));
        }
        results.push(BatchResult {
            ids,
            next_page_token: token,
        });
    }
    Ok(results)
}

/// Parses the response to `GET /v1/vulns/{id}`: one OSV record, which
/// must have the ID `id`.
///
/// Aliases and upstream IDs are sorted and deduplicated; invalid ones
/// (see [`is_valid_id`]) are dropped with a warning, and so are CVSS
/// entries that do not follow the CVSS grammar (see [`cvss_version`]). An
/// empty [`Vulnerability::withdrawn`] counts as none.
/// References other than `https://` and `http://` URLs, and URLs with
/// whitespace, control or invisible characters, `<`, `>` or `"`, are
/// dropped without a warning.
///
/// # Errors
/// [`Error::OsvResponse`] if the body is not an OSV record, has another
/// ID, an event with other than one key, or a list over its limit.
pub fn parse_vulnerability(body: &[u8], id: &str) -> Result<Parsed> {
    let mut vuln: Vulnerability =
        serde_json::from_slice(body).map_err(|e| invalid("vulnerability record", &e))?;
    if vuln.id != id {
        return Err(osv_error(format!(
            "asked for {} and got {}",
            quote(id),
            quote(&vuln.id)
        )));
    }
    let mut warnings = Vec::new();
    let mut more = 0usize;
    // The text is made only if it is kept.
    let mut dropped = |text: &dyn Fn() -> String| {
        if warnings.len() < MAX_RECORD_WARNINGS {
            warnings.push(format!("{id}: dropped invalid {}", text()));
        } else {
            more += 1;
        }
    };
    for (what, list) in [
        ("alias", &mut vuln.aliases),
        ("upstream ID", &mut vuln.upstream),
    ] {
        list.retain(|alias| {
            let valid = is_valid_id(alias);
            if !valid {
                dropped(&|| format!("{what} {}", quote(alias)));
            }
            valid
        });
        list.sort_unstable();
        list.dedup();
    }
    let mut check_cvss = |s: &Severity| {
        let valid = !s.kind.starts_with("CVSS_") || cvss_version(&s.kind, &s.score).is_some();
        if !valid {
            dropped(&|| format!("{} vector {}", quote(&s.kind), quote(&s.score)));
        }
        valid
    };
    vuln.severity.retain(&mut check_cvss);
    for affected in &mut vuln.affected {
        affected.severity.retain(&mut check_cvss);
    }
    // Set but empty is not a time: the record is not withdrawn.
    vuln.withdrawn.take_if(|w| w.trim().is_empty());
    vuln.references.retain(|r| {
        let lower = r.url.get(..8).unwrap_or_default().to_ascii_lowercase();
        (lower.starts_with("https://") || lower.starts_with("http://"))
            && !(r.url.chars()).any(|c| {
                c.is_whitespace() || is_invisible_or_control(c) || matches!(c, '<' | '>' | '"')
            })
    });
    if more > 0 {
        warnings.push(format!("{id}: dropped {more} more invalid values"));
    }
    Ok(Parsed {
        vulnerability: vuln,
        warnings,
    })
}

fn osv_error(message: String) -> Error {
    Error::OsvResponse { message }
}

fn invalid(what: &str, err: &serde_json::Error) -> Error {
    osv_error(format!(
        "invalid {what}: {}",
        snippet(&err.to_string(), 2 * QUOTED_CHARS)
    ))
}

/// `text`, shortened and escaped, in backticks.
fn quote(text: &str) -> String {
    format!("`{}`", snippet(text, QUOTED_CHARS))
}

/// Deserializes a list of at most `N` items; the limit is checked while
/// reading, before more memory is used. `null` is an empty list.
fn bounded<'de, D, T, const N: usize>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Bounded<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a list of at most {N} items")
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Vec<T>, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Vec<T>, E> {
            Ok(Vec::new())
        }

        fn visit_some<D: Deserializer<'de>>(self, d: D) -> std::result::Result<Vec<T>, D::Error> {
            d.deserialize_seq(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() == N {
                    return Err(de::Error::custom(format_args!("more than {N} items")));
                }
                items.push(item);
            }
            Ok(items)
        }
    }
    deserializer.deserialize_option(Bounded::<T, N>(PhantomData))
}
