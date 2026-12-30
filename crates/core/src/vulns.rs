//! The result of `hullmark vulns`: OSV findings for the components of an
//! SBOM, with severity levels, CISA KEV flags, the components that were not
//! checked, a summary and the decision for `--fail-on`.
//!
//! [`VulnReport::build`] needs no network: it takes the [`osv::Report`] of
//! [`osv::query`](crate::osv) and the KEV catalog, or the reason it is
//! unavailable. Text from OSV and the SBOM is kept as given; escape it for
//! the output format. [`VulnReport::to_json`] and [`VulnReport::to_sarif`]
//! do that for JSON and SARIF.
//!
//! Severity: the level comes from the CVSS v3.0 or v3.1 base score, which
//! is computed from the vector ([`base_score_v3`]). A record of a malicious
//! package (`MAL-*`) is `critical`. Other records with only a CVSS v2 or v4
//! vector, or none, have the level `unknown`.

mod cvss;
mod sarif;
#[cfg(test)]
mod tests;

pub use cvss::base_score_v3;
pub use sarif::SARIF_SCHEMA;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Serialize, Serializer};

use crate::error::{Error, Result};
use crate::kev::{KevCatalog, RansomwareUse};
use crate::osv::{
    self, Event, LookedUp, Reference, SkipReason, Vulnerability, cvss_version, highest_cvss,
};
use crate::purl::Purl;
use crate::sbom::{Ecosystem, Sbom};
use crate::text::{is_invisible_or_control, to_json_for_terminal};

/// Version of the JSON form of [`VulnReport`]. It changes when fields are
/// removed or change meaning; new fields may be added without a change.
pub const VULNS_SCHEMA_VERSION: u32 = 1;

/// Largest report [`VulnReport::build`] makes, in bytes (64 MiB).
///
/// The report repeats an OSV record for every package URL it affects, and
/// a component for every record that affects it, so a small SBOM can ask
/// for a very large report. Findings and components that were not checked
/// are counted before they are copied (warnings are not counted): each row
/// and each component that was not checked with twice its fixed size (list
/// growth and sorting), list entries with their size, and each string with
/// its length and 32 bytes. Characters that become longer when they are
/// escaped for output count more.
///
/// Measured (peak resident memory of `hullmark vulns` with cached
/// responses, release build, Linux): 40 MiB for 5,000 rows of recorded Go
/// records as JSON, and below 300 MiB in every format for reports close to
/// this limit. It was 385 MiB with a large SBOM (140,000 components) and
/// 5,000 records close to [`osv::MAX_RETAINED_BYTES`] as well. The test
/// `memory_report` in the `vulns` command measures a report of 75,000 rows.
pub const MAX_REPORT_BYTES: usize = 64 * 1024 * 1024;

/// A severity level. The order is from `Unknown` to `Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// No valid CVSS v3 vector.
    Unknown,
    /// Base score 0.0.
    None,
    /// 0.1 to 3.9.
    Low,
    /// 4.0 to 6.9.
    Medium,
    /// 7.0 to 8.9.
    High,
    /// 9.0 to 10.0.
    Critical,
}

impl Level {
    /// The level of a CVSS base score given in tenths (CVSS 3.1,
    /// section 5).
    pub fn from_tenths(score: u8) -> Self {
        match score {
            0 => Self::None,
            1..=39 => Self::Low,
            40..=69 => Self::Medium,
            70..=89 => Self::High,
            _ => Self::Critical,
        }
    }

    /// `critical`, `high`, `medium`, `low`, `none` or `unknown`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Where a [`Level`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SeveritySource {
    /// The CVSS v3 base score.
    CvssV3,
    /// The record is about a malicious package: its ID or an alias starts
    /// with `MAL-`. These records rarely have a score.
    MaliciousPackage,
}

/// The severity of one OSV record, for one package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Severity {
    /// The level; `Unknown` without a valid CVSS v3 vector, unless the
    /// record is about a malicious package.
    pub level: Level,
    /// Where the level comes from; `None` if it is `Unknown`.
    pub source: Option<SeveritySource>,
    /// The CVSS v3 base score in tenths, if computed; in JSON a number
    /// such as `7.2`.
    #[serde(serialize_with = "tenths")]
    pub score: Option<u8>,
    /// The CVSS version of [`Severity::vector`].
    pub cvss_version: Option<&'static str>,
    /// The CVSS vector the level comes from: the v3 vector with the highest
    /// score, else the vector of the highest CVSS version; `None` for a
    /// malicious package. It contains only ASCII letters, digits, `:`, `/`
    /// and `.` (see [`osv::cvss_version`]).
    pub vector: Option<String>,
}

impl Severity {
    /// The severity of `vulnerability` as a whole.
    pub fn of(vulnerability: &Vulnerability) -> Self {
        let mut ids = std::iter::once(&vulnerability.id).chain(&vulnerability.aliases);
        if ids.any(|id| id.starts_with("MAL-")) {
            return Self {
                level: Level::Critical,
                source: Some(SeveritySource::MaliciousPackage),
                score: None,
                cvss_version: None,
                vector: None,
            };
        }
        Self::from_entries(vulnerability.severity.iter())
    }

    /// This severity of the record as a whole or, if its level is unknown,
    /// the one that the entries of the record for a package give.
    fn for_package(&self, affected: &[&osv::Affected]) -> Self {
        if self.level != Level::Unknown {
            return self.clone();
        }
        let own = Self::from_entries(affected.iter().flat_map(|a| &a.severity));
        if own.level != Level::Unknown || self.vector.is_none() {
            own
        } else {
            self.clone()
        }
    }

    fn from_entries<'a>(entries: impl Iterator<Item = &'a osv::Severity> + Clone) -> Self {
        let v3 = (entries.clone())
            .filter(|s| cvss_version(&s.kind, &s.score).is_some_and(|v| v.starts_with('3')))
            .filter_map(|s| Some((base_score_v3(&s.score)?, s)))
            .max_by(|(a, x), (b, y)| a.cmp(b).then_with(|| y.score.cmp(&x.score)));
        if let Some((score, s)) = v3 {
            return Self {
                level: Level::from_tenths(score),
                source: Some(SeveritySource::CvssV3),
                score: Some(score),
                cvss_version: cvss_version(&s.kind, &s.score),
                vector: Some(s.score.clone()),
            };
        }
        let cvss = highest_cvss(entries);
        Self {
            level: Level::Unknown,
            source: None,
            score: None,
            cvss_version: cvss.map(|c| c.version),
            vector: cvss.map(|c| c.vector.to_owned()),
        }
    }

    /// Whether the record is about a malicious package.
    pub fn is_malicious(&self) -> bool {
        self.source == Some(SeveritySource::MaliciousPackage)
    }

    /// The score as text, such as `7.2`.
    pub fn score_text(&self) -> Option<String> {
        self.score.map(|t| format!("{}.{}", t / 10, t % 10))
    }
}

fn tenths<S: Serializer>(score: &Option<u8>, s: S) -> std::result::Result<S::Ok, S::Error> {
    match score {
        Some(t) => s.serialize_f64(f64::from(*t) / 10.0),
        None => s.serialize_none(),
    }
}

/// The KEV catalog for [`VulnReport::build`], or why it is unavailable.
#[derive(Debug, Clone, Copy)]
pub enum Kev<'a> {
    /// The catalog was read.
    Catalog(&'a KevCatalog),
    /// It could not be fetched or read: the message of the error, escaped
    /// for the terminal.
    Unavailable(&'a str),
}

/// Whether the KEV catalog could be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KevStatus {
    /// Whether KEV flags were set.
    pub available: bool,
    /// The `catalogVersion` of the catalog; untrusted.
    pub catalog_version: Option<String>,
    /// Why the catalog is unavailable, escaped for the terminal.
    pub error: Option<String>,
}

/// Whether one OSV record is in the KEV catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KevState {
    /// One of its CVE IDs is listed.
    Listed,
    /// None of its IDs is listed.
    NotListed,
    /// The catalog is unavailable.
    Unknown,
}

/// The KEV flag of one OSV record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KevFlag {
    /// Listed, not listed or unknown.
    pub status: KevState,
    /// The listed CVE IDs, sorted.
    pub cve_ids: Vec<String>,
    /// The earliest date one of them was added, `YYYY-MM-DD`.
    pub date_added: Option<String>,
    /// Known use in ransomware campaigns: `known`, `unknown` or
    /// `unrecognized`; `None` unless listed.
    pub ransomware: Option<&'static str>,
}

/// A component of the SBOM; values are untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentRef {
    /// The name as written in the SBOM.
    pub name: String,
    /// The version, if known.
    pub version: Option<String>,
}

/// One OSV record and one package URL it affects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Match {
    /// The OSV ID; checked by [`osv::is_valid_id`].
    pub id: String,
    /// Other IDs, such as CVE IDs; each checked by [`osv::is_valid_id`].
    pub aliases: Vec<String>,
    /// The summary from OSV; untrusted.
    pub summary: Option<String>,
    /// The severity.
    pub severity: Severity,
    /// The KEV flag; matched on the ID, aliases and upstream IDs.
    pub known_exploited: KevFlag,
    /// Versions that fix this package, from the `SEMVER` and `ECOSYSTEM`
    /// ranges OSV gives for it, in the record's order; untrusted. Empty if
    /// the record names no range for this package.
    pub fixed_versions: Vec<String>,
    /// The package URL from the SBOM (canonical, without qualifiers).
    pub purl: String,
    /// The components with this package URL.
    pub components: Vec<ComponentRef>,
    /// When the record was withdrawn (untrusted); withdrawn records are not
    /// counted and do not fail `--fail-on`.
    pub withdrawn: Option<String>,
    /// Links from OSV: `https://` and `http://` URLs only, untrusted.
    #[serde(serialize_with = "references")]
    pub references: Vec<Reference>,
}

fn references<S: Serializer>(list: &[Reference], s: S) -> std::result::Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct R<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        url: &'a str,
    }
    s.collect_seq(list.iter().map(|r| R {
        kind: &r.kind,
        url: &r.url,
    }))
}

/// A component that was not looked up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotChecked {
    /// The name as written in the SBOM.
    pub name: String,
    /// The version, if known.
    pub version: Option<String>,
    /// The canonical package URL, if valid.
    pub purl: Option<String>,
    /// Why: `product`, `no_purl`, `no_version`, `local_package`,
    /// `not_published`, `invalid_version`, `no_namespace`, `rejected`,
    /// `distro_not_supported_yet`, `type_not_supported_yet` or
    /// `unsupported_ecosystem`.
    #[serde(serialize_with = "reason_key")]
    pub reason: SkipReason,
    /// Why, in words: see [`reason_text`].
    pub message: &'static str,
}

impl NotChecked {
    /// The package URL without qualifiers and subpath, else the name and, if
    /// known, the version. Local paths and addresses, which can hold a
    /// password, are left out: reports end up in public CI logs.
    pub fn label(&self) -> String {
        let purl = self.purl.as_deref().and_then(|p| Purl::parse(p).ok());
        crate::shown::label(&self.name, self.version.as_deref(), purl.as_ref())
    }
}

fn reason_key<S: Serializer>(reason: &SkipReason, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(match reason {
        SkipReason::Product => "product",
        SkipReason::NoPurl => "no_purl",
        SkipReason::NoVersion => "no_version",
        SkipReason::LocalPackage => "local_package",
        SkipReason::NotPublished => "not_published",
        SkipReason::InvalidVersion => "invalid_version",
        SkipReason::NoNamespace => "no_namespace",
        SkipReason::Rejected => "rejected",
        SkipReason::DistroNotSupportedYet => "distro_not_supported_yet",
        SkipReason::TypeNotSupportedYet => "type_not_supported_yet",
        SkipReason::UnsupportedEcosystem => "unsupported_ecosystem",
    })
}

/// Every [`SkipReason`], in the order reports list them.
pub const REASONS: [SkipReason; 11] = [
    SkipReason::Product,
    SkipReason::NoPurl,
    SkipReason::NoVersion,
    SkipReason::LocalPackage,
    SkipReason::NotPublished,
    SkipReason::InvalidVersion,
    SkipReason::NoNamespace,
    SkipReason::Rejected,
    SkipReason::DistroNotSupportedYet,
    SkipReason::TypeNotSupportedYet,
    SkipReason::UnsupportedEcosystem,
];

/// Why a component was not looked up, as a phrase.
pub fn reason_text(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Product => "the product this SBOM describes",
        SkipReason::NoPurl => "no package URL",
        SkipReason::NoVersion => "the package URL has no known version",
        SkipReason::LocalPackage => "a local Yarn package, version 0.0.0-use.local",
        SkipReason::NotPublished => {
            "the name or version is not that of a published package, for example a local path or a URL"
        }
        SkipReason::InvalidVersion => "the version is not one that packages of this type have",
        SkipReason::NoNamespace => "a Swift package URL without the repository",
        SkipReason::Rejected => "OSV rejected the package URL",
        SkipReason::TypeNotSupportedYet => "package type not supported yet",
        SkipReason::DistroNotSupportedYet => "distribution packages are not checked yet",
        SkipReason::UnsupportedEcosystem => "OSV does not cover this package type",
    }
}

/// Counts over OSV records (not rows): a record that affects several
/// packages counts once. Withdrawn records count only in `withdrawn`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Components in the SBOM.
    pub components: usize,
    /// Components looked up in OSV.
    pub checked: usize,
    /// Components not looked up.
    pub not_checked: usize,
    /// OSV records that are not withdrawn; aliases are not merged.
    pub records: usize,
    /// Checked components affected by them.
    pub affected_components: usize,
    /// Records per level.
    pub critical: usize,
    /// See `critical`.
    pub high: usize,
    /// See `critical`.
    pub medium: usize,
    /// See `critical`.
    pub low: usize,
    /// See `critical`.
    pub none: usize,
    /// See `critical`.
    pub unknown: usize,
    /// Records in the KEV catalog; `None` if it is unavailable.
    pub known_exploited: Option<usize>,
    /// Withdrawn records, shown but not counted above.
    pub withdrawn: usize,
}

/// A `--fail-on` threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// A record with the level critical.
    Critical,
    /// A record with the level high or critical.
    High,
    /// A record with the level medium, high or critical.
    Medium,
    /// A record with the level unknown.
    Unknown,
    /// A record in the KEV catalog.
    Kev,
}

/// The outcome of [`VulnReport::verdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No threshold is reached.
    Pass,
    /// A threshold is reached.
    Fail,
    /// No threshold is reached, but `FailOn::Kev` was asked for, there are
    /// records that are not withdrawn, and the catalog is unavailable, so
    /// it is not known whether one of them is listed.
    KevUnavailable,
}

/// Vulnerabilities of the components of an SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VulnReport {
    /// [`VULNS_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Counts.
    pub summary: Totals,
    /// Whether KEV flags are available.
    pub kev: KevStatus,
    /// Rows sorted by level (highest first, `unknown` last), ID and
    /// package URL.
    pub findings: Vec<Match>,
    /// Components not looked up, in the order of the SBOM.
    pub not_checked: Vec<NotChecked>,
    /// Warnings about the SBOM and from the lookup, escaped for the
    /// terminal.
    pub warnings: Vec<String>,
    /// The first of `warnings`, about the SBOM: see
    /// [`VulnReport::add_sbom_warnings`].
    #[serde(skip)]
    pub sbom_warnings: Vec<String>,
    /// How many of the components looked up can be dependencies: see
    /// [`Sbom::may_be_dependency`]. If it is 0, nothing is known about the
    /// dependencies of the product.
    #[serde(skip)]
    pub dependencies_checked: usize,
    /// See [`Sbom::may_list_only_the_product`].
    #[serde(skip)]
    pub may_list_only_the_product: bool,
}

impl VulnReport {
    /// Combines the OSV `report` for `sbom` with the KEV catalog.
    ///
    /// # Errors
    /// [`Error::OsvLimit`] if the result would hold more than
    /// [`MAX_REPORT_BYTES`]. It is never shortened: a report that lacks
    /// findings would look complete.
    pub fn build(sbom: &Sbom, report: &osv::Report, kev: Kev<'_>) -> Result<Self> {
        Self::build_within(sbom, report, kev, MAX_REPORT_BYTES)
    }

    /// [`VulnReport::build`] with another limit than [`MAX_REPORT_BYTES`].
    fn build_within(
        sbom: &Sbom,
        report: &osv::Report,
        kev: Kev<'_>,
        max_bytes: usize,
    ) -> Result<Self> {
        let mut budget = Budget {
            limit: max_bytes,
            left: max_bytes,
        };
        let component = |i: usize| sbom.components.get(i);
        let mut findings = Vec::new();
        for finding in &report.findings {
            let v = &finding.vulnerability;
            let record_severity = Severity::of(v);
            let known_exploited = kev_flag(v, kev);
            let record_cost = record_cost(v, &known_exploited);
            for package in (finding.packages.iter()).filter_map(|p| report.packages.get(*p)) {
                let affected = affected_by(v, package);
                let fixed = fixed_in(&affected);
                let severity = record_severity.for_package(&affected);
                budget.charge(
                    record_cost
                        + severity.vector.as_deref().map_or(0, text_cost)
                        + text_cost(&package.purl)
                        + list_cost(&fixed),
                )?;
                let mut components = Vec::new();
                for c in package.components.iter().filter_map(|i| component(*i)) {
                    let version = c.known_version();
                    budget.charge(
                        size_of::<ComponentRef>()
                            + text_cost(&c.name)
                            + version.map_or(0, text_cost),
                    )?;
                    components.push(ComponentRef {
                        name: c.name.clone(),
                        version: version.map(str::to_owned),
                    });
                }
                findings.push(Match {
                    id: v.id.clone(),
                    aliases: v.aliases.clone(),
                    summary: v.summary.clone(),
                    severity,
                    known_exploited: known_exploited.clone(),
                    fixed_versions: fixed.into_iter().map(str::to_owned).collect(),
                    purl: package.purl.clone(),
                    components,
                    withdrawn: v.withdrawn.clone(),
                    references: v.references.clone(),
                });
            }
        }
        findings.sort_by(|a, b| {
            (Reverse(a.severity.level), &a.id, &a.purl).cmp(&(
                Reverse(b.severity.level),
                &b.id,
                &b.purl,
            ))
        });
        let mut not_checked = Vec::new();
        for skipped in &report.skipped {
            let Some(c) = component(skipped.component) else {
                continue;
            };
            let purl = c.purl.as_ref().map(ToString::to_string);
            budget.charge(
                2 * size_of::<NotChecked>()
                    + text_cost(&c.name)
                    + c.version.as_deref().map_or(0, text_cost)
                    + purl.as_deref().map_or(0, text_cost),
            )?;
            not_checked.push(NotChecked {
                name: c.name.clone(),
                version: c.version.clone(),
                purl,
                reason: skipped.reason,
                message: reason_text(skipped.reason),
            });
        }
        let kev = match kev {
            Kev::Catalog(catalog) => KevStatus {
                available: true,
                catalog_version: catalog.catalog_version.clone(),
                error: None,
            },
            Kev::Unavailable(error) => KevStatus {
                available: false,
                catalog_version: None,
                error: Some(error.to_owned()),
            },
        };
        let skipped: BTreeSet<usize> = report.skipped.iter().map(|s| s.component).collect();
        let dependencies_checked = (sbom.components.iter().enumerate())
            .filter(|(i, c)| !skipped.contains(i) && sbom.may_be_dependency(c))
            .count();
        let summary = totals(sbom, report, &findings, &not_checked, &kev);
        Ok(Self {
            schema_version: VULNS_SCHEMA_VERSION,
            summary,
            kev,
            findings,
            not_checked,
            warnings: report.warnings.clone(),
            sbom_warnings: Vec::new(),
            dependencies_checked,
            may_list_only_the_product: sbom.may_list_only_the_product(),
        })
    }

    /// Adds warnings about the SBOM, escaped for the terminal, before the
    /// other `warnings`: components skipped while reading it, dependencies
    /// that it lacks. The Markdown and SARIF reports show them too: without
    /// them, a report on an incomplete SBOM looks clean.
    pub fn add_sbom_warnings(&mut self, warnings: &[String]) {
        self.warnings.splice(0..0, warnings.iter().cloned());
        self.sbom_warnings.extend_from_slice(warnings);
    }

    /// Whether any of `fail_on` is reached by a record that is not
    /// withdrawn. Records with the level `unknown` reach only
    /// [`FailOn::Unknown`]. If KEV is asked for and unavailable, the result
    /// is [`Verdict::Fail`] when another threshold is reached,
    /// [`Verdict::Pass`] when there is no record that could be listed, and
    /// [`Verdict::KevUnavailable`] otherwise.
    pub fn verdict(&self, fail_on: &[FailOn]) -> Verdict {
        let reached = |m: &Match| {
            fail_on.iter().any(|f| match f {
                FailOn::Critical => m.severity.level >= Level::Critical,
                FailOn::High => m.severity.level >= Level::High,
                FailOn::Medium => m.severity.level >= Level::Medium,
                FailOn::Unknown => m.severity.level == Level::Unknown,
                FailOn::Kev => m.known_exploited.status == KevState::Listed,
            })
        };
        let mut counted = (self.findings.iter())
            .filter(|m| m.withdrawn.is_none())
            .peekable();
        let any = counted.peek().is_some();
        if counted.any(reached) {
            Verdict::Fail
        } else if any && fail_on.contains(&FailOn::Kev) && !self.kev.available {
            Verdict::KevUnavailable
        } else {
            Verdict::Pass
        }
    }

    /// One line that sums up the result. It contains only counts and fixed
    /// text. If nothing was checked, it says so instead of reporting no
    /// vulnerabilities.
    pub fn summary_line(&self) -> String {
        let t = &self.summary;
        let s = |n: usize| if n == 1 { "" } else { "s" };
        let mut line = if t.checked == 0 {
            format!(
                "0 of {} components checked: nothing was looked up in OSV, so this is not a result of no vulnerabilities.",
                t.components
            )
        } else {
            let kev = match t.known_exploited {
                Some(n) => format!("{n} known exploited (CISA KEV)"),
                None => "known exploitation unknown (CISA KEV unavailable)".to_owned(),
            };
            format!(
                "{} OSV record{} (aliases not merged) affect {} of {} checked components: {} critical, {} high, {} medium, {} low, {} none, {} unknown severity; {kev}.",
                t.records,
                s(t.records),
                t.affected_components,
                t.checked,
                t.critical,
                t.high,
                t.medium,
                t.low,
                t.none,
                t.unknown
            )
        };
        if t.checked > 0 && t.not_checked > 0 {
            line.push_str(&format!(
                " {} component{} not checked.",
                t.not_checked,
                s(t.not_checked)
            ));
        }
        if t.withdrawn > 0 {
            line.push_str(&format!(
                " {} withdrawn record{} shown but not counted.",
                t.withdrawn,
                s(t.withdrawn)
            ));
        }
        line
    }

    /// The report as pretty-printed JSON with a final newline, safe to
    /// print to a terminal or CI log (see [`crate::escape_json_for_terminal`]).
    pub fn to_json(&self) -> String {
        to_json_for_terminal(self)
    }
}

/// What is left of the limit on the size of a [`VulnReport`].
struct Budget {
    limit: usize,
    left: usize,
}

impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.left = self.left.checked_sub(bytes).ok_or_else(|| Error::OsvLimit {
            message: format!(
                "the report, which lists every vulnerability with every component it affects, would hold more than {} MiB of data",
                self.limit / (1024 * 1024)
            ),
        })?;
        Ok(())
    }
}

/// The bytes `text` counts for: the allocation, and its length, or its
/// length when escaped in the output if that is much larger (`\u{1}` in
/// Markdown takes 8 bytes, U+E0001 in JSON takes 12, `]` in SARIF takes 3).
fn text_cost(text: &str) -> usize {
    let char_cost = |c: char| match c {
        '"' => 2,
        '[' | ']' => 3,
        '\\' => 4,
        c if is_invisible_or_control(c) => 12,
        c => c.len_utf8(),
    };
    32 + text.chars().map(char_cost).sum::<usize>()
}

fn list_cost(list: &[impl AsRef<str>]) -> usize {
    (list.iter())
        .map(|text| size_of::<String>() + text_cost(text.as_ref()))
        .sum()
}

/// The bytes that a [`Match`] for `v` counts for, without those that
/// depend on the package.
fn record_cost(v: &Vulnerability, kev: &KevFlag) -> usize {
    let optional = [&v.summary, &v.withdrawn, &kev.date_added];
    2 * size_of::<Match>()
        + text_cost(&v.id)
        + list_cost(&v.aliases)
        + list_cost(&kev.cve_ids)
        + (optional.into_iter().flatten())
            .map(|text| text_cost(text))
            .sum::<usize>()
        + (v.references.iter())
            .map(|r| size_of::<Reference>() + text_cost(&r.kind) + text_cost(&r.url))
            .sum::<usize>()
}

fn kev_flag(v: &Vulnerability, kev: Kev<'_>) -> KevFlag {
    let catalog = match kev {
        Kev::Catalog(catalog) => catalog,
        Kev::Unavailable(_) => {
            return KevFlag {
                status: KevState::Unknown,
                cve_ids: Vec::new(),
                date_added: None,
                ransomware: None,
            };
        }
    };
    let ids = std::iter::once(&v.id).chain(&v.aliases).chain(&v.upstream);
    match catalog.known_exploited(ids) {
        Some(found) => KevFlag {
            status: KevState::Listed,
            cve_ids: found.cve_ids,
            date_added: found.date_added,
            ransomware: Some(match found.ransomware {
                RansomwareUse::Known => "known",
                RansomwareUse::Unknown => "unknown",
                RansomwareUse::Unrecognized => "unrecognized",
            }),
        },
        None => KevFlag {
            status: KevState::NotListed,
            cve_ids: Vec::new(),
            date_added: None,
            ransomware: None,
        },
    }
}

/// `purl` without qualifiers, subpath and version.
fn unversioned(purl: &str) -> &str {
    let purl = &purl[..purl.find(['?', '#']).unwrap_or(purl.len())];
    match (purl.rfind('@'), purl.rfind('/')) {
        (Some(at), Some(slash)) if at > slash => &purl[..at],
        _ => purl,
    }
}

/// Whether `package` from an OSV record is the package of `purl`: the
/// same purl without version, or the same OSV ecosystem and name (PyPI
/// names compared in normalised form, NuGet names without regard to case,
/// Cargo names without regard to case and with `-` equal to `_`).
fn same_package(package: &osv::Package, purl: &str) -> bool {
    if package
        .purl
        .as_deref()
        .is_some_and(|p| unversioned(p) == unversioned(purl))
    {
        return true;
    }
    let Ok(parsed) = Purl::parse(purl) else {
        return false;
    };
    let ecosystem = Ecosystem::from_purl_type(parsed.ty());
    if ecosystem.osv_name() != Some(package.ecosystem.as_str()) {
        return false;
    }
    let name = match (parsed.namespace(), &ecosystem) {
        (Some(ns), Ecosystem::Maven) => format!("{ns}:{}", parsed.name()),
        (Some(ns), _) => format!("{ns}/{}", parsed.name()),
        (None, _) => parsed.name().to_owned(),
    };
    if ecosystem == Ecosystem::NuGet {
        return name.eq_ignore_ascii_case(&package.name);
    }
    if ecosystem == Ecosystem::PyPI {
        let norm = |s: &str| s.to_ascii_lowercase().replace(['_', '.'], "-");
        return norm(&name) == norm(&package.name);
    }
    if ecosystem == Ecosystem::Cargo {
        // crates.io has only one crate for all these spellings.
        let norm = |s: &str| s.to_ascii_lowercase().replace('-', "_");
        return norm(&name) == norm(&package.name);
    }
    name == package.name
}

/// The entries of `v` for `package`.
fn affected_by<'a>(v: &'a Vulnerability, package: &LookedUp) -> Vec<&'a osv::Affected> {
    let is_package = |p| package.queries.iter().any(|q| same_package(p, q));
    (v.affected.iter())
        .filter(|a| a.package.as_ref().is_some_and(is_package))
        .collect()
}

/// The fixed versions in the `SEMVER` and `ECOSYSTEM` ranges of `affected`
/// (`GIT` ranges name commits, not versions), in the order of the record,
/// without duplicates.
fn fixed_in<'a>(affected: &[&'a osv::Affected]) -> Vec<&'a str> {
    let mut fixed = Vec::new();
    let mut seen = BTreeSet::new();
    let ranges = (affected.iter())
        .flat_map(|a| &a.ranges)
        .filter(|r| matches!(r.kind.as_str(), "SEMVER" | "ECOSYSTEM"));
    for event in ranges.flat_map(|r| &r.events) {
        if let Event::Fixed(version) = event
            && seen.insert(version.as_str())
        {
            fixed.push(version.as_str());
        }
    }
    fixed
}

fn totals(
    sbom: &Sbom,
    report: &osv::Report,
    findings: &[Match],
    not_checked: &[NotChecked],
    kev: &KevStatus,
) -> Totals {
    let mut levels: BTreeMap<&str, Level> = BTreeMap::new();
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    let mut withdrawn: BTreeSet<&str> = BTreeSet::new();
    let mut purls: BTreeSet<&str> = BTreeSet::new();
    for m in findings {
        if m.withdrawn.is_some() {
            withdrawn.insert(&m.id);
            continue;
        }
        // The level can differ between packages: the highest counts.
        let level = levels.entry(&m.id).or_insert(m.severity.level);
        *level = m.severity.level.max(*level);
        purls.insert(&m.purl);
        if m.known_exploited.status == KevState::Listed {
            listed.insert(&m.id);
        }
    }
    let count = |level| levels.values().filter(|l| **l == level).count();
    let affected_components = (report.packages.iter())
        .filter(|p| purls.contains(p.purl.as_str()))
        .map(|p| p.components.len())
        .sum();
    Totals {
        components: sbom.components.len(),
        checked: report.checked,
        not_checked: not_checked.len(),
        records: levels.len(),
        affected_components,
        critical: count(Level::Critical),
        high: count(Level::High),
        medium: count(Level::Medium),
        low: count(Level::Low),
        none: count(Level::None),
        unknown: count(Level::Unknown),
        known_exploited: kev.available.then_some(listed.len()),
        withdrawn: withdrawn.len(),
    }
}
