//! `hullmark vulns`: known vulnerabilities of the components of an SBOM,
//! from OSV, with CISA KEV flags.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::{Component, Path, PathBuf};

use clap::{Args, ValueEnum};
use hullmark_core::kev;
use hullmark_core::net::{CACHE_PROBLEM, Client, RECENT_CACHE, cache_warnings};
use hullmark_core::osv::{self, Options, SkipReason};
use hullmark_core::purl::Purl;
use hullmark_core::sbom::Sbom;
use hullmark_core::vulns::{
    FailOn, Kev, KevState, Level, Match, REASONS, Verdict, VulnReport, reason_text,
};
use hullmark_core::{
    OutputFormat, component_name, escape_for_log_line, escape_for_terminal, shown_version,
};

use crate::error::{CliError, Exit};
use crate::gaps;
use crate::net;
use crate::sbom::{SizeArg, emit};
use crate::settings::{Settings, Verbosity};
use crate::stderr;
use crate::syft;

/// Lines per reason in the list of components that were not checked; the
/// product is always listed in full, JSON lists everything.
const NOT_CHECKED_SHOWN: usize = 5;

/// Most CVE IDs per row in the `Aliases` column.
const ALIASES_SHOWN: usize = 2;

/// Most bytes of a table with aligned columns. One very long cell, such as
/// the names of thousands of components with the same package URL, would
/// otherwise add its width to every row.
const MAX_ALIGNED: usize = 16 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct VulnsArgs {
    /// SBOM file (CycloneDX or SPDX JSON), or a directory to scan with Syft
    #[arg(value_name = "PATH")]
    target: PathBuf,

    /// Exit with 1 if a vulnerability is at least this severe, has an
    /// unknown severity (unknown), or is known to be exploited (kev); may
    /// be repeated
    #[arg(long, value_enum, value_name = "LEVEL")]
    fail_on: Vec<FailOnArg>,

    #[command(flatten)]
    size: SizeArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOnArg {
    Critical,
    High,
    Medium,
    Unknown,
    Kev,
}

impl From<FailOnArg> for FailOn {
    fn from(arg: FailOnArg) -> Self {
        match arg {
            FailOnArg::Critical => Self::Critical,
            FailOnArg::High => Self::High,
            FailOnArg::Medium => Self::Medium,
            FailOnArg::Unknown => Self::Unknown,
            FailOnArg::Kev => Self::Kev,
        }
    }
}

/// What `vulns` prints and how it ends.
struct Output {
    stdout: String,
    /// Lines for standard error, already escaped.
    stderr: Vec<String>,
    exit: Result<Exit, CliError>,
}

/// Runs `hullmark vulns`.
pub fn run(args: &VulnsArgs, settings: &Settings) -> Result<Exit, CliError> {
    let (sbom, warnings) = load(args, settings)?;
    if let Some(line) = progress(&sbom, settings, std::io::stderr().is_terminal()) {
        stderr::line(line);
    }
    let output = check(&net::client(settings), &sbom, &warnings, args, settings)?;
    for line in &output.stderr {
        stderr::line(line);
    }
    emit(output.stdout.as_bytes())?;
    output.exit
}

/// Reads the SBOM file, or generates an SBOM for a directory with Syft.
/// Also returns the warnings from reading it and about dependencies that it
/// lacks; they are printed here, also with `--quiet`, before the lookup can
/// fail.
fn load(args: &VulnsArgs, settings: &Settings) -> Result<(Sbom, Vec<String>), CliError> {
    let limits = args.size.limits();
    let dir = Some(args.target.as_path()).filter(|path| path.is_dir());
    let (mut sbom, warnings) = if let Some(dir) = dir {
        let exe = syft::find().ok_or(CliError::ToolNotFound("syft"))?;
        let bytes = syft::scan(
            &exe,
            dir,
            settings.offline,
            limits.max_bytes,
            syft::timeout(),
        )?;
        syft::read(&bytes, &limits)?
    } else {
        Sbom::read_file(&args.target, &limits)?
    };
    // Escaped by the reader; they start with fixed text.
    let mut warnings: Vec<String> = warnings.iter().map(ToString::to_string).collect();
    for warning in &warnings {
        stderr::line(format!("warning: {warning}"));
    }
    let quiet = settings.verbosity == Verbosity::Quiet;
    warnings.extend(gaps::mark_and_report(dir, &mut sbom, quiet));
    Ok((sbom, warnings))
}

/// A line to print before the lookup, which can take many seconds: only
/// for a person at a terminal, and not in offline mode, which is quick.
fn progress(sbom: &Sbom, settings: &Settings, terminal: bool) -> Option<String> {
    if !terminal || settings.offline || settings.verbosity == Verbosity::Quiet {
        return None;
    }
    let n = osv::count_lookups(sbom);
    let s = if n == 1 { "" } else { "s" };
    (n > 0).then(|| format!("looking up {n} component{s} in OSV..."))
}

/// Looks up `sbom` in OSV and KEV through `client` and renders the result.
/// A KEV catalog that cannot be fetched or read only turns the KEV flags
/// off, with a warning. `sbom_warnings` are already printed and only go
/// into the report.
fn check(
    client: &Client,
    sbom: &Sbom,
    sbom_warnings: &[String],
    args: &VulnsArgs,
    settings: &Settings,
) -> Result<Output, CliError> {
    let options = Options {
        offline: settings.offline_source,
        ..Options::default()
    };
    let report = osv::query(client, sbom, &options)?;
    let mut warnings: Vec<String> = Vec::new();
    let fetched = kev::fetch(client);
    let error;
    let kev = match &fetched {
        Ok((catalog, fetched)) => {
            // The same cache has the same problem for both services.
            let known = (report.warnings.iter()).any(|w| w.starts_with(CACHE_PROBLEM));
            warnings.extend(
                (cache_warnings("www.cisa.gov", fetched, settings.offline_source).into_iter())
                    .filter(|w| !(known && w.starts_with(CACHE_PROBLEM))),
            );
            warnings.extend(catalog.warnings.iter().cloned());
            Kev::Catalog(catalog)
        }
        Err(err) => {
            error = escape_for_terminal(&err.to_string());
            warnings.push(format!(
                "KEV flags unavailable: {error}; the findings are shown without them"
            ));
            Kev::Unavailable(&error)
        }
    };
    let mut result = VulnReport::build(sbom, &report, kev)?;
    // Its records can take as much memory as the result.
    drop(report);
    // Warnings about the KEV catalog are part of the report, like those
    // about OSV.
    result.warnings.extend(warnings);
    let quiet = settings.verbosity == Verbosity::Quiet;
    let mut stderr: Vec<String> = Vec::new();
    // A run online uses recent data too, and says nothing: only a note, and
    // not part of the report.
    result.warnings.retain(|w| {
        let recent = w.starts_with(RECENT_CACHE);
        if recent && !quiet {
            stderr.push(format!("note: {}", escape_for_log_line(w)));
        }
        !recent
    });
    stderr.extend((result.warnings.iter()).map(|w| format!("warning: {}", escape_for_log_line(w))));
    let mut sbom_warnings = sbom_warnings.to_vec();
    if let Some(warning) = invalid_versions(&result) {
        stderr.push(format!("warning: {}", escape_for_log_line(&warning)));
        sbom_warnings.push(warning);
    }
    result.add_sbom_warnings(&sbom_warnings);
    let t = &result.summary;
    // The product itself is expected not to be checked: it is listed in
    // the output, but alone it is no reason for a warning.
    let skipped = (result.not_checked.iter()).any(|n| n.reason != SkipReason::Product);
    if t.checked == 0 || skipped {
        stderr.push(format!(
            "warning: {} of {} components checked{}",
            t.checked,
            t.components,
            not_checked_counts(&result)
        ));
    }
    let stdout = match settings.format {
        OutputFormat::Table => table(&result),
        OutputFormat::Json => result.to_json(),
        OutputFormat::Markdown => markdown::markdown(&result),
        OutputFormat::Sarif => result.to_sarif(&artifact_uri(&args.target)),
    };
    let fail_on: Vec<FailOn> = args.fail_on.iter().map(|f| FailOn::from(*f)).collect();
    if !quiet && matches!(settings.format, OutputFormat::Json | OutputFormat::Sarif) {
        stderr.push(format!("summary: {}", result.summary_line()));
    }
    let verdict = result.verdict(&fail_on);
    let levels = fail_on.iter().any(|f| *f != FailOn::Kev);
    let counted = fail_on.contains(&FailOn::Unknown);
    // Also records that have a severity for another package.
    let unknown: BTreeSet<&str> = (result.findings.iter())
        .filter(|m| m.withdrawn.is_none() && m.severity.level == Level::Unknown)
        .map(|m| m.id.as_str())
        .collect();
    let unknown = unknown.len();
    // A run that does not fail can hide a severe vulnerability here; one
    // that fails gets attention anyway.
    let failed = verdict == Verdict::Fail;
    if levels && !counted && unknown > 0 && !(failed && quiet) {
        let kind = if failed { "note" } else { "warning" };
        let s = if unknown == 1 { "" } else { "s" };
        stderr.push(format!(
            "{kind}: {unknown} OSV record{s} with unknown severity (no valid CVSS v3 vector) not counted for --fail-on; review them, or add --fail-on unknown"
        ));
    }
    if failed && fail_on.contains(&FailOn::Kev) && !result.kev.available {
        stderr.push(
            "warning: --fail-on kev could not be checked (CISA KEV unavailable); exiting with 1 because another threshold is reached".to_owned(),
        );
    }
    let exit = match verdict {
        Verdict::Pass | Verdict::KevUnavailable
            if !fail_on.is_empty() && result.dependencies_checked == 0 =>
        {
            Err(CliError::NothingChecked)
        }
        Verdict::Pass => Ok(Exit::Ok),
        Verdict::Fail => Ok(Exit::Findings),
        Verdict::KevUnavailable => Err(CliError::KevUnavailable),
    };
    Ok(Output {
        stdout,
        stderr,
        exit,
    })
}

/// A warning that names components whose version was not looked up. Without
/// it, a report without vulnerabilities would look clean although one word in
/// the SBOM kept a package from being checked.
fn invalid_versions(report: &VulnReport) -> Option<String> {
    const NAMED: usize = 5;
    let mut labels: Vec<String> = (report.not_checked.iter())
        .filter(|n| n.reason == SkipReason::InvalidVersion)
        .map(|n| escape_for_terminal(&n.label()))
        .collect();
    let components = labels.len();
    // Several versions of a package have the same label without them.
    let mut seen = BTreeSet::new();
    labels.retain(|label| seen.insert(label.clone()));
    let s = if components == 1 { "" } else { "s" };
    let mut names = labels.get(..NAMED).unwrap_or(&labels).join(", ");
    if labels.len() > NAMED {
        let _ = write!(names, " and {} more", labels.len() - NAMED);
    }
    (!labels.is_empty()).then(|| {
        format!(
            "{components} component{s} not checked because the package URL has no usable version: {names}; correct the version in the SBOM and run vulns again"
        )
    })
}

/// The number of components not checked per reason, such as `; not checked:
/// 1 (the product this SBOM describes), 2 (no package URL)`; empty if there
/// are none.
fn not_checked_counts(report: &VulnReport) -> String {
    let counts: Vec<String> = (REASONS.iter())
        .filter_map(|reason| {
            let n = (report.not_checked.iter())
                .filter(|c| c.reason == *reason)
                .count();
            (n > 0).then(|| format!("{n} ({})", reason_text(*reason)))
        })
        .collect();
    if counts.is_empty() {
        String::new()
    } else {
        format!("; not checked: {}", counts.join(", "))
    }
}

/// The SBOM (or scanned directory) as a relative URI reference for
/// SARIF, without the paths of this machine: a relative path as given,
/// but only the last component of an absolute path or of a path with
/// `..`. Each segment is percent-encoded, except for unreserved
/// characters (RFC 3986), and joined with `/`.
fn artifact_uri(path: &Path) -> String {
    let relative = if path.is_absolute() {
        path.file_name().map_or(Path::new(""), Path::new)
    } else {
        path
    };
    let segments: Vec<String> = (relative.components())
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".to_owned()),
            _ => None,
        })
        .map(|segment| {
            let mut out = String::new();
            for b in segment.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(char::from(b));
                } else {
                    let _ = write!(out, "%{b:02X}");
                }
            }
            out
        })
        .collect();
    if segments.iter().any(|s| s == "..") {
        return segments.last().cloned().unwrap_or_else(|| ".".to_owned());
    }
    if segments.is_empty() {
        ".".to_owned()
    } else {
        segments.join("/")
    }
}

/// `items` joined with `, `, or `-` if there are none.
fn list<'a>(items: impl IntoIterator<Item = &'a str>, escape: fn(&str) -> String) -> String {
    let joined: Vec<String> = items.into_iter().map(escape).collect();
    if joined.is_empty() {
        "-".to_owned()
    } else {
        joined.join(", ")
    }
}

/// The distinct names and versions of the components of `m`, without local
/// paths and addresses. A version that differs from the package URL was not
/// the one looked up: the one in the package URL is shown instead.
pub(crate) fn names_and_versions(m: &Match) -> (Vec<&str>, Vec<String>) {
    let purl = Purl::parse(&m.purl).ok();
    let looked_up = |version: &str| match &purl {
        Some(purl) if !purl.same_version(version) => purl.version().map(str::to_owned),
        _ => shown_version(version).map(str::to_owned),
    };
    let mut names: Vec<&str> = (m.components.iter())
        .map(|c| component_name(&c.name, purl.as_ref()))
        .collect();
    let mut versions: Vec<String> = (m.components.iter())
        .filter_map(|c| c.version.as_deref().and_then(looked_up))
        .collect();
    names.sort_unstable();
    names.dedup();
    versions.sort_unstable();
    versions.dedup();
    (names, versions)
}

/// The severity cell: `high 7.2`, `critical (malicious package)`, `unknown
/// (CVSS 4.0)` or `unknown`.
/// Only fixed text and checked CVSS versions.
pub(crate) fn severity_cell(m: &Match) -> String {
    let s = &m.severity;
    if s.is_malicious() {
        return format!("{} (malicious package)", s.level.name());
    }
    match (s.score_text(), s.cvss_version) {
        (Some(score), _) => format!("{} {score}", s.level.name()),
        (None, Some(version)) => format!("{} (CVSS {version})", Level::Unknown.name()),
        (None, None) => Level::Unknown.name().to_owned(),
    }
}

pub(crate) fn kev_cell(m: &Match) -> &'static str {
    match m.known_exploited.status {
        KevState::Listed => "yes",
        KevState::NotListed => "no",
        KevState::Unknown => "?",
    }
}

/// The ID, marked if the record is withdrawn. IDs are checked by the OSV
/// parser to contain no special characters.
pub(crate) fn id_cell(m: &Match) -> String {
    match m.withdrawn {
        Some(_) => format!("{} (withdrawn)", m.id),
        None => m.id.clone(),
    }
}

/// The aliases to show, and ` +N` for the N others: at most two CVE IDs,
/// those in the KEV catalog first, or the first alias if none is a CVE ID.
/// Some records have dozens of aliases (`BIT-*`); JSON lists them all.
pub(crate) fn aliases(m: &Match) -> (Vec<&str>, String) {
    let is_cve = |id: &&str| (id.get(..4)).is_some_and(|p| p.eq_ignore_ascii_case("CVE-"));
    let all = || m.aliases.iter().map(String::as_str);
    let mut shown: Vec<&str> = all().filter(is_cve).collect();
    shown.sort_by_key(|id| {
        !m.known_exploited
            .cve_ids
            .iter()
            .any(|cve| cve.eq_ignore_ascii_case(id))
    });
    shown.truncate(ALIASES_SHOWN);
    if shown.is_empty() {
        shown.extend(all().next());
    }
    let rest = match m.aliases.len() - shown.len() {
        0 => String::new(),
        rest => format!(" +{rest}"),
    };
    (shown, rest)
}

/// The line for a report without findings; empty if nothing was checked.
/// The only package of an SBOM can be the product itself.
pub(crate) fn no_findings(report: &VulnReport) -> &'static str {
    match report.dependencies_checked {
        0 if report.summary.checked == 0 => "",
        0 => "No OSV record affects the local packages. None of their dependencies was checked.\n",
        // Next to local packages.
        1 if report.may_list_only_the_product && report.summary.checked > 1 => {
            "No OSV record affects the packages that were checked. Only one of them is not a local package. If it is your own product, no dependency was checked.\n"
        }
        1 if report.may_list_only_the_product => {
            "No OSV record affects the only package that was checked. If it is your own product, none of its dependencies was checked.\n"
        }
        _ => "No known vulnerabilities in the checked components.\n",
    }
}

/// The components that were not checked for one reason.
pub(crate) struct NotCheckedGroup {
    pub(crate) reason: &'static str,
    /// Labels (not escaped) in the sorted order of [`Sbom`], each with the
    /// number of components that share it.
    pub(crate) shown: Vec<(String, usize)>,
    /// The number of components without a line.
    pub(crate) rest: usize,
}

/// The components that were not checked, grouped by reason, in a fixed
/// order. Components with the same label share a line: Syft lists a GitHub
/// Action once for every workflow step that uses it.
pub(crate) fn not_checked_groups(report: &VulnReport) -> Vec<NotCheckedGroup> {
    REASONS
        .into_iter()
        .filter_map(|reason| {
            let limit = if reason == SkipReason::Product {
                usize::MAX
            } else {
                NOT_CHECKED_SHOWN
            };
            // Only labels that are printed are kept: an SBOM can hold many
            // long ones.
            let mut shown: Vec<(String, usize)> = Vec::new();
            let mut index_by_label: BTreeMap<String, usize> = BTreeMap::new();
            let mut rest = 0;
            for n in report.not_checked.iter().filter(|n| n.reason == reason) {
                let label = n.label();
                let index = index_by_label.get(&label);
                if let Some((_, count)) = index.and_then(|i| shown.get_mut(*i)) {
                    *count += 1;
                } else if shown.len() < limit {
                    index_by_label.insert(label.clone(), shown.len());
                    shown.push((label, 1));
                } else {
                    rest += 1;
                }
            }
            if shown.is_empty() {
                return None;
            }
            Some(NotCheckedGroup {
                reason: reason_text(reason),
                shown,
                rest,
            })
        })
        .collect()
}

/// ` (12 components)` for a line that stands for several components.
pub(crate) fn count_suffix(count: usize) -> String {
    if count > 1 {
        format!(" ({count} components)")
    } else {
        String::new()
    }
}

/// `1 more component` or `12 more components`.
pub(crate) fn more(rest: usize) -> String {
    format!("{rest} more component{}", if rest == 1 { "" } else { "s" })
}

/// The report as plain text. Text from OSV and the SBOM is escaped for
/// the terminal and CI logs.
fn table(report: &VulnReport) -> String {
    let mut out = String::new();
    let header = [
        "Component",
        "Version",
        "Vulnerability",
        "Aliases",
        "Severity",
        "KEV",
        "Fixed in",
    ]
    .map(str::to_owned);
    let mut rows = vec![header];
    for m in &report.findings {
        let (names, versions) = names_and_versions(m);
        let (aliases, more_aliases) = aliases(m);
        rows.push([
            list(names, escape_for_log_line),
            list(versions.iter().map(String::as_str), escape_for_log_line),
            id_cell(m),
            list(aliases, str::to_owned) + &more_aliases,
            severity_cell(m),
            kev_cell(m).to_owned(),
            list(
                m.fixed_versions.iter().map(String::as_str),
                escape_for_log_line,
            ),
        ]);
    }
    if report.findings.is_empty() {
        out.push_str(no_findings(report));
    } else {
        let mut widths = [0usize; 7];
        for row in &rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        if widths.iter().sum::<usize>().saturating_mul(rows.len()) > MAX_ALIGNED {
            widths = [0; 7];
        }
        for row in &rows {
            let mut line = String::new();
            for (cell, width) in row.iter().zip(widths) {
                line.push_str(cell);
                // Not `{cell:<width$}`: it panics for a width over 65535.
                let padding = width.saturating_sub(cell.chars().count()) + 2;
                line.extend(std::iter::repeat_n(' ', padding));
            }
            let _ = writeln!(out, "{}", line.trim_end());
        }
        let mut summaries: Vec<(&str, &str)> = (report.findings.iter())
            .filter_map(|m| Some((m.id.as_str(), m.summary.as_deref()?)))
            .collect();
        summaries.sort_unstable();
        summaries.dedup();
        if !summaries.is_empty() {
            out.push('\n');
            for (id, summary) in summaries {
                let _ = writeln!(out, "{id}: {}", escape_for_log_line(summary));
            }
        }
    }
    let groups = not_checked_groups(report);
    if !groups.is_empty() {
        out.push('\n');
    }
    for NotCheckedGroup {
        reason,
        shown,
        rest,
    } in groups
    {
        for (label, count) in shown {
            let _ = writeln!(
                out,
                "not checked: {}{} - {reason}",
                escape_for_log_line(&label),
                count_suffix(count)
            );
        }
        if rest > 0 {
            let _ = writeln!(
                out,
                "not checked: {} - {reason} (--format json lists all)",
                more(rest)
            );
        }
    }
    let _ = writeln!(out, "\nSummary: {}", report.summary_line());
    out
}

mod markdown;
#[cfg(test)]
mod tests;
