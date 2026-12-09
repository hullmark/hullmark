//! `hullmark vulns`: known vulnerabilities of the components of an SBOM,
//! from OSV, with CISA KEV flags.

use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use clap::{Args, ValueEnum};
use hullmark_core::kev;
use hullmark_core::net::{Client, cache_warnings};
use hullmark_core::osv::{self, Options, SkipReason};
use hullmark_core::sbom::Sbom;
use hullmark_core::vulns::{
    FailOn, Kev, KevState, Level, Match, NotChecked, REASONS, Verdict, VulnReport, reason_text,
};
use hullmark_core::{OutputFormat, escape_for_log_line, escape_for_terminal};

use crate::error::{CliError, Exit};
use crate::net;
use crate::sbom::{SizeArg, emit};
use crate::settings::{Settings, Verbosity};
use crate::syft;

/// Components listed per reason they were not checked; the product is
/// always listed in full, JSON lists everything.
const NOT_CHECKED_SHOWN: usize = 20;

#[derive(Debug, Args)]
pub struct VulnsArgs {
    /// SBOM file (CycloneDX or SPDX JSON), or a directory to scan with Syft
    #[arg(value_name = "PATH")]
    target: PathBuf,

    /// Exit with 1 if a vulnerability is at least this severe, or is known
    /// to be exploited (CISA KEV); may be repeated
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
    Kev,
}

impl From<FailOnArg> for FailOn {
    fn from(arg: FailOnArg) -> Self {
        match arg {
            FailOnArg::Critical => Self::Critical,
            FailOnArg::High => Self::High,
            FailOnArg::Medium => Self::Medium,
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
    let sbom = load(args, settings)?;
    let output = check(&net::client(settings), &sbom, args, settings)?;
    for line in &output.stderr {
        eprintln!("{line}");
    }
    emit(output.stdout.as_bytes())?;
    output.exit
}

/// Reads the SBOM file, or generates an SBOM for a directory with Syft.
fn load(args: &VulnsArgs, settings: &Settings) -> Result<Sbom, CliError> {
    let limits = args.size.limits();
    let (sbom, warnings) = if args.target.is_dir() {
        let exe = syft::find().ok_or(CliError::ToolNotFound("syft"))?;
        let bytes = syft::scan(
            &exe,
            &args.target,
            settings.offline,
            limits.max_bytes,
            syft::timeout(),
        )?;
        Sbom::from_json_bytes_with_limits(&bytes, &limits)?
    } else {
        Sbom::read_file(&args.target, &limits)?
    };
    if settings.verbosity != Verbosity::Quiet {
        // Escaped by the reader; they start with fixed text.
        for warning in &warnings {
            eprintln!("warning: {warning}");
        }
    }
    Ok(sbom)
}

/// Looks up `sbom` in OSV and KEV through `client` and renders the result.
/// A KEV catalog that cannot be fetched or read only turns the KEV flags
/// off, with a warning.
fn check(
    client: &Client,
    sbom: &Sbom,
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
            warnings.extend(cache_warnings(
                "www.cisa.gov",
                fetched,
                settings.offline_source,
            ));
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
    let mut result = VulnReport::build(sbom, &report, kev);
    // Warnings about the KEV catalog are part of the report, like those
    // about OSV.
    result.warnings.extend(warnings);
    let mut stderr: Vec<String> = (result.warnings.iter())
        .map(|w| format!("warning: {}", escape_for_log_line(w)))
        .collect();
    let t = &result.summary;
    // The product itself is expected not to be checked: it is listed in
    // the output, but alone it is no reason for a warning.
    let skipped = (result.not_checked.iter()).any(|n| n.reason != SkipReason::Product);
    if t.checked == 0 || skipped {
        stderr.push(format!(
            "warning: {} of {} components checked; not checked: {}",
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
    if settings.verbosity != Verbosity::Quiet {
        if matches!(settings.format, OutputFormat::Json | OutputFormat::Sarif) {
            stderr.push(format!("summary: {}", result.summary_line()));
        }
        let levels = fail_on.iter().any(|f| *f != FailOn::Kev);
        let unknown = result.summary.unknown;
        if levels && unknown > 0 {
            let s = if unknown == 1 { "" } else { "s" };
            stderr.push(format!(
                "note: {unknown} OSV record{s} with unknown severity (no CVSS v3 vector) not counted for --fail-on; review them"
            ));
        }
    }
    let verdict = result.verdict(&fail_on);
    if verdict == Verdict::Fail && fail_on.contains(&FailOn::Kev) && !result.kev.available {
        stderr.push(
            "warning: --fail-on kev could not be checked (CISA KEV unavailable); exiting with 1 because another threshold is reached".to_owned(),
        );
    }
    let exit = if !fail_on.is_empty() && result.summary.checked == 0 {
        Err(CliError::NothingChecked)
    } else {
        match verdict {
            Verdict::Pass => Ok(Exit::Ok),
            Verdict::Fail => Ok(Exit::Findings),
            Verdict::KevUnavailable => Err(CliError::KevUnavailable),
        }
    };
    Ok(Output {
        stdout,
        stderr,
        exit,
    })
}

/// The number of components not checked per reason, such as `1 (the
/// product this SBOM describes), 2 (no package URL)`, or `none`.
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
        "none".to_owned()
    } else {
        counts.join(", ")
    }
}

/// The SBOM (or scanned directory) as a relative URI reference for SARIF,
/// without the paths of this machine: a relative path as given, an
/// absolute path relative to the current directory if it lies below it;
/// only the last component if the path is outside the current directory,
/// contains `..` or has more than two segments (with the current directory
/// `/` or a home directory, more would reveal the machine's layout). Each segment is percent-encoded,
/// except for unreserved characters (RFC 3986), and joined with `/`.
fn artifact_uri(path: &Path) -> String {
    let cwd = std::env::current_dir().ok();
    let relative = match cwd.as_deref().and_then(|cwd| path.strip_prefix(cwd).ok()) {
        Some(inside) => inside,
        None if path.is_absolute() => path.file_name().map_or(Path::new(""), Path::new),
        None => path,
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
    if segments.iter().any(|s| s == "..") || segments.len() > 2 {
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

/// The distinct names and versions of the components of `m`.
pub(crate) fn names_and_versions(m: &Match) -> (Vec<&str>, Vec<&str>) {
    let mut names: Vec<&str> = m.components.iter().map(|c| c.name.as_str()).collect();
    let mut versions: Vec<&str> = (m.components.iter())
        .filter_map(|c| c.version.as_deref())
        .collect();
    for list in [&mut names, &mut versions] {
        list.sort_unstable();
        list.dedup();
    }
    (names, versions)
}

/// The severity cell: `high 7.2`, `unknown (CVSS 4.0)` or `unknown`.
/// Only fixed text and checked CVSS versions.
pub(crate) fn severity_cell(m: &Match) -> String {
    let s = &m.severity;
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

/// The components that were not checked, grouped by reason, in a fixed
/// order: each as `(label, reason)`, and the number not listed per reason.
pub(crate) fn not_checked_groups(
    report: &VulnReport,
) -> Vec<(&'static str, Vec<&NotChecked>, usize)> {
    REASONS
        .into_iter()
        .filter_map(|reason| {
            let all: Vec<&NotChecked> = (report.not_checked.iter())
                .filter(|n| n.reason == reason)
                .collect();
            let first = all.first()?;
            let shown = if reason == SkipReason::Product {
                all.len()
            } else {
                all.len().min(NOT_CHECKED_SHOWN)
            };
            Some((first.message, all[..shown].to_vec(), all.len() - shown))
        })
        .collect()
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
        rows.push([
            list(names, escape_for_log_line),
            list(versions, escape_for_log_line),
            id_cell(m),
            list(m.aliases.iter().map(String::as_str), str::to_owned),
            severity_cell(m),
            kev_cell(m).to_owned(),
            list(
                m.fixed_versions.iter().map(String::as_str),
                escape_for_log_line,
            ),
        ]);
    }
    if report.findings.is_empty() {
        if report.summary.checked > 0 {
            out.push_str("No known vulnerabilities in the checked components.\n");
        }
    } else {
        let mut widths = [0usize; 7];
        for row in &rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        for row in &rows {
            let mut line = String::new();
            for (cell, width) in row.iter().zip(widths) {
                let _ = write!(line, "{cell:<width$}  ");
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
    for (reason, shown, rest) in groups {
        for n in shown {
            let _ = writeln!(
                out,
                "not checked: {} - {reason}",
                escape_for_log_line(&n.label())
            );
        }
        if rest > 0 {
            let _ = writeln!(
                out,
                "not checked: {rest} more - {reason} (--format json lists all)"
            );
        }
    }
    let _ = writeln!(out, "\nSummary: {}", report.summary_line());
    out
}

mod markdown;
#[cfg(test)]
mod tests;
