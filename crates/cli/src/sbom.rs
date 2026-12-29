//! `hullmark sbom generate` and `hullmark sbom inspect`.

use std::fmt::Write as _;
use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use hullmark_core::sbom::{Examples, Limits, MAX_SBOM_SIZE, Sbom, Summary};
use hullmark_core::{OutputFormat, escape_for_log_line, escape_for_markdown};

use crate::error::CliError;
use crate::generate::{GenerateArgs, generate};
use crate::settings::Settings;

const MIB: usize = 1024 * 1024;
const _: () = assert!(MAX_SBOM_SIZE / MIB <= u16::MAX as usize);
/// The default `--max-size`: [`MAX_SBOM_SIZE`] in MiB; the assertion above
/// makes the conversion lossless.
const DEFAULT_MAX_MIB: u16 = (MAX_SBOM_SIZE / MIB) as u16;

#[derive(Debug, Subcommand)]
pub enum SbomCommand {
    /// Generate a CycloneDX JSON SBOM for a directory with Syft (if installed)
    Generate(GenerateArgs),
    /// Summarise an SBOM file: ecosystems, components without a package URL,
    /// version or license, direct dependencies
    Inspect(InspectArgs),
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) file
    #[arg(value_name = "FILE")]
    file: PathBuf,

    #[command(flatten)]
    size: SizeArg,
}

#[derive(Debug, Args)]
pub struct SizeArg {
    /// Largest SBOM to read, in MiB
    #[arg(long, value_name = "MIB", default_value_t = DEFAULT_MAX_MIB,
          value_parser = clap::value_parser!(u16).range(1..))]
    max_size: u16,
}

impl SizeArg {
    pub fn limits(&self) -> Limits {
        Limits {
            max_bytes: usize::from(self.max_size).saturating_mul(MIB),
            ..Limits::default()
        }
    }
}

/// Runs an `sbom` subcommand.
pub fn run(command: &SbomCommand, settings: &Settings) -> Result<(), CliError> {
    match command {
        SbomCommand::Generate(args) => generate(args, settings),
        SbomCommand::Inspect(args) => inspect(args, settings),
    }
}

fn inspect(args: &InspectArgs, settings: &Settings) -> Result<(), CliError> {
    let (sbom, warnings) = Sbom::read_file(&args.file, &args.size.limits())?;
    let summary = Summary::new(&sbom, &warnings);
    let text = match settings.format {
        OutputFormat::Table => table(&summary),
        OutputFormat::Json => summary.to_json(),
        OutputFormat::Markdown => markdown(&summary),
        OutputFormat::Sarif => return Err(CliError::FormatNotSupported("sbom inspect", "sarif")),
    };
    emit(text.as_bytes())
}

/// Writes to standard output; a closed pipe (`| head`) is not an error.
pub fn emit(bytes: &[u8]) -> Result<(), CliError> {
    match io::stdout().lock().write_all(bytes) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(CliError::Write {
            path: None,
            source: e,
        }),
        _ => Ok(()),
    }
}

fn format_name(summary: &Summary) -> String {
    match (summary.format, summary.format_version) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        _ => "unknown".to_owned(),
    }
}

fn direct(summary: &Summary) -> String {
    match summary.direct_dependencies {
        Some(n) if summary.direct_dependencies_estimated => {
            format!("{n} (estimated from the dependency graph)")
        }
        Some(n) => n.to_string(),
        None => "unknown".to_owned(),
    }
}

/// The key figures. Values are counts or names we choose; nothing from
/// the SBOM, so they need no escaping.
fn rows(s: &Summary) -> [(&'static str, String); 6] {
    [
        ("Format", format_name(s)),
        ("Components", s.components.to_string()),
        ("Direct dependencies", direct(s)),
        ("Without a package URL", s.without_purl.count.to_string()),
        ("Without a version", s.without_version.count.to_string()),
        ("Without a license", s.without_license.count.to_string()),
    ]
}

fn ecosystem(name: Option<&str>) -> &str {
    name.unwrap_or("(no package URL)")
}

/// The summary as plain text. Text from the SBOM is escaped.
fn table(s: &Summary) -> String {
    let mut out = String::new();
    for (key, value) in rows(s) {
        let _ = writeln!(out, "{:<22} {value}", format!("{key}:"));
    }
    if !s.ecosystems.is_empty() {
        let width = s
            .ecosystems
            .iter()
            .map(|e| ecosystem(e.ecosystem.as_deref()).len())
            .max()
            .unwrap_or(0)
            .max("Ecosystem".len());
        let _ = writeln!(out, "\n{:<width$}  Components", "Ecosystem");
        for e in &s.ecosystems {
            let name = ecosystem(e.ecosystem.as_deref());
            let _ = writeln!(out, "{name:<width$}  {:>10}", e.components);
        }
    }
    for (title, examples) in [
        ("Components without a package URL", &s.without_purl),
        ("Components without a version", &s.without_version),
    ] {
        if examples.count > 0 {
            let _ = writeln!(out, "\n{title}:");
            for name in &examples.names {
                let _ = writeln!(out, "  {}", escape_for_log_line(name));
            }
            more(&mut out, examples, "  ");
        }
    }
    if !s.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings:");
        for warning in &s.warnings {
            // Escaped by the reader; starts with fixed text.
            let _ = writeln!(out, "  {warning}");
        }
    }
    out
}

/// The summary as Markdown. Text from the SBOM is escaped for Markdown.
fn markdown(s: &Summary) -> String {
    let mut out = String::from("## SBOM summary\n\n| Item | Value |\n|---|---|\n");
    for (key, value) in rows(s) {
        let _ = writeln!(out, "| {key} | {} |", value);
    }
    if !s.ecosystems.is_empty() {
        out.push_str("\n### Ecosystems\n\n| Ecosystem | Components |\n|---|---:|\n");
        for e in &s.ecosystems {
            let name = escape_for_markdown(ecosystem(e.ecosystem.as_deref()));
            let _ = writeln!(out, "| {name} | {} |", e.components);
        }
    }
    for (title, examples) in [
        ("Components without a package URL", &s.without_purl),
        ("Components without a version", &s.without_version),
    ] {
        if examples.count > 0 {
            let _ = writeln!(out, "\n### {title}\n");
            for name in &examples.names {
                let _ = writeln!(out, "- {}", escape_for_markdown(name));
            }
            more(&mut out, examples, "- ");
        }
    }
    if !s.warnings.is_empty() {
        out.push_str("\n### Warnings\n\n");
        for warning in &s.warnings {
            let _ = writeln!(out, "- {}", escape_for_markdown(warning));
        }
    }
    out
}

fn more(out: &mut String, examples: &Examples, prefix: &str) {
    let rest = examples.count - examples.names.len();
    if rest > 0 {
        let _ = writeln!(out, "{prefix}... and {rest} more");
    }
}
