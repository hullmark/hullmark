//! Command-line entry point for Hullmark.

mod diff;
mod error;
mod generate;
mod init;
mod net;
mod sbom;
mod settings;
mod syft;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use hullmark_core::{Config, OutputFormat};

use crate::error::{CliError, Exit};

/// `<version> (<commit> <commit date>)`; see `build.rs`.
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("HULLMARK_COMMIT"),
    " ",
    env!("HULLMARK_COMMIT_DATE"),
    ")"
);

/// Helps small software and device makers prepare for the EU Cyber
/// Resilience Act. A tool, not legal advice or certification.
#[derive(Debug, Parser)]
#[command(name = "hullmark", version = VERSION, arg_required_else_help = true)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the CRA readiness checklist for a project (not implemented yet)
    Check,
    /// Generate or inspect a software bill of materials (SBOM)
    #[command(subcommand)]
    Sbom(sbom::SbomCommand),
    /// Check SBOM components for known vulnerabilities (not implemented yet)
    Vulns,
    /// Create draft SECURITY.md and .well-known/security.txt files
    Init(init::InitArgs),
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Sbom(_) => "sbom",
            Self::Vulns => "vulns",
            Self::Init(_) => "init",
        }
    }
}

/// Options accepted by every subcommand.
#[derive(Debug, Default, Args)]
#[command(next_help_heading = "Global options")]
struct GlobalArgs {
    /// Output format [default: table]
    #[arg(long, global = true, value_enum)]
    format: Option<FormatArg>,

    /// Never use the network; work only with local and cached data
    #[arg(long, global = true)]
    offline: bool,

    /// Directory for cached vulnerability data [default: the system cache directory]
    #[arg(long, global = true, value_name = "PATH")]
    cache_dir: Option<PathBuf>,

    /// Neither read nor write cached vulnerability data
    #[arg(long, global = true, conflicts_with_all = ["offline", "cache_dir"])]
    no_cache: bool,

    /// Configuration file [default: ./hullmark.toml if it exists]
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Disable colored output (also when NO_COLOR is set)
    #[arg(long, global = true)]
    no_color: bool,

    /// Print only results and errors
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,

    /// Print extra progress details
    #[arg(short, long, global = true)]
    verbose: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Table,
    Json,
    Markdown,
}

impl From<FormatArg> for OutputFormat {
    fn from(arg: FormatArg) -> Self {
        match arg {
            FormatArg::Table => Self::Table,
            FormatArg::Json => Self::Json,
            FormatArg::Markdown => Self::Markdown,
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let no_color_env = std::env::var_os("NO_COLOR");
    match parse(args, no_color_env.as_deref()) {
        Ok(cli) => match run(&cli, no_color_env.as_deref()) {
            Ok(()) => Exit::Ok.into(),
            Err(err) => {
                eprint!("{}", err.report());
                err.exit().into()
            }
        },
        Err(err) => {
            // Help and version go to stdout and exit with 0; parse errors
            // go to stderr and exit with 2. A closed stdout is not an error.
            let _ = err.print();
            if err.use_stderr() {
                Exit::Usage
            } else {
                Exit::Ok
            }
            .into()
        }
    }
}

/// Parses arguments. `--no-color` is looked up before parsing so that
/// clap's own help and error output respect it too.
fn parse(args: Vec<OsString>, no_color_env: Option<&OsStr>) -> Result<Cli, clap::Error> {
    let flag = args
        .iter()
        .skip(1)
        .take_while(|a| *a != "--")
        .any(|a| a == "--no-color");
    let choice = if settings::color_enabled(flag, no_color_env) {
        ColorChoice::Auto
    } else {
        ColorChoice::Never
    };
    let matches = Cli::command().color(choice).try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}

fn run(cli: &Cli, no_color_env: Option<&OsStr>) -> Result<(), CliError> {
    let file = match &cli.global.config {
        Some(path) => Config::load(path)?,
        // An empty path means the current directory.
        None => Config::discover_in(Path::new(""))?.unwrap_or_default(),
    };
    let settings = settings::resolve(&cli.global, &file, no_color_env)?;
    match &cli.command {
        Command::Sbom(command) => sbom::run(command, &settings),
        Command::Init(args) => init::run(args, &settings),
        other => Err(CliError::NotImplemented(other.name())),
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::CommandFactory;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_output() {
        let help = Cli::command().render_help().to_string();
        insta::assert_snapshot!(help);
    }

    #[test]
    fn subcommand_help_output() {
        for name in [
            "check",
            "sbom",
            "vulns",
            "init",
            "sbom generate",
            "sbom inspect",
        ] {
            let args = ["hullmark"]
                .into_iter()
                .chain(name.split(' '))
                .chain(["--help"]);
            let err = Cli::command().try_get_matches_from(args).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
            let snapshot = format!("help_{}", name.replace(' ', "_"));
            insta::assert_snapshot!(snapshot, err.to_string());
        }
    }

    #[test]
    fn quiet_and_verbose_conflict() {
        let err = Cli::command()
            .try_get_matches_from(["hullmark", "check", "-q", "-v"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn version_has_commit_and_date() {
        let version = Cli::command().render_version();
        let prefix = format!("hullmark {} (", env!("CARGO_PKG_VERSION"));
        let rest = version.strip_prefix(&prefix).unwrap();
        let (commit, date) = rest.strip_suffix(")\n").unwrap().split_once(' ').unwrap();
        assert!(commit == "unknown" || commit.len() == 12, "{version}");
        assert!(date == "unknown" || date.len() == 10, "{version}");
        assert_eq!(hullmark_core::VERSION, env!("CARGO_PKG_VERSION"));
    }
}
