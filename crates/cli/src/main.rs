//! Command-line entry point for Hullmark.

// `eprintln!` panics if standard error is closed; `stderr::line` does not.
#![deny(clippy::print_stderr)]

mod check;
mod deadlines;
mod diff;
mod error;
mod gaps;
mod generate;
mod init;
mod net;
mod sbom;
mod settings;
mod stderr;
mod syft;
mod vulns;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use hullmark_core::{Config, OutputFormat, escape_for_terminal};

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
    /// Run the CRA readiness checklist for a project and write CRA-READINESS.md
    Check(check::CheckArgs),
    /// Generate or inspect a software bill of materials (SBOM)
    #[command(subcommand)]
    Sbom(sbom::SbomCommand),
    /// Check SBOM components for known vulnerabilities (OSV, with CISA KEV flags)
    Vulns(vulns::VulnsArgs),
    /// Create draft SECURITY.md and .well-known/security.txt files
    Init(init::InitArgs),
    /// Calculate the reporting deadlines of CRA Article 14
    Deadlines(deadlines::DeadlinesArgs),
}

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Check(_) => "check",
            Self::Sbom(sbom::SbomCommand::Generate(_)) => "sbom generate",
            Self::Sbom(sbom::SbomCommand::Inspect(_)) => "sbom inspect",
            Self::Vulns(_) => "vulns",
            Self::Init(_) => "init",
            Self::Deadlines(_) => "deadlines",
        }
    }
}

/// Options accepted by every subcommand.
#[derive(Debug, Default, Args)]
#[command(next_help_heading = "Global options")]
struct GlobalArgs {
    /// Output format (sarif: only `vulns`; json: not `check`) [default: table]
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

    /// Print only results, warnings and errors
    #[arg(short, long, global = true)]
    quiet: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Table,
    Json,
    Markdown,
    Sarif,
}

impl From<FormatArg> for OutputFormat {
    fn from(arg: FormatArg) -> Self {
        match arg {
            FormatArg::Table => Self::Table,
            FormatArg::Json => Self::Json,
            FormatArg::Markdown => Self::Markdown,
            FormatArg::Sarif => Self::Sarif,
        }
    }
}

/// Stack of the thread that does the work. The parser limits the length of
/// a dotted key and the depth of inline tables to 80 each, but together
/// they give values more than 6000 levels deep, which are read and freed
/// recursively. That takes up to 32 MiB in a debug build; the main thread
/// has 8 MiB on Linux and 1 MiB on Windows.
const STACK_SIZE: usize = 64 * 1024 * 1024;

fn main() -> ExitCode {
    let worker = std::thread::Builder::new()
        // Panic messages name the thread.
        .name("main".to_owned())
        .stack_size(STACK_SIZE)
        .spawn(run_program);
    match worker {
        Ok(worker) => worker
            .join()
            // The panic was already reported in the thread.
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        // For example, under a tight memory limit. Only extremely nested
        // files need the larger stack.
        Err(_) => run_program(),
    }
}

fn run_program() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if let Err(err) = check_arguments(&args) {
        stderr::line(err.report().trim_end());
        return err.exit().into();
    }
    let no_color_env = std::env::var_os("NO_COLOR");
    match parse(args, no_color_env.as_deref()) {
        Ok(cli) => match run(&cli) {
            Ok(exit) => exit.into(),
            Err(err) => {
                stderr::line(err.report().trim_end());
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

/// Longest start of a rejected argument quoted in the error, in characters.
const MAX_QUOTED_ARGUMENT: usize = 40;

/// Rejects arguments that [`escape_for_terminal`] would change, because
/// clap prints arguments in its error messages as they are: control,
/// bidirectional and invisible characters, line and paragraph separators,
/// and CI service message markers (`##[`, `##vso[`, ...). The program
/// name is not checked: clap is given a fixed one. Arguments that are not
/// valid UTF-8 are checked after lossy conversion and left to clap.
fn check_arguments(args: &[OsString]) -> Result<(), CliError> {
    for (position, arg) in args.iter().enumerate().skip(1) {
        let text = arg.to_string_lossy();
        if escape_for_terminal(&text) != text {
            let mut start: String = text.chars().take(MAX_QUOTED_ARGUMENT).collect();
            if start.len() < text.len() {
                start.push_str("...");
            }
            return Err(CliError::UnsafeArgument { position, start });
        }
    }
    Ok(())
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
    // A fixed name, so that clap does not print the name the program was
    // started with (`argv[0]`), which is not checked.
    let matches = Cli::command()
        .bin_name("hullmark")
        .color(choice)
        .try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}

fn run(cli: &Cli) -> Result<Exit, CliError> {
    let file = match &cli.global.config {
        Some(path) => Config::load(path)?,
        // An empty path means the current directory.
        None => Config::discover_in(Path::new(""))?.unwrap_or_default(),
    };
    let settings = settings::resolve(&cli.global, &file)?;
    if settings.format == OutputFormat::Sarif && !matches!(cli.command, Command::Vulns(_)) {
        return Err(CliError::FormatNotSupported(cli.command.name(), "sarif"));
    }
    match &cli.command {
        Command::Check(args) => check::run(args, &settings),
        Command::Sbom(command) => sbom::run(command, &settings).map(|()| Exit::Ok),
        Command::Init(args) => init::run(args, &settings).map(|()| Exit::Ok),
        Command::Vulns(args) => vulns::run(args, &settings),
        Command::Deadlines(args) => deadlines::run(args, &settings).map(|()| Exit::Ok),
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, check_arguments, escape_for_terminal};
    use crate::error::{CliError, Exit};
    use clap::CommandFactory;
    use std::ffi::OsString;

    fn check(args: &[&str]) -> Result<(), CliError> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        check_arguments(&args)
    }

    #[test]
    fn arguments_with_unsafe_characters_are_rejected() {
        let unsafe_args = [
            "\n::error::injected",
            "a\rb",
            "\u{1b}[2J",
            "\u{7f}",
            "\u{9b}31m",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
            "\u{202e}gnp.exe",
            "\u{2066}x\u{2069}",
            "\u{200f}",
            "\u{61c}",
            "\u{200b}",
            "\u{e0041}",
            "\u{fe0f}",
            "x ##[error]y",
            "##vso[task.setvariable]",
            "##TeamCity[x",
        ];
        for arg in unsafe_args {
            for args in [
                vec!["hullmark", arg],
                vec!["hullmark", "sbom", "inspect", arg],
                vec!["hullmark", "--config", "--", arg],
            ] {
                let err = check(&args).unwrap_err();
                assert_eq!(err.exit(), Exit::Usage);
                let report = err.report();
                assert_eq!(report.lines().count(), 2, "{report:?}");
                for line in report.lines() {
                    assert_eq!(escape_for_terminal(line), line, "{report:?}");
                }
                assert!(report.contains(&format!("argument {}", args.len() - 1)));
            }
        }
    }

    #[test]
    fn ordinary_arguments_are_accepted() {
        let args = [
            "hullmark",
            "sbom",
            "inspect",
            "caf\u{e9} \u{1f600}.json",
            "--format=json",
        ];
        assert!(check(&args).is_ok());
        // Emoji sequences with a zero width joiner or a variation selector
        // are invisible characters too, and are rejected.
        assert!(check(&["hullmark", "\u{1f469}\u{200d}\u{1f4bb}.json"]).is_err());
        assert!(check(&["hullmark", "\u{2764}\u{fe0f}.json"]).is_err());
        assert!(check(&["hullmark", "a#[b", "##x", "a::b"]).is_ok());
        // The program name is not checked; clap gets a fixed one.
        assert!(check(&["a\nb", "check"]).is_ok());
    }

    #[test]
    fn long_arguments_are_quoted_shortened() {
        let arg = format!("\n{}", "x".repeat(10_000));
        let report = check(&["hullmark", &arg]).unwrap_err().report();
        assert!(report.len() < 400, "{}", report.len());
        assert!(report.contains("\\nxxx"), "{report}");
        assert!(report.contains("..."), "{report}");
    }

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
            "deadlines",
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
}
