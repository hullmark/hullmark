//! Command-line entry point for Hullmark.

use clap::Parser;

/// Helps small software and device makers prepare for the EU Cyber
/// Resilience Act. A tool, not legal advice or certification.
#[derive(Debug, Parser)]
#[command(name = "hullmark", version = hullmark_core::VERSION)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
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
    fn version_flag_is_accepted() {
        let err = Cli::command()
            .try_get_matches_from(["hullmark", "--version"])
            .expect_err("--version exits early");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(hullmark_core::VERSION));
    }
}
