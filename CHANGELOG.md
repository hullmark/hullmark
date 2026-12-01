# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cargo workspace skeleton: `hullmark-core` library, `hullmark` command-line tool (`--help` and `--version` only) and a placeholder `hullmark-wasm` crate.
- Core library: an error type and parsing of the optional `hullmark.toml` configuration file (`format`, `offline`, `cache_dir`); unknown keys and files over 1 MiB are rejected.
- README, contributing guide, security policy and this changelog.
- Continuous integration (formatting, clippy, tests, MSRV 1.98 check, wasm32 build, cargo-deny and cargo-audit) and a dependency policy in `deny.toml`: permissive licenses only, crates.io as the only source, advisories and yanked crates fail the check. Dependabot proposes weekly Cargo and GitHub Actions updates.
