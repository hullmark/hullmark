# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cargo workspace skeleton: `hullmark-core` library, `hullmark` command-line tool and a placeholder `hullmark-wasm` crate.
- Command-line skeleton: placeholder subcommands `check`, `sbom`, `vulns` and `init`; global options `--format <table|json|markdown>`, `--offline`, `--cache-dir`, `--config`, `--no-color` (and the `NO_COLOR` environment variable), `-q/--quiet` and `-v/--verbose`.
- Documented exit codes (0 ok, 1 findings, 2 usage or configuration error, 3 network or I/O error) in `docs/exit-codes.md`. Errors are printed with a hint, and control and invisible characters from files are escaped.
- `hullmark` reads `hullmark.toml` from the current directory, or the file passed with `--config`; command-line flags take precedence over the file. See `docs/configuration.md`.
- `--version` shows the commit and the commit date.
- Core library: an error type and reading of the optional `hullmark.toml` configuration file (`format`, `offline`, `cache_dir`). Unknown keys, files over 1 MiB, files that are not regular files, and a `cache_dir` that is absolute or contains `..` are rejected; a relative `cache_dir` is resolved against the directory of the file. Error messages escape control characters taken from the file.
- Core library: an internal SBOM model (components with name, version, package URL, ecosystem, licenses, hashes and a direct/transitive flag) with deterministic sorting.
- Core library: a package URL (purl) parser that normalises purls to their canonical form, following ECMA-427 and the purl type definitions (for example PyPI and Composer names are lowercased, npm and Go names keep their case). Package URLs longer than 4096 bytes (also after encoding), with more than 32 qualifiers, with control, bidirectional or invisible characters, or with an encoded `/` inside a path segment are rejected.
- Core library: reading of CycloneDX JSON (1.4 to 1.7) SBOMs into the internal model, with the format detected from the content; CycloneDX XML, SPDX tag-value and other formats are reported as unsupported. Invalid package URLs, components without a name, over-long fields, versions that differ from the package URL, and more than 64 licenses or hashes per component are reported as warnings; components of type `file` are skipped. Direct dependencies are marked when the SBOM's dependency graph says so. Components are read as a stream and the data kept is charged to a 128 MiB budget; with hostile inputs up to 50 MiB, peak memory stayed below the input size plus 130 MB. Documents over 50 MiB, with more than 250,000 components (counting every list entry), more than 2,500,000 dependency references or 250,000 direct dependencies, components nested deeper than 32 levels, or more data to keep than the budget (about 85,000 to 190,000 components, depending on their content) are rejected, and so are documents that repeat a key in a component, in an entry of `dependencies` or at the top level. A UTF-8 byte order mark is ignored.
- Core library: reading of SPDX JSON (2.2 and 2.3) SBOMs with the same limits, warnings and memory budget. Each package becomes a component, except the packages the document describes (the product or the scanned directory); the package URL is the first external reference of type `purl` (a warning names further different ones); `licenseConcluded` and `licenseDeclared` are kept unless `NOASSERTION` or `NONE`; checksums become hashes. Direct dependencies come from `DEPENDS_ON` and `DEPENDENCY_OF` relationships of the only described package; `CONTAINS` is not a dependency. Relationships count towards the dependency reference limit; repeated keys in a package, a relationship or at the top level are rejected; SPDX 3 and tag-value documents are reported as unsupported.
- README, contributing guide, security policy and this changelog.
- Continuous integration (formatting, clippy, tests, MSRV 1.98 check, wasm32 build, cargo-deny and cargo-audit) and a dependency policy in `deny.toml`: permissive licenses only, crates.io as the only source, advisories and yanked crates fail the check. Dependabot proposes weekly Cargo and GitHub Actions updates.
