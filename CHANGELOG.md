# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

First release. Hullmark helps small software and device makers prepare for the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847). It is a tool, not legal advice and not a certification.

### Added

- `hullmark sbom generate` creates a CycloneDX JSON SBOM for a directory with [Syft](https://github.com/anchore/syft). Syft must be installed separately; hullmark never downloads it.
- `hullmark sbom inspect` summarises a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM: components per ecosystem, missing package URLs, versions and licenses, and the number of direct dependencies if it can be determined. Output as a table, JSON or Markdown. SBOMs over 50 MiB are rejected unless `--max-size` is raised.
- `hullmark vulns` checks the components of an SBOM, or of a directory through Syft, for known vulnerabilities in [OSV](https://osv.dev). It lists severity and fixed versions, and the components it could not check with the reason. Output as a table, JSON, Markdown or SARIF.
- `vulns` flags vulnerabilities in the CISA Known Exploited Vulnerabilities (KEV) catalog. It warns when CVE IDs disappear from the catalog between downloads; if many are missing, the entries of the cached copy stay in use for at least 3 days, unless the IDs come back.
- `vulns --fail-on critical|high|medium|kev` exits with 1 when a threshold is reached, for CI jobs. `--format sarif` writes SARIF 2.1.0 for GitHub code scanning.
- Limits of `vulns`: CVSS v4 scores are not computed (records without a CVSS v3 vector have the severity `unknown`), records that are aliases of each other are not merged, and Linux distribution packages (`deb`, `rpm`, `apk`) are not checked.
- `hullmark init` drafts `SECURITY.md`, `.well-known/security.txt` (RFC 9116) and a support period section for the README. Missing values are marked `[REPLACE: ...]`, and `--dry-run` shows the changes as a diff. The drafts do not by themselves meet the CRA: review them before you publish.
- `hullmark check` runs a CRA readiness checklist that supports self-assessment. It asks about your product, checks a few files in the project and writes a score, the gaps and what to do about them to `CRA-READINESS.md`, with references to the Regulation. Output as text or Markdown; JSON is not supported yet.
- For CI, `check` reads the answers from a file (`--answers`; `--init-answers` writes a template) and `--fail-under N` exits with 1 below a score. `--rules-dir` adds or replaces rules.
- Network use: only `vulns` sends requests, to OSV (package URLs with name and version, including internal packages) and CISA. There is no telemetry. Responses are cached for 24 hours, and `--offline` uses only the cache. Syft can use the network itself; see `docs/privacy.md`.
- Optional configuration file `hullmark.toml` for the output format and offline mode, and documented exit codes: 0 success, 1 findings, 2 usage or configuration error, 3 network or I/O error.
- Text from SBOMs, configuration files, rule files and online services is escaped before it is printed, so it cannot control the terminal or add commands to CI logs (GitHub Actions, Azure Pipelines, TeamCity). Existing output files are replaced only with `--force`.
- Binaries for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows (x86_64), each with a CycloneDX SBOM, plus SHA-256 checksums and GitHub build provenance attestations. `docs/releasing.md` shows how to verify a download.
- Guides: a CRA FAQ for small makers (`docs/cra-faq.md`) and using hullmark in CI (`docs/ci.md`).
