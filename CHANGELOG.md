# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

First release. Hullmark helps small software and device makers prepare for the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847). It is a tool, not legal advice and not a certification.

### Added

- `hullmark sbom generate` creates a CycloneDX JSON SBOM for a directory with [Syft](https://github.com/anchore/syft). Syft must be installed separately; Hullmark never downloads it.
- `sbom generate`, and `vulns` with a directory, warn about projects whose dependencies Syft cannot see because they have no lock file, such as an Android app without `gradle.lockfile`. The JSON, Markdown and SARIF reports of `vulns` include the warning. A note says that npm development dependencies are left out by default, and that Syft can miss run-time dependencies in Yarn workspaces.
- `hullmark sbom inspect` summarises a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM: components per ecosystem, missing package URLs, versions and licenses, and the number of direct dependencies if it can be determined. Components that a CycloneDX SBOM lists inside the product (`metadata.component.components`) are included, also in `vulns`. Output as a table, JSON or Markdown. SBOMs over 50 MiB are rejected unless `--max-size` is raised.
- `hullmark vulns` checks the components of an SBOM, or of a directory through Syft, for known vulnerabilities in [OSV](https://osv.dev). It lists severity and fixed versions, and the components it could not check with the reason. Records of malicious packages (`MAL-*`) count as critical. Up to 25 package URLs that OSV rejects are left out and listed; the others are still checked. Output as a table, JSON, Markdown or SARIF.
- `vulns` flags vulnerabilities in the CISA Known Exploited Vulnerabilities (KEV) catalog. It warns when entries disappear from the catalog between downloads. If many are missing, it uses the new and the cached catalog together for at least 3 days, or until the entries return.
- `vulns --fail-on critical|high|medium|unknown|kev` exits with 1 when a threshold is reached, for CI jobs. `--format sarif` writes SARIF 2.1.0 for GitHub code scanning.
- Limits of `vulns`: CVSS v4 scores are not computed. Records without a valid CVSS v3 vector, such as those for the Go standard library, have the severity `unknown` and count only for `--fail-on unknown`. The same vulnerability can be listed more than once if several databases describe it. Linux distribution packages (`deb`, `rpm`, `apk`), GitHub Actions and some other package types are not checked yet; the report lists them with the reason. A report that would hold more than 64 MiB of data is an error (exit code 3), not a shortened report.
- `hullmark init` drafts `SECURITY.md` and `.well-known/security.txt` (RFC 9116), and prints a support period section for the README. Missing values are marked `[REPLACE: ...]`, and `--dry-run` shows the changes as a diff. `init` warns if there is already a `SECURITY.md` in `.github/` or `docs/`, or a `security.txt` in the project directory itself, `public/.well-known/` or `static/.well-known/`. Review the drafts before you publish them; they do not by themselves meet the CRA.
- `hullmark check` runs a CRA readiness checklist that supports self-assessment. It asks about your product, checks a few files in the project and writes a score, the gaps and what to do about them to `CRA-READINESS.md`, with references to the Regulation. An SBOM counts if Hullmark can read it and it lists at least one component besides the product; SBOMs in formats it recognises but does not read count with a note that their content was not checked. Output as text or Markdown; JSON is not supported yet.
- The checklist covers only the duties of manufacturers. If you answer that you are an importer, a distributor or an open-source software steward, the `check` report says next to the score that this role has other duties, and names the articles. For important and critical products it names the conformity assessment procedures of Article 32. Rules from `--rules-dir` can have such notes too.
- For CI, `check` reads the answers from a file (`--answers`; `--init-answers` writes a template) and `--fail-under N` exits with 1 below a score. `--rules-dir` adds or replaces rules.
- `hullmark deadlines` calculates the reporting deadlines of CRA Article 14 for an actively exploited vulnerability or a severe incident from the times you enter: early warning (24 hours), notification (72 hours) and final report (14 days or one month). The dates are not moved for weekends or public holidays. Output as a table, JSON or Markdown.
- Network use: only `vulns` sends requests, to OSV (package URLs with name and version, also those of your internal packages) and CISA. There is no telemetry. Package URLs that look like a local path or a URL instead of a published package are not sent. Responses are cached for 24 hours, and `--offline` uses only the cache. Syft can use the network itself; see `docs/privacy.md`.
- Optional configuration file `hullmark.toml` for the output format and offline mode, and documented exit codes: 0 success, 1 findings, 2 usage or configuration error, 3 network or I/O error.
- Text from SBOMs, configuration files, rule files and online services is escaped before it is printed, to keep it from controlling the terminal or adding commands to CI logs (GitHub Actions, Azure Pipelines, TeamCity).
- Text in the names, versions and package URLs of an SBOM that looks like a local path or an address, which can hold a password, is left out of tables, Markdown, SARIF and warnings. The JSON output of `vulns` keeps it, except in warnings.
- Existing output files are replaced only with `--force`.
- Binaries for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows (x86_64), each with a CycloneDX SBOM, plus SHA-256 checksums and GitHub build provenance attestations. `docs/releasing.md` shows how to verify a download.
- Guides: a CRA FAQ for small makers (`docs/cra-faq.md`) and using Hullmark in CI (`docs/ci.md`).
