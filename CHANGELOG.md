# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [0.1.1] - 2026-12-30

### Added

- A warning if a Go project is scanned without its compiled program: the SBOM then lacks the Go standard library, and `vulns` could report no known vulnerabilities without checking it. `vulns` also warns about an SBOM file that lists Go modules but not the standard library. Go programs that npm installs in `node_modules`, such as esbuild, do not count. The warnings are printed with `--quiet` too, and are in the JSON, Markdown and SARIF reports.
- Warnings if a directory has a PlatformIO (`platformio.ini`), ESP-IDF (`idf_component.yml`, `dependencies.lock`), Conan (`conanfile.py` without `conan.lock`) or Unity (`Packages/manifest.json`) project, whose dependencies Syft does not list. Next to another project without vulnerabilities, `vulns` said nothing about them.
- The warnings about missing lock files also cover `pylock.toml`, `requirements.in`, `packages.config` and `PackageReference` in `Directory.Build.props` or `Directory.Build.targets`.
- Guides for small makers in `docs/guides/`: whether the CRA applies to an iOS or Android app, how to choose a support period, how to prepare for the 24-hour early warning, what to do with an SBOM, a CRA risk assessment with a filled-in example and an empty template, and how to write, publish and check a `security.txt`.
- `SECURITY.md` states the support period: security updates until at least 31 December 2028. The repository has a `.well-known/security.txt`.

### Changed

- The warnings about CocoaPods and vcpkg say that `vulns` does not check these packages even if the SBOM lists them. If the SBOM lists only one CocoaPods or vcpkg package, the advice to look for its lock file is gone: it did not help.
- Documentation: the README starts with example output, and the pages in `docs/` are shorter and easier to scan.

### Fixed

- `vulns` with a directory no longer counts your own npm packages, such as those of a workspace, as checked dependencies. It compares them with every `package.json`. Go programs that npm installed in `node_modules` do not count either. If the SBOM lists no other npm packages, because all dependencies are `devDependencies` or the project has none, a warning says so, also with `--quiet`. If it lists no dependencies of another language either, `--fail-on` exits with 2 instead of 0 if no threshold is reached. A CI job for such a project can start to fail.
- The warning about a missing Electron follows aliases such as `"electron": "npm:electron-nightly@22.0.0"`. Before, it stayed although the SBOM listed Electron, and did not appear if only the alias named Electron. It no longer says to set `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES` if the variable is already on.
- `vulns` no longer calls a package the only one that was checked if local Dart packages were checked too. `check` says that local Dart packages do not count as components of an SBOM.
- `vulns` with a directory gives one warning, not two, about a Dart or Flutter project without a `pubspec.lock`.
- A `packages.lock.json` or `*.deps.json` of another project further down no longer hides that a .NET project has no lock file.
- The version `go1.22.5` that Syft writes for the Go standard library no longer gives a warning that it differs from the package URL.
- The score of `check` can go down without a change in your project, so `--fail-under` can fail: some `security.txt` and `SECURITY.md` files that counted in 0.1.0 no longer do. The next entries say which.
- `check` no longer counts a `security.txt` whose `Contact` has no address, such as `mailto:`, `tel:` or `https://` with nothing after it. `Policy` and `Canonical` need a host too.
- `check` checks the fields of a `security.txt` with an OpenPGP signature. Until now it counted every signed file, also an expired one or one without a contact. A file whose signature is missing, for example because it was cut off, does not count either. The signature itself is still not checked, and the report has a warning that says so.
- `check` no longer counts a `SECURITY.md` in UTF-16, where it cannot see placeholders, and says to save it as UTF-8. For a support period section in such a file, it no longer says that the heading is missing.
- `check` says what it did not check in files that count: "text of the section not checked" for the support period and "content not checked" for the security policy. An empty "Support period" section still counts.
- `check` warns about a file with problems, such as an expired `security.txt` or a `SECURITY.md` with placeholders, if a file in another place counts. Until now it did not mention the first file.
- `check` lists at most 10 problems of one file, then the number of the others. A broken `security.txt` could make the report several megabytes long.
- `deadlines` warns if the time of the incident notification (`--notified`) is more than 72 hours after `--aware`. The dates do not change.
- `check` says that a `security.txt` starts with a byte order mark and how to save it. Until now it reported a wrong first line or a missing `Contact`.
- `check --rules-dir`: if a replaced question lacks an answer that a built-in rule needs, the error names the file with the question instead of the built-in rule.
- `check` says next to the score how many questions about the product are answered "Not sure yet". The score does not change.
- `init` warns if there is already a `security.md` or another spelling of `SECURITY.md` in the project directory, on file systems that tell them apart.
- `check`: the texts on fines for a late 24-hour early warning now say that Article 64 on penalties applies from 11 December 2027. The reporting duty has applied since 11 September 2026.
- `check`: the note on technical documentation now says that the single set of documentation of Article 31(3) is for high-risk AI systems as referred to in Article 12, not for every product that other EU acts cover.
- `vulns` no longer sends OSV access tokens in a known form (GitHub, GitLab, npm, PyPI, Slack, AWS access key IDs, JSON Web Tokens) in the name or version of a package, and no version that cannot be one of a published package because of its form, such as `pkg:npm/lib@latest`. Tokens in other forms can still be sent; `docs/privacy.md` has the rules. Versions must start with a digit, or `v` and a whole version (`v4.17.20`), for npm, Cargo, NuGet, RubyGems, Pub and Hex; with a digit or `v` and a digit for Swift; and for Composer also with `dev-`. Except for PyPI, Maven and Composer branches, a version of 32 or more characters needs a `.`. Such components are listed as not checked with the new reason `invalid_version`, and a warning names them, also in the JSON, Markdown and SARIF reports. The table, Markdown, SARIF and warnings leave out the version, and tokens in a known form in any name or version. JSON keeps the names, versions and package URLs of the SBOM, so check a JSON report before you publish it.
- More forms of paths, passwords and tokens in the names of an SBOM are left out of tables, Markdown, SARIF and warnings: after `&`, `,`, `[`, `<` or a quote, after `./` (`./Users/name/lib`), `user:password@1.0`, and a token between `/` and a host (`lib/token@host/path`). Without a package URL, a name such as `junit:junit@4.13.2` is now shown as `junit`, because it has the form of a user name and password.
- `vulns --offline` uses the newest answer of OSV if OSV rejected a package URL that it had accepted before: the package is listed as not checked, as in the online run, instead of being checked with the older answer.
- `vulns` stops only if OSV rejects more than 25 package URLs. A name with capitals that is asked for in two spellings counted twice, so 13 of them could end the lookup with exit code 3. It also stops after 50 rejected requests, which takes more than two spellings of the same names.
- If every component of an SBOM was skipped because it has neither a usable name nor a valid package URL, the warning says so instead of "the SBOM lists no components".

## [0.1.0] - 2026-12-29

First release. Hullmark helps small software and device makers prepare for the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847). It is a tool, not legal advice and not a certification.

### Added

- `hullmark sbom generate` creates a CycloneDX JSON SBOM for a directory with [Syft](https://github.com/anchore/syft). Syft must be installed separately; Hullmark never downloads it. A warning gives the number of components with a user name, password or token in an address, which Syft can copy from lock files: remove them before you publish the SBOM.
- `sbom generate`, and `vulns` with a directory, warn about projects whose dependencies Syft cannot see because they have no lock file, such as an Android app without `gradle.lockfile`. The JSON, Markdown and SARIF reports of `vulns` include the warning. There is also a warning if a project uses Electron, which ships with the app, and the SBOM lacks it because Syft leaves out development dependencies. A note says that npm development dependencies are left out by default, and that Syft can miss run-time dependencies in Yarn workspaces.
- `hullmark sbom inspect` summarises a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM: components per ecosystem, missing package URLs, versions and licenses, and the number of direct dependencies if it can be determined, marked as estimated if it was inferred from the dependency graph. Components that a CycloneDX SBOM lists inside the product (`metadata.component.components`) are included, also in `vulns`. Output as a table, JSON or Markdown. SBOMs over 50 MiB are rejected unless `--max-size` is raised.
- `hullmark vulns` checks the components of an SBOM, or of a directory through Syft, for known vulnerabilities in [OSV](https://osv.dev). It lists severity and fixed versions, and the components it could not check with the reason. The table and Markdown show at most two CVE IDs per record and the number of its other aliases; JSON lists all. Records of malicious packages (`MAL-*`) count as critical. Go modules with capitals in their name, such as `github.com/Masterminds/vcs`, are found if the SBOM keeps the capitals. Up to 25 package URLs that OSV rejects are left out and listed; the others are still checked. Problems found while reading the SBOM, such as a component skipped because it has neither a name nor a valid package URL, are warnings on standard error, also with `--quiet`, and in the JSON, Markdown and SARIF reports. A component with a package URL but no name is checked under the name in the URL. If the SBOM lists only the product, a single package that may be the product, or a Dart or Flutter project without packages from a `pubspec.lock`, a warning says that dependencies may be missing. With `--fail-on`, it exits with 2 if no dependency could be checked and no threshold is reached. Output as a table, JSON, Markdown or SARIF.
- `vulns` flags vulnerabilities in the CISA Known Exploited Vulnerabilities (KEV) catalog. It warns when entries disappear from the catalog between downloads. If many are missing, it uses the new and the cached catalog together for at least 3 days, or until the entries return.
- `vulns --fail-on critical|high|medium|unknown|kev` exits with 1 when a threshold is reached, for CI jobs. `--format sarif` writes SARIF 2.1.0 for GitHub code scanning.
- Limits of `vulns`: CVSS v4 scores are not computed. Records without a valid CVSS v3 vector, such as those for the Go standard library, have the severity `unknown` and count only for `--fail-on unknown`. The same vulnerability can be listed more than once if several databases describe it. Linux distribution packages (`deb`, `rpm`, `apk`), GitHub Actions and some other package types are not checked yet; the report lists them with the reason. A report that would hold more than 64 MiB of data is an error (exit code 3), not a shortened report.
- `hullmark init` drafts `SECURITY.md` and `.well-known/security.txt` (RFC 9116), and prints a support period section for the README. Missing values are marked `[REPLACE: ...]`, and `--dry-run` shows the changes as a diff. `init` warns if there is already a `SECURITY.md` in `.github/` or `docs/`, or a `security.txt` in the project directory itself, `public/.well-known/` or `static/.well-known/`. Review the drafts before you publish them; they do not by themselves meet the CRA.
- `hullmark check` runs a CRA readiness checklist that supports self-assessment. It asks about your product, checks a few files in the project and writes a score, the gaps and what to do about them to `CRA-READINESS.md`, with references to the Regulation. `--report FILE` writes to another file, and `--no-report` writes none. An SBOM counts if Hullmark can read it and it lists at least one component besides the product and the GitHub Actions that Syft finds in workflows; actions listed by another tool count as components, and your own project usually counts as one if the SBOM does not mark it as the product. SBOMs in formats it recognises but does not read count with a note that their content was not checked. Output as text or Markdown; JSON is not supported yet.
- The checklist covers only the duties of manufacturers. If you answer that you are an importer, a distributor or an open-source software steward, the `check` report says next to the score that this role has other duties, and names the articles. For important and critical products it names the conformity assessment procedures of Article 32. Rules from `--rules-dir` can have such notes too.
- For CI, `check` reads the answers from a file (`--answers`; `--init-answers` writes a template) and `--fail-under N` exits with 1 below a score. `--rules-dir` adds or replaces rules.
- `hullmark deadlines` calculates the reporting deadlines of CRA Article 14 for an actively exploited vulnerability or a severe incident from the times you enter: early warning (24 hours), notification (72 hours) and final report (14 days or one month). The dates are not moved for weekends or public holidays. Output as a table, JSON or Markdown.
- Network use: only `vulns` sends requests, to OSV (package URLs, or for Go modules name and version, also those of your internal packages) and CISA. There is no telemetry. Package URLs that look like a local path or a URL instead of a published package are not sent. Responses are cached for 24 hours, and `--offline` uses only the cache, with a warning if the data is older. Syft can use the network itself; see `docs/privacy.md`.
- Optional configuration file `hullmark.toml` for the output format and offline mode, and documented exit codes: 0 success, 1 findings, 2 usage or configuration error, 3 network or I/O error.
- Text from SBOMs, configuration files, rule files and online services is escaped before it is printed, to keep it from controlling the terminal or adding commands to CI logs (GitHub Actions, Azure Pipelines, TeamCity).
- Text in the names, versions and package URLs of an SBOM that looks like a local path or an address, which can hold a password, is left out of tables, Markdown, SARIF and warnings. The JSON output of `vulns` keeps it, except in warnings.
- Existing output files are replaced only with `--force`.
- `--quiet` hides notes and progress in every command, but not warnings and errors.
- Binaries for Linux (x86_64, aarch64) and Windows (x86_64); there are no macOS binaries yet, build from source there. Each comes with a CycloneDX SBOM, plus SHA-256 checksums and GitHub build provenance attestations. The archives include the licenses of third-party code in `THIRD-PARTY-LICENSES.txt`. `docs/releasing.md` shows how to verify a download.
- Guides: a CRA FAQ for small makers (`docs/cra-faq.md`) and using Hullmark in CI (`docs/ci.md`). `docs/stability.md` lists what stays stable in 0.1.x.

[Unreleased]: https://github.com/hullmark/hullmark/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/hullmark/hullmark/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hullmark/hullmark/releases/tag/v0.1.0
