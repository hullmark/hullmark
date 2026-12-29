# Hullmark

Hullmark is an open-source command-line tool that helps small software and device makers prepare for the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847). It is for teams that sell mobile and desktop apps, plugins or IoT devices and have no compliance department.

- [`hullmark sbom`](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md) generates an SBOM (a list of the components in your product) with [Syft](https://github.com/anchore/syft), or summarises a CycloneDX or SPDX JSON file you already have.
- [`hullmark vulns`](https://github.com/hullmark/hullmark/blob/main/docs/commands/vulns.md) checks those components for known vulnerabilities in [OSV](https://osv.dev) and flags the ones in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog.
- [`hullmark init`](https://github.com/hullmark/hullmark/blob/main/docs/commands/init.md) drafts `SECURITY.md` and `security.txt`.
- [`hullmark check`](https://github.com/hullmark/hullmark/blob/main/docs/commands/check.md) runs a readiness checklist that supports self-assessment: it asks about your product, checks a few files, and lists the gaps with a reference to the Regulation for each. The report is also written to `CRA-READINESS.md`.
- [`hullmark deadlines`](https://github.com/hullmark/hullmark/blob/main/docs/commands/deadlines.md) calculates the reporting deadlines of CRA Article 14 (24 hours, 72 hours, final report) from the times you enter.

**Status:** early development. Commands, options and output can change before version 1.0; [what stays stable](https://github.com/hullmark/hullmark/blob/main/docs/stability.md) lists what scripts can rely on in 0.1.x.

**Hullmark is a tool, not legal advice and not a certification.** It does not decide whether the CRA applies to you or whether your product meets it.

## Install

Download `SHA256SUMS` and the archive for your system from *Assets* in the [v0.1.0 release](https://github.com/hullmark/hullmark/releases/tag/v0.1.0):

| System | Archive |
|---|---|
| Linux, x86-64 | `hullmark-0.1.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM64 | `hullmark-0.1.0-aarch64-unknown-linux-musl.tar.gz` |
| Windows, x86-64 | `hullmark-0.1.0-x86_64-pc-windows-msvc.zip` |

`unknown` in a file name is part of the usual Rust name for Linux systems.

There are no macOS binaries yet. On macOS, [build from source](#build-from-source).

### Verify the download

Check the SHA-256 checksum in the download folder. On Linux, the command prints the name of the archive and `OK`:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

On Windows (PowerShell), compare the two hashes. Upper and lower case do not matter:

```powershell
Get-FileHash hullmark-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Select-String hullmark-0.1.0-x86_64-pc-windows-msvc.zip SHA256SUMS
```

The checksum finds a damaged download. It does not protect against a replaced one, because `SHA256SUMS` comes from the same page as the archive.

To check that our release workflow built the archive from the tag `v0.1.0`, use a recent [GitHub CLI](https://cli.github.com) that is signed in to GitHub, with the name of your archive:

```sh
gh attestation verify hullmark-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo hullmark/hullmark --signer-workflow hullmark/hullmark/.github/workflows/release.yml --source-ref refs/tags/v0.1.0
```

[Releases and verifying downloads](https://github.com/hullmark/hullmark/blob/main/docs/releasing.md#verifying-a-download) explains what this check does and does not show.

### Unpack and run

On Linux, use the name of your archive:

```sh
tar -xzf hullmark-0.1.0-x86_64-unknown-linux-musl.tar.gz
sudo install -m 755 hullmark-0.1.0-x86_64-unknown-linux-musl/hullmark /usr/local/bin/
hullmark --version
```

On Windows (PowerShell):

```powershell
Expand-Archive hullmark-0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath .
.\hullmark-0.1.0-x86_64-pc-windows-msvc\hullmark.exe --version
```

To run `hullmark` from any folder on Windows, move `hullmark.exe` to a folder in your `PATH`.

The binaries are not signed with a Windows certificate, so Windows may block them. If that happens and you have verified the download, allow only this file:

```powershell
Unblock-File .\hullmark-0.1.0-x86_64-pc-windows-msvc\hullmark.exe
```

Do not turn off SmartScreen or Smart App Control for this. If Windows still blocks the file, build from source.

### Build from source

Install Rust through [rustup](https://rustup.rs), which picks up the toolchain version from `rust-toolchain.toml`:

```sh
git clone --branch v0.1.0 https://github.com/hullmark/hullmark
cd hullmark
cargo install --locked --path crates/cli
hullmark --version
```

### Syft

To generate SBOMs, also [install Syft](https://github.com/anchore/syft#installation). Hullmark never downloads it.

## Quick start

Run these in your project directory:

```sh
hullmark sbom generate . -o sbom.cdx.json
hullmark vulns sbom.cdx.json
hullmark init
hullmark check
```

Without Syft, skip the first command and pass an SBOM you already have to `hullmark vulns`.

Syft reads most dependencies from lock files. An Android project without `gradle.lockfile`, for example, gives an SBOM without the app's libraries; Hullmark warns about this, and about Electron, which Syft leaves out if it is a development dependency. See [What the SBOM may miss](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#what-the-sbom-may-miss).

`init` never replaces existing files unless you pass `--force`. Its drafts contain `[REPLACE: ...]` placeholders: fill them in and review every line before you publish.

`check` asks its questions in the terminal and does not save your answers for the next run. To keep them, run `hullmark check --init-answers answers.toml`, edit the file and pass it with `--answers answers.toml`. To replace an earlier `CRA-READINESS.md`, add `--force`.

## Example output

This is an excerpt for a test SBOM from this repository, with old versions of Java libraries, checked on 23 December 2026. Most rows and summary lines are left out.

```console
$ hullmark vulns tests/fixtures/sbom/golden-gradle.cdx-1.6.json
Component         Version  Vulnerability        Aliases         Severity            KEV  Fixed in
commons-text      1.9      GHSA-599f-7c49-w659  CVE-2022-42889  critical 9.8        no   1.10.0
log4j-core        2.14.1   GHSA-7rjr-3q55-vv33  CVE-2021-45046  critical 9.0        yes  2.16.0, 2.12.2, 2.3.1
log4j-core        2.14.1   GHSA-jfh8-c2jp-5v3q  CVE-2021-44228  critical 10.0       yes  2.15.0, 2.3.1, 2.12.2
[...]

GHSA-599f-7c49-w659: Arbitrary code execution in Apache Commons Text
GHSA-7rjr-3q55-vv33: Incomplete fix for Apache Log4j vulnerability
GHSA-jfh8-c2jp-5v3q: Remote code injection in Log4j
[...]

Summary: 29 OSV records (aliases not merged) affect 7 of 8 checked components: 3 critical, 11 high, 8 medium, 0 low, 0 none, 7 unknown severity; 2 known exploited (CISA KEV).
```

`vulns` can also write JSON, Markdown and SARIF, and `--fail-on` makes a CI job fail on what it finds. See [Using Hullmark in CI](https://github.com/hullmark/hullmark/blob/main/docs/ci.md).

## What leaves your machine

Hullmark has no account, telemetry or update checks, and it does not upload your files.

- `vulns` sends the type, name and version of your components, mostly as package URLs, to OSV. That includes internal packages listed in the SBOM.
- `vulns` downloads the public KEV catalog from CISA. The request says nothing about your project.
- `--offline` turns requests off. `vulns` then uses only responses cached by an earlier run. It stops with an error if OSV data is missing; if only the KEV catalog is missing, it shows the results without KEV flags, with a warning.

Syft has network features of its own. [Privacy and network use](https://github.com/hullmark/hullmark/blob/main/docs/privacy.md) covers them, the cache and proxies.

## When to use another tool

These open-source tools do more than Hullmark in their own area. The descriptions are based on each project's README, read on 23 December 2026.

| Tool | Use it when you want to |
|---|---|
| [OSV-Scanner](https://github.com/google/osv-scanner) | Scan lockfiles, container images and Linux packages against OSV, check licenses, get upgrade suggestions, or scan offline against a downloaded copy of the database. |
| [Syft](https://github.com/anchore/syft) | Create SBOMs for container images and archives, choose the output format, or sign SBOM attestations. Hullmark runs Syft for its own SBOMs. |
| [Grype](https://github.com/anchore/grype) | Scan container images, file systems and SBOMs, including Linux packages, and prioritise results with EPSS, KEV and a risk score. |
| [Trivy](https://github.com/aquasecurity/trivy) | Scan container images, Git repositories, virtual machine images and Kubernetes for vulnerabilities, misconfigurations, secrets and licenses, or create SBOMs. |
| [Dependency-Track](https://github.com/DependencyTrack/dependency-track) | Run a server where an organisation collects the SBOMs of its products and monitors them for new vulnerabilities. |

Hullmark puts an SBOM summary, a vulnerability check, security policy drafts and a readiness checklist in one command-line tool for small makers. It does not scan container images or check Linux distribution packages, and it does not score CVSS v4 yet.

## Roadmap

- Prebuilt binaries for macOS.
- A GitHub Action.
- A checker that runs in the browser.

## Documentation

- [CRA FAQ](https://github.com/hullmark/hullmark/blob/main/docs/cra-faq.md): short answers for small makers, with references to the Regulation.
- Guides: [CRA and mobile apps](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-ios-android-app.md), [support period](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-support-period.md), [24-hour early warning](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-24-hour-early-warning.md), [SBOM for the CRA](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-sbom.md).
- [Using Hullmark in CI](https://github.com/hullmark/hullmark/blob/main/docs/ci.md): SBOMs, vulnerability checks, the readiness checklist, GitHub code scanning and caching.
- [Releases and verifying downloads](https://github.com/hullmark/hullmark/blob/main/docs/releasing.md): what a release contains and how to check checksums and build provenance.
- Commands: [`sbom`](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md), [`vulns`](https://github.com/hullmark/hullmark/blob/main/docs/commands/vulns.md), [`init`](https://github.com/hullmark/hullmark/blob/main/docs/commands/init.md), [`check`](https://github.com/hullmark/hullmark/blob/main/docs/commands/check.md), [`deadlines`](https://github.com/hullmark/hullmark/blob/main/docs/commands/deadlines.md).
- Reference: [exit codes](https://github.com/hullmark/hullmark/blob/main/docs/exit-codes.md), [configuration](https://github.com/hullmark/hullmark/blob/main/docs/configuration.md), [privacy and network use](https://github.com/hullmark/hullmark/blob/main/docs/privacy.md), [what stays stable](https://github.com/hullmark/hullmark/blob/main/docs/stability.md).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](https://github.com/hullmark/hullmark/blob/main/CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](https://github.com/hullmark/hullmark/blob/main/SECURITY.md).

## License

[Apache License, Version 2.0](LICENSE)
