# Hullmark

Hullmark is an open-source command-line tool that helps small makers of apps, plugins and IoT devices prepare for the EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847). It runs a readiness checklist that names the part of the Regulation behind each gap, and checks the components of your product for known vulnerabilities.

Both examples use test files from this repository; run them from its root folder. `[...]` marks lines left out. The checklist:

```console
$ hullmark check tests/fixtures/check/project --answers tests/fixtures/check/answers/paid-eu-partial.toml --no-report
[...]
Score: 4 of 30 applicable rules met (13%).

Gaps (26), high severity first:
[...]
  [high] vuln.sbom: Software bill of materials
[...]
      hullmark sbom generate -o sbom.cdx.json creates an SBOM with Syft; run it in the project directory.
      See Regulation (EU) 2024/2847: Article 13(24), Annex I, Part II(1), Annex II(9), Annex VII(2)(b), Annex VII(8).
[...]
```

The vulnerability check, for an SBOM (a list of components) with old Java libraries, on 29 December 2026:

```console
$ hullmark vulns tests/fixtures/sbom/golden-gradle.cdx-1.6.json
Component         Version  Vulnerability        Aliases         Severity            KEV  Fixed in
commons-text      1.9      GHSA-599f-7c49-w659  CVE-2022-42889  critical 9.8        no   1.10.0
log4j-core        2.14.1   GHSA-7rjr-3q55-vv33  CVE-2021-45046  critical 9.0        yes  2.16.0, 2.12.2, 2.3.1
log4j-core        2.14.1   GHSA-jfh8-c2jp-5v3q  CVE-2021-44228  critical 10.0       yes  2.15.0, 2.3.1, 2.12.2
[...]
```

| Command | What it does |
|---|---|
| [`check`](https://github.com/hullmark/hullmark/blob/main/docs/commands/check.md) | Asks about 40 questions, checks a few files and writes the gaps to `CRA-READINESS.md`. |
| [`sbom`](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md) | Generates an SBOM with [Syft](https://github.com/anchore/syft) (installed separately), or summarises a CycloneDX or SPDX JSON file. |
| [`vulns`](https://github.com/hullmark/hullmark/blob/main/docs/commands/vulns.md) | Finds known vulnerabilities in [OSV](https://osv.dev) and flags those in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog. |
| [`init`](https://github.com/hullmark/hullmark/blob/main/docs/commands/init.md) | Drafts `SECURITY.md` and `security.txt`. |
| [`deadlines`](https://github.com/hullmark/hullmark/blob/main/docs/commands/deadlines.md) | Calculates the reporting deadlines of CRA Article 14 from the times you enter. |

- **Not legal advice and not a certification.** Hullmark supports self-assessment. It does not decide whether the CRA applies to you or whether your product meets it.
- **Only need a vulnerability scanner?** [Other tools](#when-to-use-another-tool) cover more, including container images.
- **C and C++, firmware:** `vulns` checks almost nothing yet; see [what is missing](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#packages-that-vulns-does-not-check).
- **Privacy:** no account, no telemetry. `vulns` sends package names and versions to OSV; see [What leaves your machine](#what-leaves-your-machine).
- **Status:** early development. Commands, options and output can change before version 1.0; [what stays stable](https://github.com/hullmark/hullmark/blob/main/docs/stability.md) lists what scripts can rely on in 0.1.x.
- **Systems:** binaries for Linux and Windows. On macOS, [build from source](#build-from-source).

## Install

Download `SHA256SUMS` and the archive for your system from *Assets* in the [v0.1.1 release](https://github.com/hullmark/hullmark/releases/tag/v0.1.1):

| System | Archive |
|---|---|
| Linux, x86-64 | `hullmark-0.1.1-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM64 | `hullmark-0.1.1-aarch64-unknown-linux-musl.tar.gz` |
| Windows, x86-64 | `hullmark-0.1.1-x86_64-pc-windows-msvc.zip` |

There are no macOS binaries yet. On macOS, [build from source](#build-from-source).

### Verify the download

Check the SHA-256 checksum in the download folder. On Linux, the command prints the name of the archive and `OK`:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

On Windows (PowerShell), compare the two hashes. Upper and lower case do not matter:

```powershell
Get-FileHash hullmark-0.1.1-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Select-String hullmark-0.1.1-x86_64-pc-windows-msvc.zip SHA256SUMS
```

The checksum finds a damaged download. It does not protect against a replaced one, because `SHA256SUMS` comes from the same page as the archive.

To check that our release workflow built the archive, see [verifying a download](https://github.com/hullmark/hullmark/blob/main/docs/releasing.md#verifying-a-download).

### Unpack and run

On Linux, use the name of your archive:

```sh
tar -xzf hullmark-0.1.1-x86_64-unknown-linux-musl.tar.gz
sudo install -m 755 hullmark-0.1.1-x86_64-unknown-linux-musl/hullmark /usr/local/bin/
hullmark --version
```

On Windows (PowerShell):

```powershell
Expand-Archive hullmark-0.1.1-x86_64-pc-windows-msvc.zip -DestinationPath .
.\hullmark-0.1.1-x86_64-pc-windows-msvc\hullmark.exe --version
```

To run `hullmark` from any folder on Windows, move `hullmark.exe` to a folder in your `PATH`.

The binaries are not signed with a Windows certificate, so Windows may block them. If that happens and you have verified the download, allow only this file:

```powershell
Unblock-File .\hullmark-0.1.1-x86_64-pc-windows-msvc\hullmark.exe
```

Do not turn off SmartScreen or Smart App Control for this. If Windows still blocks the file, build from source.

### Build from source

Install Rust through [rustup](https://rustup.rs), which picks up the toolchain version from `rust-toolchain.toml`:

```sh
git clone --branch v0.1.1 https://github.com/hullmark/hullmark
cd hullmark
cargo install --locked --path crates/cli
hullmark --version
```

### Syft

To generate SBOMs, also [install Syft](https://github.com/anchore/syft#installation). Hullmark never downloads it.

## Quick start

Run these in your project directory. The first command needs [Syft](#syft):

```sh
hullmark sbom generate . -o sbom.cdx.json
hullmark vulns sbom.cdx.json
hullmark init
hullmark check
```

Without Syft, skip the first command and pass an SBOM you already have to `hullmark vulns`.

The SBOM lists only what Syft finds, mostly in lock files. An Android project without `gradle.lockfile`, for example, gives an SBOM without the app's libraries. Hullmark warns about this; see [What the SBOM may miss](https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#what-the-sbom-may-miss).

`init` never replaces existing files unless you pass `--force`. Fill in the placeholders in its drafts and review every line before you publish.

`check` asks about 40 questions in the terminal and does not save your answers. To keep them, run `hullmark check --init-answers answers.toml`, edit the file and pass it with `--answers answers.toml`. To replace an earlier `CRA-READINESS.md`, add `--force`.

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
| [OSV-Scanner](https://github.com/google/osv-scanner) | Scan lock files, container images and Linux packages against OSV, check licenses, get upgrade suggestions, or scan offline against a downloaded copy of the database. It uses the same database as `hullmark vulns` and reads lock files itself, so it can find dependencies that Syft misses. |
| [Syft](https://github.com/anchore/syft) | Create SBOMs for container images and archives, choose the output format, or sign SBOM attestations. `hullmark sbom generate` runs Syft. |
| [Grype](https://github.com/anchore/grype) | Scan container images, file systems and SBOMs, including Linux packages, and prioritise results with EPSS, KEV and a risk score. |
| [Trivy](https://github.com/aquasecurity/trivy) | Scan container images, Git repositories, virtual machine images and Kubernetes for vulnerabilities, misconfigurations, secrets and licenses, or create SBOMs. |
| [Dependency-Track](https://github.com/DependencyTrack/dependency-track) | Run a server where an organisation collects the SBOMs of its products and monitors them for new vulnerabilities. |

As a vulnerability scanner, Hullmark does less: it does not scan container images, check Linux distribution packages or compute CVSS v4 scores. On our six [test projects](https://github.com/hullmark/hullmark/tree/main/tests/golden) it found the same vulnerability IDs as OSV-Scanner (compared on 9 December 2026). What it adds is the checklist, the policy drafts and the deadline calculator.

For products in C or C++, `vulns` checks almost nothing yet: it does not look up Conan, vcpkg, PlatformIO, ESP-IDF or `pkg:generic` components, and lists those in the SBOM as not checked.

## Roadmap

- Prebuilt binaries for macOS.
- A GitHub Action.
- A checker that runs in the browser.

## Documentation

- [CRA FAQ](https://github.com/hullmark/hullmark/blob/main/docs/cra-faq.md): short answers for small makers, with references to the Regulation.
- Guides: [CRA and mobile apps](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-ios-android-app.md), [support period](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-support-period.md), [24-hour early warning](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-24-hour-early-warning.md), [SBOM for the CRA](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-sbom.md), [risk assessment example](https://github.com/hullmark/hullmark/blob/main/docs/guides/cra-risk-assessment-example.md), [security.txt](https://github.com/hullmark/hullmark/blob/main/docs/guides/security-txt.md).
- [Using Hullmark in CI](https://github.com/hullmark/hullmark/blob/main/docs/ci.md): SBOMs, vulnerability checks, the readiness checklist, GitHub code scanning and caching.
- [Releases and verifying downloads](https://github.com/hullmark/hullmark/blob/main/docs/releasing.md): what a release contains and how to check checksums and build provenance.
- Reference: [exit codes](https://github.com/hullmark/hullmark/blob/main/docs/exit-codes.md), [configuration](https://github.com/hullmark/hullmark/blob/main/docs/configuration.md), [privacy and network use](https://github.com/hullmark/hullmark/blob/main/docs/privacy.md), [what stays stable](https://github.com/hullmark/hullmark/blob/main/docs/stability.md).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](https://github.com/hullmark/hullmark/blob/main/CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](https://github.com/hullmark/hullmark/blob/main/SECURITY.md).

## License

[Apache License, Version 2.0](LICENSE)
