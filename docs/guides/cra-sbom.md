# SBOM for the CRA: what to generate, store and check

This guide shows how to create, check and store a list of the components in your product (an SBOM). It is not legal advice.

## Short answer

If the EU Cyber Resilience Act (CRA) [applies to your product](cra-ios-android-app.md), you draw up a software bill of materials (SBOM): a list of the components in your product. It must be in a commonly used, machine-readable format and cover at least the top-level dependencies (Annex I Part II, point 1).

- **Generate** one for each version you release, with as many of the dependencies as your tools can find.
- **Check** that it is complete, and check its components for known vulnerabilities.
- **Store** it with your technical documentation. You do not have to publish it (recital 77).

This applies from 11 December 2027 (Article 71(2)). A product placed on the market before that date is covered only if you substantially modify it from then on (Article 69(2)). An SBOM is useful earlier: [reporting](cra-24-hour-early-warning.md) of actively exploited vulnerabilities already applies, and an SBOM shows quickly which versions contain a vulnerable library.

† marks **our reading**: a conclusion the sources do not state directly.

## What does the CRA say about the SBOM?

| Question | Answer | Source |
|---|---|---|
| What is it? | A formal record of the components in the software elements of the product, with details and supply chain relationships. | Article 3(39) |
| How deep? | At the very least the top-level dependencies, the ones you use directly. | Annex I Part II, point 1 |
| Which format? | Commonly used and machine-readable. The Regulation names no format. | Annex I Part II, point 1 |
| Can the format still be fixed by law? | Yes, the Commission may specify the format and elements. On 29 December 2026 we found no such act in the EU Publications Office database. | Article 13(24) |
| Where does it belong? | In the technical documentation, as part of the description of how you handle vulnerabilities. | Annex VII, point 2(b) |
| Who can ask for it? | A market surveillance authority, with a reasoned request, if it needs the SBOM to check the requirements of Annex I. Authorities may also request SBOMs for an EU-wide study of dependencies in certain product categories. | Annex VII, point 8; Article 13(25) |
| Must I publish it? | No. If you decide to give it to users, tell them where to find it. | Recital 77; Annex II, point 9 |

CycloneDX and SPDX are two widely used formats. We suggest one of them. Hullmark writes CycloneDX and reads both, as JSON.

## What do I generate?

**One SBOM for each released version and platform.**† The Regulation does not say how many you need. But an Android build and an iOS build contain different libraries, and versions 1.4 and 1.5 often do too.

**More than the top level.** The minimum is the dependencies you chose yourself. But you handle vulnerabilities in the whole product, including its components (Article 13(8)), and many of them are in libraries that your libraries bring along. Lock files usually list both.

**Your own backend too**, if the app cannot perform one of its functions without it and you built it or had it built. It is then part of the product (Article 3(1) and 3(2)). The SBOM should then cover it too.† See [where the backend ends](cra-ios-android-app.md#is-my-own-backend-part-of-the-product).

**What ships, not only what is declared.** Examples of parts that a tool can miss are code you copied into your project, prebuilt binaries, and a runtime such as Electron. Keep a list of them next to the SBOM, with name, version and where each one came from.

### Create the SBOM

`hullmark sbom generate` runs [Syft](https://github.com/anchore/syft), which you install separately. Syft reads lock files. Without one, the libraries are missing. This is a small Android test project without a lock file:

```console
$ hullmark sbom generate android-app -o android-app.cdx.json
warning: the SBOM lists no components
warning: the SBOM lacks Gradle dependencies of settings.gradle.kts, so `hullmark vulns` cannot check them: Syft needs a gradle.lockfile, and none lists the libraries of the app. Turn on dependency locking: https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#gradle-and-android
wrote 0 components to android-app.cdx.json
```

The command still ends with exit code 0, so read the warnings. With a `gradle.lockfile`, the same project gives:

```console
$ hullmark sbom generate android-app -o android-app.cdx.json --force
wrote 3 components to android-app.cdx.json
```

`--force` replaces the first file.

### What does my platform need?

| Project | Lock file that Syft reads | Good to know |
|---|---|---|
| Android (Gradle) | `gradle.lockfile` | Off by default. [Turn on dependency locking](../commands/sbom.md#gradle-and-android), or use the CycloneDX Gradle plugin. The lock file also lists test libraries and build tools. |
| iOS with Swift packages | `Package.resolved` | If it is missing, resolve the packages in Xcode or run `swift package resolve`. |
| iOS with CocoaPods | `Podfile.lock` | The pods are in the SBOM, but `hullmark vulns` cannot check them, because OSV does not cover CocoaPods. Look at the advisories of each pod. |
| Flutter | `pubspec.lock` | Covers the Dart packages. The `android` and `ios` folders need their own lock files. |
| npm, Electron | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | Development dependencies are left out by default. Electron is usually one of them, although it ships with the app. [How to include them](../commands/sbom.md#npm-development-dependencies). |
| C and C++ with vcpkg | None | Syft lists only the project itself, and `hullmark vulns` cannot check vcpkg packages. Add them from the `vcpkg.spdx.json` files that vcpkg writes, and look at the advisories of each library. |
| Go | `go.mod` | The Go standard library is missing unless the directory contains the compiled program. [How to include it](../commands/sbom.md#go-standard-library). |
| Device firmware (PlatformIO, ESP-IDF) | None | Syft does not list these libraries, and `hullmark vulns` cannot check them. [Add them by hand](../commands/sbom.md#packages-that-vulns-does-not-check), and look at the advisories of each library. For other build systems, check whether they can create an SBOM. |

[What the SBOM may miss](../commands/sbom.md#what-the-sbom-may-miss) has the full list, including .NET, Python, PHP, Ruby and Rust. Tested with Syft 1.57.2.

## How do I check it?

**1. Is it complete?** Look at the summary:

```console
$ hullmark sbom inspect android-app.cdx.json
Format:                CycloneDX 1.7
Components:            3
Direct dependencies:   unknown
Without a package URL: 0
Without a version:     0
Without a license:     3

Ecosystem  Components
maven               3
```

- Compare the components with the dependencies in your build file. Every one that ships should be there. `Direct dependencies: unknown` means that the SBOM does not say which ones you chose yourself. A Gradle lock file has no such information.
- Components without a version or a package URL cannot be looked up. Fill the gaps, or check them by hand.

**2. Does it contain known vulnerabilities?** This is the same test project, with old library versions, checked on 29 December 2026:

```console
$ hullmark vulns android-app.cdx.json
Component      Version  Vulnerability        Aliases           Severity    KEV  Fixed in
okhttp         4.9.1    GHSA-3cqm-mf7h-prrj  CVE-2021-0341 +2  high 7.5    no   4.9.2
kotlin-stdlib  1.4.10   GHSA-2qp4-g3q3-f92w  CVE-2022-24329    medium 5.3  no   1.6.0
kotlin-stdlib  1.4.10   GHSA-cqj8-47ch-rvvq  CVE-2020-29582    medium 5.3  no   1.4.21
okio           2.8.0    GHSA-w33c-445m-f8w7  CVE-2023-3635     medium 5.9  no   3.4.0, 1.17.6

GHSA-2qp4-g3q3-f92w: Improper Locking in JetBrains Kotlin
GHSA-3cqm-mf7h-prrj: Square OkHttp can accept the wrong certificate
GHSA-cqj8-47ch-rvvq: Incorrect Default Permissions in JetBrains Kotlin
GHSA-w33c-445m-f8w7: Okio Signed to Unsigned Conversion Error vulnerability

Summary: 4 OSV records (aliases not merged) affect 3 of 3 checked components: 0 critical, 1 high, 3 medium, 0 low, 0 none, 0 unknown severity; 0 known exploited (CISA KEV).
```

- Read the summary line. "3 of 3 checked" is what you want. Components that were not checked are listed with the reason.
- A match does not mean that your product is exploitable; you have to assess that. If it is, update the library to a version in `Fixed in`. If it is not, write down why. On the basis of the risk assessment and where applicable, products are to be made available without known exploitable vulnerabilities (Annex I Part I, point 2(a)). The guidance regards a vulnerability as known when it is listed in relevant public databases (point 233).
- If you find a vulnerability in a library, address it in your product and report it to whoever makes or maintains the library (Article 13(6)). The guidance says you do not have to report it if you can confirm that they already know about it (point 223), for example from a published advisory.†
- `vulns` sends the names and versions of the components to OSV. See [what leaves your machine](../privacy.md).

**3. Repeat it.** New vulnerabilities are found in old versions too. Run `hullmark vulns` on the stored SBOM of every version you support, for example once a week: `hullmark vulns my-app-android-1.4.0.cdx.json`. You do not need to build the app again. [Using Hullmark in CI](../ci.md) has a weekly job for the current version.

## How do I store it?

- **Name it by version**, for example `my-app-android-1.4.0.cdx.json`, and never overwrite the SBOM of an earlier release.
- **Keep it with the technical documentation.** You keep that for at least 10 years after the product is placed on the market, or for the support period if that is longer (Article 13(13)). You also keep it up to date, where appropriate, at least during the [support period](cra-support-period.md) (Article 31(2)).
- **Keep it where you can find it in an emergency**, not only in build artifacts that your CI service deletes after a while.
- **Look for secrets before you share it.** Syft copies addresses from lock files, and these can contain a user name, a password or a token. Hullmark warns about the common forms, but cannot find all of them.
- **Decide who answers a request** from an authority and where that person finds the file.

`hullmark check` looks for an SBOM only under common names in the project folder, such as `sbom.cdx.json`. If you keep yours elsewhere, the checklist shows a gap although you have one.

## Checklist

- [ ] Create or turn on the lock file for every part of the product, and commit it.
- [ ] Generate an SBOM in the release build of each version and platform.
- [ ] Read the warnings, and compare the SBOM with your build files.
- [ ] Add what the tool cannot see: copied code, prebuilt binaries, your own backend.
- [ ] Check the components for known vulnerabilities before each release.
- [ ] Store the SBOM by version, with the technical documentation.
- [ ] Repeat the vulnerability check regularly for every version you support.

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. It creates an SBOM with Syft or reads one from another tool, warns about common gaps and checks the components for known vulnerabilities. It does not decide whether your SBOM is complete or meets the Regulation. There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text: Articles 3, 13, 31, 69 and 71, Annexes I, II and VII, recital 77.
- **Guidance:** [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj). Not legally binding.

---

Updated on 30 December 2026. Sources last checked on 29 December 2026. Commands tested with Hullmark 0.1.1.

**Disclaimer:** This guide is not legal advice and not a certification. It does not say whether the CRA applies to your product or whether your SBOM is sufficient. For a decision about a specific product, read the sources or ask a lawyer.
