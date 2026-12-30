# `hullmark vulns`

Check the components of an SBOM for known vulnerabilities in the [OSV](https://osv.dev) database, and flag those that the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog lists as exploited.

```text
hullmark vulns PATH [--fail-on LEVEL]... [--max-size MIB] [--format table|json|markdown|sarif]
```

`PATH` is a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM file, or a directory. For a directory, an SBOM is generated with Syft first, exactly as [`sbom generate`](sbom.md#sbom-generate) does (Syft must be installed; it is never downloaded). Dependencies that Syft does not find are not checked: see [What the SBOM may miss](sbom.md#what-the-sbom-may-miss).

What is sent over the network, and what never is, is described in [privacy](../privacy.md): the package URLs of the components (for Go modules the name and version) go to OSV, and the KEV catalog is downloaded as a whole. Both go through the cache, so `--offline` works with the data of an earlier run of the same SBOM.

## Output

A table on standard output (`--format table`, the default), one row per OSV record and package:

```console
$ hullmark vulns sbom.cdx.json
Component                            Version  Vulnerability                    Aliases         Severity            KEV  Fixed in
org.apache.logging.log4j/log4j-core  2.14.1   GHSA-jfh8-c2jp-5v3q              CVE-2021-44228  critical 10.0       yes  2.15.0, 2.3.1
evil                                 1.0.0    TEST-WITHDRAWN-0001 (withdrawn)  -               critical 9.8        no   -
lodash                               4.17.20  GHSA-35jh-r3h4-6jhm              CVE-2021-23337  high 7.2            no   4.17.21
lodash                               4.17.20  GHSA-29mw-wpgm-hmr9              CVE-2020-28500  medium 5.3          no   4.17.21
jinja2                               2.11.2   TEST-V4-0001                     -               unknown (CVSS 4.0)  yes  2.11.3

GHSA-29mw-wpgm-hmr9: Regular Expression Denial of Service (ReDoS) in lodash
GHSA-35jh-r3h4-6jhm: Command Injection in lodash
GHSA-jfh8-c2jp-5v3q: Remote code injection in Log4j
TEST-V4-0001: A synthetic record with only a CVSS v4 vector
TEST-WITHDRAWN-0001: A synthetic withdrawn record

not checked: pkg:npm/app@1.0.0 - the product this SBOM describes
not checked: vendored-lib 0.3 - no package URL
not checked: pkg:deb/debian/curl@7.88.1 - distribution packages are not checked yet

Summary: 5 OSV records (aliases not merged) affect 4 of 5 checked components: 1 critical, 1 high, 2 medium, 0 low, 0 none, 1 unknown severity; 2 known exploited (CISA KEV). 3 components not checked. 1 withdrawn record shown but not counted.
```

The example uses recorded OSV responses for a test SBOM; `TEST-*` records are synthetic. One test row is left out here but counted in the summary.

- **Rows** are sorted by severity (critical first, `unknown` last), then by vulnerability ID and package URL, so the same data always gives the same output.
- **Version** is the version in the package URL, which was looked up. If the SBOM states another version for the component, a warning says so, and JSON has both.
- **Aliases** are other IDs of the same record. The table and Markdown show at most two CVE IDs, those in the KEV catalog first, or one other ID if there is no CVE ID. `+16` after them means that the record has 16 more, which JSON lists. Records that are aliases of each other (for example a GitHub and a PyPI advisory for one CVE) are not merged yet: each is its own row and is counted on its own, and the summary says "OSV records", not vulnerabilities. In all 0.1.x versions, an entry of `findings` in JSON and a SARIF result, with its `ruleId` and fingerprint, stand for one OSV record.
- **Fixed in** lists the versions that OSV names as fixed for this package, in the order of the record: from `SEMVER` and `ECOSYSTEM` ranges of the affected entries with the same package URL (without version), or the same OSV ecosystem and name (for NuGet and Cargo without regard to case, for Cargo also with `-` equal to `_`). `GIT` ranges name commits, not versions, and are left out. If the record names no range for this package, the cell is `-`.
- **Not checked** lists the components that were not looked up, with the reason; see [below](#components-that-are-not-checked).
- **Summary**: the last line. Counts are per OSV record, not per row.

If standard error is a terminal, a line such as `looking up 5554 components in OSV...` is printed before the lookup, which can take many seconds for a large SBOM. It is left out with `--quiet` and in offline mode.

`--format json` prints the same data as one JSON object. `schema_version` is `1`; it changes when fields are removed or change meaning. New fields may be added without a change, and any field with a fixed set of values, such as `reason` or `source`, may get new ones. See [What stays stable](../stability.md).

| Field | Content |
|---|---|
| `summary` | The counts: `components`, `checked`, `not_checked`, `records`, `affected_components`, the records per level (`critical`, `high`, `medium`, `low`, `none`, `unknown`), `known_exploited` (`null` if the KEV catalog is unavailable) and `withdrawn`. |
| `kev` | `available`, and the `catalog_version` or the `error`. |
| `findings` | One entry per row; see the next table. |
| `not_checked` | The components that were not looked up, without the exceptions listed [below](#components-that-are-not-checked): `name`, `version`, `purl`, `reason` and `message` (the reason in words). `purl` is the package URL of the SBOM in its canonical form, with qualifiers and subpath, or `null` if there is no valid one. `reason` is `product`, `no_purl`, `no_version`, `local_package`, `not_published`, `invalid_version`, `no_namespace`, `rejected`, `distro_not_supported_yet`, `type_not_supported_yet` or `unsupported_ecosystem`. |
| `warnings` | Texts; see [Warnings](#warnings) for the ones it leaves out. |

Each entry of `findings` has:

| Field | Content |
|---|---|
| `id`, `aliases`, `summary` | The OSV ID, the other IDs and the summary of the record. |
| `severity` | `level`, `source` (`cvss_v3`, `malicious_package`, or `null` for an unknown level), `score`, `cvss_version` and `vector`. |
| `known_exploited` | `status` (`listed`, `not_listed` or `unknown`), the matching `cve_ids`, `date_added` and `ransomware` (use in ransomware campaigns: `known`, `unknown` or `unrecognized`; `null` if the record is not listed). |
| `fixed_versions` | The versions that OSV names as fixed. |
| `purl`, `components` | The affected package URL, without qualifiers and subpath, and the `name` and `version` of each component that has it. |
| `withdrawn` | When the record was withdrawn, or `null`. |
| `references` | The links from OSV, each with `type` and `url`. |

`--format markdown` prints the same table, the summaries, the components not checked and the summary line as Markdown, for a pull request comment or a document, with a note that the report helps you prepare and is not legal advice or a certification. Each vulnerability ID links to its page on `osv.dev`; these are the only links. Reference URLs from OSV are not rendered (they are in the JSON output).

`--format sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log for GitHub code scanning and other tools that read SARIF:

- `tool.driver` is `hullmark` with its version and the project page;
- one rule per OSV ID, with the summary, a link to `osv.dev`, the aliases and the CVSS vector, and GitHub's `security-severity` property set to the CVSS v3 score when there is one, and to `10.0` for a malicious package, which has no score;
- one result per row, except withdrawn records. The level is `error` for critical, high and known exploited records, `warning` for medium and `unknown`, and `note` for low and none;
- `invocations[0]` has `executionSuccessful` and, as `toolExecutionNotifications` of level `warning`, how many components were checked and how many were not checked for each reason, an unavailable KEV catalog, problems found while reading the SBOM, and missing dependencies. Components not checked because they are the product are in an entry of level `note`, which names the first five;
- every result points to the SBOM file as you passed it, if that is a relative path without `..`; of an absolute path or a path with `..` only the file name is kept, so the log contains no paths of your machine. For a directory, the location is the directory. The line is always 1, because a finding is about the whole file;
- `partialFingerprints` is derived from the ID and the package URL, so a finding keeps its identity between runs and one record that affects two packages stays two alerts. The package URL includes the version: an update to another vulnerable version gives a new alert. `locations` is not part of the fingerprint and may change in a later version.

Text from OSV and from the SBOM (summaries, names, versions, URLs) is untrusted. In the table it is printed with control and invisible characters escaped and CI service messages broken up, as described in [exit codes](../exit-codes.md#text-from-files). In Markdown every character that Markdown or HTML could interpret (`|`, `` ` ``, `*`, `_`, `[`, `]`, `<`, `>` and all other ASCII punctuation) gets a backslash and line breaks are escaped, so text cannot add links, HTML, emphasis, table cells or lines. In JSON and SARIF it keeps its value, with control characters and the `[` of CI service messages written as `\u` escapes; SARIF message texts also escape control characters and `\`, `[` and `]`, so they cannot form SARIF links. With `--format json` or `sarif` the summary line goes to standard error, unless `--quiet`.

## Components that are not checked

`vulns` lists the components that were not looked up, with the reason:

- the product the SBOM describes. In an SBOM that Syft made for a directory, this is also the Dart or Flutter project whose `pubspec.yaml` lies at the top of that directory;
- no package URL, or no known version in it (`UNKNOWN` counts as no version, and so does a Go version without a number, such as `devel`);
- an npm package with the version `0.0.0-use.local`. Yarn gives this version to local packages, from a workspace or a `link:`; OSV would treat it as a very old version of the published package and report vulnerabilities that your copy may not have;
- a package URL whose name or version is not that of a published package, for example a local path (`pkg:swift/Users/name/lib@1.0.0`), a URL or a Git address. It is not sent to OSV. [Privacy](../privacy.md#what-is-sent-to-osv) lists the rules;
- a version that packages of this type do not have, such as `latest` for npm. It can be a token, so it is not sent to OSV and not shown. A [warning](#warnings) names these components, so that a report without vulnerabilities does not look complete. A `v` before a whole version (`v4.17.20`) is accepted;
- a Swift package URL without a namespace, which Syft writes for packages from a registry (`pkg:swift/mona.linkedlist@1.2.0`): OSV knows Swift packages by their repository;
- a package URL that OSV rejected. The other components are still checked;
- a package type that Hullmark does not support yet: Linux distribution packages (`deb`, `rpm`, `apk`), GitHub Actions (`pkg:github`), C and C++ packages (`generic`, `conan`, `vcpkg`) and others. OSV may have records for them. See [Packages that `vulns` does not check](sbom.md#packages-that-vulns-does-not-check);
- a package type OSV does not cover (CocoaPods). A subspec such as `AFNetworking/NSURLSession` is shown under the package URL of its pod.

Review these components another way, for example in the advisories of each project. If a version is missing or cannot be used, correct it in the SBOM and run `vulns` again.

Components with the same package URL (or name and version) share a line, such as `(12 components)`. For each reason except the product, at most 5 lines are shown, then the number of components left out. `--format json` lists every one of them.

The product is listed if it is one of the components: in SPDX if the document describes exactly one package, in CycloneDX only if `components` lists it too.

Parts of the product with its package URL and version, such as the binaries of a crate, count as the product. No format lists them, JSON included.

A component that has neither a usable name nor a valid package URL cannot be listed. It is skipped, is not in any count, and gives a [warning](#warnings).

Names, versions and package URLs can hold local paths, or addresses with a password. The table, Markdown, SARIF and all warnings leave out what looks like one:

- the name is shown up to where the address starts, or only the last part of a path;
- package URLs are shown without qualifiers and subpath;
- access tokens in a known form, such as `ghp_...`, are left out of names and versions ([privacy](../privacy.md#what-is-sent-to-osv) lists the forms);
- a version that does not have the form of versions of its type is left out, because it can be a token. This does not apply to components without a package URL and to package types that Hullmark does not check.

This cannot recognise every form, such as the relative path `work/name/lib`, or `first.last:password@1.0`, which looks like a Maven name. Without a package URL, a Maven name whose group has no dot is cut too: `junit:junit@4.13.2` is shown as `junit`.

JSON keeps the names, versions and package URLs of the SBOM, except in `warnings`; only the package URLs in `findings` lack qualifiers and subpath. Check a report before you publish it, especially JSON.

"0 checked" is not "no vulnerabilities": if nothing was looked up, the summary says so, and a warning on standard error (also with `--quiet`) gives the counts; with `--fail-on`, `vulns` then exits with 2, because no threshold can be decided.

Syft usually lists your own project without marking it. If the SBOM of a directory has only one package, GitHub Actions aside, Hullmark cannot tell whether that is your project or a dependency. It checks the package, but a warning says that dependencies may be missing.

For npm, `vulns` with a directory can tell: a package is your own if a `package.json` in the directory has its name and version, or lies in the directory that the lock file gives as its path. The name alone is enough if that `package.json` lies next to a lock file, or if the lock file has a link to the package, as npm writes it for a workspace: then the lock file may have an older version. Your own packages are checked, because one can be a copy of a published package, but they do not count as checked dependencies. The same is true for Go programs in `node_modules`, such as esbuild. If the SBOM lists no other npm package, a warning says so, also if it lists dependencies of another language. If it lists nothing else at all, `--fail-on` also exits with 2 unless a vulnerability that was found reaches the threshold. This also applies to an npm project that has no dependencies at all. For such a project, leave out `--fail-on`, or check an SBOM file from [`sbom generate`](sbom.md#sbom-generate) instead of the directory. An SBOM file does not contain this information, so there your own packages count as dependencies. The [directories that are not searched](sbom.md#projects-without-a-lock-file) are the same as for lock files.

Dart packages further down in the directory, such as `packages/ui_kit` or a copy in `third_party/`, are checked like any other package, because a copy of a published package can have known vulnerabilities. They do not show that dependencies were checked, which Syft takes from `pubspec.lock`. If nothing else was checked, a warning says so, and `--fail-on` exits with 2 unless a vulnerability that was found reaches the threshold.

## Severity

The level comes from the CVSS v3.0 or v3.1 base score, which Hullmark computes from the vector with the formulas of the [CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document): critical 9.0 to 10.0, high 7.0 to 8.9, medium 4.0 to 6.9, low 0.1 to 3.9, none 0.0. If a record has several v3 vectors, the highest score counts. CVSS 3.0 vectors are computed with the rounding of CVSS 3.1, which can differ by 0.1 from a CVSS 3.0 calculator in rare cases.

If a record has no such vector for the vulnerability as a whole, the one it gives for the affected package is used. Then one record can have different levels for different packages; the summary counts it once, with the highest.

A record about a malicious package (its ID or an alias starts with `MAL-`) is `critical`, whatever its score: such a package is meant to do harm. The table shows `critical (malicious package)`. Remove the package and check the machines it ran on.

Other records without a valid CVSS v3 vector have the level `unknown`; the table shows the CVSS version, if there is another vector, and JSON the vector. This does not mean that they are harmless. In particular:

- records for the **Go standard library** (`GO-*`) have no severity in OSV. They are found only if the SBOM [lists the standard library](sbom.md#go-standard-library);
- records with **only a CVSS v4 vector**, as in some newer advisories: Hullmark does not compute v4 scores yet. If a later version does, these records will get a level and can then reach `--fail-on critical`, `high` or `medium`.

`--fail-on critical`, `high` and `medium` do not catch these records; [`--fail-on unknown`](#--fail-on-and-exit-codes) does. Other severity entries in OSV records (such as Ubuntu's) are not used.

## Names with capitals

OSV compares the names of Go modules and Swift packages with regard to case. If the OSV record has capitals that the name in the SBOM lacks (`github.com/masterminds/vcs` instead of `github.com/Masterminds/vcs`), OSV does not find it, and Hullmark reports no vulnerability. Some SBOM tools write Go names in lowercase because the package URL specification asks for it. Check that the SBOM has the module paths as they are in `go.mod`. A name with capitals is also looked up in lowercase (for Swift only on `github.com`).

A few OSV records for Composer and Hex packages have capitals in the name although the registry has it in lowercase, such as `KnpLabs/knp-snappy`. Hullmark does not find these records.

## Known exploited (KEV)

A record is flagged when its ID, one of its aliases or one of its upstream IDs is a CVE in the KEV catalog. The `KEV` column shows `yes`, `no`, or `?` when the catalog is unavailable. `known_exploited` in JSON and `--fail-on kev` refer only to the CISA KEV catalog; if we add another source, it will get fields of its own.

If the catalog cannot be downloaded or read (network error, offline without a cached copy, a damaged or implausibly short catalog), the OSV results are still printed, without KEV flags, and a warning on standard error says so: `warning: KEV flags unavailable: ...`. The summary then says "known exploitation unknown (CISA KEV unavailable)".

## Withdrawn records

OSV keeps records that were withdrawn (for example because the report was wrong). They are shown, marked `(withdrawn)`, so that you can see why a scanner might have reported them, but they are not counted in the summary and never fail `--fail-on`.

## `--fail-on` and exit codes

Without `--fail-on`, `vulns` exits with 0 when the lookup finished, whatever it found. With `--fail-on`, it exits with 1 if a record that is not withdrawn reaches a threshold:

| `--fail-on` | Fails on |
|---|---|
| `critical` | a critical record |
| `high` | a critical or high record |
| `medium` | a critical, high or medium record |
| `unknown` | a record with an unknown [severity](#severity), such as those for the Go standard library |
| `kev` | a record in the KEV catalog |

With `--fail-on`, components that were skipped or not checked do not change the exit code, unless no dependency could be checked and no threshold is reached (exit code 2). Read the warnings in the log or the report too: exit code 0 covers only the checked components.

The option may be repeated (`--fail-on high --fail-on kev`): any threshold fails. Records with the level `unknown` reach only the threshold `unknown`. If there are such records and you set `critical`, `high` or `medium` without `unknown`, a line on standard error gives their number, so that you can review them. It is a warning if no threshold is reached, and otherwise a note, which `--quiet` hides.

`--fail-on kev` needs the catalog. If it is unavailable and another threshold is reached, `vulns` exits with 1 and a warning says that KEV could not be checked. If no other threshold is reached and there are records that are not withdrawn, Hullmark cannot say that no record is known to be exploited, so it prints the results and then exits with 3 (network or I/O error).

Other errors: an SBOM file that does not exist, is not valid or is not supported exits with 2; one that cannot be read, for example without permission, exits with 3; a failed OSV lookup (network error, an error status, more than 25 package URLs that OSV rejects, a response that cannot be parsed or exceeds a limit, data missing from the cache in offline mode) exits with 3, and nothing is printed on standard output. See [exit codes](../exit-codes.md).

The report is limited to 64 MiB of data in memory. It lists every vulnerability with every component it affects, so an SBOM that repeats a vulnerable package URL thousands of times can exceed the limit. Then `vulns` exits with 3 instead of printing part of the findings. Remove the repeated components, or split the SBOM and check the parts. A report with 5,000 findings normally stays well below the limit. A table that would take more than 16 MiB with aligned columns is printed without alignment.

## Warnings

Warnings go to standard error, also with `--quiet`:

- problems found while reading the SBOM (listed below);
- for a directory, [projects whose dependencies Syft cannot see](sbom.md#projects-without-a-lock-file), and [Electron](sbom.md#npm-development-dependencies) and the [Go standard library](sbom.md#go-standard-library) if they are missing;
- an SBOM that lists only the product, npm packages of the directory itself but no others, only one package that may be the product, or a Dart or Flutter project but no packages from a `pubspec.lock`;
- an SBOM that lists Go modules but not the Go standard library;
- components that were not checked, with the count per reason (the product alone gives no warning). A second warning names the ones whose version cannot be used;
- values OSV sent that were dropped;
- in offline mode, the age of cached data that is 24 hours old or older. More recent data gives only a note, which `--quiet` hides and no report contains;
- the first problem with the cache;
- problems in the KEV catalog, and an unavailable catalog;
- with `--fail-on`, records of unknown severity that no threshold counts, and a KEV threshold that could not be checked.

The reports contain some of them too:

- **JSON** has them in `warnings`, except those about `--fail-on` and the counts of components that were not checked (these are in `not_checked`).
- **Markdown and SARIF** have the ones about the SBOM: problems found while reading it, missing dependencies, and versions that cannot be used. Both also say if the KEV catalog is unavailable.
- **The table** does not contain warnings: `hullmark vulns sbom.cdx.json > report.txt` leaves them out of the file.

Problems found while reading the SBOM include:

- a component whose name is missing or longer than 4096 bytes. If it has a valid package URL, it is listed and checked under the name in that URL. If not, it is skipped. If that leaves no component, another warning says so;
- an invalid package URL: the component is listed as not checked, without a package URL;
- a version that differs from the one in the package URL.

At most 100 of these are shown. If there are more, a last line gives the number of the others and, if components were skipped, how many in total.
