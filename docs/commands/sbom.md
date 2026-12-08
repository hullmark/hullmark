# `hullmark sbom`

Get a software bill of materials (SBOM) for your product and see what is in it.

- `hullmark sbom generate` creates a CycloneDX JSON SBOM with [Syft](https://github.com/anchore/syft), if Syft is installed.
- `hullmark sbom inspect` summarises an existing CycloneDX or SPDX JSON SBOM.

## `sbom generate`

```text
hullmark sbom generate [PATH] [-o FILE] [--force] [--max-size MIB]
```

Scans the directory `PATH` (default: the current directory) with Syft and writes a CycloneDX JSON SBOM to standard output, or to `FILE` with `-o`.

```console
$ hullmark sbom generate my-app -o sbom.json
wrote 4 components to sbom.json
```

The example output is from Syft 1.57, which writes CycloneDX 1.7.

How Syft is found and run:

- Hullmark never downloads or installs Syft. It looks for `syft` (`syft.exe` on Windows) in the directories listed in `PATH`. Relative and empty entries (an empty entry means the current directory) are skipped, and on Unix so are files without an execute bit. An absolute entry that points into a project, such as `node_modules/.bin`, is still searched, so keep such entries out of `PATH` when you scan code you do not trust. If Syft is not found, the command exits with code 2 and points to [Syft's installation guide](https://github.com/anchore/syft#installation). You can also create the SBOM with any other tool and use `sbom inspect`.
- Syft is started directly, without a shell: `syft scan dir:<absolute PATH> -o cyclonedx-json --source-name <name>`, where `<name>` is the last component of `PATH`, so that the SBOM does not contain the absolute path of your machine. If that component is missing, blank, not UTF-8, or contains control or invisible characters, `::` or a CI service message marker such as `##[` or `##vso[`, the name is `project`. Only the directory you passed is given to Syft; nothing from an SBOM is.
- Syft runs in a new, empty directory under the system temporary directory (readable only by you on Unix), removed afterwards; not in the current, the scanned or Syft's own directory. Syft reads `.syft.yaml` and `.syft/config.yaml` from its working directory, and in a repository such a file could make Syft overwrite files through its log, skip packages (`exclude`) or use the network (`enrich`). Your own configuration (`~/.syft.yaml`, `~/.config/syft/config.yaml` and the other XDG locations) and `SYFT_*` environment variables still apply.
- These variables are always set (names as of Syft 1.57): `SYFT_CHECK_FOR_APP_UPDATE=false` (no update check), `SYFT_GOLANG_USE_PACKAGES_LIB=false` (otherwise Syft runs `go list` in a Go project, which can run the project's toolchain and download modules) and `SYFT_CPP_VCPKG_ALLOW_GIT_CLONE=false`.
- With `--offline` (or `offline = true` in `hullmark.toml`), the other Syft features that use the network are turned off as well: `SYFT_ENRICH` is set to empty, and `SYFT_GOLANG_SEARCH_REMOTE_LICENSES`, `SYFT_JAVA_USE_NETWORK`, `SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES`, `SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES` and `SYFT_PYTHON_SEARCH_REMOTE_LICENSES` to `false`. Syft does not use these for directory scans by default, unless your configuration turns them on.
- Syft may run for up to 10 minutes; then it is stopped and the command exits with code 3. Only the `syft` process is stopped; processes it started itself are not (stopping a whole process group needs platform APIs we do not use). The test suite shortens this limit with the `HULLMARK_TEST_SYFT_TIMEOUT_MS` environment variable; it cannot make the limit longer.
- If Syft fails, the command exits with code 3 and shows the last 20 lines of Syft's error output, with colour codes removed, control characters escaped and CI service messages broken up (see below).
- The SBOM is read back with the same reader as `sbom inspect` before it is written. If it cannot be read (for example, it exceeds `--max-size`, 50 MiB by default), nothing is written. Problems found while reading it are printed as warnings.

Writing the file:

- The directory of `FILE` must exist; this and an existing `FILE` are checked before Syft runs.
- The SBOM is written to a temporary file in the same directory, synced to disk and then moved into place, so `FILE` never holds partial output. The temporary file is removed on errors.
- An existing `FILE` is never replaced without `--force`; the final step fails if `FILE` appeared while Syft was running. With `--force`, a regular file or a symbolic link is replaced, not rewritten in place: a symbolic link itself is replaced, not the file it points to, and a replaced regular file keeps its permissions. A directory or device is not replaced.
- Without `-o`, the SBOM is printed to standard output as the same JSON value, with control and invisible characters and the `[` of CI service messages written as `\u` escapes, so that names from the project cannot affect the terminal or a CI log. Files get Syft's output unchanged.
- The global `--format` option does not apply: the SBOM is always CycloneDX JSON, as produced by Syft.

## `sbom inspect`

```text
hullmark sbom inspect FILE [--max-size MIB]
```

Reads a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM and prints:

- the format and its version;
- the number of components, and how many there are per ecosystem (package URL type), most common first;
- components without a package URL or without a version: the count and the first 10 names;
- the number of components without any license;
- the number of direct dependencies, or `unknown` if the SBOM does not say (see below);
- warnings found while reading the SBOM.

Direct dependencies are the ones the SBOM's subject declares: the dependencies of CycloneDX `metadata.component`, or of the only package an SPDX document describes (`DEPENDS_ON` and the `*_DEPENDENCY_OF` relationships, in any scope; `CONTAINS` is not a dependency). If there is no subject, or the subject is a directory and declares no dependencies, as in SBOMs that Syft creates for a directory, hullmark infers them from the dependency graph between the components. A directory is a CycloneDX component of type `file`, or in SPDX a described package with `primaryPackagePurpose` `FILE` or a described element that is not a package. The inference works like this:

- components that depend on others but that no component depends on are taken to be the projects in the directory, such as `demo-web` in an npm project; they are not counted as direct or transitive;
- what these components depend on is direct, for example the packages listed in `package.json` or `Cargo.toml`;
- every other component in the graph is transitive;
- packages of operating system package managers (package URL types `deb`, `rpm`, `apk`, `alpm` and `opkg`) are never taken for projects and stay unknown, so for a scan of a container image or root file system the number of direct dependencies is not inferred from them;
- components that are not in the graph stay unknown. If no component is in a graph, or every component in the graph has a parent (for example because they all form a cycle), the number is `unknown`. It is also `unknown`, with a warning, if the graph does not fit in the memory budget.

For any other subject (a package, application, container, firmware or device) nothing is inferred. If it has no dependencies in the graph, the number is `unknown`; this includes a CycloneDX entry with an empty `dependsOn` list. An SPDX `DEPENDS_ON NONE` relationship of the subject, on the other hand, says that there are none, and the number is `0`.

This is a heuristic, not information from the SBOM. If the graph is incomplete, a transitive dependency whose parents are missing is taken for a project and what it depends on is counted as direct. Syft writes no graph for some project types, such as `go.mod` and `requirements.txt`; there the number stays `unknown`.

`FILE` must be a regular file; directories, FIFOs and devices are rejected. Files larger than `--max-size` (default 50 MiB) are rejected; the other [safety limits](../exit-codes.md) stay in force.

Names come from the SBOM, which is untrusted input: control and invisible characters are escaped in every format, CI service messages are broken up: a backslash goes before the `[` of GitHub Actions `##[command]`, Azure Pipelines `##vso[` and TeamCity `##teamcity[` (any `##` followed by ASCII letters and `[`, in any letter case; in JSON the `[` is written as `\u005b`), and a name at the start of a table line never starts with GitHub Actions' `::command::` form, and Markdown output also escapes Markdown punctuation.

The output format follows the global `--format` option.

### Table (default)

```console
$ hullmark sbom inspect app.cdx.json
Format:                CycloneDX 1.5
Components:            4
Direct dependencies:   2
Without a package URL: 1
Without a version:     0
Without a license:     1

Ecosystem         Components
npm                        2
maven                      1
(no package URL)           1

Components without a package URL:
  no-ref
```

### JSON

The JSON output has a `schema_version` (currently `1`). It changes when a field is removed or changes meaning; new fields may be added without a change. `ecosystem` is `null` for components without a package URL, and `direct_dependencies` is `null` when unknown. Control and invisible characters in names, and the `[` of CI service messages, are written as `\uXXXX` escapes.

```console
$ hullmark --format json sbom inspect app.spdx.json
{
  "schema_version": 1,
  "format": "SPDX",
  "format_version": "2.2",
  "components": 3,
  "ecosystems": [
    {
      "ecosystem": "pypi",
      "components": 3
    }
  ],
  "without_purl": {
    "count": 0,
    "names": []
  },
  "without_version": {
    "count": 0,
    "names": []
  },
  "without_license": 1,
  "direct_dependencies": 2,
  "warnings": [
    "the described package `demo-app` is treated as the product and not checked"
  ]
}
```

### Markdown

```console
$ hullmark --format markdown sbom inspect app.cdx.json
## SBOM summary

| Item | Value |
|---|---|
| Format | CycloneDX 1.5 |
| Components | 4 |
| Direct dependencies | 2 |
| Without a package URL | 1 |
| Without a version | 0 |
| Without a license | 1 |

### Ecosystems

| Ecosystem | Components |
|---|---:|
| npm | 2 |
| maven | 1 |
| \(no package URL\) | 1 |

### Components without a package URL

- no\-ref
```

## Exit codes

| Code | When |
|---:|---|
| 0 | The SBOM was generated or inspected. |
| 2 | Syft is not in `PATH`; the directory to scan does not exist; the directory of `FILE` does not exist; `FILE` exists without `--force`, or is a directory or device; the SBOM file does not exist or is not a regular file; the SBOM is invalid, unsupported or exceeds a limit. |
| 3 | Syft could not be started, failed or timed out; a file could not be read or written. |

See [exit codes](../exit-codes.md) for all commands.
