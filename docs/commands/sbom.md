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
- Syft may run for up to 10 minutes; then it is stopped and the command exits with code 3. Processes that Syft started itself are not stopped.
- If Syft fails, the command exits with code 3 and shows the last 20 lines of Syft's error output, with colour codes removed, control characters escaped and CI service messages broken up (see below).
- The SBOM is read back with the same reader as `sbom inspect` before it is written. If it cannot be read (for example, it exceeds `--max-size`, 50 MiB by default), nothing is written. Problems found while reading it are printed as warnings.

Writing the file:

- The directory of `FILE` must exist; this and an existing `FILE` are checked before Syft runs.
- The SBOM is written to a temporary file in the same directory, synced to disk and then moved into place, so `FILE` never holds partial output. The temporary file is removed on errors.
- An existing `FILE` is never replaced without `--force`; the final step fails if `FILE` appeared while Syft was running. With `--force`, a regular file or a symbolic link is replaced, not rewritten in place: a symbolic link itself is replaced, not the file it points to, and a replaced regular file keeps its permissions. A directory or device is not replaced.
- Without `-o`, the SBOM is printed to standard output as the same JSON value, with control and invisible characters and the `[` of CI service messages written as `\u` escapes, so that names from the project cannot affect the terminal or a CI log. Files get Syft's output unchanged.
- The global `--format` option does not apply: the SBOM is always CycloneDX JSON, as produced by Syft.

## What the SBOM may miss

An SBOM from `sbom generate` lists what Syft finds in the files of the directory. Dependencies that are not in the SBOM are not checked by `vulns` either. The statements about Syft here were tried out with Syft 1.57.2.

### Projects without a lock file

For most package managers, Syft reads lock files only. After `sbom generate`, and for `vulns` with a directory, hullmark looks for projects that have dependencies but no lock file that Syft reads, and warns about them on standard error, also with `--quiet`. The exit code does not change. There is one warning per package manager, with one of the projects as an example:

```console
$ hullmark sbom generate my-app -o sbom.json
warning: the SBOM does not include the Gradle dependencies of settings.gradle.kts: Syft reads them only from gradle.lockfile, and there is none that lists the libraries of the app. Vulnerabilities in them are not found. Turn on dependency locking (https://docs.gradle.org/current/userguide/dependency_locking.html), or create the SBOM with the CycloneDX Gradle plugin (https://github.com/CycloneDX/cyclonedx-gradle-plugin) and pass that file to `hullmark vulns`.
wrote 1 component to sbom.json
```

| Project | Lock files that Syft reads |
|---|---|
| Gradle: `build.gradle`, `settings.gradle` (also `.kts`) | `gradle.lockfile` |
| CocoaPods: `Podfile` | `Podfile.lock` |
| Swift packages: `Package.swift`, Xcode projects | `Package.resolved` |
| Dart and Flutter: `pubspec.yaml` | `pubspec.lock` |
| npm, Yarn, pnpm, Bun: `package.json` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `deno.lock`; not `npm-shrinkwrap.json` or `bun.lockb` |
| .NET: `*.csproj`, `*.fsproj`, `*.vbproj` with `PackageReference` | `packages.lock.json`, or `*.deps.json` in the build output |
| Python: `pyproject.toml`, `Pipfile` | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `*requirements*.txt` (only entries with an exact version, `==`) |
| Composer: `composer.json` | `composer.lock` |
| Bundler: `Gemfile` | `Gemfile.lock` |
| Cargo: `Cargo.toml` | `Cargo.lock` |

No warning does not mean that the SBOM is complete:

- Only the package managers in the table are covered. For Maven, for example, Syft reads `pom.xml`, which names only direct dependencies.
- One `gradle.lockfile` with libraries of the app is enough for a whole Gradle build. If only some of its app modules are locked, there is no warning about the others.
- hullmark does not compare a lock file with the manifest, so an outdated lock file goes unnoticed. For Swift it only checks that every package is pinned by name.
- Directories such as `.git`, `node_modules`, `vendor`, `Pods`, `build`, `dist` and `target` are not searched, and symbolic links are not followed. The search stops at 24 levels and 200000 entries; a warning says so if a limit is reached or a directory cannot be read.

The search does not take Syft's `exclude` setting into account, so it can warn about a project that you left out on purpose.

### Gradle and Android

Syft does not read `build.gradle`, version catalogs (`libs.versions.toml`) or `verification-metadata.xml`. There are two ways to get the libraries of an Android app into the SBOM:

- [Dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html): turn it on in the build file of the app module, write the lock file and commit it. Update it whenever dependencies change.

  ```kotlin
  dependencyLocking {
      lockAllConfigurations()
  }
  ```

  ```sh
  ./gradlew :app:dependencies --write-locks
  ```

  The lock file also lists test libraries and build tools, and Syft puts them all into the SBOM.
- The [CycloneDX Gradle plugin](https://github.com/CycloneDX/cyclonedx-gradle-plugin) creates an SBOM from the build itself. Pass its JSON file to `sbom inspect` and `vulns`.

### npm development dependencies

Syft leaves out npm development dependencies (`devDependencies` and what only they need) by default. If you use a bundler, code from them can still end up in your product. When the SBOM contains npm packages, a note says so, unless `--quiet` is given or the variable is set. To include them:

```sh
SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true hullmark sbom generate . -o sbom.cdx.json
```

For a large Yarn monorepo we tried, Syft without this setting listed a slightly different set of packages on each run, and some packages needed at run time were missing. With the setting, three runs gave the same result.

### Test projects and fixtures

Syft also reads lock files in test directories, so packages of test projects can appear as components of your product. To leave directories out, set `SYFT_EXCLUDE`; the pattern must start with `./`, `*/` or `**/`:

```sh
SYFT_EXCLUDE='./tests/**' hullmark sbom generate . -o sbom.cdx.json
```

### Licenses and direct dependencies

`sbom inspect` often shows many components "without a license" and `unknown` direct dependencies for an SBOM from Syft. This is not a defect of your project: most lock files contain no licenses, and for some of them, such as `gradle.lockfile`, `Package.resolved` and `go.mod`, Syft writes no dependency graph.

## `sbom inspect`

```text
hullmark sbom inspect FILE [--max-size MIB]
```

Reads a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM and prints:

- the format and its version;
- the number of components, and how many there are per ecosystem (package URL type), most common first;
- components without a package URL or without a version: the count and the first 10 names. `UNKNOWN`, which Syft writes when it finds no version, counts as no version;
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

Names come from the SBOM, which is untrusted input. In every format, control and invisible characters are escaped and CI service messages are broken up (see [exit codes](../exit-codes.md)); Markdown output also escapes Markdown punctuation.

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
