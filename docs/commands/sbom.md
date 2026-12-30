# `hullmark sbom`

Get a software bill of materials (SBOM) for your product and see what is in it.

- `hullmark sbom generate` creates a CycloneDX JSON SBOM with [Syft](https://github.com/anchore/syft), if Syft is installed.
- `hullmark sbom inspect` summarises an existing CycloneDX or SPDX JSON SBOM.

[SBOM for the CRA](../guides/cra-sbom.md) explains what to generate, store and check.

## `sbom generate`

```text
hullmark sbom generate [PATH] [-o FILE] [--force] [--max-size MIB]
```

Scans the directory `PATH` (default: the current directory) with Syft and writes a CycloneDX JSON SBOM to standard output, or to `FILE` with `-o`.

```console
$ hullmark sbom generate my-app -o sbom.cdx.json
note: Syft leaves out npm development dependencies (devDependencies) by default. If any of them end up in your product, or if you use Yarn workspaces, where Syft can then also miss run-time dependencies, set the environment variable SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true and run this again
wrote 4 components to sbom.cdx.json
```

The example is a small npm project scanned with Syft 1.57, which writes CycloneDX 1.7. The note is explained [below](#npm-development-dependencies).

Syft can copy passwords and tokens from lock files into the SBOM. Hullmark warns about the ones it finds, but it [cannot find all of them](#writing-the-file). Remove them before you publish the SBOM.

An existing `FILE` is replaced only with `--force`. [Details](#details) describes how Syft is run and how the file is written.

## What the SBOM may miss

An SBOM from `sbom generate` lists what Syft finds in the files of the directory. Dependencies that are not in the SBOM are not checked by `vulns` either. Tested with Syft 1.57.2.

### Projects without a lock file

For most package managers, Syft reads lock files only. `sbom generate`, and `vulns` with a directory, warn about projects that have dependencies but no lock file that Syft reads. Gradle builds and Podfiles always count as having dependencies, and so do manifests that cannot be read. There is one warning per package manager (two for NuGet if there is a `packages.config` as well), one for [Electron](#npm-development-dependencies) and one for the [Go standard library](#go-standard-library), with one project as an example. Warnings go to standard error, also with `--quiet`, and do not change the exit code:

```console
$ hullmark sbom generate android-app -o sbom.cdx.json
warning: the SBOM lacks Gradle dependencies of build.gradle.kts, so `hullmark vulns` cannot check them: Syft needs a gradle.lockfile, and none lists the libraries of the app. Turn on dependency locking: https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#gradle-and-android
wrote 1 component to sbom.cdx.json
```

| Project | Lock files that Syft reads |
|---|---|
| Gradle: `build.gradle`, `settings.gradle` (also `.kts`) | `gradle.lockfile` |
| CocoaPods: `Podfile` | `Podfile.lock` |
| Swift packages: `Package.swift`, Xcode projects | `Package.resolved` |
| Dart and Flutter: `pubspec.yaml` | `pubspec.lock` |
| npm, Yarn, pnpm, Bun: `package.json` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `deno.lock`; not `npm-shrinkwrap.json` or `bun.lockb` |
| .NET: `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Build.props`, `Directory.Build.targets` with `PackageReference`; `packages.config` | `packages.lock.json`, or `*.deps.json` in the build output |
| Python: `pyproject.toml`, `Pipfile`, `pylock.toml`, `*requirements*.in`, `*requirements*.txt` without exact versions, `requirements/*.txt` | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `*requirements*.txt` (only entries with an exact version, `==`), or a `.venv` or `venv` with installed packages |
| Composer: `composer.json` | `composer.lock` |
| Bundler: `Gemfile` | `Gemfile.lock` |
| Cargo: `Cargo.toml` | `Cargo.lock` |
| vcpkg: `vcpkg.json` | none: Syft lists only the project itself |
| Conan: `conanfile.py` with `requires`, except in `test_package` | `conan.lock`. Syft also reads `conanfile.txt` |
| PlatformIO: `platformio.ini` with `lib_deps`, `framework`, `extra_configs` or a `platform` other than `native` | none |
| ESP-IDF: `idf_component.yml` with dependencies, `dependencies.lock` | none |
| Unity: `Packages/manifest.json` | none |

`vulns` does not check CocoaPods, vcpkg, Conan, PlatformIO, ESP-IDF and Unity packages, even if the SBOM lists them: see [Packages that `vulns` does not check](#packages-that-vulns-does-not-check).

No warning does not mean that the SBOM is complete:

- Only the files in the table are looked at. There is no warning for CMake (`FetchContent`), Zephyr (`west.yml`), Arduino libraries (`library.properties`), an ESP-IDF project without `idf_component.yml`, `setup.py`, `setup.cfg`, `gems.rb` or Carthage. For Maven, Syft reads `pom.xml`, which names only direct dependencies.
- The content of most lock files is not checked: an empty, damaged or outdated one goes unnoticed. For Swift, every package must be pinned by name; for requirements files and Gradle, see the next two points. A virtual environment (`.venv`, `venv`) can be outdated as well: it counts as soon as any package is installed in it.
- One exact version is enough for a requirements file, although Syft skips its other entries. Exact means a single `name==version`: entries such as `name>=1,==1.5`, `name==1.*` and `name==$VERSION` do not count. A requirements file without exact versions gets no warning if it contains a line of plain text. Files with `dev`, `docs`, `lint` or `test` as a word in the name do not count as lock files. Syft does not follow `-r`, and it reads an included file only if its name contains `requirements`.
- A NuGet lock file counts only for the project in its directory, and `*.deps.json` for the innermost project around it. Packages in a `Directory.Build.props` or `Directory.Build.targets` count for every project below it, up to the next file of the same name, unless that has an `Import`.
- One `gradle.lockfile` with libraries of the app is enough for a whole Gradle build (a directory with a settings file). If only some of its app modules are locked, there is no warning about the others.
- A package in a directory below a workspace root counts as part of the workspace, even if the workspace does not list it. A local Dart package is covered by any `pubspec.lock` that lists its directory.
- `vulns` with an SBOM file knows less than with a directory: it warns about a Dart or Flutter project only if the SBOM has no package from any `pubspec.lock`. If one of two apps has a lock file, it says nothing about the other one.
- Directories such as `.git`, `node_modules`, `vendor`, `Pods`, `.pio`, `managed_components`, `PackageCache`, `build`, `dist` and `target` are not searched, and symbolic links are not followed. Only a lock file may be a link: a relative one that points directly to a file in the scanned directory.
- The search ends at 24 levels of directories, 200000 entries, 64 MiB of paths or 256 MiB read. A warning says so if a limit is reached or a directory cannot be read.

The search does not take Syft's `exclude` setting into account, so it can warn about a project that you left out on purpose.

### Packages that `vulns` does not check

Hullmark checks almost nothing of a product in C or C++. Syft lists only what a few package managers name, and `vulns` does not look up the package URL types that such components have (`generic`, `conan`, `vcpkg`) or components without a package URL, such as those that only have a CPE. `vulns` lists them as not checked. The same is true for the packages of PlatformIO, ESP-IDF, Unity and CocoaPods.

If the SBOM lacks any of them, add each library with its version to the `components` of the SBOM by hand, for example as `{"type": "library", "name": "ArduinoJson", "version": "6.21.3"}`, so that the SBOM is complete and the report names them as not checked. Then follow the security advisories of each library. The warnings for a directory stay, because Hullmark creates its SBOM anew; check the SBOM file instead.

### Copies of libraries

Syft finds a library by a lock file or a package manifest. A copy of the source code without one, such as `lib/jquery-1.12.4.min.js` or `lib/PHPMailer/` in a WordPress plugin, or `lib/mbedtls/` in firmware, is not in the SBOM and gives no warning. A `composer.json` in the copy does not help: Syft reads only `composer.lock`. Install such libraries with a package manager that has a lock file, or add them to the SBOM by hand. With a package URL, such as `pkg:npm/jquery@1.12.4` or `pkg:composer/phpmailer/phpmailer@5.2.0`, `vulns` checks them.

### Gradle and Android

Syft does not read `build.gradle`, version catalogs (`libs.versions.toml`) or `verification-metadata.xml`. There are two ways to get the libraries of an Android app into the SBOM:

- [Dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html): add this to the build file of the app module (the same in Kotlin and Groovy):

  ```kotlin
  dependencyLocking {
      lockAllConfigurations()
  }
  ```

  Then write the lock file, `app/gradle.lockfile` for a module named `app`, and commit it. The task covers only the project it is run for, so name the module. Run it again whenever dependencies change.

  ```sh
  ./gradlew :app:dependencies --write-locks
  ```

  The lock file also lists test libraries and build tools, and Syft puts them all into the SBOM.
- The [CycloneDX Gradle plugin](https://github.com/CycloneDX/cyclonedx-gradle-plugin) creates an SBOM from the build itself. Version 3.6.1 needs Gradle 8.4 or later. Add it to the build file in the root directory:

  ```kotlin
  plugins {
      id("org.cyclonedx.bom") version "3.6.1"
  }
  ```

  Then create the SBOM and check it:

  ```sh
  ./gradlew cyclonedxBom
  hullmark vulns build/reports/cyclonedx/bom.json
  ```

### Go standard library

Every Go program contains the Go standard library, which has known vulnerabilities of its own. Syft does not list it for a `go.mod`: the version there is only the lowest one that can build the module. It takes the real version from a compiled program. If the directory has a `go.mod` and the SBOM lacks the standard library, there is a warning, also with `--quiet`:

```text
warning: the SBOM lacks the Go standard library, which go.mod uses, so `hullmark vulns` cannot check it: Syft finds its version only in a compiled program. Build the program as you release it, and run this again with the program in the directory.
```

The SBOM then lists the modules in the program too, so many of them appear twice. If you do not want that, scan a directory that contains only the program. One program with the standard library is enough to end the warning, even if other programs are built with another Go version. Programs in `node_modules`, such as esbuild, do not count: npm installs them, and they are built with a Go version of their own.

### Python requirements files

A `requirements.txt` written by hand usually names only the packages that you use directly. Syft lists what the file names and nothing else, so the packages that those need in turn are missing from the SBOM, without a warning. Files written by `pip freeze` or `pip-compile` name them all. Use such a file, or a lock file from the table above.

### npm development dependencies

Syft leaves out npm development dependencies (`devDependencies` and what only they need) by default. If you use a bundler, code from them can still end up in your product. When the SBOM contains npm packages, or the directory an npm, Yarn, pnpm or Bun lock file, a note says so, unless `--quiet` is given. With only one such lock file, the note is also left out if the SBOM lists every declared development dependency, as with pnpm, or if the warning below is shown.

Electron is usually declared as a development dependency, but the app ships with it, including Chromium and Node.js. If a `package.json` with a lock file names `electron` or `electron-nightly`, also in an alias such as `npm:electron-nightly@22.0.0`, and the SBOM lacks it, there is a warning, also with `--quiet`:

```text
warning: the SBOM lacks Electron, which package.json uses, so `hullmark vulns` cannot check it: it ships with the app, but Syft leaves out npm development dependencies by default. Set the environment variable SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true and run this again. If it is still missing, update the lock file.
```

There is no such warning:

- for other run times, such as NW.js;
- if the SBOM lists Electron for one project and another one lacks it;
- for a `package.json` with a lock file that is not valid JSON or is larger than 1 MiB.

Set the variable below to `true` to include development dependencies, or to `false` to only hide the note (the Electron warning stays):

```sh
SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true hullmark sbom generate . -o sbom.cdx.json
```

Without the variable, the SBOM of an npm project or workspace that has only development dependencies lists nothing but your own packages. [`vulns`](vulns.md#output) with the directory recognises them by their `package.json` and warns that no dependency was checked. With an SBOM file it cannot tell them from dependencies.

With Yarn workspaces, always set it to `true`. Without it, Syft 1.57 can also leave out packages needed at run time, for example when a development tool of the root package needs them too. In our test with a large Yarn monorepo, about 200 of 3,200 run-time packages were missing and the result varied between runs; with the variable, none of them were missing.

### Test projects and fixtures

Syft also reads lock files in test directories, so packages of test projects can appear as components of your product. To leave directories out, set `SYFT_EXCLUDE`; the pattern must start with `./`, `*/` or `**/`:

```sh
SYFT_EXCLUDE='./tests/**' hullmark sbom generate . -o sbom.cdx.json
```

## `sbom inspect`

```text
hullmark sbom inspect FILE [--max-size MIB]
```

Reads a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM and prints:

- the format and its version;
- the number of components, and how many there are per ecosystem (package URL type), most common first (see below);
- components without a package URL or without a version: the count and the first 10 names. `UNKNOWN`, which Syft writes when it finds no version, counts as no version. A version outside the package URL counts here, but [`vulns`](vulns.md) needs it in the package URL itself;
- the number of components without any license (often high for an SBOM from Syft, since most lock files contain no licenses);
- the number of direct dependencies, or `unknown` if the SBOM does not say. A number that Hullmark inferred is marked as estimated (see below);
- warnings found while reading the SBOM, such as components that were skipped because they have neither a name nor a valid package URL.

In SPDX, the product itself is one of the packages and counts as a component. In CycloneDX it counts only if `components` lists it too. The parts of a CycloneDX product (`metadata.component.components`) count as components too, except those with the product's own package URL and version, as cargo-cyclonedx writes for binaries and libraries. A component listed twice counts twice: for example in both `metadata.component.components` and `components`, or, in an SBOM from Syft, a package found in two lock files.

Direct dependencies are the ones the SBOM's subject declares: the dependencies of CycloneDX `metadata.component`, or of the only package an SPDX document describes (`DEPENDS_ON` and the `*_DEPENDENCY_OF` relationships, in any scope; `CONTAINS` is not a dependency). If there is no subject, or the subject is a directory and declares no dependencies, as in SBOMs that Syft creates for a directory, Hullmark infers them from the dependency graph between the components. A directory is a CycloneDX component of type `file`, or in SPDX a described package with `primaryPackagePurpose` `FILE` (in SPDX 2.2, which lacks this field, the package that Syft writes for the directory) or a described element that is not a package. The inference works like this:

- components that depend on others but that no component depends on are taken to be the projects in the directory, such as `demo-web` in an npm project; they are not counted as direct or transitive;
- what these components depend on is direct, for example the packages listed in `package.json` or `Cargo.toml`;
- every other component in the graph is transitive;
- packages of operating system package managers (package URL types `deb`, `rpm`, `apk`, `alpm` and `opkg`) are never taken for projects and stay unknown, so for a scan of a container image or root file system the number of direct dependencies is not inferred from them;
- components that are not in the graph stay unknown. If no component is in a graph, or every component in the graph has a parent (for example because they all form a cycle), the number is `unknown`. It is also `unknown`, with a warning, if the graph does not fit in the memory budget.

For any other subject (a package, application, container, firmware or device) nothing is inferred. If it has no dependencies in the graph, the number is `unknown`; this includes a CycloneDX entry with an empty `dependsOn` list. An SPDX `DEPENDS_ON NONE` relationship of the subject, on the other hand, says that there are none, and the number is `0`.

This is an estimate and can be wrong. The table and Markdown show it as `4 (estimated)`, and JSON has `direct_dependencies_estimated` set to `true`. If the graph is incomplete, a transitive dependency whose parents are missing is taken for a project and what it depends on is counted as direct. The same happens if the project itself is not a component, as in an SBOM made from only a `poetry.lock`: each package that no other package needs is taken for a project. Syft writes no graph for some project types, such as `go.mod`, `gradle.lockfile`, `Package.resolved` and `requirements.txt`; there the number stays `unknown`.

`FILE` must be a regular file; directories, FIFOs and devices are rejected. Files larger than `--max-size` (default 50 MiB) are rejected; the other [safety limits](../exit-codes.md#sboms-that-are-rejected) stay in force.

Names come from the SBOM, which is untrusted input. In every format, control and invisible characters are escaped and CI service messages are broken up (see [exit codes](../exit-codes.md#text-from-files)); Markdown output also escapes Markdown punctuation. Names that look like a local path or an address, which can hold a password, are shortened in every format, JSON included; if nothing is left, `(name not shown: it is a path, an address or a token)` stands for the name.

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

The JSON output has a `schema_version` (currently `1`). It changes when a field is removed or changes meaning; new fields may be added without a change. `ecosystem` is `null` for components without a package URL, and `direct_dependencies` is `null` when unknown. `direct_dependencies_estimated` is `true` if that number was inferred from the dependency graph. `without_purl`, `without_version` and `without_license` have the number of components in `count` and at most 10 of their names in `names`. Control and invisible characters in names, and the `[` of CI service messages, are written as `\uXXXX` escapes.

```console
$ hullmark --format json sbom inspect app.spdx.json
{
  "schema_version": 1,
  "format": "SPDX",
  "format_version": "2.2",
  "components": 4,
  "ecosystems": [
    {
      "ecosystem": "pypi",
      "components": 3
    },
    {
      "ecosystem": null,
      "components": 1
    }
  ],
  "without_purl": {
    "count": 1,
    "names": [
      "demo-app"
    ]
  },
  "without_version": {
    "count": 0,
    "names": []
  },
  "without_license": {
    "count": 2,
    "names": [
      "Jinja2",
      "demo-app"
    ]
  },
  "direct_dependencies": 2,
  "direct_dependencies_estimated": false,
  "warnings": []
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
| 2 | Syft is not in `PATH`; the directory to scan does not exist; the directory of `FILE` does not exist; `FILE` exists without `--force`, is a directory or device, or ends in a separator; the SBOM file does not exist or is not a regular file; the output of Syft is not an SBOM; the SBOM is invalid, unsupported or exceeds a limit. |
| 3 | Syft could not be started, failed or timed out; a file could not be read or written. |

See [exit codes](../exit-codes.md) for all commands.

## Details

This section is about `sbom generate`.

### How Syft is found and run

- Hullmark never downloads or installs Syft. It looks for `syft` (`syft.exe` on Windows) in the directories listed in `PATH`. Relative and empty entries (an empty entry means the current directory) are skipped, and on Unix so are files without an execute bit. An absolute entry that points into a project, such as `node_modules/.bin`, is still searched, so keep such entries out of `PATH` when you scan code you do not trust. If Syft is not found, the command exits with code 2 and points to [Syft's installation guide](https://github.com/anchore/syft#installation). You can also create the SBOM with any other tool and use `sbom inspect`.
- Syft is started directly, without a shell: `syft scan dir:<absolute PATH> -o cyclonedx-json --source-name <name>`, where `<name>` is the last component of `PATH`, so that the SBOM does not contain the absolute path of your machine. If that component is missing, blank, not UTF-8, or contains control or invisible characters, `::` or a CI service message marker such as `##[` or `##vso[`, the name is `project`. Only the directory you passed is given to Syft; nothing from an SBOM is.
- Syft runs in a new, empty directory under the system temporary directory (readable only by you on Unix), removed afterwards; not in the current, the scanned or Syft's own directory. Syft reads `.syft.yaml` and `.syft/config.yaml` from its working directory, and in a repository such a file could make Syft overwrite files through its log, skip packages (`exclude`) or use the network (`enrich`). Your own configuration (`~/.syft.yaml`, `~/.config/syft/config.yaml` and the other XDG locations) and `SYFT_*` environment variables still apply.
- These variables are always set (names as of Syft 1.57): `SYFT_CHECK_FOR_APP_UPDATE=false` (no update check), `SYFT_GOLANG_USE_PACKAGES_LIB=false` (otherwise Syft runs `go list` in a Go project, which can run the project's toolchain and download modules) and `SYFT_CPP_VCPKG_ALLOW_GIT_CLONE=false`.
- With `--offline` (or `offline = true` in `hullmark.toml`), the other Syft features that use the network are turned off as well: `SYFT_ENRICH` is set to empty, and `SYFT_GOLANG_SEARCH_REMOTE_LICENSES`, `SYFT_JAVA_USE_NETWORK`, `SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES`, `SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES` and `SYFT_PYTHON_SEARCH_REMOTE_LICENSES` to `false`. Syft does not use these for directory scans by default, unless your configuration turns them on.
- Syft may run for up to 10 minutes; then it is stopped and the command exits with code 3. Processes that Syft started itself are not stopped.
- If Syft fails, the command exits with code 3 and shows the last 20 lines of Syft's error output, with colour codes removed, control characters escaped and CI service messages broken up (see [exit codes](../exit-codes.md#text-from-files)).
- The SBOM is read back with the same reader as `sbom inspect` before it is written. If it cannot be read (for example, it exceeds `--max-size`, 50 MiB by default), nothing is written and the command exits with code 2. Problems found while reading it are printed as warnings, also with `--quiet`.

### Writing the file

- The directory of `FILE` must exist, and `FILE` must end in a file name (not `out/`); this and an existing `FILE` are checked before Syft runs.
- The SBOM is written to a temporary file in the same directory, synced to disk and then moved into place, so `FILE` never holds partial output. The temporary file is removed on errors.
- An existing `FILE` is never replaced without `--force`; the final step fails if `FILE` appeared while Syft was running. With `--force`, a regular file or a symbolic link is replaced, not rewritten in place: a symbolic link itself is replaced, not the file it points to, and a replaced regular file keeps its permissions. A directory or device is not replaced.
- Without `-o`, the SBOM is printed to standard output as the same JSON value, with control and invisible characters and the `[` of CI service messages written as `\u` escapes, so that names from the project cannot affect the terminal or a CI log. Files get Syft's output unchanged.
- Lock files can hold addresses with a user name, password or token, such as `git+https://user:token@example.com/lib.git` or `https://example.com/lib.tgz?token=...`, and Syft copies them into the SBOM. Hullmark does not change them. It prints a warning, also with `--quiet`, with the number of components that have such an address, but not the address. Remove the user names, passwords and tokens before you publish the SBOM, and replace a password or token that was already published. No warning does not mean that there is none. The search covers only `components` and finds a login before the host name and common URL parameters such as `token`, `password`, `api_key` and `signature`. It does not find, for example, a token in the path of an address, or an address without `://`, except in the package URL of a Swift package. The user name `git` alone, as in `git+ssh://git@github.com/...`, gives no warning.
- The global `--format` option does not change the output: the SBOM is always CycloneDX JSON, as produced by Syft. `--format sarif` is an error (exit code 2), as for every command except `vulns`.
