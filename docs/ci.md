# Using Hullmark in CI

Run Hullmark in your CI pipeline to create an SBOM for every build, check it for known vulnerabilities, preview the security policy drafts, and score the readiness checklist. This page covers [`sbom generate`, `sbom inspect`](commands/sbom.md), [`vulns`](commands/vulns.md), [`init --dry-run`](commands/init.md) and [`check`](commands/check.md).

Hullmark is a tool, not legal advice. Its output helps you prepare and supports self-assessment; it does not make a product meet any regulation.

## Install the tools

- **Hullmark:** install a pinned release and check its SHA-256 before it runs, as in the [step below](#install-hullmark-in-github-actions).
- **Syft** (only for `sbom generate`): install a pinned version as described in [Syft's installation guide](https://github.com/anchore/syft#installation). Hullmark never downloads Syft; it looks for `syft` in the absolute directories of `PATH`. If you create the SBOM with another tool, you only need Hullmark for `sbom inspect` and `vulns`.

### Install Hullmark in GitHub Actions

This step is for Linux x86-64 runners:

```yaml
      - name: Install Hullmark
        env:
          HULLMARK_VERSION: "0.1.0"
          HULLMARK_SHA256: "REPLACE_WITH_SHA256"
        run: |
          name="hullmark-$HULLMARK_VERSION-x86_64-unknown-linux-musl"
          dir=$(mktemp -d "$RUNNER_TEMP/hullmark.XXXXXX")
          cd "$dir"
          curl --proto '=https' --proto-redir '=https' -fsSL -o "$name.tar.gz" "https://github.com/hullmark/hullmark/releases/download/v$HULLMARK_VERSION/$name.tar.gz"
          echo "$HULLMARK_SHA256  $name.tar.gz" | sha256sum -c -
          tar -xzf "$name.tar.gz"
          echo "$dir/$name" >> "$GITHUB_PATH"
```

To get the value for `HULLMARK_SHA256`, download the archive once on your machine, [verify it](../README.md#verify-the-download) including its attestation, and copy its hash from `SHA256SUMS`. If the job later downloads a different file, it stops before unpacking it. When you update the version, update the hash too.

For Linux ARM64 runners, use the `aarch64-unknown-linux-musl` archive and its hash.

## Create and summarise an SBOM

```console
$ hullmark --offline sbom generate . -o sbom.cdx.json
note: Syft leaves out npm development dependencies (devDependencies) by default. If any of them end up in your product, or if you use Yarn workspaces, where Syft can then also miss run-time dependencies, set the environment variable SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true and run this again
wrote 3 components to sbom.cdx.json
$ hullmark sbom inspect sbom.cdx.json
Format:                CycloneDX 1.7
Components:            3
Direct dependencies:   2 (estimated)
Without a package URL: 0
Without a version:     0
Without a license:     1

Ecosystem  Components
npm                 3
```

The example is a small npm project scanned with Syft 1.57. Syft can also miss other dependencies: see [What the SBOM may miss](commands/sbom.md#what-the-sbom-may-miss).

- `--offline` turns off Syft's optional network features, such as license lookups in package registries. Syft's update check and `go list` are always off. See [External tools](privacy.md#external-tools).
- `sbom generate` refuses to replace an existing file (exit code 2: `error: sbom.cdx.json already exists`). In a fresh checkout that is not a problem; if your job runs in a reused workspace, pass `--force`.
- The SBOM is checked with the same reader as `sbom inspect` before it is written, so a job that succeeds has written a readable CycloneDX JSON file.
- `--format json` gives a machine-readable summary (with `schema_version`) for later steps; `--format markdown` gives a summary for a job summary page or a pull request comment. Names from the SBOM are escaped for terminals, CI logs and Markdown in every format, so a package name cannot inject workflow commands into the log.

Keep the SBOM with the build, for example as a build artifact or a release asset. Publishing it is your choice.

### GitHub Actions

Pin every action to a full commit SHA, with the version in a comment, and update the pins when you review new releases.

```yaml
name: SBOM

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      # Install pinned versions of Syft and Hullmark here; see "Install the tools".

      - name: Create the SBOM
        run: hullmark --offline sbom generate . -o sbom.cdx.json

      - name: Summarise the SBOM
        run: hullmark --format markdown sbom inspect sbom.cdx.json >> "$GITHUB_STEP_SUMMARY"

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: sbom.cdx.json
```

## Preview the security policy drafts

`init --dry-run` shows as a diff what `init` would write, and writes nothing. In CI it shows whether `SECURITY.md` and `.well-known/security.txt` still match the options you keep in the pipeline:

```console
$ hullmark -q init --dry-run --contact mailto:security@example.com --support-until 2031-12

## Support period

We provide security updates for this product until at least
the end of December 2031. See [SECURITY.md](SECURITY.md) for the supported
versions and how to report a vulnerability.
```

Here the files were written with the same options on the same day, so there is no diff, only the README section. When they differ, the diff comes first. `init` sets `Expires` in `security.txt` to 364 days after the day it runs, so from the next day on the diff always shows a changed `Expires` line, even when nothing else changed. Use the dry run to read the changes in the log, not as a pass or fail check. A dry run exits with 0 whether or not files would change; an invalid value exits with 2.

To fail a job while the files are missing or still contain placeholders, check both explicitly. `grep` exits with 0 when it finds a match, so a match fails the step:

```sh
for f in SECURITY.md .well-known/security.txt; do
  if [ ! -f "$f" ]; then echo "missing: $f"; exit 1; fi
done
if grep -rn "REPLACE:" SECURITY.md .well-known; then exit 1; fi
```

This also finds placeholders in commented-out `security.txt` lines such as `# Policy: [REPLACE: ...]`; fill them in or delete those lines.

## Exit codes

| Code | Meaning | What a CI job can do |
|---:|---|---|
| 0 | Success | Continue. |
| 1 | Findings above the threshold | `vulns --fail-on` found a record at or above a threshold, or the score is below `check --fail-under`. Review the findings or the gaps. |
| 2 | Usage or configuration error | Fix the command, the options or `hullmark.toml`; running again will not help. Also returned for an invalid or unsupported SBOM, a missing Syft, `vulns --fail-on` when no dependency could be checked, and an invalid or missing answers file for `check`. |
| 3 | Network or I/O error | A file could not be read or written, Syft failed or timed out, or a lookup failed. A retry may help. |

The full list is in [exit codes](exit-codes.md). Errors go to standard error as a message and a hint:

```console
$ hullmark vulns none.json
error: cannot use SBOM file none.json: file not found
hint: pass the path of a CycloneDX or SPDX JSON file
```

## Network, offline mode and the cache

`vulns` sends package types, names and versions from your SBOM to OSV and downloads the CISA KEV catalog. `sbom generate` reaches the network only through Syft, as described above. [Privacy](privacy.md) lists exactly what is sent and what never is. If a new KEV catalog lacks many entries of the cached one, Hullmark uses both together, with a warning, for at least 3 days.

These options control the lookups:

- **`--offline`**: no requests, only cached data of any age, with a warning if it is 24 hours old or older. Missing OSV data is an error (exit code 3). A missing KEV catalog is only a warning, except with `--fail-on kev`: then the exit code is 3 if OSV has records for the SBOM and no other threshold is reached.
- **`--cache-dir PATH`**: where responses are cached (default: the system cache directory). Without `--offline`, they are fetched again after 24 hours.
- **`--no-cache`**: ask the services on every run. It cannot be combined with `--cache-dir` or `--offline`.

See [Cache](privacy.md#cache) and [Configuration](configuration.md) for the details.

### Keep the cache between runs

To reuse responses between jobs, keep the cache directory with your CI system's cache. The directory must not be a symbolic link and, on Unix, must belong to the user that runs Hullmark and must not be writable by group or others.

Restore the cache only from jobs you trust. Whoever can save an entry that your job restores can change what Hullmark reports. They can also change what the job runs: `actions/cache` writes files outside the cache directory if the entry contains them, and GitHub does not verify cache contents and [warns](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#best-practices-for-using-caches-securely) that restored files may replace files that the workflow runs later. If you cannot limit who saves entries, leave out the steps that restore, prepare and save the cache, and replace `--cache-dir` and its value with `--no-cache`.

The [workflow below](#github-actions-with-code-scanning) keeps the cache with `actions/cache`. It saves the cache in a step of its own, so that a run that fails because of findings saves it too. Each run that reaches the check saves a new entry; GitHub evicts old ones.

## Check for known vulnerabilities

[`vulns`](commands/vulns.md) looks up the components of an SBOM in OSV and flags records in the CISA KEV catalog. Without `--fail-on` it exits with 0 whatever it finds. With `--fail-on` it exits with 1 when a record reaches a threshold: `critical`, `high`, `medium`, `unknown` (no known severity) or `kev` (known to be exploited). Repeat the option to combine thresholds:

```sh
hullmark vulns sbom.cdx.json --fail-on high --fail-on kev
```

For a small npm project with old dependencies, the output ends with this line and the exit code is 1:

```text
Summary: 36 OSV records (aliases not merged) affect 5 of 6 checked components: 2 critical, 13 high, 15 medium, 1 low, 0 none, 5 unknown severity; 0 known exploited (CISA KEV).
```

A note on standard error reports records that `critical`, `high` and `medium` cannot catch:

```text
note: 5 OSV records with unknown severity (no valid CVSS v3 vector) not counted for --fail-on; review them, or add --fail-on unknown
```

These are, for example, records for the Go standard library and records with only a CVSS v4 vector. For a Go project, add `--fail-on unknown`; otherwise a vulnerable standard library does not fail the job. The SBOM must list the standard library for this, and Syft finds it only in a compiled program, not in `go.mod`. So build the program first, with the Go version of your release, and leave it in the directory that you scan:

```sh
go build -o bin/ ./...
hullmark sbom generate . -o sbom.cdx.json
hullmark vulns sbom.cdx.json --fail-on high --fail-on unknown
```

Without the program, `sbom generate` and `vulns` warn that the standard library is missing, and it is not checked. Records of malicious packages (`MAL-*`) count as critical.

If no threshold is reached, the line is a warning instead of a note, and `--quiet` does not hide it.

New vulnerabilities are published for code that has not changed, so run the check on a schedule as well as on every push.

### GitHub Actions with code scanning

`--format sarif` writes a report that GitHub code scanning can show as alerts. Code scanning is available for public repositories, and for private repositories of organisations with [GitHub Code Security](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security) enabled.

```yaml
name: Vulnerabilities

on:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"

permissions:
  contents: read

jobs:
  vulns:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload the SARIF report
      actions: read # needed by upload-sarif in private repositories only
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Restore the cache
        id: cache
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/hullmark-cache
          # A cache entry is not replaced once saved, so use a new key for
          # each run (and re-run) and restore the most recent one.
          key: hullmark-${{ runner.os }}-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: hullmark-${{ runner.os }}-

      - name: Prepare the cache directory
        run: |
          mkdir -p "$RUNNER_TEMP/hullmark-cache"
          chmod 700 "$RUNNER_TEMP/hullmark-cache"

      # Install pinned versions of Syft and Hullmark here; see "Install the tools".
      # Install them after the restore, so that a cache entry cannot overwrite them.

      - name: Create the SBOM
        run: hullmark --offline sbom generate . -o sbom.cdx.json

      - name: Check for known vulnerabilities
        id: vulns
        run: |
          code=0
          hullmark --cache-dir "$RUNNER_TEMP/hullmark-cache" --format sarif vulns sbom.cdx.json --fail-on high --fail-on kev > hullmark.sarif || code=$?
          echo "code=$code" >> "$GITHUB_OUTPUT"
          exit "$code"

      - name: Save the cache
        if: ${{ !cancelled() && steps.vulns.outcome != 'skipped' }}
        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/hullmark-cache
          key: ${{ steps.cache.outputs.cache-primary-key }}

      - name: Upload the report to code scanning
        if: ${{ !cancelled() && (steps.vulns.outputs.code == '0' || steps.vulns.outputs.code == '1') }}
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: hullmark.sarif
          category: hullmark
```

- **Upload after exit code 1.** By default GitHub skips the remaining steps once a step fails, so the report would be missing exactly when there are findings. The `if:` condition uploads it for exit codes 0 and 1, and the job still fails on 1. After 2 or 3 the report can be empty, so it is not uploaded.
- **Permissions.** Only this job gets `security-events: write`. Keep the workflow default at `contents: read`.
- **No `--offline` on `vulns`.** With it, the lookup would use only what the cache already holds.
- **Dependencies missing from the SBOM.** Only `sbom generate`, and `vulns` with a directory, warn about projects without a lock file, whose dependencies are not in the SBOM. `vulns` with an SBOM file and `check` do not repeat these warnings (`vulns` warns only if the SBOM lists nothing but the product, a single package, a Dart project without packages from a `pubspec.lock`, or Go modules without the standard library), so read the log of the step that creates the SBOM. See [What the SBOM may miss](commands/sbom.md#what-the-sbom-may-miss).
- **Alert location.** Every alert points to `sbom.cdx.json`, not to a line in your code or lockfile.

## Run the readiness checklist

[`hullmark check`](commands/check.md) scores the answers in a file and a few files of the project. It sends nothing over the network. Create the answers file once on your machine, fill it in and commit it (if the repository is public, so are your answers):

```sh
hullmark check --init-answers cra-answers.toml
```

In CI, pass the file with `--answers`. Without it `check` exits with 2, because a job has no terminal to ask the questions in. With `--fail-under N` it exits with 1 when the score is below N percent; without that option gaps do not fail the job:

```console
$ hullmark check --answers cra-answers.toml --fail-under 20 > check.txt
wrote CRA-READINESS.md
$ echo $?
1
```

Here the score is 13%, so the step fails. The text in `check.txt` is for people and [can change](stability.md) in any version. Do not search it for the score in a script; let `--fail-under` decide. A new version can also change the score, so pin the version of Hullmark.

The report is written before the threshold is checked, so a failing job still has it. An existing `CRA-READINESS.md` is not replaced (exit code 2): if you commit the report, or the workspace is reused, pass `--force`, or `--no-report` to only print it. This step adds the report to the job summary of GitHub Actions and fails if the score is too low:

```yaml
      - name: Check CRA readiness
        run: |
          hullmark check --answers cra-answers.toml --fail-under 20 \
            --format markdown --no-report >> "$GITHUB_STEP_SUMMARY"
```

Start with a threshold just below your current score and raise it as you close gaps. The score supports self-assessment; it does not show that the product meets the CRA.
