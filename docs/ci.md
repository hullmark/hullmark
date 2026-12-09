# Using Hullmark in CI

Run Hullmark in your CI pipeline to create an SBOM for every build, summarise it in the job log, and preview the security policy drafts. This page covers what works today: [`sbom generate`, `sbom inspect`](commands/sbom.md) and [`init --dry-run`](commands/init.md). Vulnerability lookups (`vulns`) and the readiness checklist (`check`) are not implemented yet; their sections below will be filled in when they are.

Hullmark is a tool, not legal advice. Its output helps you prepare and supports self-assessment; it does not make a product meet any regulation.

## Install the tools

- **Hullmark:** nothing is released yet. Until the first release, build it from source as described in the [README](../README.md#building-from-source) and make the binary available to your job. This page will show an install step once release binaries exist.
- **Syft** (only for `sbom generate`): install a pinned version as described in [Syft's installation guide](https://github.com/anchore/syft#installation). Hullmark never downloads Syft; it looks for `syft` in the absolute directories of `PATH`. If you create the SBOM with another tool, you only need Hullmark for `sbom inspect`.

## Create and summarise an SBOM

```console
$ hullmark --offline sbom generate . -o sbom.cdx.json
wrote 3 components to sbom.cdx.json
$ hullmark sbom inspect sbom.cdx.json
Format:                CycloneDX 1.7
Components:            3
Direct dependencies:   2
Without a package URL: 0
Without a version:     0
Without a license:     1

Ecosystem  Components
npm                 3
```

The example is a small npm project scanned with Syft 1.57.

- `--offline` turns off Syft's optional network features, such as license lookups in package registries. Syft's update check and `go list` are always off. See [External tools](privacy.md#external-tools).
- `sbom generate` refuses to replace an existing file (exit code 2: `error: sbom.cdx.json already exists`). In a fresh checkout that is not a problem; if your job runs in a reused workspace, pass `--force`.
- The SBOM is checked with the same reader as `sbom inspect` before it is written, so a job that succeeds has written a readable CycloneDX JSON file.
- `--format json` gives a machine-readable summary (with `schema_version`) for later steps; `--format markdown` gives a summary for a job summary page or a pull request comment. Names from the SBOM are escaped for terminals, CI logs and Markdown in every format, so a package name cannot inject workflow commands into the log.

Keep the SBOM with the build, for example as a build artifact or a release asset. Publishing it is your choice.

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
| 1 | Findings above the threshold | Reserved for `check` and `vulns`; no command returns it yet. |
| 2 | Usage or configuration error | Fix the command, the options or `hullmark.toml`; running again will not help. Also returned for an invalid or unsupported SBOM, a missing Syft and the placeholder commands `check` and `vulns`. |
| 3 | Network or I/O error | A file could not be read or written, or Syft failed or timed out. Once lookups exist, also network errors; a retry may help. |

The full list is in [exit codes](exit-codes.md). Errors go to standard error as a message and a hint:

```console
$ hullmark vulns
error: `vulns` is not implemented yet
hint: this command is a placeholder in this early version; see CHANGELOG.md for progress
```

## Network, offline mode and the cache

Today no Hullmark command sends network requests itself; `sbom generate` reaches the network only through Syft, as described above. `vulns` and `check` will send package URLs from your SBOM to OSV and download the CISA KEV catalog. [Privacy](privacy.md) lists exactly what is sent and what never is.

The options below already exist and will matter once the lookups arrive:

- **`--offline`** (or `offline = true` in `hullmark.toml`): no requests at all, only cached data of any age, with a warning that will give its age and where offline mode and the cache directory came from. A request that is not in the cache is an error (exit code 3), so a job never reports fewer results silently. `offline = true` in the file cannot be switched off with a flag.
- **`--cache-dir PATH`**: where cached responses are kept. Without it, the system cache directory of the user running Hullmark is used. The cache directory cannot be set in `hullmark.toml`, because that file usually comes from the repository being checked.
- **`--no-cache`**: neither read nor write the cache, so every run asks the services. It cannot be combined with offline mode (exit code 2).

Cached entries are used for 24 hours, then fetched again. See [Cache](privacy.md#cache) for the details.

### Keep the cache between runs

To reuse responses between jobs, keep the cache directory with your CI system's cache. The directory must not be a symbolic link and, on Unix, must belong to the user that runs Hullmark and must not be writable by group or others. Anyone who can write to it can change what Hullmark reports, so restore it only from jobs you trust.

A GitHub Actions example. Pin every action to a full commit SHA, with the version in a comment, and update the pins when you review new releases.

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

      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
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

      - name: Create the SBOM
        run: hullmark --offline sbom generate . -o sbom.cdx.json

      - name: Summarise the SBOM
        run: hullmark --format markdown sbom inspect sbom.cdx.json >> "$GITHUB_STEP_SUMMARY"

      # The cache is used by `vulns` and `check` once they are available:
      # hullmark --cache-dir "$RUNNER_TEMP/hullmark-cache" ...

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: sbom.cdx.json
```

Each run saves a new cache entry. GitHub evicts old entries by itself, when they are not used for a while or when the repository reaches its cache storage limit, so they do not pile up.

`--offline` on `sbom generate` only affects Syft here; do not add it to the lookup step, or the lookups will use only what the cache already holds.

## Check for known vulnerabilities

<!-- TODO 1.7: describe `hullmark vulns` in CI (thresholds, exit code 1, output formats, cache) after it is merged, with real output. -->

Coming in v0.1: `hullmark vulns` will look up the components of an SBOM in OSV and mark entries from the CISA Known Exploited Vulnerabilities catalog.

## Run the readiness checklist

<!-- TODO 1.7: describe `hullmark check` in CI (answers file, exit codes, report formats) after it is merged, with real output. -->

Coming in v0.1: `hullmark check` will run the readiness checklist from [`rules/cra/`](../rules/cra/), which supports self-assessment against the CRA.
