# Releases and verifying downloads

Release builds run only in GitHub Actions (`.github/workflows/release.yml`), never on a developer machine. A version tag creates a **draft** release; a maintainer checks it and publishes it by hand.

## What a release contains

For each target (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-pc-windows-msvc`):

- `hullmark-<version>-<target>.tar.gz` (`.zip` for Windows) with the binary, `LICENSE`, `THIRD-PARTY-LICENSES.txt` (licenses and copyright notices of the Rust crates, the Rust standard library and, on Linux, musl), `README.md` and `CHANGELOG.md`;
- `hullmark-<version>-<target>.cdx.json`, a CycloneDX 1.6 JSON SBOM of the Cargo dependencies for that target (made with `cargo-cyclonedx`).

There are no macOS binaries yet; build from source there.

Also included: `SHA256SUMS`, which lists every file above, and GitHub build provenance attestations for all files, `SHA256SUMS` included.

The binaries are built with `cargo auditable`, so the list of crates they contain is embedded in them. Tools such as `cargo audit bin` and Syft can read it. Linux binaries are statically linked (musl). The Windows binary contains the Visual C++ runtime, so it does not need it installed. Build paths are replaced with relative ones. Before packaging, the workflow fails if a binary still contains a path of the build machine, has no `cargo auditable` data or has a known vulnerability (`cargo audit bin`). It also fails if a Linux binary is not static, if a binary is built for the wrong architecture or does not start, or if a license text of a dependency is missing.

## Verifying a download

Check the SHA-256 checksum. Run this in the folder with the downloaded files:

```sh
sha256sum --ignore-missing -c SHA256SUMS        # Linux
```

On Windows (PowerShell), compare the output with the line in `SHA256SUMS`:

```powershell
Get-FileHash hullmark-X.Y.Z-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

The checksum finds a damaged download. It does not protect against a replaced one, because `SHA256SUMS` comes from the same page as the archive.

To check the build provenance, use a recent [GitHub CLI](https://cli.github.com) that is signed in to GitHub. The attestation shows that the file was built by the release workflow of `hullmark/hullmark` from the commit of the tag:

```sh
gh attestation verify hullmark-X.Y.Z-x86_64-unknown-linux-musl.tar.gz \
  --repo hullmark/hullmark \
  --signer-workflow hullmark/hullmark/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

Without `--source-ref`, an attestation from a manual run on `main` would also pass. A manual run uses the version from `Cargo.toml` too, so its files can have the same names as the files of a release. An attestation does not mean that the build is reproducible byte for byte. It also says nothing about whether the code is free of vulnerabilities.

## Making a release

1. On `main`, set `version` under `[workspace.package]` in `Cargo.toml` and the `hullmark-core` version under `[workspace.dependencies]`. Run `cargo update --workspace` to change the versions in `Cargo.lock` too; the builds use `--locked` and fail without it. Rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD`, add a new `## [Unreleased]` section with the line "Nothing yet." (a prerelease uses it as its notes and fails if it is empty) and update the links at the end of the file. Update *Status* and *Install* in `README.md`: the archives contain this file. Update the version in the install step of `docs/ci.md` and in the example in `docs/configuration.md`. Merge this through a pull request.
2. Run the *Release* workflow by hand on `main` (see [Trial run](#trial-run-without-a-release)) and wait until it passes. A failure after the tag is pushed costs the version number.
3. Tag the merge commit on `main` and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "hullmark X.Y.Z"
   git push origin vX.Y.Z
   ```

4. The workflow first checks the tag:
   - the tag must be `v` followed by the version in `Cargo.toml`;
   - a final release must point to a commit on `main`;
   - `CHANGELOG.md` must have a `## [X.Y.Z]` section.

   A tag with a suffix (`vX.Y.Z-rc.1`) is a prerelease. It may point to any commit. `Cargo.toml` keeps the plain version `X.Y.Z`, so `hullmark --version` prints `X.Y.Z`. The file names use the full tag version, for example `hullmark-X.Y.Z-rc.1-x86_64-unknown-linux-musl.tar.gz`. If `CHANGELOG.md` has no section for that version, the `Unreleased` section becomes its notes. If that section is empty too, the run fails with "Empty release notes".
5. The workflow builds every target, generates the SBOMs, writes `SHA256SUMS`, creates the attestations and creates a **draft** release. The notes are the matching `CHANGELOG.md` section.
6. Open the draft under *Releases* and check it:
   - every file is there;
   - the notes are right;
   - a downloaded archive passes the checks in [Verifying a download](#verifying-a-download).

   Then press *Publish release*.

If a step fails, nothing is published. If the cause is temporary, such as a missing runner, use *Re-run failed jobs* within 7 days; after that the parts already built are gone, so rerun all jobs. If a draft exists, delete it before you rerun. If the cause is not temporary, delete the draft (if one was created), fix the problem on `main` and use a new version (the next patch version, or the next `-rc.N` for a prerelease): the tag ruleset blocks moving and deleting version tags.

### Trial run without a release

*Actions → Release → Run workflow* builds and checksums the selected branch with the version from `Cargo.toml`. It attests the files only when the branch is `main`, so a manual run attests only reviewed code. A manual run never creates a release. All files are in the run's `release-dist` artifact:

```sh
gh run download <run-id> --repo hullmark/hullmark -n release-dist
```

Clear *attest* to skip the attestations. To verify files from a run on `main`, use `--source-ref refs/heads/main`.

## Repository settings

These settings protect releases. They are recommended, and the workflow does not depend on them:

- A tag ruleset for `v*` that blocks moving and deleting version tags, with no exceptions. It does not limit who creates them: anyone with write access can, and the workflow builds and attests the tagged commit. Tag only reviewed code.
- Immutable releases (*Settings → General → Releases*). Once a release is published, its tag and files cannot change.
