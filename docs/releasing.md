# Releasing and verifying downloads

Release builds run only in GitHub Actions (`.github/workflows/release.yml`), never on a developer machine. A version tag creates a **draft** release; a maintainer checks it and publishes it by hand.

## What a release contains

For each target (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`):

- `hullmark-<version>-<target>.tar.gz` (`.zip` for Windows) with the binary, `LICENSE`, `README.md` and `CHANGELOG.md`;
- `hullmark-<version>-<target>.cdx.json`, a CycloneDX 1.6 JSON SBOM of the Cargo dependencies for that target (made with `cargo-cyclonedx`).

Also included: `SHA256SUMS`, which lists every file above, and GitHub build provenance attestations for all files, `SHA256SUMS` included.

The binaries are built with `cargo auditable`, so the list of crates they contain is embedded in them. Tools such as `cargo audit bin` and Syft can read it. Linux binaries are statically linked (musl). The Windows binary does not need the Visual C++ runtime. Build paths are replaced with relative ones.

## Making a release

1. On `main`, set `version` under `[workspace.package]` in `Cargo.toml` and the `hullmark-core` version under `[workspace.dependencies]`. Rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` and add a new empty `## [Unreleased]` section. Merge this through a pull request.
2. Tag the merge commit on `main` and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "hullmark X.Y.Z"
   git push origin vX.Y.Z
   ```

3. The workflow first checks the tag:
   - the tag must be `v` followed by the version in `Cargo.toml`;
   - a final release must point to a commit on `main`;
   - `CHANGELOG.md` must have a `## [X.Y.Z]` section.

   A tag with a suffix (`vX.Y.Z-rc.1`) is a prerelease. It may point to any commit. If `CHANGELOG.md` has no section for that version, the `Unreleased` section becomes its notes.
4. The workflow builds every target, generates the SBOMs, writes `SHA256SUMS`, creates the attestations and creates a **draft** release. The notes are the matching `CHANGELOG.md` section.
5. Open the draft under *Releases* and check it:
   - every file is there;
   - the notes are right;
   - a downloaded archive passes the checks in the next section.

   Then press *Publish release*.

If a step fails, nothing is published. Fix the problem on `main`. Delete the draft (if one was created) and the tag, then tag again.

### Trial run without a release

*Actions → Release → Run workflow* builds, checksums and attests the current branch with the version from `Cargo.toml`. A manual run never creates a release. All files are in the run's `release-dist` artifact:

```sh
gh run download <run-id> --repo hullmark/hullmark -n release-dist
```

Clear *attest* to skip the attestations (see the note on private repositories below).

## Verifying a download

Check the SHA-256 checksum. Run this in the folder with the downloaded files:

```sh
sha256sum --ignore-missing -c SHA256SUMS        # Linux
shasum -a 256 --ignore-missing -c SHA256SUMS    # macOS
```

On Windows (PowerShell), compare the output with the line in `SHA256SUMS`:

```powershell
Get-FileHash hullmark-X.Y.Z-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Check the build provenance with the GitHub CLI. The attestation shows that the file was built by the release workflow of `hullmark/hullmark` from a specific commit:

```sh
gh attestation verify hullmark-X.Y.Z-x86_64-unknown-linux-musl.tar.gz --repo hullmark/hullmark
```

To also require the release workflow, add `--signer-workflow hullmark/hullmark/.github/workflows/release.yml`. An attestation does not mean that the build is reproducible byte for byte. It also says nothing about whether the code is free of vulnerabilities.

### While the repository is private

On GitHub Free and Team plans, attestations work only in public repositories. Until the repository is public, use manual runs with *attest* cleared. Do not push version tags: tag builds always attest, so the run would fail. Check `gh attestation verify` on a trial run right after the repository becomes public.
