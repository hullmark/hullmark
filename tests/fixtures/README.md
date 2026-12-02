# Test fixtures

## `projects/`

Small synthetic projects used to generate SBOMs. The lockfiles were written
by hand: they are minimal but valid, and were not produced by running cargo,
npm, pip or go. Package names and versions are real; checksums and
integrity values are included for realism only and are not verified by the
tests.

| Project | Files | Packages |
|---|---|---|
| `cargo` | `Cargo.toml`, `Cargo.lock` | `anstyle-parse` (depends on `utf8parse`), `memchr` |
| `npm` | `package.json`, `package-lock.json` | `@babel/runtime` (depends on `regenerator-runtime`), `lodash` |
| `pypi` | `requirements.txt` | `requests`, `urllib3`, `Jinja2` (pinned) |
| `go` | `go.mod`, `go.sum` | `github.com/google/uuid`, `golang.org/x/text`, `github.com/pkg/errors` (indirect) |

## `sbom/`

SBOMs generated with [syft](https://github.com/anchore/syft) 1.57.2 from the
projects above. Run from inside each project directory, so that no
machine-specific path ends up in the output, with update checks off:

```sh
export SYFT_CHECK_FOR_APP_UPDATE=false
cd tests/fixtures/projects/cargo
syft scan dir:. -q \
  -o cyclonedx-json@1.6=../../sbom/cargo.cdx-1.6.json \
  -o cyclonedx-json@1.4=../../sbom/cargo.cdx-1.4.json \
  -o spdx-json=../../sbom/cargo.spdx.json
# npm, pypi and go: the same with `cyclonedx-json@1.6` and `spdx-json` only.
```

syft reads the lockfiles only; it needs no network access for these
projects. Then normalise the output and check it for leftovers:

```sh
python3 -I tests/fixtures/scrub.py tests/fixtures/sbom/*.json
grep -rnE '/home/|/Users/|/tmp/' tests/fixtures/sbom   # must print nothing
```

`scrub.py` replaces timestamps with `2026-01-01T00:00:00Z`, the CycloneDX
`serialNumber` and the UUID in the SPDX `documentNamespace` with the nil
UUID, and pretty-prints the JSON. Check the result for user and host names
before committing.

## `sbom/handwritten/`

Written by hand for cases syft does not produce:

- `app.cdx.json`: an application as the SBOM root with a dependency graph
  (direct and transitive dependencies), a Maven `group`, nested
  components, a `file` component, a license expression and a license name,
  and hashes.
- `no-components.cdx.json`, `spdx-3.json` (unsupported), `not-json.txt`,
  `truncated.cdx.json` (the first 1500 bytes of `cargo.cdx-1.6.json`).

Very large or deeply nested documents are generated in the tests instead of
being stored here.
