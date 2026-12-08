# Test fixtures

## `projects/`

Small synthetic projects used to generate SBOMs. The lockfiles were written
by hand: they are minimal but valid, and were not produced by running cargo,
npm, pip or go. Package names and versions are real; checksums and
integrity values are included for realism only and are not verified by the
tests. Some of these versions have known vulnerabilities; this is
intentional, they will be used to test vulnerability lookups.

The files carry a `.fixture` suffix (`Cargo.lock.fixture`,
`package.json.fixture`, ...) so that GitHub does not treat them as
dependencies of this repository (dependency graph, Dependabot alerts).

| Project | Files | Packages |
|---|---|---|
| `cargo` | `Cargo.toml`, `Cargo.lock` | `anstyle-parse` (depends on `utf8parse`), `memchr` |
| `npm` | `package.json`, `package-lock.json` | `@babel/runtime` (depends on `regenerator-runtime`), `lodash` |
| `pypi` | `requirements.txt` | `requests`, `urllib3`, `Jinja2` (pinned) |
| `go` | `go.mod`, `go.sum` | `github.com/google/uuid`, `golang.org/x/text`, `github.com/pkg/errors` (indirect) |

## `sbom/`

SBOMs generated with [syft](https://github.com/anchore/syft) 1.57.2 from the
projects above, from the repository root:

```sh
python3 -I tests/fixtures/generate_sboms.py
grep -rnE '/home/|/Users/|/tmp/' tests/fixtures/sbom   # must print nothing
```

`generate_sboms.py` copies each project to a temporary directory with the
original file names, runs `syft scan dir:.` there with update checks off
(syft reads the lockfiles only and needs no network access), and then
replaces timestamps with `2026-01-01T00:00:00Z`, the CycloneDX
`serialNumber` and the UUID in the SPDX `documentNamespace` with the nil
UUID, and pretty-prints the JSON. It fails if the output contains a home or
temporary directory path, the current user name or the host name.

## `sbom/handwritten/`

Written by hand for cases syft does not produce:

- `app.cdx.json`: an application as the SBOM root with a dependency graph
  (direct and transitive dependencies), a Maven `group`, nested
  components, a `file` component, a license expression and a license name,
  and hashes.
- `minimal.cdx-1.7.json`: a minimal CycloneDX 1.7 document.
- `app.spdx.json`: the same for SPDX 2.2: `documentDescribes`,
  `DEPENDS_ON`, `DEPENDENCY_OF` and `CONTAINS` relationships, `NOASSERTION`
  and `NONE` licenses, a checksum.
- `bad-purl.spdx.json`: invalid package URLs, control characters in a name
  and a package without a name.
- `no-components.cdx.json`, `spdx-3.json` (unsupported), `not-json.txt`,
  `truncated.cdx.json` (the first 1500 bytes of `cargo.cdx-1.6.json`).

Very large or deeply nested documents are generated in the tests instead of
being stored here.

## `http/kev/`

Recorded-style responses of the CISA Known Exploited Vulnerabilities feed,
written by hand in the format of the real catalog (including fields
hullmark ignores, such as `notes` and `cwes`):

- `catalog.json`: three entries, not sorted by CVE ID, one with
  `knownRansomwareCampaignUse` set to `Known`. The entries are modelled on
  real ones; dates and texts are illustrative.

Hostile and damaged catalogs are generated in the tests.
