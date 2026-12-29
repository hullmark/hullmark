# Test fixtures

## `projects/`

Small synthetic projects used to generate SBOMs. The lockfiles were written
by hand: they are minimal but valid, and were not produced by running cargo,
npm, pip or go. Package names and versions are real; checksums and
integrity values are included for realism only and are not verified by the
tests. Some of these versions have known vulnerabilities; this is
intentional.

The files carry a `.fixture` suffix (`Cargo.lock.fixture`,
`package.json.fixture`, ...) so that GitHub does not treat them as
dependencies of this repository (dependency graph, Dependabot alerts).

| Project | Files | Packages |
|---|---|---|
| `cargo` | `Cargo.toml`, `Cargo.lock` | `anstyle-parse` (depends on `utf8parse`), `memchr` |
| `npm` | `package.json`, `package-lock.json` | `@babel/runtime` (depends on `regenerator-runtime`), `lodash` |
| `pypi` | `requirements.txt` | `requests`, `urllib3`, `Jinja2` (pinned) |
| `go` | `go.mod`, `go.sum` | `github.com/google/uuid`, `golang.org/x/text`, `github.com/pkg/errors` (indirect) |

The `golden-*` projects (`golden-cargo`, `golden-go`, `golden-gradle`,
`golden-npm`, `golden-pypi`, `golden-swift`) hold old versions with known
vulnerabilities (lodash 4.17.20, log4j-core 2.14.1, requests 2.19.1, ...)
for the comparison with osv-scanner; see `tests/golden/README.md`. They
are written by hand as well; their lockfiles have no checksums or
integrity values, and the revisions in `Package.resolved` are
placeholders.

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
UUID, and pretty-prints the JSON. It sets the same Syft environment as
`hullmark sbom generate --offline` (no update check, no network, no Go
tool run in the project). Pass project names to regenerate only those;
the `golden-*` projects get CycloneDX 1.6 only. It fails if the output contains a home or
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
- `addresses.cdx.json`: a made-up password, user name and local paths in
  every place where SBOM tools write addresses: names, versions, package
  URLs and their qualifiers.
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

## `http/osv/`

Responses of the [OSV API](https://google.github.io/osv.dev/api/), written by
hand in the format of the [OSV schema](https://ossf.github.io/osv-schema/),
not recorded from the live service. The IDs, aliases, summaries, CVSS
vectors and fixed versions follow the public advisories for lodash; dates
and some details are approximate.

| File | Response to |
|---|---|
| `querybatch-rejected.json` | the body of a 400 answer to `POST /v1/querybatch`, recorded from the live service, for `pkg:npm/lodash@4.17.20` and `pkg:swift/mona.linkedlist@1.2.0` |
| `querybatch.json` | `POST /v1/querybatch` for `pkg:cargo/serde@1.0.0`, `pkg:npm/lodash@4.17.19` and `pkg:npm/lodash@4.17.20`, in that order |
| `GHSA-35jh-r3h4-6jhm.json` | `GET /v1/vulns/GHSA-35jh-r3h4-6jhm` |
| `GHSA-29mw-wpgm-hmr9.json` | `GET /v1/vulns/GHSA-29mw-wpgm-hmr9` |

Synthetic parts that test the parser and are not in the real records:

- `querybatch.json`: the fields `field_added_later` and `unknown_top_level`
  (unknown fields are ignored), and IDs in a different order in the third
  result (IDs are sorted).
- `GHSA-35jh-r3h4-6jhm.json`: the `related` ID `CGA-xxxx-0000-0000` (an
  unknown field), and the `javascript:alert(1)` reference (dropped).
- `GHSA-29mw-wpgm-hmr9.json`: the repeated alias `CVE-2020-28500` (aliases
  are deduplicated).

### `http/osv/vulns/`

Responses for `sbom/handwritten/vulns.cdx.json`, used by the tests of
`hullmark vulns`, together with the two lodash records above.

| File | Response to |
|---|---|
| `querybatch.json` | `POST /v1/querybatch` for `pkg:cargo/serde@1.0.200`, `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`, `pkg:npm/evil@1.0.0`, `pkg:npm/lodash@4.17.20` and `pkg:pypi/jinja2@2.11.2`, in that order |
| `GHSA-jfh8-c2jp-5v3q.json` | the Log4j record (CVE-2021-44228, in the KEV fixture), reduced |
| `TEST-V4-0001.json` | a synthetic record with only a CVSS v4 vector and an upstream CVE that is in the KEV fixture |
| `TEST-WITHDRAWN-0001.json` | a synthetic withdrawn record |
| `TEST-HOSTILE-0001.json` | a synthetic record with HTML, Markdown links, CI workflow commands, escape sequences and line breaks in its summary, severity, fixed version and references |

### `http/osv/go-capitals/`

Responses of the live OSV API for `github.com/Masterminds/vcs` v1.13.1,
recorded verbatim on 2026-12-29. OSV finds nothing for the package URL of this
module, because it converts Go names in package URLs to lowercase.

- `querybatch.request.json`: what Hullmark sends, by name, as it is and in
  lowercase;
- `querybatch.json`: the response;
- `<id>.json`: `GET /v1/vulns/<id>` for both IDs in it.

## `http/osv/golden/`

Responses of the live OSV API, recorded verbatim by
`tests/golden/update.py` for the golden SBOMs (see
`tests/golden/README.md` for the date):

- `<project>.querybatch.request.json`: the packages asked about;
- `<project>.querybatch.response.json`: the response, one result per query
  in the same order;
- `vulns/<id>.json`: `GET /v1/vulns/<id>` for every ID in the responses.

## `purl-spec/`

The official Package URL test data (MIT), pinned to a commit of
[package-url/purl-spec](https://github.com/package-url/purl-spec). Source,
license, how the cases are run and the known deviations are in
[`purl-spec/README.md`](purl-spec/README.md).
