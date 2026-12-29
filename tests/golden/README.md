# Golden comparison with osv-scanner

We check that Hullmark finds the same vulnerabilities as
[osv-scanner](https://github.com/google/osv-scanner) on small projects
with known vulnerable dependencies. osv-scanner is the reference; every
difference must be explained here.

## What is compared

| Project | Lockfile | Vulnerable packages (IDs found by osv-scanner) |
|---|---|---|
| `golden-cargo` | `Cargo.lock` | openssl 0.10.38 (26), regex 1.5.4 (2), smallvec 1.6.0 (2), time 0.1.44 (2) |
| `golden-go` | `go.mod` | github.com/gin-gonic/gin 1.6.3 (5), golang.org/x/crypto 0.0.0-20200622213623-75b288015ac9 (47), golang.org/x/text 0.3.5 (6) |
| `golden-gradle` | `gradle.lockfile` | jackson-core 2.13.2 (3), jackson-databind 2.13.2 (14), commons-lang3 3.11 (1), commons-text 1.9 (1), log4j-api 2.14.1 (1), log4j-core 2.14.1 (8), snakeyaml 1.33 (1) |
| `golden-npm` | `package-lock.json` | @babel/traverse 7.22.0 (1), axios 0.21.0 (25), follow-redirects 1.13.0 (5), lodash 4.17.20 (4), minimist 1.2.5 (1) |
| `golden-pypi` | `requirements.txt` | certifi 2018.8.24 (5), idna 2.7 (4), Jinja2 2.10 (12), PyYAML 5.3 (4), requests 2.19.1 (10), urllib3 1.23 (24) |
| `golden-swift` | `Package.resolved` | swift-nio 2.29.0 (4), swift-nio-http2 1.19.1 (8) |

Each project also has packages without known vulnerabilities (for
example memchr, chardet, github.com/google/uuid), so that a false positive
would show up too. In total: 6 projects, 43 packages, 226 vulnerability IDs.

The projects are in `tests/fixtures/projects/golden-*` (manifests and
lockfiles only, written by hand, with a `.fixture` suffix; see
`tests/fixtures/README.md`).

- **Reference:** osv-scanner scans the lockfile of each project. Its JSON
  result is reduced to ecosystem, package name, version and vulnerability
  IDs, sorted: `<project>.osv-scanner.json`.
- **Hullmark:** the SBOM that syft generates from the same project
  (`tests/fixtures/sbom/<project>.cdx-1.6.json`) is looked up with
  `hullmark_core::osv::query`. The OSV responses are recorded in
  `tests/fixtures/http/osv/golden/` and served by a fake transport, so the
  test needs no network and does not run osv-scanner.
- **Test:** `crates/core/tests/golden.rs` compares the two sets of
  (ecosystem, name, version, ID). Every difference must be listed in
  `known-differences.json` with a reason, and every listed difference must
  still occur. It also checks that Hullmark asks about exactly the packages
  that were recorded. Hullmark asks for Go modules by name; the recording of
  2026-12-09 has their package URLs. OSV gives the same answer to both,
  because no module of `golden-go` has capitals in its name.

Hullmark names are mapped to osv-scanner names: Maven
`group:artifact`, npm `@scope/name`, Go and SwiftURL `namespace/name`;
the `v` prefix of Go versions is dropped; PyPI names are compared in
normalised form (lowercase, `_` and `.` as `-`), because osv-scanner prints
`jinja2` for `Jinja2` in `requirements.txt`.

## Current state

Taken on 2026-12-09 with:

- osv-scanner 2.7.1 (osv-scalibr 0.5.3);
- syft 1.57.2.

**No differences in vulnerability IDs** for any project:
`known-differences.json` is empty.

Observations that do not change the IDs:

- **Root packages.** osv-scanner lists the root crate `golden-cargo 0.1.0`
  from `Cargo.lock`; syft writes it without a package URL, so Hullmark does
  not look it up. syft lists the root npm package `golden-npm 1.0.0` with a
  package URL, so Hullmark looks it up; osv-scanner does not list it for
  `package-lock.json`. Neither has known vulnerabilities, so the sets of IDs
  are the same. In a real project, the root package is the product itself:
  see "the product itself is not sent" in `crates/core/tests/osv.rs`.
- **SBOM versus lockfile.** osv-scanner on the syft SBOMs
  (`-L bom.cdx.json`) finds the same IDs as on the lockfiles; only the root
  packages above differ.
- **Aliases.** Both list every ID that OSV returns, so one advisory can
  appear under several IDs (for example `PYSEC-2018-28` and
  `GHSA-x84v-xcm2-53pg` for CVE-2018-18074 in requests). Neither merges
  aliases in this comparison.
- **Go standard library.** osv-scanner 2.7.1 did not add a `stdlib`
  package for the `go` directive of `go.mod` (tried with `go 1.16` here and
  `go 1.22` in `tests/fixtures/projects/go`), and syft does not either.
  If a later osv-scanner adds it, Go standard library findings will appear
  as `only-osv-scanner` differences: Hullmark sees only what the SBOM lists.
- **Default flags.** osv-scanner's defaults (without `--all-vulns`,
  `--no-resolve` and `--no-call-analysis`) gave the same IDs for these
  projects.

## Known differences

None at the moment. When a difference appears, add an entry to
`known-differences.json`:

```json
{
  "project": "golden-pypi",
  "side": "only-osv-scanner",
  "ecosystem": "PyPI",
  "name": "requests",
  "version": "2.19.1",
  "id": "PYSEC-0000-0",
  "reason": "Short reason; the details are in tests/golden/README.md."
}
```

and a section here: where it occurs, why, which side is right, and a link
to the OSV record (`https://osv.dev/vulnerability/<ID>`). `side` is
`only-osv-scanner` (Hullmark misses it) or `only-hullmark` (Hullmark
reports more). A difference where Hullmark misses a vulnerability is a bug
unless the reason shows that osv-scanner is wrong.

## How to update

Run from the repository root, with syft and osv-scanner in `PATH`. This
uses the network: osv-scanner queries the OSV API, and the script sends the
package URLs of the golden SBOMs to `api.osv.dev`. Only public package
names and versions from the fixtures are sent.

```sh
python3 -I tests/fixtures/generate_sboms.py   # if a project or syft changed
python3 -I tests/golden/update.py
cargo test -p hullmark-core --test golden
```

`update.py` copies each project to a temporary directory and runs:

```sh
osv-scanner scan source --format json --all-vulns --all-packages \
  --no-resolve --no-call-analysis=all --verbosity error \
  --output-file result.json <copy of the project>
```

(`--all-vulns` shows the vulnerabilities osv-scanner would hide as
unimportant, `--no-resolve` keeps it to the packages in the lockfile, and
`--no-call-analysis=all` keeps it from running Go or Rust tooling in the
project). It then records `POST /v1/querybatch` with the package URLs of
the SBOM and `GET /v1/vulns/{id}` for every ID, and removes records no
project uses. Both steps run within minutes of each other, so the
reference and the recordings come from the same state of the OSV database.

After an update, OSV may report new vulnerabilities: the counts in the
table above change, and that is expected. Update the table, the date and
the tool versions here, then look at every failure of the test: a new
difference needs an explanation before it goes into
`known-differences.json`.
