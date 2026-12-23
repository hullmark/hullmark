# purl-spec test data

Official test data of the Package URL specification, copied without
changes from <https://github.com/package-url/purl-spec>:

- Commit: `df21d206934757db4615b4887f83754cc3287459` (2026-12-03)
- Copied on: 2026-12-09
- License: MIT, see [`LICENSE`](LICENSE) (copied from the same commit)
- Files: `tests/spec/*.json` -> `spec/`, `tests/types/*-test.json` -> `types/`

`crates/core/tests/purl_spec.rs` runs every case (592 at this commit)
against `hullmark_core::purl::Purl`:

- `parse`: `Purl::parse`, compared component by component;
- `validate`: `Purl::parse`, compared with the canonical string;
- `build`: `Purl::new`, compared with the canonical string.

A case that expects a failure passes if we return an error or if
`Purl::type_warnings` is not empty. Type definition rules (a required or
prohibited namespace, a required qualifier, the form of a `cpan` name or a
`chrome-extension` ID and version) are warnings for us: we read SBOMs
written by other tools and do not want to drop a package over them. A
case that expects success fails if it has type warnings.

At this commit: 535 cases give the expected output, 33 expected failures
are errors, 19 are warnings, and 5 are known deviations.

## Known deviations

Listed in `KNOWN_DEVIATIONS` in the test as well. A new difference, or a
listed case that starts passing, fails the test.

| Case | Group | What the test expects | What we do, and why |
|---|---|---|---|
| `gem-002`, `rpm-002` | required, parse | An error for qualifier keys in uppercase (`Platform=java`, `Arch=i386`) | We lowercase the keys, as the `validate` tests of the same suite do (`rpm-001`). Rejecting the package URL would drop the package from the SBOM. |
| `git-001` | recommended, validate | `pkg:git/github/Package-url/purl-Spec` lowercased | We keep the case: the `git` type definition says the namespace and the name are case-sensitive. |
| `mlflow-001`, `mlflow-002` | recommended, validate; required, parse | The name `CreditFraud` lowercased | mlflow names are case-insensitive only on Azure Databricks, which the test derives from `repository_url`; elsewhere they are case-sensitive. We keep the name as given. |

## Updating

Clone the repository into a temporary directory (read the data only; do not
run anything from it), copy the files listed above and `LICENSE`, update
the commit, date and counts here, and run the test. Explain every new
difference here and in `KNOWN_DEVIATIONS`, or fix the parser.
