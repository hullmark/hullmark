# Built-in CRA rules

Each `*.toml` file in this directory holds one or more rules in the format
described in [`../schema.md`](../schema.md). The files are embedded in the
`hullmark` binary at build time: a new file must also be added to the
`embedded!` list in `crates/core/src/rules/load.rs` (a test fails if the list
and this directory differ).

| File | Topic |
|---|---|
| `scope.toml` | Whether the CRA applies, and your role |
| `category.toml` | Important (Annex III) and critical (Annex IV) products |
| `annex1.toml` | Risk assessment and Annex I Part I requirements |
| `vulnerability-handling.toml` | Annex I Part II and third-party components |
| `support.toml` | Support period and availability of updates |
| `reporting.toml` | Reporting under Article 14 |
| `documentation.toml` | User information, technical documentation, declaration, CE marking |

Rules that depend on the CRA applying list the scope questions in
`applies_if`. An answer of "Not sure yet" keeps later rules applicable, so
that open questions do not hide obligations. Test rules for the rules engine
live in `tests/fixtures/rules/`.
