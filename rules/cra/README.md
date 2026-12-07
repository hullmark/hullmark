# Built-in CRA rules

Each `*.toml` file in this directory holds one or more rules in the format
described in [`../schema.md`](../schema.md). The files are embedded in the
`hullmark` binary at build time: a new file must also be added to the
`embedded!` list in `crates/core/src/rules/load.rs` (a test fails if the list
and this directory differ).

The directory has no rules yet; the checklist content will be added in a
later release. Test rules for the rules engine live in
`tests/fixtures/rules/`.
