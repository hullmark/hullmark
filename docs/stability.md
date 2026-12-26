# What stays stable

Hullmark is at version 0.x and can still change. This page says what scripts and CI jobs can rely on.

These stay the same in all 0.1.x versions. If a later version changes them, the [changelog](../CHANGELOG.md) says so:

- the [exit codes](exit-codes.md) 0 to 3 and their meaning;
- the JSON output (`--format json`) with the same `schema_version`: no field is removed or changes its meaning. New fields can be added, and a field with a fixed set of values can get new values, so ignore what you do not know;
- the ids of questions and answers in the [answers file](commands/check.md#answers-file) of `check`.

These can change in any version:

- the text of tables and Markdown, including `CRA-READINESS.md`;
- the texts in the JSON fields `warnings`, `notes`, `message` and `kev.error`;
- the [format of rule files](../rules/schema.md) and `--rules-dir`;
- the files in the cache directory.

Everything not listed here, such as the names of options, can change too, unless the page of a command says otherwise.
