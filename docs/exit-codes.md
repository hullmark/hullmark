# Exit codes

`hullmark` uses a small, stable set of exit codes so that scripts and CI jobs can react to the result.

| Code | Meaning | When |
|---:|---|---|
| 0 | Success | The command finished. `--help` and `--version` also exit with 0. |
| 1 | Findings above the threshold | The command ran and found issues above the threshold. Reserved for `check` and `vulns`; no command returns it yet. |
| 2 | Usage or configuration error | Unknown flag or subcommand, invalid flag value, conflicting flags (`--quiet` with `--verbose`), no subcommand, an invalid `hullmark.toml` (bad TOML, unknown key, wrong value type, not UTF-8, larger than 1 MiB), a missing file passed with `--config`, or a subcommand that is not implemented yet. |
| 3 | Network or I/O error | A file could not be read (for example, missing permissions). Network failures will use this code once vulnerability lookups exist. |

Errors are printed to standard error as two lines: the message and a hint on what to do next.

```text
error: `check` is not implemented yet
hint: this command is a placeholder in this early version; see CHANGELOG.md for progress
```

## Configuration file

`hullmark` reads `hullmark.toml` from the current directory if it exists, or the file passed with `--config <PATH>`. All keys are optional:

```toml
format = "json"      # table, json or markdown
offline = true       # never use the network
cache_dir = "cache"  # directory for cached vulnerability data
```

A command-line flag takes precedence over the file, and the file takes precedence over the default. Unknown keys are rejected so that typos do not go unnoticed.

## Version

`hullmark --version` prints the version, the commit and the commit date, for example `hullmark 0.0.0 (e1efcc3d773d 2026-12-01)`. The date is the date of the commit, not of the build, so builds of the same commit print the same text. Builds outside a git checkout print `unknown` for both.
