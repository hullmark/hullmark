# Exit codes

`hullmark` uses a small, stable set of exit codes so that scripts and CI jobs can react to the result.

| Code | Meaning | When |
|---:|---|---|
| 0 | Success | The command finished. `--help` and `--version` also exit with 0. |
| 1 | Findings above the threshold | The command ran and found issues above the threshold. Reserved for `check` and `vulns`; no command returns it yet. |
| 2 | Usage or configuration error | Unknown flag or subcommand, invalid flag value, conflicting flags (`--quiet` with `--verbose`), no subcommand, a subcommand that is not implemented yet, a missing file passed with `--config`, or an invalid [configuration file](configuration.md): bad TOML, unknown key, invalid value, not UTF-8, larger than 1 MiB, not a regular file, or a symbolic link found in the current directory. |
| 3 | Network or I/O error | A file could not be read, for example because of its permissions. Network failures will use this code once vulnerability lookups exist. |

Errors are printed to standard error as two lines: the message and a hint on what to do next.

```text
error: `check` is not implemented yet
hint: this command is a placeholder in this early version; see CHANGELOG.md for progress
```

Once the `sbom` commands read SBOM files, an SBOM that is not valid JSON, repeats a key (in a CycloneDX component or SPDX package, in an entry of `dependencies` or `relationships`, or at the top level), is in an unsupported format or version (supported: CycloneDX JSON 1.4 to 1.7, SPDX JSON 2.2 and 2.3), or exceeds a safety limit (50 MiB, 250,000 components or packages, 2,500,000 dependency references or relationships, 250,000 direct dependencies or described packages, components nested deeper than 32 levels, or 128 MiB of data kept in memory) will exit with code 2.

Text taken from files, such as keys and values from `hullmark.toml`, is printed with control and invisible characters escaped (for example `\n`, `\u{1b}` or `\u{2028}`), so it cannot add lines to a CI log or change the terminal, and with a backslash before the `[` of `##[` (GitHub Actions), `##vso[` (Azure Pipelines), `##teamcity[` (TeamCity) and any other `##` followed by letters and `[`, so these CI systems do not read it as a command.
