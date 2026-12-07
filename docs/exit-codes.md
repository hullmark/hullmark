# Exit codes

`hullmark` uses a small, stable set of exit codes so that scripts and CI jobs can react to the result.

| Code | Meaning | When |
|---:|---|---|
| 0 | Success | The command finished. `--help` and `--version` also exit with 0. |
| 1 | Findings above the threshold | The command ran and found issues above the threshold. Reserved for `check` and `vulns`; no command returns it yet. |
| 2 | Usage or configuration error | Unknown flag or subcommand, invalid flag value, conflicting flags (`--quiet` with `--verbose`), no subcommand, a subcommand that is not implemented yet, a required external tool (Syft) not found in `PATH`, a directory to scan that does not exist, an output file that exists without `--force` (or is a directory or device) or whose directory does not exist, an SBOM file that does not exist or is not a regular file, an invalid or unsupported SBOM or one over a safety limit, a missing file passed with `--config`, `--no-cache` together with offline mode (from `--offline` or `offline = true` in `hullmark.toml`), in offline mode a cache directory that is a symbolic link or not a directory or, on Unix, belongs to another user or is writable by group or others (outside offline mode these only cause a warning), or no known system cache directory without `--cache-dir` (`HOME`, or `LOCALAPPDATA` on Windows, not set, empty or a relative path), or an invalid [configuration file](configuration.md): bad TOML, unknown key (including `cache_dir`, which is not supported in the file; use `--cache-dir`), invalid value, not UTF-8, larger than 1 MiB, not a regular file, or a symbolic link found in the current directory. |
| 3 | Network or I/O error | A file could not be read or written, for example because of its permissions, including, in offline mode, the cache directory and cache files (for example when hullmark can create its user ID probe neither in the cache directory nor in the temporary directory); an external tool (Syft) could not be started, failed or did not finish within its time limit. Once vulnerability lookups exist, also: a network request failed or timed out (including a SOCKS or invalid proxy setting, which is refused), a service answered with an error status (after retries for 429 and 5xx, or at once if it asked to wait more than 60 seconds) or a redirect, a response exceeded its size limit, or data from the network was needed in offline mode and was not in the cache (see [privacy](privacy.md)). A request to a host outside the allow-list is a bug in hullmark and also exits with 3; please report it. |

Errors are printed to standard error as two lines: the message and a hint on what to do next.

```text
error: `check` is not implemented yet
hint: this command is a placeholder in this early version; see CHANGELOG.md for progress
```

An SBOM read by the [`sbom` commands](commands/sbom.md) that is not valid JSON, repeats a key (in a CycloneDX component or SPDX package, in an entry of `dependencies` or `relationships`, or at the top level), is in an unsupported format or version (supported: CycloneDX JSON 1.4 to 1.7, SPDX JSON 2.2 and 2.3), or exceeds a safety limit (50 MiB, 250,000 components or packages, 2,500,000 dependency references or relationships, 250,000 direct dependencies or described packages, components nested deeper than 32 levels, or 128 MiB of data kept in memory) exits with code 2. `--max-size` raises the 50 MiB limit.

Text taken from files, such as keys and values from `hullmark.toml`, names from SBOMs and the error output of Syft, is printed with control and invisible characters escaped (for example `\n`, `\u{1b}` or `\u{2028}`), so it cannot add lines to a CI log or change the terminal, and with a backslash before the `[` of `##[` (GitHub Actions), `##vso[` (Azure Pipelines), `##teamcity[` (TeamCity) and any other `##` followed by letters and `[`, so these CI systems do not read it as a command. A name printed at the start of a line that begins with `::` gets a backslash (`\::`), so GitHub Actions does not read it as a `::command::`.
