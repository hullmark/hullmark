# Exit codes

`hullmark` uses a small, stable set of exit codes so that scripts and CI jobs can react to the result.

| Code | Meaning | When |
|---:|---|---|
| 0 | Success | The command finished. `--help` and `--version` also exit with 0. |
| 1 | Findings above the threshold | The command ran and found issues above the threshold: `vulns --fail-on` (see [`vulns`](commands/vulns.md#--fail-on-and-exit-codes)). `check --fail-under N` exits with 1 when the score is below N percent; without that option `check` exits with 0 even when there are gaps. |
| 2 | Usage or configuration error | Invalid flag, argument or subcommand, or flags that conflict; an argument with control or invisible characters or a CI service message marker (see below); an output format the command does not support; an invalid [configuration file](configuration.md), or `--config` with a missing file; an input file or directory that does not exist or is of the wrong kind; an SBOM that is invalid, unsupported or over a safety limit; an output file that exists without `--force`, is a directory or device, or whose directory does not exist; for `init`, a `.well-known` that is a symbolic link or a file; Syft not found in `PATH`; `--no-cache` together with offline mode; no usable cache directory in offline mode; `vulns --fail-on` when no component could be checked. For `check`: an invalid answers file, no `--answers` while standard input is not a terminal, or a project directory that does not exist. For `deadlines`: an invalid time or one without a UTC offset, `--notified` earlier than `--aware`, or an option that belongs to the other event type. |
| 3 | Network or I/O error | A file could not be read or written; Syft could not be started, failed or timed out; a network request failed, was redirected, got an error status (after retries) or an invalid or too large response; data needed in offline mode is not in the cache; `vulns --fail-on kev` when the KEV catalog is unavailable and no other threshold is reached. Otherwise an unavailable KEV catalog is only a warning. |

Errors are printed to standard error as two lines: the message and a hint on what to do next.

```text
error: no answers: standard input is not a terminal, so the questions cannot be asked
hint: pass --answers FILE; `hullmark check --init-answers FILE` writes a template with every question
```

An SBOM read by the [`sbom` commands](commands/sbom.md) that is not valid JSON, repeats a key (in a CycloneDX component or SPDX package, in CycloneDX `metadata.component`, in an entry of `dependencies` or `relationships`, or at the top level), is in an unsupported format or version (supported: CycloneDX JSON 1.4 to 1.7, SPDX JSON 2.2 and 2.3), or exceeds a safety limit (50 MiB, 250,000 components or packages, 2,500,000 dependency references or relationships, 250,000 direct dependencies or described packages, components nested deeper than 32 levels, or 128 MiB of data kept in memory) exits with code 2. `--max-size` raises the 50 MiB limit.

Text taken from files, such as keys and values from `hullmark.toml`, names from SBOMs and the error output of Syft, is printed with control and invisible characters escaped (for example `\n`, `\u{1b}` or `\u{2028}`), so it cannot add lines to a CI log or change the terminal, and with a backslash before the `[` of `##[` (GitHub Actions), `##vso[` (Azure Pipelines), `##teamcity[` (TeamCity) and any other `##` followed by letters and `[`, so these CI systems do not read it as a command. A name printed at the start of a line that begins with `::` gets a backslash (`\::`), so GitHub Actions does not read it as a `::command::`.

Command-line arguments are checked before they are parsed: an argument that would be changed by the escaping described above is rejected with exit code 2 and an error that names its position and quotes its start escaped. That is an argument with a control character (including line breaks and the C1 control U+009B), a bidirectional formatting character, a line or paragraph separator (U+2028, U+2029), an invisible character (such as U+200B, U+00AD, U+FEFF, U+2060 or tag characters U+E0000 to U+E007F) or a CI service message marker (`##[`, `##vso[`, `##teamcity[`). This keeps them out of the messages of the argument parser, which would print them as they are. Emoji sequences joined with U+200D or followed by a variation selector (U+FE0F) count as invisible characters, so a path that contains one is rejected too. To use such a file, rename it or pass a link to it with a plain name.
