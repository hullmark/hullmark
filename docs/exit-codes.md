# Exit codes

`hullmark` uses four exit codes, so that scripts and CI jobs can react to the result.

| Code | Meaning | When |
|---:|---|---|
| 0 | Success | The command finished. `--help` and `--version` also exit with 0. |
| 1 | Threshold check failed | The command ran, and a threshold that you set failed the check: `vulns --fail-on` found a record at or above it (see [`vulns`](commands/vulns.md#--fail-on-and-exit-codes)), or the score is below `check --fail-under N`. Without these options, findings and gaps do not change the exit code. |
| 2 | Usage or configuration error | The command line, the configuration or an input is wrong. See [Causes of exit code 2](#causes-of-exit-code-2). |
| 3 | Network or I/O error | A file could not be read or written; Syft could not be started, failed or timed out; a network request failed, was redirected, got an error status (after retries) or an invalid or too large response; the [`vulns`](commands/vulns.md#--fail-on-and-exit-codes) report would be too large; data needed in offline mode is not in the cache; `vulns --fail-on kev` when the KEV catalog is unavailable, OSV has records for the SBOM and no other threshold is reached. Otherwise an unavailable KEV catalog is only a warning. |

## Causes of exit code 2

Command line:

- an unknown option or subcommand, a missing or invalid argument or value, or options that conflict, such as `--no-cache` with `--cache-dir` or `--offline`;
- an argument with control or invisible characters or a CI service message marker (see [Rejected arguments](#rejected-arguments));
- an output format that the command does not support.

Configuration and cache:

- an invalid [configuration file](configuration.md), or `--config` with a missing file;
- `--no-cache` when the configuration file turns on offline mode;
- no usable cache directory in offline mode.

SBOM and Syft:

- an input file or directory that does not exist or is of the wrong kind;
- an SBOM that is invalid, unsupported or over a safety limit (see [SBOMs that are rejected](#sboms-that-are-rejected));
- Syft not found in `PATH`, or output of Syft that is not a readable SBOM;
- `vulns --fail-on` when no dependency could be checked.

Output files:

- a file that exists, without `--force`;
- a path that is a directory or device, or ends in a separator (`out/`);
- a path whose directory does not exist.

[`check`](commands/check.md):

- an invalid or missing answers file, or no `--answers` while standard input is not a terminal;
- a project directory that does not exist;
- a `--rules-dir` that does not exist, or has an invalid rule or rule file;
- a report path that is the answers file.

[`deadlines`](commands/deadlines.md):

- an invalid time, or one without a UTC offset;
- `--notified` earlier than `--aware`;
- an option that belongs to the other event type.

[`init`](commands/init.md):

- an invalid value, such as a `--contact` that is not a `mailto:` address or an `https://` URL;
- a `--dir` that does not exist;
- a `.well-known` that is a symbolic link or a file.

### SBOMs that are rejected

An SBOM read by [`sbom`](commands/sbom.md) or [`vulns`](commands/vulns.md) is rejected if it:

- is not valid JSON;
- is UTF-16 text, as Windows PowerShell 5.1 writes with `>`; save it as UTF-8;
- repeats a key in a CycloneDX component or SPDX package, in CycloneDX `metadata.component`, in an entry of `dependencies` or `relationships`, or at the top level;
- is in an unsupported format or version. Supported are CycloneDX JSON 1.4 to 1.7 and SPDX JSON 2.2 and 2.3;
- exceeds a safety limit: 50 MiB, 250,000 components or packages, 2,500,000 dependency references or relationships, 250,000 direct dependencies or described packages, components nested deeper than 32 levels, or 128 MiB of data kept in memory. `--max-size` raises the 50 MiB limit; the others cannot be changed.

## Messages

Errors are printed to standard error as two lines: the message and a hint on what to do next. Errors in the command line itself, such as an unknown option, a missing argument or options that conflict, end with a pointer to `--help` instead of a hint.

```text
error: no answers: standard input is not a terminal, so the questions cannot be asked
hint: pass --answers FILE; `hullmark check --init-answers FILE` writes a template with every question
```

Warnings (`warning: ...`) and notes (`note: ...`) go to standard error too and do not change the exit code. In every command, `--quiet` hides notes, progress and messages such as `wrote SECURITY.md`, but not warnings and errors. If standard error cannot be written to, for example because it is a closed pipe, the messages are lost and the exit code stays the same. The exception is `check` when it asks its questions in a terminal: it cannot show them and exits with 3.

## Text from files

Text taken from files, such as keys and values from `hullmark.toml`, names from SBOMs and the error output of Syft, is printed with control and invisible characters escaped (for example `\n`, `\u{1b}` or `\u{2028}`), so it cannot add lines to a CI log or change the terminal, and with a backslash before the `[` of `##[` (GitHub Actions), `##vso[` (Azure Pipelines), `##teamcity[` (TeamCity) and any other `##` followed by letters and `[`, so these CI systems do not read it as a command. A name printed at the start of a line that begins with `::` gets a backslash (`\::`), so GitHub Actions does not read it as a `::command::`.

## Rejected arguments

Command-line arguments are checked before they are parsed: an argument that would be changed by the escaping described above is rejected with exit code 2 and an error that names its position and quotes its start escaped. That is an argument with a control character (including line breaks and the C1 control U+009B), a bidirectional formatting character, a line or paragraph separator (U+2028, U+2029), an invisible character (such as U+200B, U+00AD, U+FEFF, U+2060 or tag characters U+E0000 to U+E007F) or a CI service message marker (`##[`, `##vso[`, `##teamcity[`). This keeps them out of the messages of the argument parser, which would print them as they are. Emoji sequences joined with U+200D or followed by a variation selector (U+FE0F) count as invisible characters, so a path that contains one is rejected too. To use such a file, rename it or pass a link to it with a plain name.
