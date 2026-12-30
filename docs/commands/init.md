# `hullmark init`

Create draft security policy files for your product:

- `SECURITY.md`: how to report a vulnerability, the support period (a `## Support period` section), which versions get security updates and until when, and how reports are handled, with timelines.
- `.well-known/security.txt`: the machine-readable contact file from [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116).
- A "Support period" section for your README, printed to standard output.

The EU Cyber Resilience Act (Regulation (EU) 2024/2847) expects manufacturers to have a coordinated vulnerability disclosure policy and to provide a contact address for reporting vulnerabilities (Annex I, Part II, points (5) and (6)). Article 13(19) asks them to state the end date of the support period, at least month and year, at the time of purchase. Buyers may not see a README or `SECURITY.md` at that moment, so also state the date where you sell the product. The [support period guide](../guides/cra-support-period.md) explains how to choose the date. The [security.txt guide](../guides/security-txt.md) shows how to fill in, publish and check that file. These drafts help you prepare those texts. They do not by themselves make a product meet the Regulation, and they are not legal advice: review and adapt every line before you publish.

```text
hullmark init [--dir DIR] [--contact URI] [--policy-url URL] [--canonical URL]
              [--languages TAGS] [--support-until YYYY-MM] [--force] [--dry-run]
```

| Option | Meaning |
|---|---|
| `--dir DIR` | Directory to create the files in (default: the current directory). It must exist; `.well-known` is created in it if needed. |
| `--contact URI` | Where to report vulnerabilities: a `mailto:` address or an `https://` URL. Used in both files. |
| `--policy-url URL` | `https://` URL where `SECURITY.md` will be published; the `Policy` field of `security.txt`. |
| `--canonical URL` | `https://` URL where `security.txt` will be published; the `Canonical` field. |
| `--languages TAGS` | Languages you read reports in, as comma-separated language tags such as `en,de` (default: `en`). |
| `--support-until YYYY-MM` | The last month of security updates for the current version. |
| `--force` | Replace existing files. |
| `--dry-run` | Show what would change as a diff and write nothing. |

The global `--format` option does not change the output; `--format sarif` is an error (exit code 2).

## Example

```console
$ hullmark init --contact mailto:security@example.com --policy-url https://example.com/security --languages en,de --support-until 2031-12
wrote SECURITY.md
wrote .well-known/security.txt
7 placeholders to fill in: search for "[REPLACE:"
A "Support period" section for your README:

## Support period

We provide security updates for this product until at least
the end of December 2031. See [SECURITY.md](SECURITY.md) for the supported
versions and how to report a vulnerability.
```

The `security.txt` written on 8 December 2026:

```text
# Draft created by `hullmark init`. Review every line, then publish this
# file at https://<your domain>/.well-known/security.txt (RFC 9116).
# Renew it before the Expires date below. This draft helps you prepare;
# it does not by itself make a product meet any regulation.
Contact: mailto:security@example.com
Expires: 2027-12-07T00:00:00Z
Policy: https://example.com/security
Preferred-Languages: en, de
# Canonical: [REPLACE: https:// URL where this file is published]
```

Status messages go to standard error; standard output has only the README section (and, with `--dry-run`, the diff before it), so `hullmark init -q >> README.md` appends the section. It starts with an empty line, so that the heading gets a line of its own even if the README does not end with a line break.

## Placeholders

Everything you did not pass as an option, and everything only you can decide (version numbers, response times, the disclosure deadline), is a visible placeholder of the form `[REPLACE: ...]`. It renders as plain text in Markdown, so an unfinished policy is obvious to readers, and you can find every one with `grep -rn "REPLACE:" SECURITY.md .well-known`. The command prints how many are left.

Without `--contact`, the `Contact` line of `security.txt` is a placeholder too. Such a file is not valid RFC 9116 until you fill it in. `Policy` and `Canonical` without their options are commented out with a placeholder, so the rest of the file stays valid.

## Values

Values are checked before anything is written; an invalid value exits with code 2 and names the option.

- `--contact` must be a `mailto:` URI with an address containing `@` (for example `mailto:security@example.com`, optionally with `?subject=...`) or an `https://` URL with a host. Other schemes (`http:`, `tel:`, `javascript:`, `data:` and so on), user names in URLs (`https://user@host/`), spaces, quotes, `<`, `>`, backslashes, control characters, characters outside ASCII (percent-encode them) and invalid percent-escapes are rejected, as are URIs longer than 2048 bytes. URLs from `--policy-url` and `--canonical` follow the same rules and must be `https://`. Valid values contain only URI characters, so they cannot break the Markdown or `security.txt` format; in `SECURITY.md` the contact is written as a `<...>` link.
- `--languages` takes 1 to 16 tags of letters, digits and hyphens, such as `en`, `pt-BR` or `zh-Hant-TW`.
- `--support-until` takes `YYYY-MM` with a year from 2000 to 9999. A month that has already ended gives a warning.

## `Expires`

RFC 9116 requires an `Expires` field and recommends that it be less than a year ahead. `init` sets it to midnight UTC 364 days after today, in RFC 3339 form (`2027-12-07T00:00:00Z`). Publish a renewed file before that date; an expired `security.txt` should be treated as stale by its readers.

## Signing `security.txt`

RFC 9116 recommends signing `security.txt` with an OpenPGP cleartext signature, so that readers can check that it comes from you. `init` writes an unsigned draft. Sign it only after your last edit (any change breaks the signature), for example with `gpg --clearsign`, and publish the signed file. A signed file should include a `Canonical` field (`--canonical`), so that a copy served elsewhere cannot be passed off as yours. [`check`](check.md#automatic-checks) checks the fields of a signed file, such as `Expires`, but not the signature. A file whose signature is missing, for example because it was cut off, does not count there.

## Existing files

- `SECURITY.md` and `.well-known/security.txt` are never replaced without `--force`. Both are checked before either is written, so if one exists nothing is written (exit code 2).
- `SECURITY.md` is written first. If writing `security.txt` then fails (exit code 3), a `SECURITY.md` created by this run is removed again, and so is a `.well-known` directory created by this run if it is empty. A `SECURITY.md` replaced with `--force` stays replaced: the old content is not restored.
- If there is already a `SECURITY.md` in `.github/` or `docs/`, a warning says so, also with `--dry-run` and `--quiet`. The same goes for another `security.txt` where [`check`](check.md) looks for one: in the project directory itself, `public/.well-known/` or `static/.well-known/`. There is also a warning for a file such as `security.md` in the project directory, if the file system tells upper and lower case apart. The files are created all the same; keep only one of each. Symbolic links are not followed.
- Files are written like `sbom generate -o`: to a temporary file in the same directory, synced, then moved into place. With `--force`, a symbolic link at `SECURITY.md` or `security.txt` is itself replaced, not the file it points to, and a replaced regular file keeps its permissions. A directory in their place is not replaced.
- If `.well-known` is a symbolic link, the command refuses to write through it (exit code 2). Create the files elsewhere with `--dir` and copy them if you need that layout. If `.well-known` is a file, the command stops with exit code 2 and asks you to rename or remove it.
- `.well-known` is checked at the start and again just before `security.txt` is written. Someone who can change the directory between that check and the write could still redirect it; run `init` only in directories that other users cannot write to.

## `--dry-run`

Shows the changes as a unified diff (`--- a/SECURITY.md`, `+++ b/SECURITY.md`, `@@` hunks with three lines of context; `--- /dev/null` for a file that does not exist yet) on standard output, followed by the README section, and writes nothing, not even `.well-known`. Files that exist are reported with a note; the dry run succeeds with or without `--force`.

Standard error:

```console
$ hullmark init --dry-run --contact https://example.com/report
note: SECURITY.md exists; pass --force to replace it
note: .well-known/security.txt exists; pass --force to replace it
note: dry run, nothing was written
11 placeholders to fill in: search for "[REPLACE:"
A "Support period" section for your README:
```

Standard output (run in the directory of the example above):

```diff
--- a/SECURITY.md
+++ b/SECURITY.md
@@ -14,7 +14,7 @@
 
 ## Reporting a vulnerability
 
-Please report security vulnerabilities privately to <mailto:security@example.com>.
+Please report security vulnerabilities privately to <https://example.com/report>.
 Do not open a public issue, pull request or discussion for a suspected
 vulnerability.
 
@@ -25,12 +25,12 @@
 - steps to reproduce it, or a proof of concept;
 - whether and how you would like to be credited.
 
-We read reports in these languages: en, de.
+We read reports in these languages: en.
 
 ## Support period
 
 We provide security updates for this product until at least
-the end of December 2031. After that date we may no longer fix
+[REPLACE: month and year]. After that date we may no longer fix
 vulnerabilities in it.
 
 ## Supported versions
@@ -40,7 +40,7 @@
 
 | Version | Security updates until |
 | ------- | ---------------------- |
-| [REPLACE: current version, for example 2.x] | 2031-12 |
+| [REPLACE: current version, for example 2.x] | [REPLACE: YYYY-MM] |
 | [REPLACE: older version, for example 1.x] | [REPLACE: YYYY-MM, or "ended"] |
 
 ## How we handle reports
--- a/.well-known/security.txt
+++ b/.well-known/security.txt
@@ -2,8 +2,8 @@
 # file at https://<your domain>/.well-known/security.txt (RFC 9116).
 # Renew it before the Expires date below. This draft helps you prepare;
 # it does not by itself make a product meet any regulation.
-Contact: mailto:security@example.com
+Contact: https://example.com/report
 Expires: 2027-12-07T00:00:00Z
-Policy: https://example.com/security
-Preferred-Languages: en, de
+# Policy: [REPLACE: https:// URL of your SECURITY.md]
+Preferred-Languages: en
 # Canonical: [REPLACE: https:// URL where this file is published]

## Support period

We provide security updates for this product until at least
[REPLACE: month and year]. See [SECURITY.md](SECURITY.md) for the supported
versions and how to report a vulnerability.
```

Lines are compared with their line endings: a change from CRLF to LF shows as changed lines, with the carriage return printed as `\r`. Very large changes are shown as all lines removed and all lines added. Symbolic links are never read; they and files over 1 MiB or not in UTF-8 are shown as if empty, with a note. Every line is escaped for terminals and CI logs (see [exit codes](../exit-codes.md#text-from-files)).
