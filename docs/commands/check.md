# `hullmark check`

Run the CRA readiness checklist for a project: answer the questions about your product, let Hullmark check a few files in the project, and get a score, the gaps and what to do about them, with references to Regulation (EU) 2024/2847 (the Cyber Resilience Act).

The checklist helps you prepare and supports self-assessment. It is not legal advice, and the report does not by itself show that a product meets the Regulation. The report says so at the beginning and at the end.

```text
hullmark check [DIR] [--answers FILE] [--init-answers FILE] [--report FILE | --no-report]
               [--force] [--rules-dir DIR] [--fail-under N]
```

| Option | Meaning |
|---|---|
| `DIR` | Project directory whose files are checked (default: the current directory). |
| `--answers FILE` | Read the answers from a file instead of asking. Use this in CI. |
| `--init-answers FILE` | Write a template answers file with every question and its possible answers, all set to `unsure`, then stop. |
| `--report FILE` | Write the Markdown report to FILE, in addition to the result on standard output (default: `CRA-READINESS.md` in the current directory). It must not be the answers file. |
| `--no-report` | Do not write the Markdown report. |
| `--force` | Replace existing files (the report or the template). Without it, an existing file is an error and nothing is written. |
| `--rules-dir DIR` | Add or replace rules with the `*.toml` files in DIR (see [the rule schema](../../rules/schema.md)). Every added or replaced rule is listed in the report with the name of its file in that directory. Rules are never read from the project or from `hullmark.toml`. |
| `--fail-under N` | Exit with 1 if the score is below N percent (0 to 100). Without it, `check` exits with 0 even when there are gaps. |

The report is printed to standard output as text, or as Markdown with `--format markdown`. `--format json` is not supported yet (exit code 2).

## Questions

Without `--answers`, `check` asks the questions in the terminal, scope questions first, and skips questions that no longer apply. Type the number (or the id) of an answer; Enter skips a question; end of input (Ctrl-D) stops asking. If standard input is not a terminal and `--answers` is not given, `check` stops with exit code 2 instead of waiting, so a CI job cannot hang.

The answers you type are not saved for the next run. To keep them, use an answers file.

## Answers file

```sh
hullmark check --init-answers answers.toml   # once; then edit the file
hullmark check --answers answers.toml --fail-under 60
```

The file has one table, `[answers]`, from question ids to answer ids:

```toml
[answers]
"scope.eu-market" = "yes"
"vuln.testing" = "partial"
```

The file is read as untrusted input: at most 256 KiB, UTF-8 TOML. An unknown question, an answer the question does not have, a repeated key, a value that is not a string or any key outside `[answers]` is an error (exit code 2); the message names the expected answers. Every question accepts `unsure`. For questions that offer the answer "Not sure yet", such as all scope and category questions, it is that answer. It keeps the rules that depend on the question applicable, so open questions do not hide obligations. For other questions it means "not answered yet".

The id of a question or an answer is not reused with another meaning. We plan that a version that removes an id still accepts it in an answers file, with a warning.

## Score

The report shows, for example, "Score: 4 of 30 applicable rules met (13%)": 30 scored rules apply given your answers, and 4 of them are met.

Rules are scored if they are automatic checks or questions about an obligation (questions with `met_by` in the rule schema). Scope and category questions are not scored; the report lists their answers. Most scope questions decide which rules apply. The questions about open-source software stewards, remote data processing, enterprise size and the category (important or critical product) do not change the score.

Some answers come with a note, which the report prints right after the score:

- The checklist covers only the duties of manufacturers. For importers, distributors and open-source software stewards, the note says that they have duties of their own (Articles 19, 20 and 24), which are not checked.
- For important and critical products, the note names the conformity assessment procedures of Article 32.

How the score is counted:

- **Applicable**: scored rules that apply given your answers. Rules that do not apply are counted separately.
- **Met**: checks that pass, and questions whose answer is one of the answers that count as met. For the built-in rules that is "Yes"; for the support period, a documented period that matches the expected time of use (at least five years, or shorter for a shorter expected use). An answer that a requirement, or a part of it, does not apply counts only if the risk assessment question is answered "Yes"; otherwise it is a gap that says so. "Partly", "No", "Planned", "Not sure yet" and unanswered questions are gaps.
- **May apply**: scored rules whose applicability depends on unanswered scope questions are listed separately.

The percentage is the number of met rules divided by the number of applicable rules plus those that may apply, rounded down. Unanswered scope questions therefore cannot raise it. If scope or category questions are answered "Not sure yet", the report gives their number next to the score. `--fail-under N` compares the percentage with N. If no scored rule applies or may apply, the report says so instead of showing a score, and `--fail-under` counts it as 100. Gaps are sorted by severity (high first), then by id.

A new version of Hullmark can add or change rules, and then the same answers and files can give another score. If you use `--fail-under`, pin the version.

## Automatic checks

Checks look for files in the project directory:

- the security policy (`SECURITY.md`, `.github/SECURITY.md` or `docs/SECURITY.md`);
- a `security.txt` with a `Contact:` field (`.well-known/security.txt` and a few other places);
- a support period section (a "Support period" heading in `SECURITY.md` or `README.md`);
- an SBOM at a common path such as `sbom.json`, `sbom.cdx.json` or `bom.xml`; if there is none, the report lists all the paths.

A file counts only if:

- it is a regular file inside the project, of at most 1 MiB (50 MiB for an SBOM). Symbolic links are followed only while they stay inside; other links are reported and not read. On Linux this is also checked for the opened file through `/proc`: without `/proc`, for example in some containers, no file counts, and the report says why.
- it is not empty or only whitespace.
- it is not in UTF-16, which Windows PowerShell 5.1 writes with `>`. This is recognised by the byte order mark at the start.
- it has no `[REPLACE:` placeholder left from [`hullmark init`](init.md): a draft that is not filled in is a gap. SBOMs are not searched for it.
- it contains the text the check looks for: a `Contact:` field, or a Markdown heading that starts with "Support period", both in any letter case. The [rule schema](../../rules/schema.md#check) describes how headings are matched. The check does not read what the support period section says, for example whether it gives the end date with month and year, which Article 13(19) asks for. The report says "text of the section not checked", also if there is only the heading. For the security policy it says "content not checked": any text in `SECURITY.md` counts.
- a `security.txt` passes the format checks of RFC 9116 and has no byte order mark at the start. `Contact` needs an address: `mailto:` with one that contains `@`, `tel:` with a number, or `https://` with a host. `Policy` and `Canonical` need `https://` with a host. Whether an address works is not checked. In a file with an OpenPGP cleartext signature, the fields are checked in the same way, but the signature is not. That, and an `Expires` more than a year ahead, are only warnings.
- an SBOM can be read by [`sbom inspect`](sbom.md) (CycloneDX JSON 1.4 to 1.7, SPDX JSON 2.2 and 2.3) and lists at least one component besides the product itself and the GitHub Actions that Syft finds in the workflows of the project. The product is known only if the SBOM marks it, or if it is the Dart or Flutter project at the top of the directory that Syft scanned. Dart packages further down do not count either, unless a `pubspec.lock` lists them. In other SBOMs from Syft, the entry of your own project (npm, for example) counts as a component, and so do actions listed by another tool. The check does not tell whether the SBOM covers at least the top-level dependencies, as Annex I Part II(1) asks, or is up to date; the report says "completeness not checked". A product without any dependencies stays a gap here.

An SBOM in a format that Hullmark recognises but does not read also counts: CycloneDX XML, CycloneDX JSON of other versions, SPDX tag-value and SPDX 3 JSON-LD. The report then says "content not checked" and names a format to export it to. The check does not notice if such an SBOM lists no components or, for XML and tag-value, is broken.

Except for SBOMs, the files are tried in the order of the paths in the rule, and the first one that counts is enough. Problems of the files before it, such as an expired `security.txt` or a draft with placeholders, appear as warnings with the rule; that a file lacks the text the check looks for does not. The files after it are not read, so keep only one of each.

If there are several SBOM files, one that counts is enough. If none does, the report gives only the problem of the file that is closest to counting.

The update mechanism and the length of the support period cannot be seen in the files; they are questions.

## Output and exit codes

The report has no date and no absolute paths, so the same answers and files give the same report. Text from rules and SBOMs is escaped for the terminal, CI logs and Markdown, because SBOMs and the rules from `--rules-dir` are untrusted. In the Markdown report, URLs, e-mail addresses, `@` mentions and issue numbers in rule text appear as code, so that GitHub does not turn them into links. The Markdown report lists the sources of the rules.

Exit codes: 0 when the report was produced (also with gaps); 1 only with `--fail-under` and a lower score; 2 for usage errors (invalid answers file, no answers without a terminal, an existing report without `--force`, invalid rules, a project directory that does not exist); 3 when a file cannot be read or written. See [exit codes](../exit-codes.md).
