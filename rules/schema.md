# Rule schema

Rules are the readiness checklist of Hullmark: questions the user answers
and automatic checks of a repository. They are data in TOML files, not code.
Each rule names the parts of Regulation (EU) 2024/2847 (the Cyber Resilience
Act, CRA) it is based on and the source its content comes from.

Rules help you prepare and support self-assessment. They are not legal advice,
and passing them does not make a product compliant or certified.

The format is not stable before version 1.0 of Hullmark: any version can change
it, and rule files for `--rules-dir` may then need changes.

## Where rules come from

- **Built-in rules** are the `*.toml` files in [`cra/`](cra/). They are
  embedded in the binary when it is built, so `hullmark` needs no rule files
  at run time.
- **Override directory.** A directory of your own `*.toml` files can add rules
  or replace built-in rules with the same `id`. Only the files directly in
  the directory whose names end with `.toml` (in any letter case) are read;
  files whose names start with `.` (such as editor lock files), other files
  and subdirectories are ignored. Every rule records where it comes from
  (built in, added or replaced, with the file), so that reports can mark
  added and replaced rules.

Limits for an override directory: at most 64 rule files and 4096 directory
entries, at most 256 KiB per file, and at most 1000 rules in total, of which
at most 16 have a check of the type `sbom` (built-in and overrides together).
Rule files must be regular files in UTF-8; symbolic links to rule files are
rejected.

## File layout

A rule file holds one or more `[[rule]]` tables and nothing else:

```toml
[[rule]]
id = "example.eu-market"
title = "EU market"
summary = "Whether the product is made available on the EU market."
kind = "question"
question = "Do you make the product available on the EU market?"
answers = [
    { id = "yes", label = "Yes" },
    { id = "no", label = "No" },
    { id = "unsure", label = "Not sure yet" },
]
severity = "high"
cra_ref = [{ article = 2, paragraph = 1 }]
source = { url = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", retrieved = 2026-12-01 }

[[rule]]
id = "example.security-policy"
title = "Security policy"
summary = "The repository has a security policy that explains how to report vulnerabilities."
kind = "check"
applies_if = { any = [{ question = "example.eu-market", in = ["yes", "unsure"] }] }
check = { type = "file_exists", paths = ["SECURITY.md", ".github/SECURITY.md"] }
evidence = ["The security policy file."]
severity = "high"
cra_ref = [{ annex = "I", part = "II", paragraph = 5 }]
source = { url = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", retrieved = "2026-12-01" }
notes = "An example, not checklist content."
```

## Fields of a rule

Unknown keys are errors, at every level.

| Key | Required | Value |
|---|---|---|
| `id` | yes | Unique id: 1 to 64 characters from `a-z`, `0-9`, `.` and `-`, starting and ending with a letter or digit. |
| `title` | yes | One line, at most 200 characters. |
| `summary` | yes | What the rule is about, at most 4000 characters. |
| `kind` | yes | `"question"` (the user answers) or `"check"` (the repository is checked). |
| `question` | questions only | The question text, at most 4000 characters. |
| `answers` | questions only | 2 to 16 answers, each `{ id = "...", label = "..." }`, optionally with a `note`; see below. The answer `id` follows the rules for rule ids and is unique within the question; the `label` is one line of at most 200 characters. |
| `met_by` | no, questions only | 1 to 16 answer ids of the question that count as met in the readiness score; see below. |
| `met_by_requires` | no, questions only | Answers from `met_by` that count as met only if a condition on another question holds; see below. |
| `applies_if` | no | When the rule applies; see below. Without it the rule always applies. |
| `check` | checks only | The automatic check; see below. |
| `evidence` | no | Up to 16 descriptions of what a manufacturer can keep as evidence. |
| `cra_ref` | yes | 1 to 16 references to the regulation; see below. |
| `source` | yes | `{ url = "...", retrieved = ... }`; see below. A rule without a source is rejected. |
| `severity` | yes | `"high"`, `"medium"` or `"low"`. |
| `notes` | no | Further remarks, at most 4000 characters. |

A question must not have `check`, and a check must not have `question`,
`answers`, `met_by` or `met_by_requires`.

### `note` of an answer

What the user should know after giving this answer, at most 4000 characters:
for example, that the user's role has duties the checklist does not cover.

```toml
{ id = "importer", label = "Importer", note = "Importers have duties of their own under Article 19, which are not checked here." }
```

`hullmark check` prints the notes of the given answers right after the score,
for questions that apply or may apply. A note does not change the score or
which rules apply.

### `met_by`

Questions come in two kinds. A question about an obligation ("Is there a
written risk assessment?") lists in `met_by` the answers that count as met,
for example `met_by = ["yes"]` or `met_by = ["yes", "not-applicable"]`.
`hullmark check` scores such questions like checks: an applicable question
is met if its answer is in `met_by`, and a gap otherwise, including when it
is not answered. Questions without `met_by`, such as the scope and category
questions, are listed with their answers but not scored. Other rules can
refer to their answers in `applies_if`.

`met_by_requires` maps an answer from `met_by` to one condition in the form
of `applies_if` (`{ question = "Q", in = ["A", ...] }`, up to 16 entries).
The answer counts as met only if the condition holds as in `applies_if`:
question `Q` applies and is answered with one of the listed answers;
otherwise it is a gap that names the condition. For example,
"Not applicable" counts only with a documented risk assessment:

```toml
met_by = ["yes", "not-applicable"]
met_by_requires = { not-applicable = { question = "risk.assessment-documented", in = ["yes"] } }
```

### Text

No text in a rule may be blank or contain control characters (line breaks
and tabs included), format characters such as bidirectional overrides and
zero-width spaces, or other invisible characters. Such a rule is rejected when
it is loaded, rather than escaped when it is shown: rule text ends up in
terminals, CI logs, Markdown reports and generated documents, and a rejected
file shows the problem at once instead of being rendered differently by each
output format. Reports still escape rule text: override files are not part
of Hullmark and are treated as untrusted input.

### `applies_if`

Conditions on the answers to other questions. Exactly one of `all` and `any`
is given, with 1 to 16 conditions; conditions do not nest and there are no
other operators.

```toml
applies_if = { all = [
    { question = "example.eu-market", in = ["yes", "unsure"] },
    { question = "example.connected", in = ["yes"] },
] }
```

A condition has two keys, `question` and `in`:
`{ question = "Q", in = ["A", ...] }` holds if the question `Q`
applies and its answer is one of the listed answers. `Q` must be the `id` of
a question rule (not a check) and every listed answer must be one of its
answer ids. Conditions must not form a cycle: a question cannot depend,
directly or through other questions, on itself.

`hullmark check` asks a question after the questions its conditions refer to.
Apart from that, questions whose `id` starts with `scope.` come first, then
the others by `id`.

Whether a rule applies has three outcomes:

- **applies**: the conditions hold;
- **does not apply**: the conditions fail;
- **unknown**: the result depends on questions that are not answered yet
  (or that are themselves unknown).

A condition is unknown if `Q` is not answered or if it is unknown whether
`Q` applies; it fails if `Q` does not apply or has another answer. `all`
fails as soon as one condition fails and `any` holds as soon as one
condition holds, even if other conditions are unknown (Kleene's three-valued
logic). An unanswered question therefore never makes a rule "not
applicable" on its own.

### `check`

A declarative description of an automatic check of the repository, run by
`hullmark check`.

| `type` | Other keys | Passes if |
|---|---|---|
| `"file_exists"` | `paths` | one of the files exists |
| `"file_contains"` | `paths`, `text`, optional `ignore_case`, `heading` | one of the files contains `text` (literal, one line of at most 200 characters) |
| `"sbom"` | `paths` | one of the files is an SBOM with at least one component besides the product and GitHub Actions, or in a recognised format that is not read (see below) |

`file_contains` matches case-sensitively unless `ignore_case = true`, which
matches ASCII letters in any case (`text = "Contact:"` then also finds the
equally valid `contact:` in `security.txt`). With `heading = true` the text
counts only at the start of a Markdown heading: a line with at most three
spaces, one to six `#` marks and a space or tab, whose text after an optional
number such as `2.` begins with `text` (`## Support period` and
`### 2. Support period` count; `## No support period yet` and
`##Support period` do not). These lines are not headings:

- lines inside fenced code blocks (```` ``` ```` or `~~~`);
- lines indented by four or more spaces or a tab, which Markdown shows as
  code (this also skips headings indented that far inside a list);
- lines that start with a list marker (`- ## Support period`);
- lines inside an HTML comment that starts at the beginning of a line
  (`<!--`), up to the line with `-->`.

The check only finds the heading; it does not check what the section says, for
example whether it gives a month and year. The report says "text of the
section not checked", and for a file that only has to exist "content not
checked".

For `file_exists` and `file_contains`, a file only counts if it has at most
1 MiB, is not empty or only whitespace, does not start with a UTF-16 byte order
mark, and does not contain the placeholder
`[REPLACE:` left by `hullmark init` (a draft that is not filled in yet). A
file named `security.txt` must also pass the format checks of RFC 9116 (an
`Expires` more than a year ahead only gives a warning). In a signed file the
fields are checked, but the signature is not; a warning says so. If it has no
signature after the text, it does not pass. The paths are
tried in order, and the first file that counts is enough; problems of the files
before it, other than missing text, are warnings.

`sbom` reads a file of at most 50 MiB like `hullmark sbom inspect`
(CycloneDX JSON 1.4 to 1.7, SPDX JSON 2.2 and 2.3), and the file must list
at least one component besides the product itself and the GitHub Actions that
Syft finds in workflows. The project that Syft scanned often counts as a
component, because Syft does not mark it; the check recognises only Dart and
Flutter projects and the local packages in them, which do not count either
unless a `pubspec.lock` lists them. An SBOM in a format that
Hullmark recognises but does not read also passes, and the report says that
its content was not checked: CycloneDX XML (by the root element `bom` and its
namespace), CycloneDX JSON of other versions (by `bomFormat` and
`specVersion`), SPDX tag-value, and SPDX 3 JSON-LD (by `@context`). If several
files exist, one that passes is enough, and a file that was read is preferred.
If none passes, the report names only the problem of the file that is closest
to passing. Use `sbom` rather than `file_exists` for SBOMs: `file_exists` does
not check that the file is an SBOM.

For all types, only regular files inside the repository count. Symbolic links
are followed only while they stay inside the repository.

`paths` lists 1 to 16 paths relative to the repository root, each at most 200
characters long, with `/` as the separator. Each path component uses only
`A-Z`, `a-z`, `0-9`, `.`, `_` and `-`; `.`, `..`, empty components and
wildcards are not allowed.

### `cra_ref`

A list of references to Regulation (EU) 2024/2847. Each reference has
exactly one of:

- `article`: the article number, 1 to 71;
- `annex`: the annex in Roman numerals, `"I"` to `"VIII"`, optionally with a
  `part` (`"I"` to `"VIII"`).

Then optionally a `paragraph` (1 to 99; for annexes the numbered point) and,
after a paragraph, a lettered `point` (`"a"` to `"z"`). For example,
`{ article = 14, paragraph = 2, point = "a" }` is shown as
"Article 14(2)(a)", and `{ annex = "I", part = "II", paragraph = 5 }` as
"Annex I, Part II(5)".

### `source`

- `url`: an `https` URL with a host name (no user name or port), at most
  2048 printable ASCII characters. The host name has at least two labels
  separated by `.`; labels use `A-Z`, `a-z`, `0-9` and `-`, are not empty
  and do not start or end with `-`. Other schemes are rejected.
- `retrieved`: the date the source was read, as a TOML date
  (`retrieved = 2026-12-01`) or a string (`retrieved = "2026-12-01"`), from
  the year 2000 on. In override files it must not be later than tomorrow
  (UTC, by the system clock). Built-in rules are not checked against the
  clock when they are loaded, so that a wrong system clock cannot stop
  `hullmark`; our tests check their dates instead.
