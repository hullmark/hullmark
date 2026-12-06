# `hullmark sbom`

See what is in a software bill of materials (SBOM): `hullmark sbom inspect` summarises an existing CycloneDX or SPDX JSON SBOM.

## `sbom inspect`

```text
hullmark sbom inspect FILE [--max-size MIB]
```

Reads a CycloneDX JSON (1.4 to 1.7) or SPDX JSON (2.2, 2.3) SBOM and prints:

- the format and its version;
- the number of components, and how many there are per ecosystem (package URL type), most common first;
- components without a package URL or without a version: the count and the first 10 names;
- the number of components without any license;
- the number of direct dependencies, or `unknown` if the SBOM does not say;
- warnings found while reading the SBOM.

`FILE` must be a regular file; directories, FIFOs and devices are rejected. Files larger than `--max-size` (default 50 MiB) are rejected; the other [safety limits](../exit-codes.md) stay in force.

Names come from the SBOM, which is untrusted input: control and invisible characters are escaped in every format, CI service messages are broken up: a backslash goes before the `[` of GitHub Actions `##[command]`, Azure Pipelines `##vso[` and TeamCity `##teamcity[` (any `##` followed by ASCII letters and `[`, in any letter case; in JSON the `[` is written as `\u005b`), and a name at the start of a table line never starts with GitHub Actions' `::command::` form, and Markdown output also escapes Markdown punctuation.

The output format follows the global `--format` option.

### Table (default)

```console
$ hullmark sbom inspect app.cdx.json
Format:                CycloneDX 1.5
Components:            4
Direct dependencies:   2
Without a package URL: 1
Without a version:     0
Without a license:     1

Ecosystem         Components
npm                        2
maven                      1
(no package URL)           1

Components without a package URL:
  no-ref
```

### JSON

The JSON output has a `schema_version` (currently `1`). It changes when a field is removed or changes meaning; new fields may be added without a change. `ecosystem` is `null` for components without a package URL, and `direct_dependencies` is `null` when unknown. Control and invisible characters in names, and the `[` of CI service messages, are written as `\uXXXX` escapes.

```console
$ hullmark --format json sbom inspect app.spdx.json
{
  "schema_version": 1,
  "format": "SPDX",
  "format_version": "2.2",
  "components": 3,
  "ecosystems": [
    {
      "ecosystem": "pypi",
      "components": 3
    }
  ],
  "without_purl": {
    "count": 0,
    "names": []
  },
  "without_version": {
    "count": 0,
    "names": []
  },
  "without_license": 1,
  "direct_dependencies": 2,
  "warnings": [
    "the described package `demo-app` is treated as the product and not checked"
  ]
}
```

### Markdown

```console
$ hullmark --format markdown sbom inspect app.cdx.json
## SBOM summary

| Item | Value |
|---|---|
| Format | CycloneDX 1.5 |
| Components | 4 |
| Direct dependencies | 2 |
| Without a package URL | 1 |
| Without a version | 0 |
| Without a license | 1 |

### Ecosystems

| Ecosystem | Components |
|---|---:|
| npm | 2 |
| maven | 1 |
| \(no package URL\) | 1 |

### Components without a package URL

- no\-ref
```

## Exit codes

| Code | When |
|---:|---|
| 0 | The SBOM was inspected. |
| 2 | The SBOM file does not exist or is not a regular file; the SBOM is invalid, unsupported or exceeds a limit. |
| 3 | The file could not be read, or the output could not be written. |

See [exit codes](../exit-codes.md) for all commands.
