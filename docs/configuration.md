# Configuration

## Configuration file

`hullmark` reads `hullmark.toml` from the current directory if it exists. With `--config <PATH>` it reads that file instead and ignores `hullmark.toml` in the current directory. All keys are optional:

```toml
format = "markdown"  # table, json, markdown or sarif
offline = true       # never use the network
```

`format` applies to every command. If a command does not support the format, it exits with code 2: `sarif` works only with `vulns`, and `check` does not support `json` either. `sarif` also stops `init` and `sbom generate`, although their output is the same for every other format. To use these formats, pass `--format` to the command instead of setting them in the file.

A command-line flag takes precedence over the file, and the file takes precedence over the default (`format = "table"`, network allowed).

- **Unknown keys** are rejected, so typos do not go unnoticed.
- **`offline = true`** in the file cannot be switched off with a flag. Remove the line or pass another file with `--config` to allow network access.
- **No cache directory in the file:** `cache_dir` is rejected with an error. The file usually comes from the repository being checked, and a cache directory inside the repository could hold planted data that replaces the answers of the vulnerability services. Use the `--cache-dir` flag instead.
- **`--cache-dir`** accepts any path, including absolute ones and paths through symbolic links, but the cache directory itself must not be a symbolic link, and on Unix it must belong to you and not be writable by group or others. Without the flag, the system cache directory is used; `--no-cache` turns the cache off (not together with `--cache-dir` or offline mode). See [privacy](privacy.md#cache).
- **File checks:** the file must be a regular UTF-8 file of at most 1 MiB. A `hullmark.toml` found in the current directory must not be a symbolic link; pass it with `--config` to use it anyway.

Invalid files exit with code 2; see [exit codes](exit-codes.md).

## Version

`hullmark --version` prints the version, the commit and the commit date in this format:

```text
hullmark 0.0.0 (0123456789ab 2026-12-01)
```

The date is the date of the commit, not of the build, so builds of the same commit print the same text. Builds outside a git checkout print `unknown` for the commit and the date.
