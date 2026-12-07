# Configuration

## Configuration file

`hullmark` reads `hullmark.toml` from the current directory if it exists. With `--config <PATH>` it reads that file instead and ignores `hullmark.toml` in the current directory. All keys are optional:

```toml
format = "json"      # table, json or markdown
offline = true       # never use the network
cache_dir = "cache"  # directory for cached vulnerability data
```

A command-line flag takes precedence over the file, and the file takes precedence over the default (`format = "table"`, network allowed, the system cache directory).

- **Unknown keys** are rejected, so typos do not go unnoticed.
- **`offline = true`** in the file cannot be switched off with a flag. Remove the line or pass another file with `--config` to allow network access.
- **`cache_dir`** in the file must be a relative path without `..` that names a subdirectory: `.` is rejected. It is resolved against the directory that contains the file, not the current directory. Because the file usually comes from the repository being checked, the cache is not used if any existing directory on the way from the file's directory to the cache directory, or the cache directory itself, is a symbolic link (or not a directory); the command then stops with exit code 2.
- **`--cache-dir`** accepts any path, including absolute ones and paths through symbolic links, but the cache directory itself must not be a symbolic link. Without the flag and without `cache_dir`, the system cache directory is used; see [privacy](privacy.md#cache).
- **File checks:** the file must be a regular UTF-8 file of at most 1 MiB. A `hullmark.toml` that is a symbolic link is rejected when it is found in the current directory, because it usually comes from the repository being checked; pass it with `--config` to use it anyway.

Invalid files exit with code 2; see [exit codes](exit-codes.md).

## Version

`hullmark --version` prints the version, the commit and the commit date in this format:

```text
hullmark 0.0.0 (0123456789ab 2026-12-01)
```

The date is the date of the commit, not of the build, so builds of the same commit print the same text. Builds outside a git checkout print `unknown` for the commit and the date.
