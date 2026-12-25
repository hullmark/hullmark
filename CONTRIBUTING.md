# Contributing to Hullmark

Issues and pull requests are welcome. Hullmark is in early development, so for anything larger than a small fix please open an issue first to discuss the approach.

## Reporting bugs and ideas

Open an issue with what you did, what you expected and what happened, plus the Hullmark version and your operating system. For security issues, follow [SECURITY.md](SECURITY.md) instead.

## Pull requests

- Keep each pull request to one topic and fill in the template.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages, for example `fix: handle empty SBOM`.
- Add or update tests for every change. Snapshot tests use [insta](https://insta.rs).
- Update `CHANGELOG.md` (section "Unreleased") for user-visible changes.
- New dependencies need a short justification: purpose, license and alternatives considered.

`cargo deny` needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny): `cargo install --locked cargo-deny`.

Before opening a pull request, run:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

## License

There is no contributor license agreement. By contributing, you agree that your contributions are licensed under the [Apache License, Version 2.0](LICENSE), the same as the project.

## Response times

We review issues and pull requests as time allows and cannot promise response times.
