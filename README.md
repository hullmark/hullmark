# Hullmark

Hullmark is an open-source command-line tool that helps small software and device makers prepare for the EU Cyber Resilience Act (Regulation (EU) 2024/2847): reading and generating SBOMs, checking dependencies for known vulnerabilities, tracking a readiness checklist, and drafting security contact files. It is designed to run as a single binary with no telemetry: the only data it will send over the network are package names and versions for vulnerability lookups, and an offline mode turns that off.

**Status:** early development. Nothing is released yet, and the command-line interface will change. Today [`hullmark sbom`](docs/commands/sbom.md) generates an SBOM with Syft (if installed) and summarises CycloneDX and SPDX JSON SBOMs, [`hullmark vulns`](docs/commands/vulns.md) checks their components for known vulnerabilities in OSV and flags those in the CISA KEV catalog, and [`hullmark init`](docs/commands/init.md) drafts `SECURITY.md`, `.well-known/security.txt` and a support period section for your README; `check` is a placeholder that is not implemented yet. See [exit codes](docs/exit-codes.md) and [configuration](docs/configuration.md) for the command-line conventions.

**Disclaimer:** Hullmark is a tool, not legal advice. It does not certify products or make them compliant with any regulation, and it is not a substitute for your own assessment.

## What we are building

- Read CycloneDX and SPDX SBOMs, and generate them with [Syft](https://github.com/anchore/syft) when it is installed.
- Check components against [OSV](https://osv.dev) and flag entries from the CISA Known Exploited Vulnerabilities catalog.
- A readiness checklist that supports self-assessment against the CRA, with references to the regulation.
- Drafts of `SECURITY.md` and `security.txt`.

No telemetry, no analytics, no update checks.

## Building from source

You need the Rust toolchain pinned in `rust-toolchain.toml` (rustup picks it up automatically).

```sh
cargo build --release
./target/release/hullmark --help
```

## Documentation

- [CRA FAQ](docs/cra-faq.md): short answers about the Cyber Resilience Act for small makers, with references to the Regulation.
- [Using Hullmark in CI](docs/ci.md): SBOMs, exit codes, offline mode and caching in CI pipelines.
- [Releases and verifying downloads](docs/releasing.md): what a release contains and how to check checksums and build provenance.
- Commands: [`sbom`](docs/commands/sbom.md), [`init`](docs/commands/init.md). Conventions: [exit codes](docs/exit-codes.md), [configuration](docs/configuration.md), [privacy and network use](docs/privacy.md).

## Repository layout

- `crates/core` — library with the domain logic (`hullmark-core`).
- `crates/cli` — the `hullmark` command-line tool.
- `crates/wasm` — WebAssembly wrapper for a browser-based checker (placeholder).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
