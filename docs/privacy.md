# Privacy and network use

Hullmark runs on your machine. It has no telemetry, analytics, crash reporting or update checks, and it never uploads your files.

No command uses the network yet. The network layer described here is in place for the vulnerability lookups that come next (`hullmark vulns` and `hullmark check`); this page will be updated as they arrive.

## Where requests go

All network access goes through one module (`hullmark_core::net`), which checks every URL before anything is sent. Only these hosts are allowed, only over HTTPS on port 443:

| Host | Service | What is sent |
|---|---|---|
| `api.osv.dev` | [OSV](https://osv.dev) vulnerability database | Package identifiers: package URL (purl), or ecosystem, name and version, of the components in your SBOM. |
| `www.cisa.gov` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog | Nothing about you or your project: a plain `GET` for the public catalog file. |
| `api.github.com` | GitHub advisory and release data | Nothing about you or your project: plain `GET` requests for public data. |

Any other host, plain `http://`, another port, or a URL with user information is refused with an error before a connection is opened. Adding a host needs an explicit decision in a pull request and an update to this page.

Redirects are never followed: a redirect response is reported as an error, so a request cannot be sent on to another host.

## What is never sent

- The SBOM file itself or any other file, and anything from them except the package identifiers listed above (no licenses, hashes, file names, descriptions or the product name).
- File system paths, the names of files or directories, or the content of `hullmark.toml`.
- Your user name, host name or environment variables.
- Usage statistics of any kind.

The services see what every HTTPS client reveals: your IP address, the time of the request and the `User-Agent` header, which is `hullmark/<version>` (for example `hullmark/0.1.0`) and nothing else. Their own privacy policies apply to what they log.

## Connections

- TLS uses [rustls](https://github.com/rustls/rustls); certificates are checked against your operating system's trust store and verifier.
- Each attempt has a 10-second limit to connect (including DNS and TLS) and a 60-second limit overall.
- On HTTP 429 (too many requests) and 5xx server errors a request is retried, up to 4 attempts in total, waiting 1, 2 and 4 seconds plus a random delay of up to half as long, or as long as the server's `Retry-After` asks, at most 60 seconds. Other errors are not retried.
- Responses are treated as untrusted input: bodies are limited in size (32 MiB by default), only a few headers are kept (`Content-Type`, `ETag`, `Last-Modified`, `Retry-After`), and text from a server is escaped before it is printed.
- A proxy set in `HTTPS_PROXY` or `ALL_PROXY` (and `NO_PROXY`) is used. The proxy sees the host name; the request itself stays encrypted end to end.

## Offline mode

With `--offline` (or `offline = true` in `hullmark.toml`), no request is sent at all. A command that needs data from the network then stops with an error (exit code 3) instead of silently reporting fewer results.

A local cache of downloaded vulnerability data, with a 24-hour lifetime, will follow, so that offline mode can work with data from an earlier run and tell you how old it is.
