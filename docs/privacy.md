# Privacy and network use

Hullmark runs on your machine. It has no telemetry, analytics, crash reporting or update checks, and it never uploads your files.

Hullmark itself does not send any requests yet. The network layer described here is in place for the vulnerability lookups that come next (`hullmark vulns` and `hullmark check`); this page will be updated as they arrive. The one command that can reach the network today does so through an external tool, Syft: see [External tools](#external-tools).

## Where requests go

All network access of hullmark itself goes through one module (`hullmark_core::net`), which checks every URL before anything is sent. Only these hosts are allowed, only over HTTPS on port 443:

| Host | Service | What is sent |
|---|---|---|
| `api.osv.dev` | [OSV](https://osv.dev) vulnerability database | Package identifiers: package URL (purl), or ecosystem, name and version, of the components in your SBOM. |
| `www.cisa.gov` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog | Nothing about you or your project: a plain `GET` for the public catalog file, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, with no query string, cookies or body. The same file is downloaded whatever you check, at most once a day with the cache. |
| `api.github.com` | GitHub REST API | Allowed for a planned feature; no command sends requests to it yet. This page will say what is sent before any command does. |

Any other host, plain `http://`, another port, or a URL with user information is refused with an error before a connection is opened. Adding a host needs an explicit decision in a pull request and an update to this page.

Redirects are never followed: a redirect response is reported as an error, so a request cannot be sent on to another host.

## What is never sent

- The SBOM file itself or any other file, and anything from them except the package identifiers listed above (no licenses, hashes, file names, descriptions or the product name).
- File system paths, the names of files or directories, or the content of `hullmark.toml`.
- Your user name, host name or environment variables.
- Cookies or credentials: hullmark sends no `Authorization` or `Cookie` header.
- Usage statistics of any kind.

The services see what every HTTPS client reveals: your IP address, the time of the request and the `User-Agent` header, which is `hullmark/<version>` (for example `hullmark/0.1.0`) and nothing else. Their own privacy policies apply to what they log.

## Connections

- TLS uses [rustls](https://github.com/rustls/rustls); certificates are checked with your operating system's verifier and trust store. On Linux and the BSDs, `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the system's set of root certificates.
- Each attempt has 10 seconds to resolve the host name, then 10 seconds to connect and complete TLS (with a proxy: to reach the proxy and set up the tunnel), and 60 seconds overall.
- On HTTP 429 (too many requests) and 5xx server errors a request is retried, up to 4 attempts in total, waiting 1, 2 and 4 seconds plus a random delay of up to half as long, or as long as the server's `Retry-After` asks if that is at most 60 seconds. If the server asks for a longer wait, hullmark stops and reports it.
- If the connection cannot be set up because the host name cannot be resolved, the connection is refused or the host or network is unreachable, the request is tried once more after about a second, once per request. Timeouts and other HTTP statuses are not retried, and neither are errors after the request was sent, as far as the HTTP library reports them: an "unreachable" error that the operating system reports on an open connection before the response arrives looks the same as one from connecting and is retried once; errors while reading the response body never are.
- Together, one request makes at most 5 attempts: up to 4 for the statuses above, plus one repeat after a connection error.
- One request, with all its attempts and waits, takes at most 3 minutes.
- Responses are treated as untrusted input: bodies are limited in size (32 MiB by default), only a few headers are kept (`Content-Type`, `ETag`, `Last-Modified`, `Retry-After`), and text from a server is escaped before it is printed.

## Proxies

Hullmark reads the proxy from the first of these environment variables that is set and not empty: `ALL_PROXY`, `all_proxy`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`. Hosts listed in `NO_PROXY` (or `no_proxy`, if `NO_PROXY` is not set) are reached directly. The system proxy settings of Windows are not used.

`NO_PROXY` is a comma-separated list. Its syntax is that of the HTTP library hullmark uses (ureq), which differs from curl's:

- `api.osv.dev` matches exactly that host. Unlike in curl, `osv.dev` does not cover `api.osv.dev`.
- `.osv.dev` and `*.osv.dev` match every host that ends in `.osv.dev`, but not `osv.dev` itself.
- `*` matches every host.
- Spaces are not trimmed: in `NO_PROXY="localhost, api.osv.dev"` the second entry is ` api.osv.dev` and matches nothing. Entries with a port (`api.osv.dev:443`) also match nothing.

- Only HTTP and HTTPS proxies that support `CONNECT` work. With a SOCKS proxy (`socks4://`, `socks5://`, `socks5h://` and so on), every request fails with an error before any connection is made, instead of going around the proxy. The same happens if the first proxy variable that is set is not a valid proxy URL or is not valid Unicode.
- The proxy sees the host name and port of each request and the `User-Agent` header, and resolves the host name itself. A user name and password in the proxy URL (`http://user:password@proxy:3128`) are sent to the proxy with Basic authentication; with an `http://` proxy URL they travel in plain text to the proxy, with `https://` they are encrypted.
- The request and the response travel encrypted between hullmark and the service, so the proxy cannot read them, unless your trust store contains a certificate authority of a proxy that intercepts TLS.

## Cache

The network layer keeps responses from the services above in a local cache, so that repeated runs do not ask again and offline mode can work with data from an earlier run. No command sends requests yet, so nothing is cached yet; the cache is in place for the vulnerability lookups that come next.

- **Where:** the directory passed with `--cache-dir`, otherwise the system cache directory: `$XDG_CACHE_HOME/hullmark` or `~/.cache/hullmark` on Linux and other Unix systems, `~/Library/Caches/hullmark` on macOS, `%LOCALAPPDATA%\hullmark\cache` on Windows. The cache directory cannot be set in `hullmark.toml`: that file usually comes from the repository being checked, which could otherwise ship cached data that replaces the answers of the services. Hullmark writes nowhere else for the cache.
- **Trust:** the cache is trusted at the level of your user account, like your other files: anyone who can write to it can change what hullmark reports. On Unix the cache directory must belong to the user running hullmark and must not be writable by group or others, otherwise it is refused; cache files owned by another user or writable by group or others are ignored. Only the cache directory itself is checked: with `--cache-dir`, the directories above it must belong to you (or to the system) too, otherwise someone else could replace the whole directory. To find out its own user ID without system calls outside the Rust standard library, hullmark creates a small empty file with a random name and removes it at once: in the cache directory, or, if that is not possible (for example the directory is read-only), in the system's temporary directory. A read-only cache directory of yours can still be read. A cache directory that is a symbolic link or not a directory is refused. In containers or with `sudo`, the system cache directory may belong to another user and is then refused; pass `--cache-dir` with a directory of the user that runs hullmark.
- **What:** one file per request with the response body, its status, the `Content-Type`, `ETag` and `Last-Modified` headers (no other headers) and the time it was fetched. Only successful (2xx) responses are stored. The request itself, which for OSV holds package identifiers from your SBOM, is not stored, but the cached data still says something about your project:
  - The file name is a SHA-256 hash of the request (method, URL, headers and body). It contains no package name, but it is deterministic: someone who can list the directory can check a guess about which packages and versions you looked up by hashing the same request.
  - The body of an OSV response lists the known vulnerabilities that affect your components, and so tells a reader of the cache which ones concern your project.
  - The KEV catalog is the same public file for everyone; its cache file shows only that hullmark downloaded it and when.
- **Permissions:** on Unix, directories hullmark creates for the cache get mode 0700 and cache files mode 0600, so other users cannot read them. An existing directory keeps its permissions (but must pass the checks above).
- **Lifetime:** an entry is used without asking the service again for 24 hours. After that the request is sent again and a successful response replaces the entry. If that request fails, the command stops with the error: older data is not used without you asking for it with `--offline`.
- **Problems with the cache** do not stop a command that got its data from the network: if the cache directory cannot be used (for example `HOME` is not set) or a response cannot be stored, the command will continue without the cache and print a warning. In offline mode they are errors (see [exit codes](exit-codes.md)).
- **Checked before storing:** the KEV catalog will be checked (see [Vulnerability data](#vulnerability-data)) before it is stored, so a damaged or much shorter download never replaces a good cached copy; a cached copy that fails the check is downloaded again, or reported as an error in offline mode.
- **Untrusted files:** cache files are read as untrusted input. A file that is not a regular file, is larger than the response size limit, is damaged, has another format or a time in the future is ignored and fetched again. Temporary files left behind by an interrupted run are removed after an hour.
- **Turning it off:** `--no-cache` neither reads nor writes the cache, for example in CI jobs that should always ask the services. It cannot be combined with offline mode.
- **Clearing:** delete the cache directory, or the files in it, at any time; hullmark recreates what it needs.

## Offline mode

With `--offline` (or `offline = true` in `hullmark.toml`), hullmark sends no request at all and uses only the cache. A command that uses cached data in offline mode will print a warning with the age of the data and where offline mode and the cache directory came from, for example `warning: using cached data from api.osv.dev that is 30 hours old (offline mode from hullmark.toml; cache directory from --cache-dir)`; data of any age is used. If the cache has no entry for a request, the command stops with an error (exit code 3) instead of silently reporting fewer results. Offline mode does not create the cache directory.

## Vulnerability data

The CISA KEV catalog will mark vulnerabilities that are known to be exploited. It will be read as untrusted input, at most 16 MiB and 50,000 entries:

- The whole catalog is rejected (exit code 3) and not cached only if its structure is damaged (not valid JSON, an array where an object belongs, the same key twice in an entry or at the top level, no `vulnerabilities` array), if it exceeds a limit, or if it has fewer than 1,000 usable entries or fewer than 90 % of the entries of the cached copy it would replace. A cut or wrong file would otherwise silently hide known exploited vulnerabilities.
- Problems in single fields will not drop an entry and will be shown as warnings, counted per kind, whether the catalog came from the network or the cache: an entry with a usable CVE ID is always kept (a missing or invalid `dateAdded` or `dueDate` becomes unknown, a `vendorProject` or `product` longer than 256 characters is shortened, an unrecognised `knownRansomwareCampaignUse` value is reported as such); only entries without a usable CVE ID are skipped. Entries that repeat a CVE ID are merged: known ransomware use, the earliest dates. A wrong `count`, `catalogVersion` or `dateReleased` is a warning; `dateReleased` is not used to judge how fresh the data is.
- Fields hullmark does not use are ignored, including repeated ones.

## External tools

`hullmark sbom generate` runs [Syft](https://github.com/anchore/syft), which has its own network features. Hullmark does not send requests for it, but sets Syft's options as follows (details in [`sbom` commands](commands/sbom.md)):

- Always off: Syft's update check, `go list` in Go projects (which can download modules) and `git clone` for vcpkg.
- Off with `--offline` (or `offline = true` in `hullmark.toml`): Syft's other network features, such as looking up licenses in package registries (`enrich`) and Java network access. These are set through environment variables, which take precedence over Syft's configuration files.
- Without `--offline`, your own Syft configuration (`~/.syft.yaml`, `~/.config/syft/config.yaml` and the other XDG locations) and `SYFT_*` environment variables can turn these features on, and Syft then contacts the services they use. A `.syft.yaml` in the scanned or current directory is never read.
