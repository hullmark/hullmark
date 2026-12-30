# Privacy and network use

Hullmark runs on your machine. It has no telemetry, analytics, crash reporting or update checks, and it never uploads your files.

[`hullmark vulns`](commands/vulns.md) is the one command of Hullmark itself that sends requests: to OSV and for the CISA KEV catalog, as described below. Commands that run Syft (`sbom generate`, and `vulns` with a directory) can also reach the network through it: see [External tools](#external-tools).

## Where requests go

Hullmark checks every URL before it sends anything. Requests that Syft makes are not limited in this way (see [External tools](#external-tools)). Hullmark itself sends requests only to these hosts, only over HTTPS on port 443:

| Host | Service | What is sent |
|---|---|---|
| `api.osv.dev` | [OSV](https://osv.dev) vulnerability database | Package URLs (purls) of the components in your SBOM (for Go modules the name and version), and the IDs of the vulnerabilities OSV reports for them. See [What is sent to OSV](#what-is-sent-to-osv). |
| `www.cisa.gov` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog | Nothing about you or your project: a plain `GET` for the public catalog file, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, with no query string, cookies or body. The same file is downloaded whatever you check, normally at most once a day with the cache. |
| `api.github.com` | GitHub REST API | Allowed for a planned feature; no command sends requests to it yet. This page will say what is sent before any command does. |

Any other host, plain `http://`, another port, or a URL with user information is refused with an error before a connection is opened. If a host is added, this page will list it.

Redirects are never followed: a redirect response is reported as an error, so a request cannot be sent on to another host.

## What is sent to OSV

`hullmark vulns` makes two kinds of requests to OSV:

1. `POST https://api.osv.dev/v1/querybatch` with a JSON body that holds only package URLs and, for Go modules, the ecosystem, name and version instead. For example, `{"queries":[{"package":{"ecosystem":"Go","name":"github.com/gin-gonic/gin"},"version":"v1.6.0"},{"package":{"purl":"pkg:npm/lodash@4.17.20"}}]}`. There is one query per different package version, sorted by package URL, at most 1000 per request. Each purl is the canonical form of the one in your SBOM, with type, namespace, name and version only; qualifiers (such as `repository_url` or `distro`) and the subpath are not sent.
   - Names are sent the way OSV has them: the Go module `std` as `stdlib`, versions of the Go standard library such as `go1.22.5` or `1.22.5 (vendor text)` as `1.22.5`, and Swift names without `.git` at the end.
   - A Go module whose name has capitals, and a Swift package on `github.com` whose name has capitals, are asked for twice: as they are and in lowercase.
   - When OSV has more results for a package, the same query is sent again with the `page_token` that OSV returned.
   - When OSV rejects a package URL, the request is repeated without it, for up to 25 package URLs per lookup. One that is asked for in two spellings counts once, but can take two more requests. After 50 rejected requests the lookup stops too.
2. `GET https://api.osv.dev/v1/vulns/<id>` for each vulnerability ID that OSV returned, with up to 8 requests at a time. These requests contain nothing from your SBOM except what the IDs themselves reveal.

This means OSV learns the name and version of every package in your SBOM that has a usable package URL, including the parts of the product in CycloneDX `metadata.component.components`, internal or private packages (for example a company library published to a private registry, whose name may reveal a project or a customer) and the product itself if the SBOM lists it as a component without identifying it exactly (see below). If package names are confidential, remove those components from the SBOM before the lookup.

The product the SBOM describes is not sent when the SBOM identifies it exactly: for CycloneDX, the first component in `components` with the `bom-ref` of `metadata.component`, or a component whose package URL has the same type, namespace, name and version; for SPDX, the only package the document describes; in both, the Dart or Flutter project at the top of a directory that Syft scanned. The names and versions of local Dart packages further down, such as `packages/ui_kit`, are sent. A dependency that only shares the product's name is still checked. A warning names a component that was left out because of its `bom-ref` although the product's package URL has another type, namespace or name, or is missing. If only the version differs, it is left out without a warning.

Also not sent: components without a package URL or without a version in it (the placeholder `UNKNOWN` counts as no version, and so does `devel` for Go), npm packages with the version `0.0.0-use.local` (local Yarn packages, from a workspace or a `link:`), Swift packages without a repository in the package URL (`pkg:swift/mona.linkedlist@1.2.0`), package types that Hullmark does not check yet (such as GitHub Actions) or OSV does not cover, and Linux distribution packages (`deb`, `rpm`, `apk`), because Hullmark does not derive the distribution release yet. The report gives the reason for each.

SBOM tools can write local paths and repository addresses into package URLs. Syft does so for a Swift package in a local directory (`pkg:swift/Users/name/lib@1.0.0`) and for npm packages installed from a path or a URL, which can contain a password. Hullmark does not send a package URL, or the name and version from it, if:

- the namespace, the name or the version contains a character other than ASCII letters and digits (in NuGet names, letters and digits of any alphabet), `.`, `-`, `_`, `+`, `~` and `!` (apart from the `/` between the parts of a namespace and the `@` of an npm scope), or the version, or the namespace and name together, is longer than 1,000 bytes;
- the version does not start the way versions of its type do, because it can be a token that an SBOM tool took from an address. For Cargo, Hex, npm, NuGet, Pub and RubyGems it must start with a digit, or with `v` or `V` and a whole version: three numbers (`v1.2.3`), or two or more for NuGet and RubyGems. For Go it must start with a digit or `v` and a digit, for Swift and Composer also `V` and a digit, and for Composer also `dev-` (a branch). PyPI and Maven have versions that start with a letter, so there any letter or digit may come first (for Maven also `.` or `-`). The Go standard library may also have `go` before the number;
- a part of the namespace, the name or the version has the form of a known access token: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab (`glpat-`), npm (`npm_`), PyPI (`pypi-`), Slack (`xoxb-` and similar), AWS access key IDs (`AKIA`, `ASIA`) and JSON Web Tokens (`eyJ`), each with enough characters after it, and for forms that can contain `-` also a digit or a capital letter. About one GitLab token in 30 has no digit and is not recognised in lowercase, also where package URLs are always lowercase (names and versions of PyPI, names of Composer, Hex and Pub);
- the version has 32 or more characters and no `.`, such as a token of hexadecimal digits. This does not apply to Maven, PyPI and Composer branches (`dev-`);
- it is a Swift or Go package and its name does not start with a host name with a domain, such as `github.com`. IP addresses do not count. The Go standard library and toolchain are sent;
- it is an npm package with a namespace that is not a scope (`@name`), such as the directory of a workspace package (`packages/ui`);
- it has more parts before the name than its type allows: none for Cargo, NuGet, PyPI, Pub and RubyGems, at most one for Composer, Hex and Maven.

These rules look only at the form of a package URL, so they cannot recognise every path, private name or token. For example, `pkg:maven/libs/foo@1.0` is sent even if `libs` is a directory. A token in another form is sent too if it is in the place of a name, or in the place of a version and passes the rules above: any for PyPI and Maven; for the other types, one that starts with a digit (for Go, Swift and Composer also with `v` and a digit) and is shorter than 32 characters or contains a `.`; and for Composer any after `dev-`. The name of an internal server (`pkg:swift/git.corp.example/team/lib@1.0.0`), or a network path or directory whose first part has a dot (`pkg:golang/john.doe/projects/lib@v1.0.0`), looks like a public host and is sent too. An SBOM tool can also take a package name from a file or directory: Syft names a JAR file without metadata after the file, so `customer-plan-1.0.jar` is sent as `pkg:maven/customer-plan/customer-plan@1.0`.

A lookup starts no new request after 15 minutes; a request that is running may take up to 3 more minutes (see [Connections](#connections)).

## What is never sent

- The SBOM file itself or any other file, and anything from them except the package identifiers listed above (no licenses, hashes, file names or descriptions). Package identifiers include the names of internal packages and of the product, as explained above.
- The content of `hullmark.toml`, or the path of the SBOM or directory you check. Paths and names of files or directories inside the SBOM are sent only if they are part of a package URL that the rules above do not catch.
- Your user name, host name or environment variables, unless one is part of a package URL that is sent.
- Cookies or credentials: Hullmark sends no `Authorization` or `Cookie` header.
- Usage statistics of any kind.

The services see what every HTTPS client reveals: your IP address, the time of the request and the `User-Agent` header, which is `hullmark/<version>` (for example `hullmark/0.1.1`) and nothing else. Their own privacy policies apply to what they log.

## Connections

- TLS uses [rustls](https://github.com/rustls/rustls); certificates are checked with your operating system's verifier and trust store. On Linux and the BSDs, `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the system's set of root certificates.
- Each attempt has 10 seconds to resolve the host name, then 10 seconds to connect and complete TLS (with a proxy: to reach the proxy and set up the tunnel), and 60 seconds overall.
- On HTTP 429 (too many requests) and 5xx server errors a request is retried, up to 4 attempts in total, waiting 1, 2 and 4 seconds plus a random delay of up to half as long, or as long as the server's `Retry-After` asks if that is at most 60 seconds. If the server asks for a longer wait, Hullmark stops and reports it.
- If the host name cannot be resolved, or the connection is refused or unreachable, the request is tried once more after about a second, in addition to the 4 attempts above. Timeouts, other statuses and errors while reading the response are not retried.
- One request, with all its attempts and waits, takes at most 3 minutes.
- Responses are treated as untrusted input: bodies are limited in size (16 MiB for a `querybatch` answer and for the KEV catalog, 4 MiB for one vulnerability record), only a few headers are kept (`Content-Type`, `ETag`, `Last-Modified`, `Retry-After`), and text from a server is escaped before it is printed.

## Proxies

Hullmark reads the proxy from the first of these environment variables that is set and not empty: `ALL_PROXY`, `all_proxy`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`. Hosts listed in `NO_PROXY` (or `no_proxy`, if `NO_PROXY` is not set) are reached directly. The system proxy settings of Windows are not used.

`NO_PROXY` is a comma-separated list. Its syntax is that of the HTTP library Hullmark uses (ureq), which differs from curl's:

- `api.osv.dev` matches exactly that host. Unlike in curl, `osv.dev` does not cover `api.osv.dev`.
- `.osv.dev` and `*.osv.dev` match every host that ends in `.osv.dev`, but not `osv.dev` itself.
- `*` matches every host.
- Spaces are not trimmed: in `NO_PROXY="localhost, api.osv.dev"` the second entry is ` api.osv.dev` and matches nothing. Entries with a port (`api.osv.dev:443`) also match nothing.

Which proxies work, and what they see:

- Only HTTP and HTTPS proxies that support `CONNECT` work. With a SOCKS proxy (`socks4://`, `socks5://`, `socks5h://` and so on), every request fails with an error before any connection is made, instead of going around the proxy. The same happens if the first proxy variable that is set is not a valid proxy URL or is not valid Unicode.
- The proxy sees the host name and port of each request and the `User-Agent` header, and resolves the host name itself. A user name and password in the proxy URL (`http://user:password@proxy:3128`) are sent to the proxy with Basic authentication; with an `http://` proxy URL they travel in plain text to the proxy, with `https://` they are encrypted.
- The request and the response travel encrypted between Hullmark and the service, so the proxy cannot read them, unless your trust store contains a certificate authority of a proxy that intercepts TLS.

## Cache

Hullmark keeps responses from the services above in a local cache, so that repeated runs do not ask again and offline mode can work with data from an earlier run. `hullmark vulns` uses it for OSV responses and the KEV catalog.

For OSV, the cache key of a `querybatch` request is the hash of its body, that is of the sorted list of package URLs. A second check of the same SBOM, also in offline mode, uses the cached answer, unless OSV rejected a package URL: then the rejected request is sent again (in offline mode, the cache says which package URL to leave out, unless it has a newer answer to the whole request, or no answer to the shorter one: then it uses the older answer to the whole request). If any package is added, removed or changes its version, the batch is asked again (or, in offline mode, the command stops with an error). Vulnerability records are cached one per ID and are shared between SBOMs.

- **Where:** the directory passed with `--cache-dir`, otherwise the system cache directory: `$XDG_CACHE_HOME/hullmark` or `~/.cache/hullmark` on Linux and other Unix systems, `~/Library/Caches/hullmark` on macOS, `%LOCALAPPDATA%\hullmark\cache` on Windows. The cache directory cannot be set in `hullmark.toml`: that file usually comes from the repository being checked, which could otherwise ship cached data that replaces the answers of the services. Hullmark writes nowhere else for the cache.
- **Trust:** the cache is trusted at the level of your user account, like your other files: anyone who can write to it can change what Hullmark reports. On Unix the cache directory must belong to the user running Hullmark and must not be writable by group or others, otherwise it is refused; cache files owned by another user or writable by group or others are ignored. Only the cache directory itself is checked: with `--cache-dir`, the directories above it must belong to you (or to the system) too, otherwise someone else could replace the whole directory. To find its own user ID, Hullmark briefly creates an empty file in the cache directory or, if that fails, in the temporary directory. A read-only cache directory of yours can still be read. A cache directory that is a symbolic link or not a directory is refused. In containers or with `sudo`, the system cache directory may belong to another user and is then refused; pass `--cache-dir` with a directory of the user that runs Hullmark.
- **What:** one file per request with the response body, its status, the `Content-Type`, `ETag` and `Last-Modified` headers (no other headers) and the time it was fetched. Only successful (2xx) responses are stored. If OSV rejected a package URL, its position in the request is stored too, so that offline mode can leave it out. The request itself, which for OSV holds package identifiers from your SBOM, is not stored, but the cached data still says something about your project:
  - The file name is a SHA-256 hash of the request (method, URL, headers and body). It contains no package name, but it is deterministic: someone who can list the directory can check a guess about which packages and versions you looked up by hashing the same request.
  - The body of an OSV response lists the known vulnerabilities that affect your components, and so tells a reader of the cache which ones concern your project.
  - The KEV catalog is the same public file for everyone; its cache file shows only that Hullmark downloaded it and when.
- **Permissions:** on Unix, directories Hullmark creates for the cache get mode 0700 and cache files mode 0600, so other users cannot read them. An existing directory keeps its permissions (but must pass the checks above).
- **Lifetime:** an entry is used without asking the service again for 24 hours. After that the request is sent again and a successful response replaces the entry. If that request fails, older data is not used unless you ask for it with `--offline`.
- **Problems with the cache** do not stop a command that got its data from the network: if the cache directory cannot be used (for example `HOME` is not set) or a response cannot be stored, the command continues without the cache and prints a warning. In offline mode they are errors (see [exit codes](exit-codes.md)).
- **Checked before storing:** an answer that Hullmark cannot read, such as the sign-in page of a network, is an error. It is not stored and never replaces a good cached copy; if one is in the cache already, the service is asked again. The same goes for the KEV catalog: a damaged KEV catalog never replaces a good cached copy, and one that lacks many CVE IDs of the cached copy is not stored for at least 3 days (see [Vulnerability data](#vulnerability-data)). After CVE IDs have disappeared, the cache can hold one more file (at most 3.2 MB), a note with those IDs; it says nothing about your project.
- **Untrusted files:** cache files are read as untrusted input. A file that is not a regular file, is larger than the response size limit, is damaged, has another format or a time in the future is ignored and fetched again. Temporary files left behind by an interrupted run are removed after an hour.
- **Turning it off:** `--no-cache` neither reads nor writes the cache, for example in CI jobs that should always ask the services. It cannot be combined with `--cache-dir` or offline mode.
- **Clearing:** delete the cache directory, or the files in it, at any time; Hullmark recreates what it needs.

## Offline mode

With `--offline` (or `offline = true` in `hullmark.toml`), Hullmark sends no request at all and uses only the cache. A command that uses cached data in offline mode prints the age of the data and where offline mode and the cache directory came from, for example `warning: using cached data from api.osv.dev that is 30 hours old (offline mode from hullmark.toml; cache directory from --cache-dir)`. If the data is less than 24 hours old, this is a note instead of a warning, and `--quiet` hides it. Data of any age is used. If OSV data is missing from the cache, the command stops with an error (exit code 3) instead of silently reporting fewer results. Without a cached KEV catalog, `vulns` shows the results without KEV flags, with a warning. Offline mode does not create the cache directory.

## Vulnerability data

The CISA KEV catalog marks vulnerabilities that are known to be exploited. It is read as untrusted input, at most 16 MiB and 50,000 entries:

- The whole catalog is rejected and not cached if its structure is damaged, it exceeds a limit, or it has fewer than 1,000 usable entries. `vulns` then shows the OSV results without KEV flags, with a warning; because of this it exits with 3 only if `--fail-on kev` is set, OSV has records for the SBOM and no other threshold is reached.
- A download is compared by CVE ID with the cached copy it would replace: a damaged or manipulated file could hide known exploited vulnerabilities, but CISA can also remove entries. Missing IDs give a warning with their number and up to ten of them.
  - **Up to the limit** (0.5 % of the entries of the cached copy, at least 5 and at most 10), the download is accepted at once. IDs removed this way count towards the limit of later downloads until 30 days pass without another removal.
  - **Over the limit**, the download is not stored. Hullmark uses its entries together with those of the cached copy, so a CVE in either one is flagged. A download at least 3 days after the first one that still lacks these IDs, or some of them, and not many others is accepted; one that is within the limit again ends the wait.
- This check has limits:
  - The first download, and any with `--no-cache` or an empty cache, has nothing to compare with.
  - Two manipulated downloads at least 3 days apart are enough to remove many entries, if no complete one came between them. After that, the count starts at zero.
  - Added entries give no warning, so made-up ones are not noticed.
  - If an old catalog is served again and again, entries CISA has added since are missing without a warning. Changed dates or ransomware flags are not noticed either.
  - If the note about missing IDs cannot be written (for example in a read-only cache), the wait does not end.
  - A wait of more than 30 days starts again. If you run Hullmark less often than that, clear the cache to accept the new catalog.
- Problems in single fields do not drop an entry and are shown as warnings, counted per kind, whether the catalog came from the network or the cache: an entry with a usable CVE ID is always kept (a missing or invalid `dateAdded` or `dueDate` becomes unknown, a `vendorProject` or `product` longer than 256 characters is cut to 255 characters and `…`, a `knownRansomwareCampaignUse` value other than `Known` or `Unknown`, including `null`, is reported as unrecognised; a missing one counts as `Unknown`); only entries without a usable CVE ID are skipped. Entries that repeat a CVE ID are merged: known ransomware use, the earliest dates. A wrong `count`, `catalogVersion` or `dateReleased` is a warning; `dateReleased` must be a date or an RFC 3339 date and time, only its date is kept, and it is not used to judge how fresh the data is.
- Fields Hullmark does not use are ignored, including repeated ones.

## External tools

`hullmark sbom generate` runs [Syft](https://github.com/anchore/syft), which has its own network features. Hullmark does not send requests for it, but sets Syft's options as follows (details in [How Syft is found and run](commands/sbom.md#how-syft-is-found-and-run)):

- Always off: Syft's update check, `go list` in Go projects (which can download modules) and `git clone` for vcpkg.
- Off with `--offline` (or `offline = true` in `hullmark.toml`): Syft's other network features, such as looking up licenses in package registries (`enrich`) and Java network access. These are set through environment variables, which take precedence over Syft's configuration files.
- Without `--offline`, your own Syft configuration (`~/.syft.yaml`, `~/.config/syft/config.yaml` and the other XDG locations) and `SYFT_*` environment variables can turn these features on, and Syft then contacts the services they use. A `.syft.yaml` in the scanned or current directory is never read.
