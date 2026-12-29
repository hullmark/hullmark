"""Refresh the osv-scanner reference results and the recorded OSV responses.

Usage, from the repository root (osv-scanner must be in PATH; the SBOMs in
tests/fixtures/sbom must be current, see tests/fixtures/generate_sboms.py):

    python3 -I tests/golden/update.py

This is a manual step that uses the network: osv-scanner queries the OSV
API, and this script sends the packages of the golden SBOMs to
https://api.osv.dev (POST /v1/querybatch, GET /v1/vulns/{id}). Only public
package names and versions from the fixtures are sent. CI never runs it.

For each project in GOLDEN:

1. The project in tests/fixtures/projects is copied to a temporary
   directory with the `.fixture` suffix removed, and osv-scanner scans the
   lockfile there (no call analysis, no transitive resolution). Its result
   is reduced to ecosystem, package name, version and vulnerability IDs,
   sorted, and written to tests/golden/<project>.osv-scanner.json.
2. The package URLs of tests/fixtures/sbom/<project>.cdx-1.6.json (without
   qualifiers and subpath, sorted, without duplicates; Go modules as
   ecosystem, name and version) are sent to
   /v1/querybatch. The request and the response are written to
   tests/fixtures/http/osv/golden/<project>.querybatch.{request,response}.json.
3. Every vulnerability ID from the responses is fetched with /v1/vulns/{id}
   and written verbatim to tests/fixtures/http/osv/golden/vulns/<id>.json.
   Records no project refers to any more are removed.

Both steps run within minutes of each other, so that the reference and
the recorded responses come from the same state of the OSV database.
Files are written only after everything has been fetched, each through a
temporary file and a rename, so a failed run changes nothing.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROJECTS = os.path.join(ROOT, "tests", "fixtures", "projects")
SBOMS = os.path.join(ROOT, "tests", "fixtures", "sbom")
GOLDEN = os.path.join(ROOT, "tests", "golden")
RECORDED = os.path.join(ROOT, "tests", "fixtures", "http", "osv", "golden")
VULNS = os.path.join(RECORDED, "vulns")
SUFFIX = ".fixture"

PROJECTS_GOLDEN = [
    "golden-cargo",
    "golden-go",
    "golden-gradle",
    "golden-npm",
    "golden-pypi",
    "golden-swift",
]

QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
VULNS_URL = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "hullmark-golden-update"
TIMEOUT = 60
# IDs become file names: letters, digits and `-._` only (hullmark also
# accepts `:`, which Windows does not allow in file names), no leading dot.
VALID_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# Package URL types hullmark does not send to OSV.
SKIPPED_TYPES = {"deb", "rpm", "apk"}


def osv_scanner(project):
    """The osv-scanner result for the lockfile of `project`, normalised."""
    source = os.path.join(PROJECTS, project)
    work = tempfile.mkdtemp(prefix="hullmark-golden-")
    try:
        target = os.path.join(work, "project")
        os.mkdir(target)
        for name in sorted(os.listdir(source)):
            if name.endswith(SUFFIX):
                shutil.copyfile(
                    os.path.join(source, name),
                    os.path.join(target, name[: -len(SUFFIX)]),
                )
        out = os.path.join(work, "result.json")
        args = [
            "osv-scanner", "scan", "source",
            "--format", "json",
            "--all-vulns", "--all-packages",
            "--no-resolve", "--no-call-analysis=all",
            "--verbosity", "error",
            "--output-file", out,
            target,
        ]
        # Exit code 1 means "vulnerabilities found".
        run = subprocess.run(args, cwd=work, timeout=600)
        if run.returncode not in (0, 1):
            sys.exit(f"osv-scanner failed on {project} with exit code {run.returncode}")
        with open(out, encoding="utf-8") as f:
            result = json.load(f)
    finally:
        shutil.rmtree(work)
    packages = []
    for source_result in result.get("results") or []:
        for entry in source_result.get("packages") or []:
            package = entry["package"]
            ids = sorted({v["id"] for v in entry.get("vulnerabilities") or []})
            packages.append({
                "ecosystem": package.get("ecosystem", ""),
                "name": package["name"],
                "version": package["version"],
                "ids": ids,
            })
    packages.sort(key=lambda p: (p["ecosystem"], p["name"], p["version"]))
    return {"project": project, "packages": packages}


def sbom_purls(project):
    """The package URLs hullmark sends to OSV for the golden SBOM."""
    with open(os.path.join(SBOMS, f"{project}.cdx-1.6.json"), encoding="utf-8") as f:
        sbom = json.load(f)
    purls = set()
    for component in sbom.get("components") or []:
        purl = component.get("purl")
        if not purl:
            continue
        purl = re.split(r"[?#]", purl, maxsplit=1)[0]
        ty = purl[4:].split("/", 1)[0].lower()
        if "@" not in purl.rsplit("/", 1)[-1] or ty in SKIPPED_TYPES:
            continue
        purls.add(purl)
    return sorted(purls)


def request(url, body=None):
    headers = {"User-Agent": USER_AGENT}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        if response.status != 200:
            sys.exit(f"{url}: HTTP {response.status}")
        return response.read()


def query(purl):
    """The query hullmark sends for `purl`: Go modules are asked for by name,
    because OSV converts the name in a Go purl to lowercase. (A name with
    capitals is also asked for in lowercase; the projects have none.)"""
    if not purl.startswith("pkg:golang/"):
        return {"package": {"purl": purl}}
    name, version = purl[len("pkg:golang/"):].rsplit("@", 1)
    name, version = urllib.parse.unquote(name), urllib.parse.unquote(version)
    if name != name.lower():
        sys.exit(f"{purl}: names with capitals are not supported by this script")
    return {"package": {"ecosystem": "Go", "name": name}, "version": version}


def record(project):
    """The querybatch exchange for `project`: request body, response body
    and the IDs in the response. Nothing is written here."""
    queries = [query(purl) for purl in sbom_purls(project)]
    body = (json.dumps({"queries": queries}, indent=2) + "\n").encode()
    response = request(QUERYBATCH_URL, body)
    results = json.loads(response).get("results") or []
    if len(results) != len(queries):
        sys.exit(f"{project}: {len(results)} results for {len(queries)} queries")
    ids = set()
    for result in results:
        if result.get("next_page_token"):
            sys.exit(f"{project}: paged results are not supported by this script")
        for vuln in result.get("vulns") or []:
            if not VALID_ID.match(vuln.get("id", "")):
                sys.exit(f"{project}: unexpected vulnerability ID {vuln.get('id')!r}")
            ids.add(vuln["id"])
    return body, response, ids


def write_atomic(path, data):
    """Writes `data` to a temporary file next to `path`, then renames it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".update-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main():
    # Everything is collected first and written at the end, so a failure
    # (network, osv-scanner) leaves the committed files as they were.
    files = {}
    all_ids = set()
    for project in PROJECTS_GOLDEN:
        golden = osv_scanner(project)
        text = json.dumps(golden, indent=2, ensure_ascii=False) + "\n"
        files[os.path.join(GOLDEN, f"{project}.osv-scanner.json")] = text.encode()
        body, response, ids = record(project)
        files[os.path.join(RECORDED, f"{project}.querybatch.request.json")] = body
        files[os.path.join(RECORDED, f"{project}.querybatch.response.json")] = response
        all_ids |= ids
    for vuln_id in sorted(all_ids):
        record_bytes = request(VULNS_URL + vuln_id)
        if json.loads(record_bytes).get("id") != vuln_id:
            sys.exit(f"{vuln_id}: the record has a different ID")
        files[os.path.join(VULNS, f"{vuln_id}.json")] = record_bytes
    os.makedirs(VULNS, exist_ok=True)
    for path, data in sorted(files.items()):
        write_atomic(path, data)
    for name in sorted(os.listdir(VULNS)):
        if name.endswith(".json") and name[: -len(".json")] not in all_ids:
            os.remove(os.path.join(VULNS, name))
    print(f"{len(PROJECTS_GOLDEN)} projects, {len(all_ids)} vulnerability records")


if __name__ == "__main__":
    main()
