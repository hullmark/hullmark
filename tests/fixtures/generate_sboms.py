"""Regenerate the SBOM fixtures in tests/fixtures/sbom with syft.

Usage, from the repository root (syft must be in PATH):

    python3 -I tests/fixtures/generate_sboms.py [project ...]

Without arguments, all projects are scanned.
Each project in tests/fixtures/projects is copied to a temporary
directory, with the `.fixture` suffix removed from the file names, and
scanned there with `syft scan dir:.`, so no path of this machine ends up in
the output. The output is then normalised: timestamps become
2026-01-01T00:00:00Z, the CycloneDX serialNumber and the UUID in the SPDX
documentNamespace become the nil UUID, and the JSON is pretty-printed.
The script fails if the output still contains a home or temporary
directory path, the current user name or the host name.
"""
import getpass
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile

FIXTURES = os.path.dirname(os.path.abspath(__file__))
PROJECTS = os.path.join(FIXTURES, "projects")
OUTPUT = os.path.join(FIXTURES, "sbom")
FIXED_TIME = "2026-01-01T00:00:00Z"
FIXED_UUID = "00000000-0000-0000-0000-000000000000"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SUFFIX = ".fixture"

# Output formats per project: (syft format, file name suffix).
FORMATS = {
    "cargo": [
        ("cyclonedx-json@1.6", "cdx-1.6.json"),
        ("cyclonedx-json@1.4", "cdx-1.4.json"),
        ("spdx-json", "spdx.json"),
    ],
    "go": [("cyclonedx-json@1.6", "cdx-1.6.json"), ("spdx-json", "spdx.json")],
    "npm": [("cyclonedx-json@1.6", "cdx-1.6.json"), ("spdx-json", "spdx.json")],
    "pypi": [("cyclonedx-json@1.6", "cdx-1.6.json"), ("spdx-json", "spdx.json")],
    # Projects with known vulnerabilities for the comparison with
    # osv-scanner; see tests/golden/README.md.
    **{
        f"golden-{name}": [("cyclonedx-json@1.6", "cdx-1.6.json")]
        for name in ("cargo", "go", "gradle", "npm", "pypi", "swift")
    },
}

# The same settings as `hullmark sbom generate --offline`: no update
# check, no network, and no Go tool run in the project.
SYFT_ENV = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "SYFT_GOLANG_USE_PACKAGES_LIB": "false",
    "SYFT_CPP_VCPKG_ALLOW_GIT_CLONE": "false",
    "SYFT_ENRICH": "",
    "SYFT_GOLANG_SEARCH_REMOTE_LICENSES": "false",
    "SYFT_JAVA_USE_NETWORK": "false",
    "SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES": "false",
    "SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES": "false",
    "SYFT_PYTHON_SEARCH_REMOTE_LICENSES": "false",
}


def forbidden_strings(*dirs):
    """Strings that must not appear in a committed SBOM."""
    strings = ["/home/", "/Users/", "/tmp/", os.path.expanduser("~"), *dirs]
    strings += [os.environ.get("USER", ""), getpass.getuser()]
    strings += [socket.gethostname(), socket.getfqdn()]
    return sorted({s.lower() for s in strings if s})


def contains(text, needle):
    """Case-insensitive search; names of up to 3 characters only as whole
    words, so that a short login does not match ordinary text."""
    if len(needle) <= 3:
        return re.search(r"\b" + re.escape(needle) + r"\b", text) is not None
    return needle in text


def scrub(path, forbidden):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if "metadata" in doc:
        doc["metadata"]["timestamp"] = FIXED_TIME
        doc["serialNumber"] = "urn:uuid:" + FIXED_UUID
    if "creationInfo" in doc:
        doc["creationInfo"]["created"] = FIXED_TIME
        doc["documentNamespace"] = UUID.sub(FIXED_UUID, doc["documentNamespace"])
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    lowered = text.lower()
    for needle in forbidden:
        if contains(lowered, needle):
            sys.exit(f"{os.path.basename(path)} contains {needle!r}; not written")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def main():
    env = dict(os.environ, **SYFT_ENV)
    selected = sys.argv[1:] or sorted(FORMATS)
    unknown = [p for p in selected if p not in FORMATS]
    if unknown:
        sys.exit(f"unknown project(s): {', '.join(unknown)}")
    for project in selected:
        formats = FORMATS[project]
        source = os.path.join(PROJECTS, project)
        tmp = tempfile.mkdtemp(prefix="hullmark-fixture-")
        out_dir = None
        try:
            out_dir = tempfile.mkdtemp(prefix="hullmark-sbom-")
            for name in os.listdir(source):
                if name.endswith(SUFFIX):
                    shutil.copyfile(
                        os.path.join(source, name),
                        os.path.join(tmp, name[: -len(SUFFIX)]),
                    )
            raw = [(fmt, os.path.join(out_dir, suffix)) for fmt, suffix in formats]
            args = ["syft", "scan", "dir:.", "-q"]
            for fmt, out in raw:
                args += ["-o", f"{fmt}={out}"]
            subprocess.run(args, cwd=tmp, env=env, check=True, timeout=300)
            for (fmt, suffix), (_, out) in zip(formats, raw):
                scrub(out, forbidden_strings(tmp, out_dir))
                shutil.copyfile(out, os.path.join(OUTPUT, f"{project}.{suffix}"))
        finally:
            shutil.rmtree(tmp)
            if out_dir:
                shutil.rmtree(out_dir)


if __name__ == "__main__":
    main()
