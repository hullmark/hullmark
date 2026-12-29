#!/usr/bin/env python3
"""Write THIRD-PARTY-LICENSES.txt for one release target.

Covers the crates that the CLI depends on, and the Rust standard library,
LLVM runtime and musl code that is linked into the binary. Fails if a crate
or runtime component has no license text. Needs only the Python standard
library, `cargo` and `rustc`.
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT_PACKAGE = "hullmark"
LICENSE_NAME = re.compile(r"licen[sc]e|copying", re.I)
NOTICE_NAME = re.compile(r"copyright|notice", re.I)
MAX_FILE_SIZE = 5 * 1024 * 1024
SOURCE_SUFFIXES = {".rs", ".c", ".h", ".s", ".inl", ".asm", ".pl", ".py"}
NOT_LICENSES = SOURCE_SUFFIXES | {".toml", ".json", ".sh"}
COPYRIGHT_LINE = re.compile(r"(?i:copyright)\s+((?i:\(c\))|[©ⓒ]|\d{4}|[A-Z][a-z]+ [A-Z])")
# Parts of the Rust repository. The in-tree section of the Rust copyright
# report covers them.
IN_TREE = {
    "alloc", "compiler_builtins", "core", "panic_abort", "panic_unwind", "proc_macro",
    "profiler_builtins", "std", "std_detect", "sysroot", "test", "unwind", "windows_link",
    "windows_sys", "windows_targets",
}


class Texts:
    """License texts, numbered in order of first use. Equal texts are kept once."""

    def __init__(self):
        self.numbers = {}

    def add(self, text):
        lines = [line.rstrip() for line in text.lstrip("\ufeff").splitlines()]
        text = "\n".join(lines).strip("\n")
        if not text.strip():
            sys.exit("error: empty license text")
        return self.numbers.setdefault(text, len(self.numbers) + 1)


def run(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout.decode("utf-8")


def read(path, root=None):
    """The text of a file. A file of a crate must be inside the directory
    `root` of that crate and not be too large."""
    if root and not path.resolve().is_relative_to(root.resolve()):
        sys.exit(f"error: {path} is outside the directory of its crate")
    try:
        if root and path.stat().st_size > MAX_FILE_SIZE:
            sys.exit(f"error: {path} is too large")
        data = path.read_bytes()
    except OSError as error:
        sys.exit(f"error: cannot read {path}: {error.strerror}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def crates(target):
    """Packages reachable from the CLI over normal dependencies."""
    metadata = json.loads(
        run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target)
    )
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    todo = [p["id"] for p in packages.values() if p["name"] == ROOT_PACKAGE and not p["source"]]
    seen = set(todo)
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            normal = any(kind["kind"] is None for kind in dep["dep_kinds"])
            if normal and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    # Crates of this workspace have no source; LICENSE covers them.
    found = [packages[i] for i in seen if packages[i]["source"]]
    return sorted(found, key=lambda p: (p["name"], p["version"]))


def crate_entry(package, texts):
    """The entry of one crate, or None if it has no license file."""
    root = Path(package["manifest_path"]).parent
    licenses, notices = set(), set()
    if package["license_file"]:
        licenses.add(Path(os.path.normpath(root / package["license_file"])))
    for folder, _, names in os.walk(root):
        for path in (Path(folder, name) for name in names):
            suffix = path.suffix.lower()
            if suffix not in NOT_LICENSES and any(
                LICENSE_NAME.search(part) or NOTICE_NAME.search(part)
                for part in path.relative_to(root).parts
            ):
                licenses.add(path)
            elif suffix in SOURCE_SUFFIXES:
                lines = (line.strip(" \t/*#;!") for line in read(path, root).splitlines())
                notices.update(line for line in lines if COPYRIGHT_LINE.search(line))
    # A notice alone is not a license text.
    if not package["license_file"] and not any(
        path.parent == root and LICENSE_NAME.search(path.name) for path in licenses
    ):
        return None
    out = [
        f"{package['name']} {package['version']}",
        f"  License: {package['license'] or 'see the texts'}",
        f"  Source: {package['repository'] or 'https://crates.io/crates/' + package['name']}",
    ]
    files = {Path(os.path.relpath(path, root)).as_posix(): path for path in licenses}
    out += [f"  {name}: text {texts.add(read(files[name], root))}" for name in sorted(files)]
    if notices:
        out.append("  Copyright lines in the source files:")
        out += [f"    {line}" for line in sorted(notices)]
    return "\n".join(out)


def plain(fragment):
    """The text of an HTML fragment, without blank lines and indentation."""
    lines = html.unescape(re.sub(r"<[^>]+>", "", fragment)).splitlines()
    return [" ".join(line.split()) for line in lines if line.strip()]


def report_crates(report):
    """Crate name -> [(version, license, [(file name, text)])] in a Rust report."""
    found = {}
    for section in report.split("<h3>📦 ")[1:]:
        name, version = re.match(r"([\w-]+?)-(\d[^<]*)</h3>", section).groups()
        expression = re.search(r"<b>License:</b>([^<]*)", section).group(1).strip()
        files = re.findall(r"<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>", section, re.S)
        files = [(html.unescape(file), html.unescape(text)) for file, text in files]
        found.setdefault(name.replace("-", "_"), []).append((version, expression, files))
    return found


def rust_entries(target, sysroot, texts):
    """Entries for the standard library and the LLVM code in it."""
    docs = sysroot / "share/doc/rust"
    library = read(docs / "COPYRIGHT-library.html")
    full = read(docs / "COPYRIGHT.html")
    in_tree = plain(library.split('<h2 id="in-tree-files">')[1].split("<h2 ")[0])[1:]
    llvm = re.search(
        r"<code>src/llvm-project</code>(.*?)(<b>File/Directory:|<h2 )", full, re.S
    )
    if not llvm:
        sys.exit("error: the Rust copyright report has no entry for LLVM")
    llvm = plain(llvm.group(1))
    out = ["Rust standard library", *(f"  {line}" for line in in_tree), ""]
    out += ["LLVM runtime code shipped with the Rust standard library", *(f"  {l}" for l in llvm), ""]

    # The report lists the licenses of files in the Rust repository by name.
    names = set()
    for line in in_tree + llvm:
        if line.startswith("License: "):
            names.update(re.findall(r"[\w.-]+", line[9:]))
    if not names:
        sys.exit("error: the Rust copyright report names no licenses")
    out.append("License texts for the two entries above")
    for name in sorted(names - {"AND", "OR", "WITH"}):
        out.append(f"  {name}: text {texts.add(read(docs / 'licenses' / (name + '.txt')))}")

    rlibs = (sysroot / "lib/rustlib" / target / "lib").glob("lib*.rlib")
    linked = {re.sub(r"^lib(.*)-[0-9a-f]+$", r"\1", path.stem) for path in rlibs}
    if "std" not in linked:
        sys.exit(f"error: the standard library for {target} is not installed in {sysroot}")
    exact, other = report_crates(library), report_crates(full)
    linked -= IN_TREE - exact.keys()
    linked = {n for n in linked if not n.startswith("rustc_std_workspace_")}
    # compiler_builtins contains the code of libm, which is based on musl.
    for name in sorted(linked | {"libm"}):
        entries = exact.get(name) or other.get(name, [])
        if not entries or not all(files for _, _, files in entries):
            sys.exit(f"error: no license text for {name}, a part of the Rust standard library")
        out += ["", f"{name} (part of the Rust standard library)"]
        if name not in exact:
            out.append("  From Rust's report on the whole toolchain; the versions can differ.")
        for version, expression, files in entries:
            out.append(f"  Version {version}, license: {expression}")
            out += [f"    {file}: text {texts.add(text)}" for file, text in files]
    return "\n".join(out), len(linked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--musl-copyright", type=Path, help="required for musl targets")
    parser.add_argument("--sysroot", type=Path, help="default: that of rustc")
    args = parser.parse_args()
    sysroot = args.sysroot or Path(run("rustc", "--print", "sysroot").strip())

    texts = Texts()
    packages = crates(args.target)
    entries = {f"{p['name']} {p['version']}": crate_entry(p, texts) for p in packages}
    missing = [name for name, entry in entries.items() if entry is None]
    if missing or not entries:
        sys.exit(f"error: no license file in these crates: {', '.join(missing) or 'none found'}")
    rust, linked = rust_entries(args.target, sysroot, texts)
    parts = [
        f"Third-party licenses in the {ROOT_PACKAGE} binary for {args.target}",
        f"{ROOT_PACKAGE} itself is licensed under Apache-2.0, see LICENSE. The binary also\n"
        "contains code of the projects below. Part 1 lists the Rust crates it depends on;\n"
        "some of them, such as macros, are only used at build time. Part 2 lists the Rust\n"
        "standard library and other runtime code; not all of it ends up in the binary.\n"
        "Part 3 has the license texts; equal texts appear once.",
        "PART 1: RUST CRATES",
        *entries.values(),
        "PART 2: RUNTIME CODE",
        rust,
    ]
    if "musl" in args.target:
        if not args.musl_copyright:
            sys.exit("error: --musl-copyright is required for musl targets")
        number = texts.add(read(args.musl_copyright))
        parts.append(f"musl libc\n  Source: https://musl.libc.org/\n  Copyright file (from the Ubuntu package): text {number}")
    if "windows-msvc" in args.target:
        parts.append(
            "Microsoft Visual C++ runtime\n"
            "  Statically linked, distributed under the Microsoft Visual Studio license terms."
        )
    parts.append("PART 3: LICENSE TEXTS")
    parts += [f"{'=' * 20} Text {n} {'=' * 20}\n\n{text}" for text, n in texts.numbers.items()]
    # Bytes, so that Windows writes the same line endings.
    args.output.write_bytes(("\n\n".join(parts) + "\n").encode("utf-8"))
    print(
        f"{args.output}: {len(entries)} crates, {linked} crates in the standard library, "
        f"{len(texts.numbers)} texts, {args.output.stat().st_size} bytes"
    )


if __name__ == "__main__":
    main()
