#!/usr/bin/env python3
"""Collect the licences of the crates that ship in wok-roomd and wokd.

Usage:
  python3 scripts/licences.py           write THIRD_PARTY_LICENSES.txt
  python3 scripts/licences.py --check   fail if the committed file is stale

Only normal (runtime) dependencies of the two binaries are followed, so
dev-dependencies and build scripts never appear. Output names files, never
local paths, so it is identical on every machine given the same Cargo.lock.

No versions are written. A dependency update makes the file stale only when it
adds or removes a crate or changes a licence, which someone should then read.
"""
import json
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
output = root / "THIRD_PARTY_LICENSES.txt"
binaries = ["wok-roomd", "wokd"]
platforms = ["aarch64-apple-darwin", "aarch64-unknown-linux-gnu",
             "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""
packages = {}
for platform in platforms:
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", platform], cwd=root))
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    by_id = {p["id"]: p for p in metadata["packages"]}
    pending = [p["id"] for p in metadata["packages"]
               if p["name"] in binaries and p["source"] is None]
    if len(pending) != len(binaries):
        raise RuntimeError("could not find workspace binaries " + ", ".join(binaries))
    active = set()
    while pending:
        node = pending.pop()
        if node in active:
            continue
        active.add(node)
        for dep in nodes[node]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    packages.update({i: by_id[i] for i in active})

header = ("Third-party dependencies of wok-roomd and wokd (runtime dependencies only) on\n"
          "macOS arm64, Linux arm64/x86_64 and Windows x64.\n"
          "Other targets require their own licence collection before distribution.\n"
          "Cargo.lock at the same revision records the version of each crate.\n"
          "Regenerate: python3 scripts/licences.py\n")
notices = set()
missing = []
for package in packages.values():
    if package["source"] is None:
        continue
    base = Path(package["manifest_path"]).parent
    files = set()
    for path in base.rglob("*"):
        if path.is_file() and path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE")):
            files.add(path)
    if package.get("license_file"):
        files.add(base / package["license_file"])
    if not files and (base / "AUTHORS").is_file():
        files.add(base / "AUTHORS")
    spdx = package.get("license")
    if not files and spdx != "CC0-1.0" and not (spdx and "MIT" in spdx.replace("(", " ").replace(")", " ").split()):
        missing.append(f"{package['name']} {package['version']} ({spdx})")
        continue
    sections = [f"\n{'=' * 72}\n{package['name']}\nSPDX: {spdx}\n"]
    if not files and spdx != "CC0-1.0":
        # The crate omits its licence text, which lives in the upstream repository.
        # Supply the standard MIT text with the authors from Cargo.toml.
        authors = ", ".join(package.get("authors") or []) or "the " + package["name"] + " authors"
        sections.append(f"\n--- MIT (standard text; the crate ships no licence file) ---\n"
                        f"Copyright (c) {authors}\n\n" + MIT)
    elif not files:
        # CC0 is a public domain dedication; the crate ships no notice to reproduce.
        sections.append("\nPublic domain dedication (CC0-1.0); the crate ships no licence file.\n"
                        "https://creativecommons.org/publicdomain/zero/1.0/legalcode\n")
    for path in sorted(files, key=lambda p: (str(p.relative_to(base)))):
        sections.append(f"\n--- {path.relative_to(base).as_posix()} ---\n" + path.read_text(encoding="utf-8", errors="replace"))
    # Two versions of one crate with the same licence share a notice.
    notices.add((package["name"], "\n".join(sections)))
if missing:
    sys.exit("missing licence files for: " + ", ".join(sorted(missing)))
text = "\n".join([header, *(notice for _, notice in sorted(notices))])
text = "\n".join(line.rstrip() for line in text.splitlines()).rstrip() + "\n"

if "--check" in sys.argv[1:]:
    if not output.is_file() or output.read_text(encoding="utf-8") != text:
        sys.exit("THIRD_PARTY_LICENSES.txt is stale: run python3 scripts/licences.py and commit it")
    print(f"THIRD_PARTY_LICENSES.txt is current ({len(notices)} dependency notices)")
else:
    output.write_text(text, encoding="utf-8", newline="\n")
    print(f"Collected {len(notices)} dependency notices")
