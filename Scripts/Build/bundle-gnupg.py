#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Copy the two GnuPG processes and their complete non-system dylib closure."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

contents = Path(sys.argv[1]).resolve()
identity = sys.argv[2]
cellar = Path("/opt/homebrew/Cellar")
frameworks = contents / "Frameworks"
notices = contents / "Resources" / "ThirdParty"
frameworks.mkdir(exist_ok=True)
sources = {}
packages = set()


def links(path):
    lines = subprocess.check_output(["/usr/bin/otool", "-L", path], text=True).splitlines()
    return [line.strip().split(" (compatibility version")[0] for line in lines[1:]]


def copy_image(src, dst):
    src = src.resolve(strict=True)
    formula, version, *_ = src.relative_to(cellar).parts
    if dst in sources:
        if sources[dst] != src:
            raise ValueError(f"Conflicting libraries for {dst}")
        return
    sources[dst] = src
    packages.add((formula, version))
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", src], check=True)
    shutil.copyfile(src, dst)
    dst.chmod(0o755)
    edits = []
    if dst.parent == frameworks:
        edits += ["-id", "@loader_path/" + dst.name]
    for dep in links(src):
        if dep.startswith(("/usr/lib/", "/System/Library/")):
            continue
        dep_path = Path(dep)
        if not dep.startswith("/opt/homebrew/"):
            raise ValueError(f"Unexpected library {dep}")
        if dep_path.resolve() == src:
            continue
        copy_image(dep_path, frameworks / dep_path.name)
        base = "@loader_path/" if dst.parent == frameworks else "@loader_path/../Frameworks/"
        edits += ["-change", dep, base + dep_path.name]
    subprocess.run(["/usr/bin/install_name_tool", *edits, dst], check=True)
    if any(not dep.startswith(("/usr/lib/", "/System/Library/", "@loader_path/"))
           for dep in links(dst)):
        raise ValueError(f"Unresolved dependency of {dst}")
    # Ad hoc GnuPG uses its upstream signing mode. Hardened dylib validation
    # requires the executables and libraries to share a real signing team.
    flags = ["--timestamp=none"] if identity == "-" else ["--options", "runtime", "--timestamp"]
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", identity,
                    *flags, dst], check=True)


for tool in ("gpg", "gpg-agent"):
    copy_image(Path("/opt/homebrew/opt/gnupg/bin") / tool, contents / "Helpers" / tool)
for formula, version in sorted(packages):
    root = cellar / formula / version
    folder = notices / f"{formula}-{version}"
    folder.mkdir(parents=True, exist_ok=True)
    files = [p for p in root.glob("COPYING*") if p.is_file()]
    if not files:
        raise ValueError(f"No license in {root}")
    for file in files + [root / "sbom.spdx.json"]:
        if file.is_file():
            shutil.copyfile(file, folder / file.name)
for tool in ("gpg", "gpg-agent"):
    subprocess.run([contents / "Helpers" / tool, "--version"], check=True,
                   env={"PATH": "/usr/bin:/bin"}, stdout=subprocess.DEVNULL)

# Report the actual runtime floor, including libraries installed by the builder.
minimum = (26, 0)
for image in sources:
    headers = subprocess.check_output(["/usr/bin/otool", "-l", image], text=True)
    versions = re.findall(r"^\s*minos ([0-9.]+)", headers, re.MULTILINE)
    if not versions:
        raise ValueError(f"Unknown macOS target for {image}")
    for version in versions:
        minimum = max(minimum, tuple(map(int, version.split("."))))
print(".".join(map(str, minimum)))
