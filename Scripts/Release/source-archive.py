#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect the matching upstream archives, patches, recipes and notices for release."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile

root = Path(".build/SecureKeyAgent.app/Contents/Resources/ThirdParty")
cache = Path(".build/sources")
cache.mkdir(exist_ok=True)
output = Path(sys.argv[1])


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(item):
    folder, source = item
    sha = next(c["checksumValue"] for c in source["checksums"] if c["algorithm"] == "SHA256")
    url = source["downloadLocation"]
    assert len(sha) == 64 and url.startswith("https://")
    name = Path(urllib.parse.urlparse(url).path).name
    path = cache / (sha + "-" + name)
    if not path.is_file() or digest(path) != sha:
        with tempfile.NamedTemporaryFile(dir=cache) as f:
            urls = [url]
            if "ftpmirror.gnu.org/" in url:
                urls = [url.replace("ftpmirror.gnu.org/", host) for host in
                        ("ftp.gnu.org/gnu/", "mirrors.kernel.org/gnu/")] + urls
            if "gnupg.org/ftp/" in url:
                urls += [url.replace("gnupg.org/ftp/", "ftp.gnupg.org/")]
            for location in urls:
                status = subprocess.run(["/usr/bin/curl", "--proto", "=https", "--proto-redir", "=https",
                                         "--connect-timeout", "10", "--max-time", "90", "-fsSL",
                                         location, "-o", f.name])
                if status.returncode == 0 and digest(Path(f.name)) == sha:
                    shutil.copyfile(f.name, path)
                    break
            else:
                raise ValueError(f"Missing or mismatched source: {url} ({sha})")
    print("Verified", name, flush=True)
    return path, folder.name + "/" + name


files = []
sources = []
for folder in sorted(root.iterdir()):
    packages = json.loads((folder / "sbom.spdx.json").read_text())["packages"]
    formula = packages[0]["name"]
    recipe = Path("/opt/homebrew/Cellar") / formula / folder.name[len(formula)+1:] / ".brew" / (formula + ".rb")
    files.append((recipe, folder.name + "/" + recipe.name))
    files += [(p, folder.name + "/" + p.name) for p in sorted(folder.iterdir())]
    sources.append((folder, packages[0]))
    sources += [(folder, p) for p in packages if p["name"].startswith(formula + " patch ")]
if not sources:
    raise ValueError("No source manifests")
with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
    files.extend(pool.map(fetch, sources))
with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for src, name in files:
        archive.write(src, name)
    for path in sorted(Path("Sources/ThirdParty/Argon2").rglob("*")):
        if path.is_file():
            archive.write(path)
    for script in ["Scripts/Build/bundle-gnupg.py", "Scripts/Build/package-app.sh", "Scripts/Release/source-archive.py",
                   "Makefile", "LICENSE", "NOTICE"]:
        archive.write(script)
