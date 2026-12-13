"""Package the Zenodo-ready deposit (review issue H2) and check it leaks nothing.

Contents of release/ai-supply-chain-post-quantum-readiness-zenodo.zip:
* every file tracked in git at HEAD, except build and review notes (build-notes.md,
  independent-review*.md, response-to-review*.md, docs/claim-evidence-audit.md,
  docs/m7-related-work-notes.md) and third-party documents (data/sources/);
* data/derived/hf_census_features.csv.gz (not in git because of its size);
* data/raw/hf_census/ (3,313 raw Hub API pages and state.json);
* tls_lab/pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz, the built lab image (`docker save`), if present;
* MANIFEST.sha256 with the SHA-256 of every member.

With --export DIR it also writes the public repository files (the same list without the three
large inputs above) into DIR, a new folder outside the build tree, with no git history; DIR is
what gets pushed as the code repository, after `git init` there.

The leak check reads every member (gzip members decompressed, the .docx XML included) and fails
if it finds the build host's user name, home paths, host name, the agent workspace path or the
names of the review notes. Nothing under private/ or logs/ is ever added.
Usage: python scripts/package_release.py [--no-lab-image] [--export DIR]
"""

import gzip
import hashlib
import io
import os
import socket
import subprocess
import sys
import zipfile
from pathlib import Path

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "release" / "ai-supply-chain-post-quantum-readiness-zenodo.zip"
EXCLUDE = {"build-notes.md", "independent-review.md", "response-to-review.md", "docs/claim-evidence-audit.md",
           "docs/m7-related-work-notes.md", "independent-review-round2.md", "response-to-review-round2.md"}
EXCLUDE_PREFIX = ("data/sources/", "private/", "logs/", "release/")


def leak_patterns():
    user = os.environ.get("USER") or Path.home().name
    host = socket.gethostname()
    patterns = {user.encode(), str(Path.home()).encode(), b"/local" + b"/home/", host.encode(), host.split(".")[0].encode()}
    return {p for p in patterns if len(p) >= 4}


def repository_files():
    tracked = subprocess.run(["git", "ls-files"], cwd=BUILD, capture_output=True, text=True, check=True).stdout.split("\n")
    return sorted(f for f in tracked if f and f not in EXCLUDE and not f.startswith(EXCLUDE_PREFIX) and (BUILD / f).is_file())


def members():
    files = repository_files()
    files.append("data/derived/hf_census_features.csv.gz")
    files += sorted(str(p.relative_to(BUILD)) for p in (BUILD / "data" / "raw" / "hf_census").iterdir())
    if "--no-lab-image" not in sys.argv and (BUILD / "tls_lab" / "pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz").exists():
        files.append("tls_lab/pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz")
    return sorted(set(files))


def readable(name, data):
    if name.endswith(".gz"):
        try:
            return gzip.decompress(data)
        except OSError:
            return data
    if name.endswith((".docx", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as inner:
            return b"\n".join(inner.read(n) for n in inner.namelist())
    return data


def export(target):
    """Copy the public repository files into a new folder outside the build tree (no .git)."""
    target = Path(target).resolve()
    if target == BUILD or BUILD in target.parents:
        sys.exit(f"export folder must be outside the build tree: {target}")
    if target.exists() and any(target.iterdir()):
        sys.exit(f"export folder is not empty: {target}")
    patterns, leaks = leak_patterns(), []
    names = repository_files()
    for name in names:
        data = (BUILD / name).read_bytes()
        text = readable(name, data)
        leaks += [(name, pattern.decode(errors="replace")) for pattern in patterns if pattern in text]
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_bytes(data)
    print(f"{target}: {len(names)} repository files, no git history")
    if leaks:
        for name, pattern in leaks:
            print("LEAK", name, pattern)
        sys.exit(1)


def main():
    if "--export" in sys.argv:
        export(sys.argv[sys.argv.index("--export") + 1])
    OUT.parent.mkdir(exist_ok=True)
    patterns = leak_patterns()
    names = members()
    notes = [n for n in names if n in EXCLUDE or n.rsplit("/", 1)[-1].startswith(("independent-review", "response-to-review", "build-notes"))]
    if notes:
        sys.exit(f"review or build notes in the deposit: {notes}")
    manifest, leaks = [], []
    with zipfile.ZipFile(OUT, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            data = (BUILD / name).read_bytes()
            text = readable(name, data)
            for pattern in patterns:
                if pattern in text:
                    leaks.append((name, pattern.decode(errors="replace")))
            manifest.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            store = name.endswith((".gz", ".png", ".pdf", ".docx", ".whl"))
            archive.write(BUILD / name, f"pq-ai-supply-chain/{name}",
                          compress_type=zipfile.ZIP_STORED if store else zipfile.ZIP_DEFLATED)
        archive.writestr("pq-ai-supply-chain/MANIFEST.sha256", "\n".join(manifest) + "\n")
    print(f"{OUT} {OUT.stat().st_size / 1e6:.1f} MB, {len(names)} files")
    if leaks:
        for name, pattern in leaks:
            print("LEAK", name, pattern)
        OUT.unlink()
        sys.exit(1)
    print("leak check passed:", ", ".join(sorted(p.decode() for p in patterns)).replace(os.environ.get("USER", "?"), "<user>"))


if __name__ == "__main__":
    main()
