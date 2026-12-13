"""Static inventory of every final hf_xet release on PyPI (review issue H1).

For each final release (no rc, dev or alpha) the linux x86_64 abi3 wheel is downloaded from
PyPI, its SHA-256 checked against PyPI's digest, and the extension module is searched for the
rustls crate version, the crypto provider crate (aws-lc-rs or ring) and the hybrid group name
X25519MLKEM768. Wheels are cached in data/planted_sources/hf_xet/ (git-ignored, re-fetched by URL).

Output: results/hfxet_versions.csv (version, upload date, wheel URL, sha256, rustls, provider,
X25519MLKEM768 present, static status per docs/measurement-rules.md Table 3).
"""

import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
CACHE = BUILD / "data" / "planted_sources" / "hf_xet"
OUT = BUILD / "results" / "hfxet_versions.csv"
FINAL = re.compile(r"^\d+\.\d+\.\d+$")


def static_status(rustls, provider):
    if not rustls:
        return "none"
    parts = tuple(int(x) for x in rustls.split("."))
    if provider == "aws-lc-rs" and parts >= (0, 23, 27):
        return "default-hybrid"
    if provider == "aws-lc-rs" and parts >= (0, 23, 22):
        return "offered-low-priority"
    return "none"


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    meta = requests.get("https://pypi.org/pypi/hf-xet/json", timeout=60).json()
    rows = []
    for version, files in meta["releases"].items():
        if not FINAL.match(version) or not files:
            continue
        wheel = next((f for f in files if "abi3" in f["filename"] and "manylinux" in f["filename"]
                      and "x86_64" in f["filename"]), None)
        if wheel is None:
            continue
        path = CACHE / wheel["filename"]
        if not path.exists():
            path.write_bytes(requests.get(wheel["url"], timeout=300).content)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest == wheel["digests"]["sha256"], version
        with zipfile.ZipFile(path) as archive:
            name = next(n for n in archive.namelist() if n.endswith(".so"))
            blob = archive.read(name)
        rustls = sorted(set(m.decode() for m in re.findall(rb"[/\\]rustls-(0\.\d+\.\d+)[/\\]", blob)))
        aws = sorted(set(m.decode() for m in re.findall(rb"[/\\]aws-lc-rs-(\d+\.\d+\.\d+)[/\\]", blob)))
        ring = sorted(set(m.decode() for m in re.findall(rb"[/\\]ring-(0\.\d+\.\d+)[/\\]", blob)))
        openssl = sorted(set(m.decode() for m in re.findall(rb"OpenSSL (\d\.\d+\.\d+[a-z]?) +\d+ [A-Z][a-z]{2} \d{4}", blob)))
        native_tls = b"native-tls-" in blob
        provider = "aws-lc-rs" if aws else ("ring" if ring else "")
        if not rustls and b"rustls" in blob:
            rustls = ["unversioned"]
        top = rustls[-1] if rustls and rustls[-1] != "unversioned" else ""
        rows.append({
            "version": version, "uploaded": wheel["upload_time"][:10], "wheel": wheel["filename"],
            "url": wheel["url"], "sha256": digest, "rustls": "|".join(rustls), "aws_lc_rs": "|".join(aws),
            "ring": "|".join(ring), "provider": provider,
            "x25519mlkem768_string": b"X25519MLKEM768" in blob,
            "vendored_openssl": "|".join(openssl), "native_tls": native_tls,
            "tls_stack": (f"OpenSSL {openssl[-1]} (native-tls, statically linked)" if native_tls and openssl
                          else f"rustls {top} with {provider}" if top else "unknown"),
            "static_status": ("default-hybrid" if native_tls and openssl and tuple(int(x) for x in re.findall(r"\d+", openssl[-1])[:2]) >= (3, 5)
                              else "none" if native_tls else static_status(top, provider)),
        })
        print(rows[-1]["version"], rows[-1]["uploaded"], top, provider, rows[-1]["x25519mlkem768_string"], rows[-1]["static_status"])
    rows.sort(key=lambda r: tuple(int(x) for x in r["version"].split(".")))
    with OUT.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
