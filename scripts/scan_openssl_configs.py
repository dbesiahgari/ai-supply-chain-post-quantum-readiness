"""Read OpenSSL configuration files from images whose default-hybrid status rests on a system or
standalone OpenSSL 3.5+ copy (review issue M2): does any config override the TLS groups?

Layers are streamed by digest from the registry (blob reads, no manifest GET: layer digests are
in data/raw/images/*.json) and only small text files are kept: any `openssl.cnf` or `*.cnf`
under etc/ssl, usr/lib/ssl, usr/local/ssl, etc/pki/tls, and crypto-policies back-end files.
Later layers replace earlier ones; whiteouts delete. Groups, Curves and -groups style settings
are extracted with the include chain left to the reader (included files are kept too).

Output: data/raw/image_openssl_configs.jsonl (one row per image: config files and every
Groups/Curves line found), resumable.
"""

import json
import re
import tarfile
from pathlib import Path

import pandas as pd

from image_scanner import open_layer
from registry import Registry

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "data" / "raw" / "image_openssl_configs.jsonl"
KEEP = re.compile(r"(^|/)openssl[^/]*\.cnf$|^(etc/ssl|usr/lib/ssl|usr/local/ssl|etc/pki/tls|usr/local/lib/ssl)/.*\.cnf$|"
                  r"^etc/crypto-policies/back-ends/opensslcnf\.config$|^etc/ssl/openssl\.cnf\.d/")
GROUPS = re.compile(r"^\s*(Groups|Curves|groups|curves|SignatureAlgorithms)\s*=\s*(.+)$", re.M)


def targets():
    levels = pd.read_csv(BUILD / "results" / "image_levels.csv")
    instances = pd.read_csv(BUILD / "results" / "image_instances.csv")
    instances = instances[~instances.pyca_cryptography]
    hybrid = instances[(instances.status == "default-hybrid") & (instances.family == "openssl")
                       & ~instances.path.str.contains("site-packages|dist-packages|/conda|/envs/|node_modules")]
    return sorted(set(hybrid.manifest_digest) & set(levels.manifest_digest.dropna()))


def main():
    wanted = set(targets())
    done = set()
    if OUT.exists():
        done = {json.loads(line)["manifest_digest"] for line in OUT.read_text().splitlines() if line}
    registry = Registry()
    for path in sorted((BUILD / "data" / "raw" / "images").glob("*.json")):
        record = json.loads(path.read_text())
        digest = record["manifest_digest"]
        if digest not in wanted or digest in done:
            continue
        files = {}
        for layer in record["layers"]:
            stream = registry.blob_stream(record["repository"], layer["digest"])
            reader = open_layer(stream.raw, layer["media_type"])
            with tarfile.open(fileobj=reader, mode="r|") as archive:
                for member in archive:
                    name = member.name.lstrip("./")
                    base = name.rsplit("/", 1)[-1]
                    if base.startswith(".wh."):
                        target = name.rsplit("/", 1)[0] + "/" + base[4:] if "/" in name else base[4:]
                        files.pop(target, None)
                        continue
                    if member.isfile() and member.size < 200_000 and KEEP.search(name):
                        handle = archive.extractfile(member)
                        files[name] = handle.read().decode("utf-8", "replace") if handle else ""
                    elif member.issym() and KEEP.search(name):
                        files[name] = f"symlink -> {member.linkname}"
        settings = []
        for name, text in files.items():
            for match in GROUPS.finditer(text):
                settings.append({"file": name, "key": match.group(1), "value": match.group(2).strip()})
        with OUT.open("a") as handle:
            handle.write(json.dumps({"repository": record["repository"], "manifest_digest": digest,
                                     "config_files": sorted(files), "group_settings": settings}) + "\n")
        print(record["repository"], len(files), settings[:3], flush=True)


if __name__ == "__main__":
    main()
