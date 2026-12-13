"""Fetch the image config (ENTRYPOINT, CMD, WORKDIR) of every scanned image (review issue M2).

One manifest GET by platform digest (logged to data/raw/registry_pull_log.jsonl like the scan)
and one config blob GET per image; no layer is read. Output: data/raw/image_configs.jsonl,
resumable. Run with nice and a timeout; 429 responses back off for 10 minutes.
"""

import json
from pathlib import Path

from registry import Registry

BUILD = Path(__file__).resolve().parents[1]
IMAGES = BUILD / "data" / "raw" / "images"
OUT = BUILD / "data" / "raw" / "image_configs.jsonl"


def main():
    done = set()
    if OUT.exists():
        done = {json.loads(line)["manifest_digest"] for line in OUT.read_text().splitlines() if line}
    registry = Registry()
    for path in sorted(IMAGES.glob("*.json")):
        record = json.loads(path.read_text())
        digest = record["manifest_digest"]
        if digest in done:
            continue
        manifest, _, remaining = registry.get_manifest(record["repository"], digest)
        config = registry.blob_json(record["repository"], manifest["config"]["digest"]).get("config") or {}
        with OUT.open("a") as handle:
            handle.write(json.dumps({"repository": record["repository"], "tag": record["tag"], "manifest_digest": digest,
                                     "config_digest": manifest["config"]["digest"], "entrypoint": config.get("Entrypoint"),
                                     "cmd": config.get("Cmd"), "workdir": config.get("WorkingDir"),
                                     "user": config.get("User")}) + "\n")
        print(record["repository"], remaining, flush=True)


if __name__ == "__main__":
    main()
