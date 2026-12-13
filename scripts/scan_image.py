"""Scan one Docker Hub image (linux/amd64) by digest and save its crypto inventory.

Usage: scan_image.py <repository> <tag> [--out data/raw/images]

Steps: resolve the tag to a digest (manifest GET, counted as a pull), pick the
linux/amd64 manifest from an index, read the image config, stream every layer
blob in parallel worker processes (layers are scanned independently and merged
in order with OCI whiteout rules), and record:

* image digest, platform manifest digest, config creation date, layer sizes;
* attestation manifests listed in the index (BuildKit provenance / SBOM);
* whether a cosign signature tag (sha256-<digest>.sig) exists (HEAD only);
* the inventory from image_scanner.

Private-key header paths are written to private/ (git-ignored), never to data/.
"""

import argparse
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from image_scanner import merge_layers, scan_layer
from registry import Registry

BUILD = Path(__file__).resolve().parents[1]
PRIVATE = BUILD / "private"


class _RawStream:
    """File-like wrapper over a requests streaming response."""

    def __init__(self, response):
        self.raw = response.raw
        self.raw.decode_content = False

    def read(self, size=-1):
        return self.raw.read(size)

    def readinto(self, buffer):
        data = self.raw.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def readable(self):
        return True


def scan_one_layer(arguments):
    repository, digest, media_type = arguments
    registry = Registry()
    for attempt in range(4):
        try:
            response = registry.blob_stream(repository, digest)
            return scan_layer(_RawStream(response), media_type)
        except Exception as error:  # network resets on multi-GB blobs: retry from the start
            last_error = error
            time.sleep(15 * (attempt + 1))
    raise RuntimeError(f"layer {digest} failed: {last_error}")


def pick_platform(index):
    for entry in index.get("manifests", []):
        platform = entry.get("platform", {})
        if platform.get("os") == "linux" and platform.get("architecture") == "amd64":
            return entry
    return None


def attestation_entries(index):
    entries = []
    for entry in index.get("manifests", []):
        annotations = entry.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            entries.append({"digest": entry["digest"], "for": annotations.get("vnd.docker.reference.digest")})
    return entries


def scan_image(repository, tag, out_dir, workers=4, platform_digest=None, index_digest=None):
    """Scan an image. With platform_digest (from the Hub tags API) only ONE manifest GET is used."""
    registry = Registry()
    started = time.time()
    record = {"repository": repository, "tag": tag,
              "scanned_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if platform_digest:
        manifest, manifest_digest, remaining = registry.get_manifest(repository, platform_digest)
        top_digest = index_digest or manifest_digest
        record.update({"index_digest": top_digest, "ratelimit_remaining_after": remaining,
                       "attestations": None})
        top = {}
    else:
        top, top_digest, remaining = registry.get_manifest(repository, tag)
        record.update({"index_digest": top_digest, "top_media_type": top.get("mediaType"),
                       "ratelimit_remaining_after": remaining})
    if not platform_digest and "manifests" in top:
        entry = pick_platform(top)
        if entry is None:
            record["error"] = "no linux/amd64 manifest"
            return record
        record["attestations"] = attestation_entries(top)
        manifest, manifest_digest, _ = registry.get_manifest(repository, entry["digest"])
    elif not platform_digest:
        manifest, manifest_digest = top, top_digest
        record["attestations"] = []
    record["manifest_digest"] = manifest_digest
    config = registry.blob_json(repository, manifest["config"]["digest"])
    record["config_created"] = config.get("created")
    record["env"] = [e for e in (config.get("config") or {}).get("Env", []) if e.split("=")[0] in (
        "PATH", "PYTHON_VERSION", "CUDA_VERSION", "PYTORCH_VERSION", "TF_VERSION", "NODE_VERSION",
        "JAVA_VERSION", "GOLANG_VERSION", "OPENSSL_VERSION", "GODEBUG")]
    layers = manifest["layers"]
    record["layers"] = [{"digest": l["digest"], "size": l["size"], "media_type": l["mediaType"]} for l in layers]
    record["compressed_bytes"] = sum(l["size"] for l in layers)
    signature_tag = top_digest.replace(":", "-") + ".sig"
    status, _, _ = registry.head_manifest(repository, signature_tag)
    record["cosign_signature_tag_present"] = status == 200
    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(scan_one_layer, [(repository, l["digest"], l["mediaType"]) for l in layers]))
    inventory = merge_layers(results)
    private_paths = inventory.pop("private_key_paths")
    record["inventory"] = inventory
    record["scan_seconds"] = round(time.time() - started, 1)
    safe = repository.replace("/", "__") + "__" + manifest_digest.split(":")[1][:16]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{safe}.json").write_text(json.dumps(record, indent=1))
    if private_paths:
        PRIVATE.mkdir(exist_ok=True)
        with (PRIVATE / "image_private_key_paths.jsonl").open("a") as handle:
            handle.write(json.dumps({"repository": repository, "manifest_digest": manifest_digest,
                                     "paths": private_paths}) + "\n")
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("repository")
    parser.add_argument("tag")
    parser.add_argument("--out", default=str(BUILD / "data" / "raw" / "images"))
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--platform-digest")
    parser.add_argument("--index-digest")
    args = parser.parse_args()
    record = scan_image(args.repository, args.tag, Path(args.out), args.workers,
                        args.platform_digest, args.index_digest)
    summary = {k: record.get(k) for k in ("repository", "tag", "manifest_digest", "compressed_bytes", "scan_seconds", "error")}
    print(json.dumps(summary))


if __name__ == "__main__":
    sys.exit(main())
