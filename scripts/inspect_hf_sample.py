"""Stratified random sample of model repositories for content-level checks.

Strata: 30-day download tiers 0 | 1-9 | 10-99 | 100-999 | 1k-99,999 | >=100k.
400 repositories are drawn per stratum without replacement (seed 9092); the
census gives each stratum's population size, so design weights are exact.

For each sampled repository:
1. GET /api/models/<id>?blobs=true: per-file LFS SHA-256 object ids and Xet
   hashes (platform integrity, kind P);
2. the header of the first .safetensors file (two Range requests): which
   __metadata__ keys are present (names only, values are not kept);
3. every text-like file (hf_rules.TEXT_EXTENSIONS, excluding key and
   certificate files, which are never opened): the number of PEM private-key
   header lines. The matched text is never stored; repository and path of a
   hit go to private/ (git-ignored) so that the author can notify the owner.

Output: data/derived/hf_sample.csv
"""

import csv
import json
import random
import re
import struct
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
import requests

from hf_rules import KEY_FILE_PATTERN, TEXT_EXTENSIONS

BUILD = Path(__file__).resolve().parents[1]
DERIVED = BUILD / "data" / "derived"
PRIVATE = BUILD / "private"
SEED = 9092
PER_STRATUM = 400
TIER_BINS = [-1, 0, 9, 99, 999, 99999, np.inf]
TIER_LABELS = ["0", "1-9", "10-99", "100-999", "1k-99k", ">=100k"]
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----")
session = requests.Session()
session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0 (research measurement)"
pause_until = [0.0]


def get(url, headers=None, stream=False):
    for attempt in range(6):
        wait = pause_until[0] - time.time()
        if wait > 0:
            time.sleep(wait)
        try:
            response = session.get(url, headers=headers or {}, timeout=60, stream=stream)
        except requests.RequestException:
            time.sleep(10 * (attempt + 1))
            continue
        match = re.search(r"r=(\d+);t=(\d+)", response.headers.get("ratelimit", ""))
        if response.status_code == 429:
            pause_until[0] = time.time() + (int(match.group(2)) if match else 60) + 2
            continue
        if match and int(match.group(1)) < 30:
            pause_until[0] = time.time() + int(match.group(2)) + 1
        if response.status_code >= 500:
            time.sleep(10 * (attempt + 1))
            continue
        return response
    return None


def resolve_url(repo, path):
    return f"https://huggingface.co/{repo}/resolve/main/{urllib.parse.quote(path)}"


def safetensors_metadata_keys(repo, path):
    head = get(resolve_url(repo, path), {"Range": "bytes=0-7"})
    if head is None or head.status_code not in (200, 206) or len(head.content) < 8:
        return None
    length = struct.unpack("<Q", head.content[:8])[0]
    if length <= 0 or length > 100_000_000:
        return None
    body = get(resolve_url(repo, path), {"Range": f"bytes=8-{8 + length - 1}"})
    if body is None or body.status_code not in (200, 206):
        return None
    try:
        header = json.loads(body.content)
    except json.JSONDecodeError:
        return None
    return sorted((header.get("__metadata__") or {}).keys())


def inspect(row):
    repo = row["id"]
    out = {"id": repo, "tier": row["tier"], "fetch": "ok", "n_files": 0, "n_lfs": 0, "n_lfs_sha256": 0,
           "n_xet": 0, "safetensors_checked": "", "safetensors_metadata_keys": "", "n_text_files_scanned": 0,
           "pem_private_key_headers": 0, "n_key_or_cert_files_not_opened": 0}
    info = get(f"https://huggingface.co/api/models/{repo}?blobs=true")
    if info is None or info.status_code != 200:
        out["fetch"] = f"http_{info.status_code if info is not None else 'none'}"
        return out
    payload = info.json()
    siblings = payload.get("siblings") or []
    out["n_files"] = len(siblings)
    out["gated"] = payload.get("gated")
    for sibling in siblings:
        lfs = sibling.get("lfs") or {}
        if lfs:
            out["n_lfs"] += 1
            if re.fullmatch(r"[0-9a-f]{64}", lfs.get("sha256", "") or lfs.get("oid", "")):
                out["n_lfs_sha256"] += 1
        if sibling.get("xetHash") or (lfs and lfs.get("xetHash")):
            out["n_xet"] += 1
    if payload.get("gated"):
        out["fetch"] = "gated_metadata_only"
        return out
    safetensors = [s["rfilename"] for s in siblings if s["rfilename"].endswith(".safetensors")]
    if safetensors:
        keys = safetensors_metadata_keys(repo, safetensors[0])
        out["safetensors_checked"] = keys is not None
        out["safetensors_metadata_keys"] = "|".join(keys or [])
    hits = []
    for sibling in siblings:
        path = sibling["rfilename"]
        if KEY_FILE_PATTERN.search(path):
            out["n_key_or_cert_files_not_opened"] += 1
            continue
        if not TEXT_EXTENSIONS.search(path) or sibling.get("lfs"):
            continue
        response = get(resolve_url(repo, path))
        if response is None or response.status_code != 200:
            continue
        out["n_text_files_scanned"] += 1
        count = len(PRIVATE_KEY.findall(response.content))
        if count:
            out["pem_private_key_headers"] += count
            hits.append(path)
    if hits:
        PRIVATE.mkdir(exist_ok=True)
        with (PRIVATE / "hf_private_key_paths.jsonl").open("a") as handle:
            handle.write(json.dumps({"id": repo, "paths": hits}) + "\n")
    return out


def main():
    census = pd.read_csv(DERIVED / "hf_census_features.csv.gz", usecols=["id", "downloads_30d"])
    census["tier"] = pd.cut(census.downloads_30d, bins=TIER_BINS, labels=TIER_LABELS).astype(str)
    rng = random.Random(SEED)
    sample = []
    population = census.tier.value_counts().to_dict()
    for tier in TIER_LABELS:
        ids = sorted(census.loc[census.tier == tier, "id"])
        for model_id in rng.sample(ids, min(PER_STRATUM, len(ids))):
            sample.append({"id": model_id, "tier": tier})
    (DERIVED / "hf_sample_design.json").write_text(json.dumps(
        {"seed": SEED, "per_stratum": PER_STRATUM, "population": population}, indent=1))
    out_path = DERIVED / "hf_sample.csv"
    done = {r["id"] for r in csv.DictReader(out_path.open())} if out_path.exists() else set()
    todo = [r for r in sample if r["id"] not in done]
    fields = ["id", "tier", "fetch", "gated", "n_files", "n_lfs", "n_lfs_sha256", "n_xet", "safetensors_checked",
              "safetensors_metadata_keys", "n_text_files_scanned", "pem_private_key_headers",
              "n_key_or_cert_files_not_opened"]
    with out_path.open("a", newline="") as handle, ThreadPoolExecutor(max_workers=4) as pool:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        if not done:
            writer.writeheader()
        for count, result in enumerate(pool.map(inspect, todo), 1):
            writer.writerow(result)
            if count % 100 == 0:
                handle.flush()
                print("sample", count, flush=True)


if __name__ == "__main__":
    main()
