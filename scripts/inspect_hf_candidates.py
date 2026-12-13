"""Open every signature candidate found by name in the census, and a seeded
random sample of 1,000 checksum candidates, and classify their content.

Files are fetched from https://huggingface.co/<repo>/resolve/main/<path> with a
Range header for the first 1 MiB (signature formats are far smaller; a
truncation flag is recorded). Gated or removed repositories are recorded as not
inspected. Key-or-certificate files are NEVER fetched.

Output: data/derived/hf_signature_inspection.csv, data/derived/hf_checksum_inspection.csv
"""

import csv
import random
import re
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from signature_formats import classify_signature_bytes, is_pq

BUILD = Path(__file__).resolve().parents[1]
DERIVED = BUILD / "data" / "derived"
RANGE_BYTES = 1024 * 1024
SEED = 9092
session = requests.Session()
session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0 (research measurement)"
_pause_until = [0.0]


def fetch(repo, path):
    url = f"https://huggingface.co/{repo}/resolve/main/{urllib.parse.quote(path)}"
    for attempt in range(6):
        wait = _pause_until[0] - time.time()
        if wait > 0:
            time.sleep(wait)
        try:
            response = session.get(url, headers={"Range": f"bytes=0-{RANGE_BYTES - 1}"}, timeout=60)
        except requests.RequestException as error:
            time.sleep(10 * (attempt + 1))
            last = repr(error)
            continue
        match = re.search(r"r=(\d+);t=(\d+)", response.headers.get("ratelimit", ""))
        if response.status_code == 429:
            reset = int(match.group(2)) if match else 60
            _pause_until[0] = time.time() + reset + 2
            continue
        if match and int(match.group(1)) < 30:
            _pause_until[0] = time.time() + int(match.group(2)) + 1
        if response.status_code in (401, 403):
            return None, "gated_or_forbidden"
        if response.status_code == 404:
            return None, "not_found"
        if response.status_code >= 500:
            time.sleep(10 * (attempt + 1))
            continue
        total = response.headers.get("content-range", "").split("/")[-1]
        truncated = total.isdigit() and int(total) > RANGE_BYTES
        return (response.content, truncated), "ok"
    return None, "failed"


def checksum_kind(data):
    text = data[:65536].decode("utf-8", "replace")
    lengths = [len(token) for token in re.findall(r"\b[0-9a-fA-F]{32,128}\b", text)]
    if not lengths:
        return "no_hex_digest"
    common = max(set(lengths), key=lengths.count)
    return {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}.get(common, f"hex{common}")


def inspect_signature(row):
    result, status = fetch(row["id"], row["path"])
    out = {"id": row["id"], "path": row["path"], "name_rule": row["kind"], "fetch": status,
           "confirmed": "", "format": "", "algorithm": "", "pq": "", "truncated": "", "has_tlog": ""}
    if result:
        data, truncated = result
        verdict = classify_signature_bytes(row["path"], data)
        out.update({"confirmed": verdict["confirmed"], "format": verdict["format"],
                    "algorithm": verdict.get("algorithm") or "", "pq": is_pq(verdict.get("algorithm")),
                    "truncated": truncated, "has_tlog": verdict.get("has_tlog", "")})
    return out


def inspect_checksum(row):
    result, status = fetch(row["id"], row["path"])
    out = {"id": row["id"], "path": row["path"], "name_rule": row["kind"], "fetch": status, "content_kind": ""}
    if result:
        out["content_kind"] = checksum_kind(result[0])
    return out


def run(rows, worker, out_path):
    done = set()
    if out_path.exists():
        done = {(r["id"], r["path"]) for r in csv.DictReader(out_path.open())}
    todo = [r for r in rows if (r["id"], r["path"]) not in done]
    print(out_path.name, "todo", len(todo), "done", len(done), flush=True)
    write_header = not out_path.exists()
    with out_path.open("a", newline="") as handle, ThreadPoolExecutor(max_workers=4) as pool:
        writer = None
        for count, result in enumerate(pool.map(worker, todo), 1):
            if writer is None:
                writer = csv.DictWriter(handle, fieldnames=list(result.keys()))
                if write_header:
                    writer.writeheader()
            writer.writerow(result)
            if count % 500 == 0:
                handle.flush()
                print(out_path.name, count, flush=True)


def main():
    candidates = list(csv.DictReader((DERIVED / "hf_census_candidate_files.csv").open()))
    signatures = [r for r in candidates if r["class"] == "signature"]
    checksums = [r for r in candidates if r["class"] == "checksum"]
    rng = random.Random(SEED)
    checksum_sample = rng.sample(checksums, 1000)
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    if which in ("all", "signatures"):
        run(signatures, inspect_signature, DERIVED / "hf_signature_inspection.csv")
    if which in ("all", "checksums"):
        run(checksum_sample, inspect_checksum, DERIVED / "hf_checksum_inspection.csv")


if __name__ == "__main__":
    main()
