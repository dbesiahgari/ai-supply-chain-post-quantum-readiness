"""Scan every scannable row of data/image_sample.csv, one image at a time.

Skips images already scanned (a JSON with the same platform digest prefix
exists). Failures are logged to data/raw/image_scan_failures.jsonl and the
loop continues. Reads blobs as streams: nothing is unpacked to disk.
"""

import csv
import json
import time
import traceback
from pathlib import Path

from scan_image import scan_image

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "data" / "raw" / "images"
FAILURES = BUILD / "data" / "raw" / "image_scan_failures.jsonl"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader((BUILD / "data" / "image_sample.csv").open()))
    seen = set()
    for row in rows:
        digest = row["platform_digest"]
        if not digest or digest in seen:
            continue
        seen.add(digest)
        safe = row["repository"].replace("/", "__") + "__" + digest.split(":")[1][:16]
        existing = OUT / f"{safe}.json"
        if existing.exists() and json.loads(existing.read_text()).get("inventory", {}).get("scanner_version") == 4:
            continue
        started = time.time()
        try:
            record = scan_image(row["repository"], row["tag"], OUT, workers=6,
                                platform_digest=digest, index_digest=row["index_digest"] or None)
            print(json.dumps({"repository": row["repository"], "tag": row["tag"],
                              "gb": round(record.get("compressed_bytes", 0) / 1e9, 2),
                              "seconds": round(time.time() - started)}), flush=True)
        except Exception as error:
            with FAILURES.open("a") as handle:
                handle.write(json.dumps({"repository": row["repository"], "tag": row["tag"], "digest": digest,
                                         "error": repr(error), "trace": traceback.format_exc()[-1500:]}) + "\n")
            print("FAILED", row["repository"], row["tag"], repr(error), flush=True)


if __name__ == "__main__":
    main()
