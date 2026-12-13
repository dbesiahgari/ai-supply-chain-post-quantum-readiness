"""Is each sampled repository Xet-backed? (review issue H1)

The census listing does not carry Xet fields, so `has_xet` in the sample (from the listing's
siblings) is 0 for every repository and is not evidence either way. This script asks the Hub
API for `expand[]=xetEnabled` for every repository in the stratified sample
(data/derived/hf_sample.csv, 2,400 repositories, 400 per download tier). Read-only metadata
calls, paced on the Hub's `ratelimit` header like the census.

Output: data/derived/hf_sample_xet.csv (id, tier, http status, xetEnabled), resumable.
"""

import csv
import re
import time
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
SAMPLE = BUILD / "data" / "derived" / "hf_sample.csv"
OUT = BUILD / "data" / "derived" / "hf_sample_xet.csv"
USER_AGENT = "pq-ai-supply-chain-study/1.0 (research measurement; contact in README)"


def main():
    done = set()
    if OUT.exists():
        with OUT.open() as handle:
            done = {row["id"] for row in csv.DictReader(handle)}
    with SAMPLE.open() as handle:
        sample = list(csv.DictReader(handle))
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    new_file = not OUT.exists()
    with OUT.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["id", "tier", "status", "xet_enabled", "checked_utc"])
        if new_file:
            writer.writeheader()
        for row in sample:
            if row["id"] in done:
                continue
            while True:
                response = session.get(f"https://huggingface.co/api/models/{row['id']}",
                                       params={"expand[]": "xetEnabled"}, timeout=60)
                match = re.search(r"r=(\d+);t=(\d+)", response.headers.get("ratelimit") or "")
                remaining, reset = (int(match.group(1)), int(match.group(2))) if match else (None, None)
                if response.status_code == 429 or response.status_code >= 500:
                    time.sleep((reset or 60) + 5)
                    continue
                break
            value = response.json().get("xetEnabled") if response.status_code == 200 else ""
            writer.writerow({"id": row["id"], "tier": row["tier"], "status": response.status_code,
                             "xet_enabled": value, "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            handle.flush()
            if remaining is not None and remaining < 20:
                time.sleep((reset or 30) + 2)


if __name__ == "__main__":
    main()
