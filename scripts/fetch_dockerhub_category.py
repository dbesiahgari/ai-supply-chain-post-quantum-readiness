"""Frame of Docker Hub repositories in the "Machine learning & AI" category.

Uses the public Docker Hub search API (hub.docker.com/api/search/v4), which is
the API behind the Docker Hub web search. This does not pull any image and does
not count against the registry pull rate limit. Pages are saved raw under
data/raw/dockerhub_category/.
"""

import json
import time
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
OUT_DIR = BUILD / "data" / "raw" / "dockerhub_category"
URL = "https://hub.docker.com/api/search/v4"
PAGE_SIZE = 100


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0"
    offset = 0
    all_results = []
    total = None
    while total is None or offset < total:
        params = {
            "query": "", "categories": "machine-learning-and-ai",
            "size": PAGE_SIZE, "from": offset,
            "sort": "pull_count", "order": "desc",
        }
        response = session.get(URL, params=params, timeout=60)
        if response.status_code == 429:
            time.sleep(60)
            continue
        if response.status_code == 403 and offset >= 1000:
            # The search API serves at most the first 1,000 results of a query
            # (observed 2026-12-09: from=1000 returns HTTP 403).
            break
        response.raise_for_status()
        payload = response.json()
        total = payload["total"]
        results = payload["results"]
        if not results:
            break
        all_results.extend(results)
        offset += len(results)
        time.sleep(1.0)
    meta = {
        "accessed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_reported": total,
        "fetched": len(all_results),
        "note": "search API serves only the first 1,000 results (from>=1000 returns 403)",
        "query": {"categories": "machine-learning-and-ai", "sort": "pull_count"},
    }
    (OUT_DIR / "category_results.json").write_text(json.dumps(all_results))
    (OUT_DIR / "meta.json").write_text(json.dumps(meta, indent=1))
    print(meta)


if __name__ == "__main__":
    main()
