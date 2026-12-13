"""Census of public Hugging Face model repositories (metadata and file names).

Walks GET https://huggingface.co/api/models sorted by creation time (ascending),
1,000 models per page, following the cursor in the Link header. Each page is
saved gzip-compressed under data/raw/hf_census/. The run is resumable: the last
cursor is kept in data/raw/hf_census/state.json.

Rate limits: the Hub returns `ratelimit: "api";r=<remaining>;t=<seconds>` and a
fixed window of 500 requests per 300 s. We sleep when fewer than 20 requests
remain in the window, and back off on HTTP 429 or 5xx.

Only public metadata is requested. No file contents are downloaded here.
"""

import gzip
import json
import re
import sys
import time
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
OUT_DIR = BUILD / "data" / "raw" / "hf_census"
STATE = OUT_DIR / "state.json"
FIELDS = [
    "siblings", "downloads", "downloadsAllTime", "createdAt", "lastModified",
    "tags", "library_name", "gated", "likes", "pipeline_tag",
]
FIRST_URL = (
    "https://huggingface.co/api/models?limit=1000&sort=createdAt&direction=1&"
    + "&".join(f"expand[]={field}" for field in FIELDS)
)
USER_AGENT = "pq-ai-supply-chain-study/1.0 (research measurement; contact in README)"


def parse_ratelimit(header_value):
    match = re.search(r"r=(\d+);t=(\d+)", header_value or "")
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2))


def next_link(link_header):
    match = re.search(r'<([^>]+)>;\s*rel="next"', link_header or "")
    return match.group(1) if match else None


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if STATE.exists():
        state = json.loads(STATE.read_text())
    else:
        state = {
            "next_url": FIRST_URL,
            "page": 0,
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "models": 0,
        }
        STATE.write_text(json.dumps(state, indent=1))
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    while state["next_url"]:
        try:
            response = session.get(state["next_url"], timeout=120)
        except requests.RequestException as error:
            print("network error, retry in 30 s:", error, flush=True)
            time.sleep(30)
            continue
        remaining, reset_seconds = parse_ratelimit(response.headers.get("ratelimit"))
        if response.status_code == 429 or response.status_code >= 500:
            wait = (reset_seconds or 60) + 5
            print(f"HTTP {response.status_code}, sleeping {wait} s", flush=True)
            time.sleep(wait)
            continue
        response.raise_for_status()
        models = response.json()
        page_path = OUT_DIR / f"page_{state['page']:05d}.json.gz"
        with gzip.open(page_path, "wt", encoding="utf-8") as handle:
            json.dump(models, handle)
        state["page"] += 1
        state["models"] += len(models)
        state["next_url"] = next_link(response.headers.get("link"))
        state["last_created"] = models[-1]["createdAt"] if models else state.get("last_created")
        if not state["next_url"]:
            state["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        STATE.write_text(json.dumps(state, indent=1))
        if state["page"] % 50 == 0:
            print(f"page {state['page']} models {state['models']} last {state['last_created']}", flush=True)
        if remaining is not None and remaining < 20:
            time.sleep((reset_seconds or 30) + 2)
    print("done", state, flush=True)


if __name__ == "__main__":
    sys.exit(main())
