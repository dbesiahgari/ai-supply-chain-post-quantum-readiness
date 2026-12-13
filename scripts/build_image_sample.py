"""Draw the container image sample (seeded) and save it to data/image_sample.csv.

Frame A (cross-section): the 1,000 most-pulled repositories that Docker Hub's
search API lists under the "Machine learning & AI" category (the API serves at
most 1,000 results). Stratum A1 = ranks 1-100 (all). Stratum A2 = a simple
random sample of 60 repositories from ranks 101-1,000 (seed 9092). For each
repository the tag is `latest` when it has a linux/amd64 image, otherwise the
most recently pushed tag that has one.

Frame B (history): ten named repositories that publish ML framework or model
serving images. For each, release-like tags (see RELEASE_EXCLUDE) are grouped by
half-year of their linux/amd64 push date from 2024H1 to 2026H2, and one tag per
half-year is drawn uniformly at random (seed 9092).

Only the Docker Hub web API (hub.docker.com/v2) is used here; no image is pulled.
"""

import csv
import json
import random
import re
import time
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
RAW = BUILD / "data" / "raw"
SEED = 9092
FRAME_B = [
    "pytorch/pytorch", "tensorflow/tensorflow", "tensorflow/serving", "vllm/vllm-openai",
    "ollama/ollama", "lmsysorg/sglang", "huggingface/transformers-pytorch-gpu",
    "openvino/model_server", "rocm/pytorch", "nvidia/cuda",
]
RELEASE_EXCLUDE = re.compile(r"nightly|(?:^|[-_.\d])rc\d*(?:$|[-_.])|alpha|beta|(?:^|[-_.\d])dev\d*(?:$|[-_.])|(?:^|[-_.])test|"
                             r"(?:^|[-_.])ci(?:$|[-_.])|snapshot|preview|^sha-|^[0-9a-f]{7,40}$|"
                             r"\.sig$|\.att$|\.sbom$|^sha256-", re.IGNORECASE)
HALF_YEARS = [f"{year}H{half}" for year in (2024, 2025, 2026) for half in (1, 2)]

session = requests.Session()
session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0"


def hub_get(url, params=None):
    for attempt in range(8):
        response = session.get(url, params=params, timeout=60)
        if response.status_code == 429:
            time.sleep(60)
            continue
        if response.status_code == 404:
            return None
        if response.status_code == 403 and "page=" in response.url and "page=1&" not in response.url:
            # The tags API serves at most 10 pages (1,000 tags) per listing (observed 2026-12-09).
            return {"results": [], "next": None, "truncated": True}
        if response.status_code >= 500:
            time.sleep(10 * (attempt + 1))
            continue
        response.raise_for_status()
        time.sleep(0.5)
        return response.json()
    raise RuntimeError(url)


def amd64_image(tag):
    for image in tag.get("images") or []:
        if image.get("os") == "linux" and image.get("architecture") == "amd64" and image.get("digest"):
            return image
    return None


def list_tags(repository, cache_dir):
    cache = cache_dir / (repository.replace("/", "__") + ".json")
    if cache.exists():
        return json.loads(cache.read_text())
    tags = []
    url = f"https://hub.docker.com/v2/repositories/{repository}/tags"
    params = {"page_size": 100, "ordering": "last_updated"}
    while url:
        payload = hub_get(url, params)
        if payload is None:
            break
        tags.extend(payload.get("results", []))
        if payload.get("truncated"):
            tags.append({"_listing_truncated_after": len(tags)})
        url, params = payload.get("next"), None
    cache.write_text(json.dumps(tags))
    return tags


def row(frame, stratum, rank, repository, tag, image, extra=""):
    return {
        "frame": frame, "stratum": stratum, "pull_rank": rank, "repository": repository,
        "tag": tag["name"] if tag else "", "index_digest": tag.get("digest", "") if tag else "",
        "platform_digest": image["digest"] if image else "",
        "pushed": (image or {}).get("last_pushed") or (tag or {}).get("tag_last_pushed", ""),
        "size_bytes": (image or {}).get("size", ""), "note": extra,
    }


def current_tag(repository):
    latest = hub_get(f"https://hub.docker.com/v2/repositories/{repository}/tags/latest")
    if latest and amd64_image(latest):
        return latest, amd64_image(latest), "latest"
    payload = hub_get(f"https://hub.docker.com/v2/repositories/{repository}/tags",
                      {"page_size": 100, "ordering": "last_updated"})
    for tag in (payload or {}).get("results", []):
        image = amd64_image(tag)
        if image and not tag["name"].endswith((".sig", ".att", ".sbom")):
            return tag, image, "most recent amd64 tag"
    return None, None, "no linux/amd64 image"


def main():
    rng = random.Random(SEED)
    category = json.loads((RAW / "dockerhub_category" / "category_results.json").read_text())
    ranked = [entry["id"] for entry in category]
    rows = []
    stratum_a2 = sorted(rng.sample(range(100, len(ranked)), 60))
    for rank_index in list(range(100)) + stratum_a2:
        repository = ranked[rank_index]
        if "/" not in repository:
            repository = "library/" + repository
        tag, image, note = current_tag(repository)
        rows.append(row("A", "A1" if rank_index < 100 else "A2", rank_index + 1, repository, tag, image, note))
    cache_dir = RAW / "dockerhub_tags"
    cache_dir.mkdir(parents=True, exist_ok=True)
    coverage = []
    for repository in FRAME_B:
        tags = list_tags(repository, cache_dir)
        by_period = {}
        truncated = any("_listing_truncated_after" in tag for tag in tags)
        tags = [tag for tag in tags if "name" in tag]
        oldest = min((t.get("tag_last_pushed") or "9999") for t in tags) if tags else ""
        coverage.append({"repository": repository, "tags_listed": len(tags), "listing_truncated": truncated,
                         "oldest_listed_push": oldest})
        for tag in tags:
            image = amd64_image(tag)
            if not image or RELEASE_EXCLUDE.search(tag["name"]):
                continue
            pushed = image.get("last_pushed") or tag.get("tag_last_pushed") or ""
            if len(pushed) < 7:
                continue
            year, month = int(pushed[:4]), int(pushed[5:7])
            period = f"{year}H{1 if month <= 6 else 2}"
            if period in HALF_YEARS:
                by_period.setdefault(period, []).append((tag, image))
        for period in HALF_YEARS:
            candidates = sorted(by_period.get(period, []), key=lambda pair: pair[0]["name"])
            if not candidates:
                rows.append(row("B", period, "", repository, None, None, "no release-like amd64 tag in period"))
                continue
            tag, image = rng.choice(candidates)
            rows.append(row("B", period, "", repository, tag, image, f"{len(candidates)} candidates"))
    out = BUILD / "data" / "image_sample.csv"
    with out.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    (BUILD / "data" / "image_sample_tag_coverage.json").write_text(json.dumps(coverage, indent=1))
    print(len(rows), "rows;", sum(1 for r in rows if r["platform_digest"]), "scannable")


if __name__ == "__main__":
    main()
