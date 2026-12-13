"""Turn the raw Hub census pages into one feature row per model repository.

Input: data/raw/hf_census/page_*.json.gz (fetch_hf_census.py).
Output: data/derived/hf_census_features.csv.gz and
        data/derived/hf_census_candidate_files.csv (every signature, checksum and
        key-or-certificate file name found, for deep inspection).

Population rule: public models with createdAt before the census start time
recorded in state.json. Duplicate ids (a page boundary can repeat a model when
the listing shifts) are kept once.
"""

import csv
import gzip
import io
import json
from pathlib import Path

from hf_rules import KEY_FILE_PATTERN, classify_checksum, classify_signature, file_formats, FORMAT_PATTERNS

BUILD = Path(__file__).resolve().parents[1]
RAW = BUILD / "data" / "raw" / "hf_census"
DERIVED = BUILD / "data" / "derived"
FORMAT_NAMES = [name for name, _ in FORMAT_PATTERNS]


def licence_of(tags):
    for tag in tags or []:
        if tag.startswith("license:"):
            return tag.split(":", 1)[1]
    return ""


def main():
    DERIVED.mkdir(parents=True, exist_ok=True)
    state = json.loads((RAW / "state.json").read_text())
    cutoff = state["started_utc"]
    seen = set()
    fields = ["id", "author", "created_at", "last_modified", "downloads_30d", "downloads_all_time", "likes",
              "library", "pipeline_tag", "licence", "gated", "n_files", "n_signature_candidates",
              "n_checksum_candidates", "n_key_or_cert_files"] + [f"fmt_{name}" for name in FORMAT_NAMES]
    candidate_rows = []
    counts = {"pages": 0, "listed": 0, "kept": 0, "after_cutoff": 0, "duplicates": 0}
    # mtime=0 and no stored file name, so a rebuild gives the same .gz bytes (review issue M5d).
    with io.TextIOWrapper(gzip.GzipFile(filename="", mode="wb", mtime=0, compresslevel=6,
                                        fileobj=open(DERIVED / "hf_census_features.csv.gz", "wb")), newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for page in sorted(RAW.glob("page_*.json.gz")):
            counts["pages"] += 1
            for model in json.load(gzip.open(page, "rt")):
                counts["listed"] += 1
                model_id = model["id"]
                if model_id in seen:
                    counts["duplicates"] += 1
                    continue
                seen.add(model_id)
                created = (model.get("createdAt") or "")[:19] + "Z"
                if created > cutoff:
                    counts["after_cutoff"] += 1
                    continue
                paths = [sibling["rfilename"] for sibling in model.get("siblings") or []]
                signatures = [(p, classify_signature(p)) for p in paths if classify_signature(p)]
                checksums = [(p, classify_checksum(p)) for p in paths if classify_checksum(p)]
                keys = [p for p in paths if KEY_FILE_PATTERN.search(p)]
                for path, kind in signatures:
                    candidate_rows.append({"id": model_id, "path": path, "class": "signature", "kind": kind})
                for path, kind in checksums:
                    candidate_rows.append({"id": model_id, "path": path, "class": "checksum", "kind": kind})
                for path in keys:
                    candidate_rows.append({"id": model_id, "path": path, "class": "key_or_cert", "kind": "by_name"})
                formats = file_formats(paths)
                row = {
                    "id": model_id, "author": model_id.split("/")[0] if "/" in model_id else "",
                    "created_at": created, "last_modified": model.get("lastModified", ""),
                    "downloads_30d": model.get("downloads", 0), "downloads_all_time": model.get("downloadsAllTime", ""),
                    "likes": model.get("likes", 0), "library": model.get("library_name") or "",
                    "pipeline_tag": model.get("pipeline_tag") or "", "licence": licence_of(model.get("tags")),
                    "gated": model.get("gated"), "n_files": len(paths),
                    "n_signature_candidates": len(signatures), "n_checksum_candidates": len(checksums),
                    "n_key_or_cert_files": len(keys),
                }
                row.update({f"fmt_{name}": int(name in formats) for name in FORMAT_NAMES})
                writer.writerow(row)
                counts["kept"] += 1
    with (DERIVED / "hf_census_candidate_files.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["id", "path", "class", "kind"])
        writer.writeheader()
        writer.writerows(candidate_rows)
    counts["cutoff_utc"] = cutoff
    counts["candidate_files"] = len(candidate_rows)
    (DERIVED / "hf_census_counts.json").write_text(json.dumps(counts, indent=1))
    print(counts)


if __name__ == "__main__":
    main()
