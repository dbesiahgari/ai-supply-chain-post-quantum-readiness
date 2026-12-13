"""Fetch a seeded audit sample of real signature candidates for manual labelling (review issue M4).

Draws 100 confirmed and 100 rejected candidates (seed 9092) among those fetched in the census
inspection, downloads each file again from the Hub (public resolve URL), and writes a compact
byte-level summary for a labeller who does not see the classifier's verdict: size, first bytes
in hex, a printable prefix and, for JSON, the top-level keys. Files are not kept.

Output: data/derived/hf_audit_sample.csv (summaries, classifier verdict in a separate column
the labeller is not shown) and data/derived/hf_audit_blind.txt (what the labeller reads).
"""

import csv
import json
import random
from pathlib import Path
from urllib.parse import quote

import pandas as pd
import requests

BUILD = Path(__file__).resolve().parents[1]
SEED = 9092


def summary(data):
    text = data[:400].decode("utf-8", "replace")
    keys = ""
    try:
        parsed = json.loads(data.decode("utf-8"))
        if isinstance(parsed, dict):
            keys = ",".join(list(parsed)[:8])
            if "mediaType" in parsed:
                keys += f" mediaType={parsed['mediaType']}"
        elif isinstance(parsed, list):
            keys = f"list[{len(parsed)}]"
    except (ValueError, UnicodeDecodeError):
        pass
    printable = "".join(c if c.isprintable() else "." for c in text[:160])
    return {"size": len(data), "head_hex": data[:24].hex(), "printable": printable, "json_keys": keys}


def main():
    inspection = pd.read_csv(BUILD / "data" / "derived" / "hf_signature_inspection.csv")
    fetched = inspection[inspection.fetch == "ok"]
    rng = random.Random(SEED)
    confirmed = fetched[fetched.confirmed == True].index.tolist()  # noqa: E712
    rejected = fetched[fetched.confirmed == False].index.tolist()  # noqa: E712
    picks = [("confirmed", i) for i in rng.sample(confirmed, 100)] + [("rejected", i) for i in rng.sample(rejected, 100)]
    rng.shuffle(picks)
    session = requests.Session()
    session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0 (research measurement)"
    rows, blind = [], []
    for number, (verdict, index) in enumerate(picks, start=1):
        row = inspection.loc[index]
        url = f"https://huggingface.co/{row.id}/resolve/main/{quote(row.path)}"
        response = session.get(url, timeout=120, headers={"Range": "bytes=0-65535"})
        data = response.content if response.status_code in (200, 206) else b""
        info = summary(data)
        rows.append({"n": number, "id": row.id, "path": row.path, "http": response.status_code,
                     "classifier_confirmed": verdict == "confirmed", "classifier_format": row.format,
                     "classifier_algorithm": row.algorithm, **info})
        blind.append(f"#{number} {row.path.rsplit('/', 1)[-1][:60]} size={info['size']} hex={info['head_hex']} "
                     f"keys={info['json_keys'][:80]} text={info['printable'][:110]}")
    with (BUILD / "data" / "derived" / "hf_audit_sample.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (BUILD / "data" / "derived" / "hf_audit_blind.txt").write_text("\n".join(blind) + "\n")


if __name__ == "__main__":
    main()
