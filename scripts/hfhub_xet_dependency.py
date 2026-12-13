"""When did installing huggingface_hub start to pull in hf_xet? (review issue H1)

Reads PyPI metadata (requires_dist) for every final huggingface_hub minor release from 0.29.0
and records whether hf-xet is a default dependency (environment marker on platform_machine,
not only an extra). Output: results/hfhub_xet_dependency.csv.
"""

import csv
import re
from pathlib import Path

import requests

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "results" / "hfhub_xet_dependency.csv"


def key(version):
    return tuple(int(x) for x in version.split("."))


def main():
    meta = requests.get("https://pypi.org/pypi/huggingface-hub/json", timeout=60).json()
    versions = sorted((v for v, f in meta["releases"].items() if f and re.match(r"^\d+\.\d+\.0$", v) and key(v) >= (0, 29, 0)), key=key)
    rows = []
    for version in versions:
        info = requests.get(f"https://pypi.org/pypi/huggingface-hub/{version}/json", timeout=60).json()["info"]
        xet = [r for r in (info.get("requires_dist") or []) if r.lower().startswith("hf-xet")]
        default = [r for r in xet if "extra ==" not in r]
        rows.append({"version": version, "uploaded": min(f["upload_time"] for f in meta["releases"][version])[:10],
                     "hf_xet_default_dependency": bool(default), "requirement": default[0].split(";")[0] if default else "",
                     "markers": default[0].split(";", 1)[1].strip() if default else "",
                     "extra_only": bool(xet and not default)})
        print(rows[-1])
    with OUT.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
