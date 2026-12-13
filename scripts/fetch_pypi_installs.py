"""Daily PyPI installs per version of hf-xet and huggingface-hub (innovation round 1, Idea 2).

Source: PyPI's public download dataset (bigquery-public-data.pypi.file_downloads, Python
Software Foundation, CC BY 4.0, https://docs.pypi.org/api/bigquery/), read through ClickPy,
ClickHouse's public copy of that dataset, with its documented anonymous `play` user
(https://clickhouse.com/docs/chdb/guides/query-remote-clickhouse). No BigQuery account is used.
This is a public statistics service, not a server in the study: no Hugging Face, Docker Hub or
CDN server is contacted.

Writes data/raw/pypi_installs/:
  per_day_by_version_<project>.csv    date, version, count (all installers)
  per_day_by_installer_<project>.csv  date, installer group, new (version >= threshold), count
  per_day_by_system_<project>.csv     date, Linux or other operating system, new, count
  daily_totals_<project>.csv          date, count from the per-day table (a cross-check)
  manifest.json                       queries, time run, rows and SHA-256 of each file

The service returns at most about 65,000 rows per query and cuts the rest without an error
(its quota note: "result sets may therefore be incomplete"), so the per-version table, the only
large one, is read one calendar month at a time; every query stops the run if it comes back
with 60,000 rows or more. scripts/analyze_adoption.py checks each file's daily sums against the
per-day table. About 56 queries in all, counted in manifest.json (the service allows 200 an hour).

The installer file groups the installer column into pip, uv, mirror (bandersnatch, devpi,
Nexus, Artifactory: mirrors and proxies) and other, and splits versions at the threshold of
scripts/analyze_adoption.py, computed here from the version list so the server only filters.
"""

import hashlib
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import requests
from packaging.version import InvalidVersion, Version

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "data" / "raw" / "pypi_installs"
ENDPOINT = "https://sql-clickhouse.clickhouse.com/"
USER = "play"
START = {"hf-xet": "2025-01-01", "huggingface-hub": "2025-01-01"}
END = "2026-12-09"  # census day (results/hf_numbers.json)
THRESHOLD = {"hf-xet": "1.3.0", "huggingface-hub": "0.31.0"}
MIRRORS = ("bandersnatch", "devpi", "Nexus", "Artifactory")


QUERIES = []


def run(query):
    QUERIES.append(query)
    response = requests.post(ENDPOINT, params={"user": USER}, data=query.encode(), timeout=120)
    response.raise_for_status()
    return response.text


def months(start, end):
    first = date.fromisoformat(start).replace(day=1)
    last = date.fromisoformat(end)
    while first <= last:
        following = (first.replace(day=28) + timedelta(days=4)).replace(day=1)
        yield max(first, date.fromisoformat(start)), min(following - timedelta(days=1), last)
        first = following


def csv_body(text):
    lines = text.splitlines()
    return lines[0], lines[1:]


def at_or_above(version, threshold):
    try:
        return Version(version) >= Version(threshold)
    except InvalidVersion:
        return False


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {"source": "PyPI download dataset (CC BY 4.0) via ClickPy, user play", "endpoint": ENDPOINT,
                "run_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": {}}
    for project in ("hf-xet", "huggingface-hub"):
        where = f"project = '{project}' AND date >= '{START[project]}' AND date <= '{END}'"
        versions = run("SELECT DISTINCT version FROM pypi.pypi_downloads_per_day_by_version "
                       f"WHERE {where} FORMAT TSV").split()
        new = sorted(v for v in versions if at_or_above(v, THRESHOLD[project]))
        new_list = ", ".join("'" + v.replace("'", "") + "'" for v in new) or "''"
        mirrors = ", ".join(f"'{m}'" for m in MIRRORS)
        templates = {
            f"per_day_by_version_{project}.csv":
                "SELECT date, version, sum(count) AS count FROM pypi.pypi_downloads_per_day_by_version "
                "WHERE {where} GROUP BY date, version ORDER BY date, version FORMAT CSVWithNames",
            f"per_day_by_installer_{project}.csv":
                "SELECT date, multiIf(installer = 'pip', 'pip', installer = 'uv', 'uv', "
                f"installer IN ({mirrors}), 'mirror', 'other') AS installer_group, "
                f"version IN ({new_list}) AS new, sum(count) AS count "
                "FROM pypi.pypi_downloads_per_day_by_version_by_installer_by_type "
                "WHERE {where} GROUP BY date, installer_group, new ORDER BY date, installer_group, new FORMAT CSVWithNames",
            f"per_day_by_system_{project}.csv":
                "SELECT date, if(system = 'Linux', 'Linux', 'other') AS system_group, "
                f"version IN ({new_list}) AS new, sum(count) AS count "
                "FROM pypi.pypi_downloads_per_day_by_version_by_system "
                "WHERE {where} GROUP BY date, system_group, new ORDER BY date, system_group, new FORMAT CSVWithNames",
            f"daily_totals_{project}.csv":
                "SELECT date, sum(count) AS count FROM pypi.pypi_downloads_per_day "
                "WHERE {where} GROUP BY date ORDER BY date FORMAT CSVWithNames",
        }
        for name, template in templates.items():
            header, body = None, []
            spans = list(months(START[project], END)) if name.startswith("per_day_by_version") else [(START[project], END)]
            for first, last in spans:
                month_where = f"project = '{project}' AND date >= '{first}' AND date <= '{last}'"
                header, lines = csv_body(run(template.replace("{where}", month_where)))
                if len(lines) >= 60000:
                    raise RuntimeError(f"{name} {first}: {len(lines)} rows, near the service's row cap")
                body += lines
            text = "\n".join([header] + body) + "\n"
            (OUT / name).write_text(text)
            manifest["files"][name] = {"query": template, "queries": len(spans), "dates": f"{START[project]} to {END}",
                                       "rows": len(body), "sha256": hashlib.sha256(text.encode()).hexdigest()}
            print(name, len(body))
    manifest["queries_total"] = len(QUERIES)
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print("queries", len(QUERIES))


if __name__ == "__main__":
    main()
