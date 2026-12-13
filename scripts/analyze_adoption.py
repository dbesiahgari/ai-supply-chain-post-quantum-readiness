"""Install-weighted migration time of the model-weight download client (innovation round 1, Idea 2).

Question: after a release that changes the download path, how many days pass until it makes up
50% and 90% of PyPI installs? Two releases:
  hf_xet 1.3.0           first release of the rustls/aws-lc-rs line, which offers X25519MLKEM768
                         by default (results/hfxet_versions.csv, results/hfxet_clienthello.csv)
  huggingface_hub 0.31.0 first release with hf_xet as a default dependency on x86-64 and ARM64
                         (results/hfhub_xet_dependency.csv)
A version counts as migrated when it is >= the threshold under PEP 440 ordering, so pre-releases
of the threshold (1.3.0rc0) do not count and later pre-releases (1.5.0rc0) do.

Measure: share(d) = installs of migrated versions over all installs in the 7 days ending on day
d (a ratio of sums; the window evens out the weekly cycle). t_p = first day on or after the
release date with share(d) >= p, in days after the release. We also report whether the share
stayed at or above p on every later day, and the share on the census day.

Uncertainty: a bootstrap by day. In each of B = 2,000 replicates (seed 9092), the 7 days of
every window are drawn with replacement and t_p is recomputed; the interval is the 2.5th and
97.5th percentiles. It reflects day-to-day noise only, not the biases of download counts as a
proxy for machines (CI reinstalls, mirrors, pinned environments that never reinstall).

Sensitivity: the same t_p from the installer split (pip only, uv only, without mirrors and
proxies), from data/raw/pypi_installs/per_day_by_installer_<project>.csv. Window length: the
same t_p with windows of 1, 14 and 28 days (docs/measurement-rules.md, section 9, item 1).

Input: data/raw/pypi_installs/ (scripts/fetch_pypi_installs.py)
Output: results/adoption_daily.csv, results/adoption.json
"""

import json
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd
from packaging.version import InvalidVersion, Version

BUILD = Path(__file__).resolve().parents[1]
RAW = BUILD / "data" / "raw" / "pypi_installs"
RESULTS = BUILD / "results"
WINDOW = 7
OTHER_WINDOWS = (1, 14, 28)  # docs/measurement-rules.md section 9, item 1: none, two and four weekly cycles
THRESHOLDS = (0.5, 0.9)
REPLICATES = 2000
SEED = 9092
CENSUS = date(2026, 12, 9)


def migrated(version, threshold):
    try:
        return Version(version) >= Version(threshold)
    except InvalidVersion:
        return False


def release_dates():
    hfxet = pd.read_csv(RESULTS / "hfxet_versions.csv").set_index("version")["uploaded"]
    hub = pd.read_csv(RESULTS / "hfhub_xet_dependency.csv", dtype=str)
    first_default = hub[hub.hf_xet_default_dependency == "True"].iloc[0]
    return {
        "hf-xet": {"threshold": "1.3.0", "released": hfxet["1.3.0"], "meaning": "offers X25519MLKEM768 by default"},
        "huggingface-hub": {"threshold": first_default.version, "released": first_default.uploaded,
                            "meaning": "installs hf_xet by default on x86-64 and ARM64"},
    }


def daily_counts(frame, days):
    """New and total installs per day on a complete calendar (missing days count 0)."""
    table = frame.groupby(["date", "new"])["count"].sum().unstack(fill_value=0).reindex(columns=[False, True], fill_value=0)
    table = table.reindex(days, fill_value=0)
    return table[True].to_numpy(float), table.sum(axis=1).to_numpy(float)


def window_share(new, total, window=WINDOW):
    kernel = np.ones(window)
    num = np.convolve(new, kernel)[: len(new)]
    den = np.convolve(total, kernel)[: len(total)]
    share = np.divide(num, den, out=np.full(len(new), np.nan), where=den > 0)
    share[: window - 1] = np.nan
    return share


def first_crossing(share, start, level):
    hits = np.nonzero(share[start:] >= level)[0]
    return int(hits[0]) if len(hits) else None


def sustained_crossing(share, start, level):
    below = np.nonzero(~(share[start:] >= level))[0]
    if len(below) == 0:
        return 0
    last_below = int(below[-1])
    return last_below + 1 if last_below + 1 < len(share) - start else None


def bootstrap(new, total, start, rng):
    n = len(new)
    out = {(level, kind): [] for level in THRESHOLDS for kind in ("first", "sustained")}
    for _ in range(REPLICATES):
        pick = rng.integers(0, WINDOW, size=(n, WINDOW))
        index = np.arange(n)[:, None] - (WINDOW - 1) + pick
        valid = np.arange(n) >= WINDOW - 1
        index = np.clip(index, 0, n - 1)
        share = np.where(valid, new[index].sum(1) / np.maximum(total[index].sum(1), 1), np.nan)
        for level in THRESHOLDS:
            out[(level, "first")].append(first_crossing(share, start, level))
            out[(level, "sustained")].append(sustained_crossing(share, start, level))
    return out


def summarise(new, total, days, released, rng, with_bootstrap=True):
    start = days.get_loc(pd.Timestamp(released))
    share = window_share(new, total)
    result = {"share_at_census": round(float(share[-1]), 4),
              "installs_in_census_week": int(total[-WINDOW:].sum())}
    boot = bootstrap(new, total, start, rng) if with_bootstrap else None
    for level in THRESHOLDS:
        for kind, finder in (("first", first_crossing), ("sustained", sustained_crossing)):
            key = f"t{int(level * 100)}_{kind}"
            days_to = finder(share, start, level)
            entry = {"days": days_to}
            if days_to is not None:
                reached = start + days_to
                entry["date"] = str(days[reached].date())
                entry["years"] = round(days_to / 365.25, 3)
                entry["lowest_share_after"] = round(float(np.nanmin(share[reached:])), 4)
            if boot is not None:
                draws = boot[(level, kind)]
                reached_draws = [d for d in draws if d is not None]
                entry["bootstrap_reached"] = f"{len(reached_draws)}/{len(draws)}"
                if reached_draws:
                    low, high = np.percentile(reached_draws, [2.5, 97.5])
                    entry["bootstrap_95ci_days"] = [int(round(low)), int(round(high))]
            result[key] = entry
    first50 = result["t50_first"]["days"]
    if first50 is not None and first50 > WINDOW:
        plateau = share[start + WINDOW:start + first50]
        result["share_range_day7_to_t50_first"] = [round(float(np.nanmin(plateau)), 4), round(float(np.nanmax(plateau)), 4)]
    return result, share


def main():
    rng = np.random.default_rng(SEED)
    targets = release_dates()
    out = {"window_days": WINDOW, "replicates": REPLICATES, "seed": SEED, "census": str(CENSUS),
           "source": "PyPI download dataset (Python Software Foundation, CC BY 4.0) via ClickPy, user play",
           "projects": {}}
    daily_rows = []
    for project, target in targets.items():
        versions = pd.read_csv(RAW / f"per_day_by_version_{project}.csv", parse_dates=["date"])
        totals = pd.read_csv(RAW / f"daily_totals_{project}.csv", parse_dates=["date"]).set_index("date")["count"]
        installers = pd.read_csv(RAW / f"per_day_by_installer_{project}.csv", parse_dates=["date"])
        days = pd.date_range(versions.date.min(), pd.Timestamp(CENSUS), freq="D")
        versions["new"] = versions.version.map(lambda v: migrated(v, target["threshold"]))
        new, total = daily_counts(versions, days)
        main_result, share = summarise(new, total, days, target["released"], rng)
        by_version_total = pd.Series(total, index=days)
        check = pd.concat([by_version_total.rename("by_version"), totals.rename("per_day")], axis=1).fillna(0)
        relative = (check.by_version - check.per_day).abs() / check.per_day.where(check.per_day > 0)
        sensitivity = {}
        installers["new"] = installers.new.astype(bool)
        systems = pd.read_csv(RAW / f"per_day_by_system_{project}.csv", parse_dates=["date"])
        systems["new"] = systems.new.astype(bool)
        parts = [(label, installers[installers.installer_group.isin(keep)]) for label, keep in
                 (("pip only", ["pip"]), ("uv only", ["uv"]), ("without mirrors and proxies", ["pip", "uv", "other"]))]
        parts.append(("Linux only", systems[systems.system_group == "Linux"]))
        for label, part in parts:
            s_new, s_total = daily_counts(part, days)
            result, _ = summarise(s_new, s_total, days, target["released"], rng, with_bootstrap=False)
            sensitivity[label] = {f"{key}_days": result[key]["days"] for key in
                                  ("t50_first", "t50_sustained", "t90_first", "t90_sustained")}
            sensitivity[label].update({
                                  "share_at_census": result["share_at_census"],
                                  "installs_share": round(float(s_total[-365:].sum() / total[-365:].sum()), 4)})
        start = days.get_loc(pd.Timestamp(target["released"]))
        windows = {}
        for window in OTHER_WINDOWS:
            other = window_share(new, total, window)
            windows[str(window)] = {f"t{int(level * 100)}_{kind}_days": finder(other, start, level)
                                    for level in THRESHOLDS
                                    for kind, finder in (("first", first_crossing), ("sustained", sustained_crossing))}
        installer_year = installers[installers.date > pd.Timestamp(CENSUS) - pd.Timedelta(days=365)]
        mix = (installer_year.groupby("installer_group")["count"].sum() / installer_year["count"].sum()).round(4).to_dict()
        out["projects"][project] = {
            **target, **main_result, "sensitivity": sensitivity, "window_sensitivity": windows,
            "installer_mix_last_365_days": mix,
            "first_day_in_data": str(days[0].date()), "days_in_data": len(days),
            "days_without_rows": int((total == 0).sum()),
            "installs_total": int(total.sum()),
            "days_version_sum_differs_from_daily_total": int((relative > 0).sum()),
            "max_relative_difference": round(float(relative.max()), 4),
        }
        for day, n_new, n_total, s in zip(days, new, total, share):
            daily_rows.append({"project": project, "date": day.date(), "migrated": int(n_new), "installs": int(n_total),
                               "share_7d": None if np.isnan(s) else round(float(s), 5)})
    pd.DataFrame(daily_rows).to_csv(RESULTS / "adoption_daily.csv", index=False)
    (RESULTS / "adoption.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
