"""Measures added after the independent review (issues H1 and M2). Reads only released files.

H1, model-download client. For each scanned image: does it ship huggingface_hub, and does it
ship hf_xet? hf_xet builds are matched to releases by their rustls version and provider
(results/hfxet_versions.csv); the key exchange each release offers was measured in the local
lab (results/hfxet_clienthello.csv). Model files on Xet-backed repositories are downloaded by
hf_xet when it is installed (huggingface_hub/file_download.py, `is_xet_available()`); Hub API
metadata calls always go through Python's HTTP stack and therefore Python's ssl module.

M2, sensitivity of the transport level. The A1 count of images with any default-hybrid stack
(T2 or T3) is recomputed without Go binaries, without copies inside Python packages, without
both, and without rustls (hf_xet showed that a rustls/aws-lc-rs build can offer X25519MLKEM768
last with an X25519-only key share). The entry process is resolved from the image config
(data/raw/image_configs.jsonl) where possible.

Output: results/image_download_client.csv, results/review_measures.json
"""

import csv
import json
from collections import Counter
from pathlib import Path

import pandas as pd

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
WRAPPERS = {"tini", "dumb-init", "tini-static", "catatonit", "gosu", "su-exec", "nvidia_entrypoint.sh", "env"}
SHELLS = {"bash", "sh", "/bin/sh", "/bin/bash", "zsh"}


def wilson(k, n, z=1.959964):
    if n == 0:
        return [float("nan"), float("nan")]
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return [round(centre - half, 4), round(centre + half, 4)]


def hfxet_match(rustls, family, versions):
    provider = "aws-lc-rs" if "aws-lc-rs" in family else "ring"
    return [v for v in versions if v["rustls"] == rustls and v["provider"] == provider]


def entry_argv0(config):
    argv = list(config.get("entrypoint") or []) + list(config.get("cmd") or [])
    while argv:
        head = argv[0].rsplit("/", 1)[-1]
        if head in WRAPPERS:
            argv = [a for a in argv[1:] if a != "--"]
            continue
        if head in SHELLS and len(argv) >= 3 and argv[1] in ("-c", "-lc"):
            words = argv[2].replace("exec ", "").split()
            argv = words
            continue
        return argv[0]
    return ""


def main():
    levels = pd.read_csv(RESULTS / "image_levels.csv")
    levels = levels[levels.manifest_digest.notna()].copy()
    instances = pd.read_csv(RESULTS / "image_instances.csv")
    instances = instances[~instances.pyca_cryptography]
    with (RESULTS / "hfxet_versions.csv").open() as handle:
        versions = list(csv.DictReader(handle))
    with (RESULTS / "hfxet_clienthello.csv").open() as handle:
        hello = {r["version"]: r for r in csv.DictReader(handle)}
    inventories = {}
    for path in (BUILD / "data" / "raw" / "images").glob("*.json"):
        record = json.loads(path.read_text())
        inventories[record["manifest_digest"]] = record
    configs = {}
    for line in (BUILD / "data" / "raw" / "image_configs.jsonl").read_text().splitlines():
        row = json.loads(line)
        configs[row["manifest_digest"]] = row

    rows = []
    for image in levels.itertuples():
        digest = image.manifest_digest
        own = instances[instances.manifest_digest == digest]
        packages = inventories[digest]["inventory"].get("python_packages", {})
        hub_versions = packages.get("huggingface-hub", [])
        xet = own[own.path.str.contains("/hf_xet/")]
        matched = []
        for x in xet.itertuples():
            matched += hfxet_match(str(x.version), x.family, versions)
        offers = sorted({hello[m["version"]]["offers_hybrid"] for m in matched if m["version"] in hello})
        first = sorted({hello[m["version"]]["hybrid_first_share"] for m in matched if m["version"] in hello})
        argv0 = entry_argv0(configs.get(digest, {}))
        base = argv0.rsplit("/", 1)[-1]
        entry_class, entry_status = "unresolved", ""
        if base.startswith("python"):
            entry_class = "python"
            entry_status = "" if pd.isna(image.python_default_hybrid) else ("default-hybrid" if image.python_default_hybrid else "none")
        elif base and base in set(own.path.str.rsplit("/", n=1).str[-1]):
            hit = own[own.path.str.rsplit("/", n=1).str[-1] == base].iloc[0]
            entry_class, entry_status = f"binary:{hit.family}", hit.status
        elif base == "vllm" and "vllm" in packages:
            entry_class = "python"
            entry_status = "" if pd.isna(image.python_default_hybrid) else ("default-hybrid" if image.python_default_hybrid else "none")
        rows.append({
            "frame": image.frame, "stratum": image.stratum, "repository": image.repository, "tag": image.tag,
            "manifest_digest": digest, "level": image.level,
            "huggingface_hub": "|".join(hub_versions), "has_hfxet": len(xet) > 0,
            "hfxet_stack": "|".join(sorted({f"{x.family} {x.version}" for x in xet.itertuples()})),
            "hfxet_releases": "|".join(sorted({m["version"] for m in matched}, key=lambda v: tuple(map(int, v.split("."))))),
            "hfxet_offers_hybrid": "|".join(map(str, offers)), "hfxet_hybrid_key_share_first": "|".join(map(str, first)),
            "python_ssl_openssl": "" if pd.isna(image.python_ssl_openssl) else image.python_ssl_openssl,
            "python_default_hybrid": "" if pd.isna(image.python_default_hybrid) else bool(image.python_default_hybrid),
            "entry_argv0": argv0, "entry_class": entry_class, "entry_status": entry_status,
        })
    table = pd.DataFrame(rows)
    table.to_csv(RESULTS / "image_download_client.csv", index=False)

    out = {}

    def summarise(part):
        hub = part[part.huggingface_hub != ""]
        return {
            "images": int(len(part)), "with_huggingface_hub": int(len(hub)),
            "with_hfxet": int(part.has_hfxet.sum()),
            "hub_with_hfxet": int(hub.has_hfxet.sum()),
            "hfxet_offers_hybrid": int((part.hfxet_offers_hybrid == "True").sum()),
            "hfxet_hybrid_key_share_first": int((part.hfxet_hybrid_key_share_first == "True").sum()),
            "hub_python_ssl_default_hybrid": int((hub.python_default_hybrid == True).sum()),  # noqa: E712
            "hub_python_ssl_known": int((hub.python_default_hybrid != "").sum()),
        }
    for stratum in ("A1", "A2"):
        out[f"download_{stratum}"] = summarise(table[table.stratum == stratum])
    frame_b = table[table.frame == "B"]
    out["download_frameB"] = summarise(frame_b)
    out["download_frameB_by_period"] = {p: summarise(g) for p, g in frame_b.groupby("stratum")}
    out["download_all"] = summarise(table)
    out["hfxet_stack_counts"] = dict(Counter(s for s in table.hfxet_stack if s))

    # M2 sensitivity on A1
    a1 = levels[(levels.frame == "A") & (levels.stratum == "A1")]
    a1_inst = instances[instances.manifest_digest.isin(a1.manifest_digest)]
    hybrid = a1_inst[a1_inst.status == "default-hybrid"]

    def count(mask):
        return int(hybrid[mask].manifest_digest.nunique())
    in_python = hybrid.path_class == "python-package"
    in_python_or_conda = in_python | hybrid.path.str.contains("site-packages|dist-packages|/conda|/envs/")
    is_go = hybrid.family == "go"
    is_rustls = hybrid.family.str.startswith("rustls")
    out["sensitivity_A1"] = {
        "scanned": int(len(a1)),
        "any_default_hybrid": count(hybrid.family.notna()),
        "without_go": count(~is_go),
        "without_python_package_copies": count(~in_python),
        "without_go_and_python_copies": count(~is_go & ~in_python),
        "without_go_and_python_or_conda_copies": count(~is_go & ~in_python_or_conda),
        "without_rustls": count(~is_rustls),
        "without_go_python_copies_and_rustls": count(~is_go & ~in_python & ~is_rustls),
        "system_library_or_binary_only": count(hybrid.path_class.isin(["system-library", "system-binary"]) & ~in_python_or_conda),
    }
    for key in list(out["sensitivity_A1"]):
        if key != "scanned":
            out["sensitivity_A1"][key + "_wilson"] = wilson(out["sensitivity_A1"][key], out["sensitivity_A1"]["scanned"])
    entry = table[table.stratum == "A1"]
    out["entry_A1"] = {
        "classes": dict(Counter(entry.entry_class)),
        "resolved": int((entry.entry_class != "unresolved").sum()),
        "resolved_default_hybrid": int((entry.entry_status == "default-hybrid").sum()),
        "resolved_status_known": int((entry.entry_status != "").sum()),
    }
    entry_all = table
    out["entry_all"] = {
        "classes": dict(Counter(entry_all.entry_class)),
        "resolved": int((entry_all.entry_class != "unresolved").sum()),
        "resolved_default_hybrid": int((entry_all.entry_status == "default-hybrid").sum()),
        "resolved_status_known": int((entry_all.entry_status != "").sum()),
    }
    rustls = instances[instances.family.str.startswith("rustls")]
    out["rustls_instances"] = {"aws_lc_rs": int((rustls.family == "rustls/aws-lc-rs").sum()),
                               "aws_lc_rs_below_0_23_27": int(((rustls.family == "rustls/aws-lc-rs") & rustls.version.astype(str).apply(
                                   lambda v: tuple(map(int, v.split("."))) < (0, 23, 27) if v.count(".") == 2 else False)).sum()),
                               "ring": int((rustls.family == "rustls/ring").sum()),
                               "aws_lc_rs_inside_hfxet": int(((rustls.family == "rustls/aws-lc-rs") & rustls.path.str.contains("/hf_xet/")).sum())}
    cnf_rows = [json.loads(line) for line in (BUILD / "data" / "raw" / "image_openssl_configs.jsonl").read_text().splitlines() if line]
    out["openssl_configs"] = {"images": len(cnf_rows),
                              "with_config_file": sum(1 for r in cnf_rows if r["config_files"]),
                              "with_group_settings": sum(1 for r in cnf_rows if r["group_settings"]),
                              "settings": [dict(r["group_settings"][0], repository=r["repository"]) for r in cnf_rows if r["group_settings"]]}
    (RESULTS / "review_measures.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
