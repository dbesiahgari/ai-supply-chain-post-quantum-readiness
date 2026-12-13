"""Container-image results from data/raw/images/*.json (scanner version 4).

Applies docs/measurement-rules.md section 2: groups detector hits by file into
TLS-stack instances, assigns each a post-quantum status, and each image a
transport level T0-T3. Outputs results/image_instances.csv,
results/image_levels.csv, results/image_frameA.csv, results/image_frameB.csv and
results/image_numbers.json.
"""

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from statsmodels.stats.proportion import proportion_confint

BUILD = Path(__file__).resolve().parents[1]
IMAGES = BUILD / "data" / "raw" / "images"
RESULTS = BUILD / "results"
A2_POPULATION = 900
A2_SAMPLED = 60
SYSTEM_DIRS = ["usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu", "usr/lib64", "lib64", "usr/lib", "lib",
               "usr/local/lib"]


def version_tuple(text):
    numbers = re.findall(r"\d+", str(text or ""))
    return tuple(int(n) for n in numbers[:3]) if numbers else ()


def openssl_status(version):
    return "default-hybrid" if version_tuple(version) >= (3, 5, 0) else "none"


def go_status(version, godebug):
    parts = version_tuple(str(version).replace("go", ""))
    if "tlsmlkem=0" in (godebug or ""):
        return "none"
    if parts >= (1, 24):
        return "default-hybrid"
    if parts[:2] == (1, 23):
        return "draft-hybrid"
    return "none"


def marker_status(markers):
    markers = set(markers or [])
    if {"X25519MLKEM768", "SecP256r1MLKEM768"} & markers:
        return "compiled-in"
    if "Kyber_draft_hybrid" in markers:
        return "draft-hybrid"
    return "none"


def classify_instances(record):
    inventory = record["inventory"]
    godebug = " ".join(e for e in record.get("env", []) if e.startswith("GODEBUG"))
    by_path = defaultdict(list)
    for hit in inventory["library_instances"]:
        by_path[hit["path"]].append(hit)
    marker_files = {item["path"]: item["pq_markers"] for item in inventory["pq_marker_files"]}
    stacks = []
    consumers = 0
    for path, hits in by_path.items():
        libraries = {h["library"]: h for h in hits}
        markers = sorted({m for h in hits for m in h["pq_markers"]})
        implementation = any(h.get("implementation_marker") for h in hits)
        base = path.rsplit("/", 1)[-1]
        pyca = "cryptography/hazmat/bindings" in path
        entry = {"path": path, "path_class": hits[0]["path_class"], "markers": "|".join(markers), "pyca_cryptography": pyca}
        if "go-crypto-tls" in libraries:
            go = libraries["go-crypto-tls"]
            if go.get("go_links_crypto_tls"):
                stacks.append({**entry, "family": "go", "version": go["version"],
                               "status": go_status(go["version"], godebug)})
            continue
        if "rust-rustls" in libraries:
            provider = "aws-lc-rs" if "rust-aws-lc-rs" in libraries else ("ring" if "rust-ring" in libraries else "other")
            version = libraries["rust-rustls"]["version"]
            if version_tuple(version) >= (0, 23, 22) and provider == "aws-lc-rs":
                status = "default-hybrid"
            else:
                status = marker_status(markers) if provider != "ring" else "none"
            stacks.append({**entry, "family": f"rustls/{provider}", "version": version, "status": status})
            continue
        openssl_family = [n for n in ("boringssl", "aws-lc", "libressl", "openssl") if n in libraries]
        if openssl_family:
            if not implementation:
                consumers += 1
                continue
            name = openssl_family[0]
            version = libraries[name]["version"]
            if name == "openssl":
                status = openssl_status(version)
                sibling = path.rsplit("/", 1)[0] + "/" + base.replace("libcrypto", "libssl")
                libssl_markers = marker_files.get(sibling)
                entry["libssl_hybrid_marker"] = (None if libssl_markers is None or "libcrypto" not in base
                                                 else "X25519MLKEM768" in libssl_markers)
            else:
                status = marker_status(markers)
            stacks.append({**entry, "family": name, "version": version, "status": status})
            continue
        for name in ("nss", "gnutls", "mbedtls", "wolfssl"):
            if name in libraries:
                stacks.append({**entry, "family": name, "version": libraries[name]["version"],
                               "status": marker_status(markers)})
                break
    for java in inventory.get("java", []):
        major = version_tuple(java["version"])[:1]
        stacks.append({"path": java["path"], "path_class": "java", "markers": "", "pyca_cryptography": False,
                       "family": "java", "version": java["version"],
                       "status": "default-hybrid" if major and major[0] >= 27 else "none"})
    return stacks, consumers


def system_openssl(inventory):
    packages = inventory.get("os_packages", {})
    for key in ("deb:libssl3t64", "deb:libssl3", "deb:libssl1.1", "apk:libssl3", "apk:libcrypto3", "apk:libssl1.1",
                "deb:openssl", "apk:openssl"):
        if key in packages:
            match = re.match(r"(?:\d+:)?(\d+\.\d+\.\d+[a-z]?)", packages[key])
            if match:
                return match.group(1), key
    for hit in inventory["library_instances"]:
        if hit["library"] == "openssl" and hit.get("implementation_marker") and hit["path_class"] == "system-library":
            return hit["version"], "file:" + hit["path"]
    return None, None


def python_openssl(record, stacks):
    inventory = record["inventory"]
    modules = inventory.get("python_ssl_modules", [])
    if not modules:
        return None, None
    path_env = next((e.split("=", 1)[1] for e in record.get("env", []) if e.startswith("PATH=")), "")
    prefixes = [d.strip("/").rsplit("/bin", 1)[0] for d in path_env.split(":") if d.endswith("/bin")]
    chosen = None
    for prefix in prefixes:
        chosen = next((m for m in modules if m["path"].startswith(prefix + "/")), None)
        if chosen:
            break
    chosen = chosen or modules[0]
    module_dir = chosen["path"].rsplit("/", 1)[0]
    search = []
    for runpath in chosen.get("runpath", []):
        for item in runpath.split(":"):
            resolved = item.replace("$ORIGIN", module_dir)
            parts = []
            for part in resolved.split("/"):
                if part == "..":
                    parts = parts[:-1]
                elif part and part != ".":
                    parts.append(part)
            search.append("/".join(parts))
    search += SYSTEM_DIRS
    openssl_stacks = {s["path"].rsplit("/", 1)[0]: s for s in stacks
                      if s["family"] == "openssl" and s["path"].rsplit("/", 1)[-1].startswith("libcrypto")}
    for directory in search:
        if directory in openssl_stacks:
            return openssl_stacks[directory]["version"], chosen["path"]
    return None, chosen["path"]


def image_level(stacks):
    tls = [s for s in stacks if not s["pyca_cryptography"]]
    if not tls:
        return "no-tls-stack"
    statuses = [s["status"] for s in tls]
    if all(s == "default-hybrid" for s in statuses):
        return "T3"
    if "default-hybrid" in statuses:
        return "T2"
    if {"compiled-in", "draft-hybrid"} & set(statuses):
        return "T1"
    return "T0"


def wilson(k, n):
    low, high = proportion_confint(k, n, method="wilson") if n else (float("nan"), float("nan"))
    return [round(low, 4), round(high, 4)]


def main():
    RESULTS.mkdir(exist_ok=True)
    sample = pd.read_csv(BUILD / "data" / "image_sample.csv", dtype=str).fillna("")
    records = {}
    for path in IMAGES.glob("*.json"):
        record = json.loads(path.read_text())
        if record.get("inventory", {}).get("scanner_version") != 4:
            continue
        records[record["manifest_digest"]] = record
    instance_rows, image_rows = [], []
    for record in records.values():
        stacks, consumers = classify_instances(record)
        inventory = record["inventory"]
        system_version, system_source = system_openssl(inventory)
        py_version, py_module = python_openssl(record, stacks)
        tls = [s for s in stacks if not s["pyca_cryptography"]]
        families = sorted({s["family"].split("/")[0] for s in tls})
        for stack in stacks:
            instance_rows.append({"repository": record["repository"], "tag": record["tag"],
                                  "manifest_digest": record["manifest_digest"], **stack})
        image_rows.append({
            "repository": record["repository"], "tag": record["tag"], "manifest_digest": record["manifest_digest"],
            "index_digest": record.get("index_digest"), "config_created": record.get("config_created"),
            "compressed_gb": round(record.get("compressed_bytes", 0) / 1e9, 3),
            "os": (inventory.get("os_release") or {}).get("PRETTY_NAME", ""),
            "n_tls_stacks": len(tls), "n_families": len(families), "families": "|".join(families),
            "n_default_hybrid": sum(s["status"] == "default-hybrid" for s in tls),
            "n_compiled_in": sum(s["status"] == "compiled-in" for s in tls),
            "n_draft": sum(s["status"] == "draft-hybrid" for s in tls),
            "n_none": sum(s["status"] == "none" for s in tls),
            "openssl_consumer_files": consumers,
            "level": image_level(stacks),
            "system_openssl": system_version, "system_openssl_source": system_source,
            "system_default_hybrid": openssl_status(system_version) == "default-hybrid" if system_version else None,
            "python_ssl_openssl": py_version, "python_ssl_module": py_module,
            "python_default_hybrid": openssl_status(py_version) == "default-hybrid" if py_version else None,
            "cosign_signature": record.get("cosign_signature_tag_present"),
            "private_key_headers": sum(inventory.get("private_key_hits", {}).values()),
            "private_key_by_class": json.dumps(inventory.get("private_key_hits", {})),
            "libssl_marker_mismatch": sum(1 for s in stacks if s.get("libssl_hybrid_marker") is not None
                                          and s["libssl_hybrid_marker"] != (s["status"] == "default-hybrid")),
        })
    images = pd.DataFrame(image_rows)
    instances = pd.DataFrame(instance_rows)
    instances.to_csv(RESULTS / "image_instances.csv", index=False)
    merged = sample.merge(images, left_on="platform_digest", right_on="manifest_digest", how="left",
                          suffixes=("", "_scan"))
    merged.to_csv(RESULTS / "image_levels.csv", index=False)
    numbers = {"images_scanned_v4": int(len(images)), "sample_rows": int(len(sample)),
               "sample_scannable": int((sample.platform_digest != "").sum())}
    numbers["compressed_gb_total"] = float(images.compressed_gb.sum())
    numbers["tls_stack_instances"] = int(len(instances[~instances.pyca_cryptography])) if len(instances) else 0
    numbers["pyca_cryptography_instances"] = int(instances.pyca_cryptography.sum()) if len(instances) else 0
    numbers["instance_status_counts"] = instances[~instances.pyca_cryptography].status.value_counts().to_dict()
    numbers["instance_family_status"] = (instances[~instances.pyca_cryptography].groupby(["family", "status"]).size()
                                         .rename("n").reset_index().to_dict("records"))
    numbers["libssl_marker_mismatch_images"] = int((images.libssl_marker_mismatch > 0).sum())
    # Frame A
    frame_a = merged[(merged.frame == "A") & merged.manifest_digest.notna()]
    rows = []
    for stratum in ("A1", "A2"):
        part = frame_a[frame_a.stratum == stratum]
        n = len(part)
        row = {"stratum": stratum, "scanned": n,
               "unscannable": int(((merged.frame == "A") & (merged.stratum == stratum) & (merged.platform_digest == "")).sum())}
        for level in ("T0", "T1", "T2", "T3", "no-tls-stack"):
            k = int((part.level == level).sum())
            row[level] = k
            row[f"{level}_share"] = k / n if n else float("nan")
            row[f"{level}_wilson"] = wilson(k, n)
        for flag in ("system_default_hybrid", "python_default_hybrid"):
            known = part[part[flag].notna()]
            k = int((known[flag] == True).sum())  # noqa: E712
            row[f"{flag}_known"] = len(known)
            row[flag] = k
            row[f"{flag}_wilson"] = wilson(k, len(known))
        row["mean_tls_stacks"] = float(part.n_tls_stacks.mean())
        row["median_tls_stacks"] = float(part.n_tls_stacks.median())
        row["multi_family_share"] = float((part.n_families >= 2).mean())
        row["cosign_signed"] = int((part.cosign_signature == True).sum())  # noqa: E712
        row["private_key_header_images"] = int((part.private_key_headers > 0).sum())
        rows.append(row)
    a1, a2 = rows
    weight = A2_POPULATION / A2_SAMPLED
    # Ratio estimator over the eligible domain (repositories with a linux/amd64 image) of the
    # top 1,000. A1 (ranks 1-100) is a census and adds no sampling variance. A2 is a simple random
    # sample of n2 = 60 from N2 = 900; ineligible sampled repositories enter with y = e = 0.
    #   R = (Y1 + w*y2) / (E1 + w*e2),  w = N2/n2
    #   V(R) = N2^2 (1 - n2/N2) s_z^2 / n2 / (E1 + w*e2)^2,  z_i = y_i - R*e_i over the n2 sampled
    # (Taylor linearisation, e.g. Lohr 2021, ratio estimation in stratified samples).
    a2_all = merged[(merged.frame == "A") & (merged.stratum == "A2")]
    n2 = len(a2_all)
    eligible2 = a2_all.manifest_digest.notna().astype(float).values
    combined = {}
    for level in ("T0", "T1", "T2", "T3", "no-tls-stack"):
        numerator = a1[level] + weight * a2[level]
        denominator = a1["scanned"] + weight * a2["scanned"]
        estimate = numerator / denominator
        y2 = (a2_all.level == level).astype(float).values
        z = y2 - estimate * eligible2
        s2 = float(((z - z.mean()) ** 2).sum() / (n2 - 1))
        var = A2_POPULATION ** 2 * (1 - n2 / A2_POPULATION) * s2 / n2 / denominator ** 2
        combined[level] = [round(estimate, 4), round(max(0, estimate - 1.96 * var ** 0.5), 4),
                           round(min(1, estimate + 1.96 * var ** 0.5), 4)]
    p_e = a2["scanned"] / n2
    se_e = ((1 - n2 / A2_POPULATION) * p_e * (1 - p_e) / (n2 - 1)) ** 0.5
    numbers["frameA_eligible_domain"] = {
        "A1_eligible": a1["scanned"], "A1_total": a1["scanned"] + a1["unscannable"],
        "A2_eligible_estimate": round(A2_POPULATION * p_e, 1),
        "A2_eligible_ci": [round(A2_POPULATION * max(0, p_e - 1.96 * se_e), 1), round(A2_POPULATION * min(1, p_e + 1.96 * se_e), 1)],
        "top1000_eligible_estimate": round(a1["scanned"] + A2_POPULATION * p_e, 1),
        "method": "ratio estimator, Taylor linearisation, finite-population correction on A2",
    }
    numbers["frameA_strata"] = rows
    numbers["frameA_weighted_levels"] = combined
    pd.DataFrame(rows).to_csv(RESULTS / "image_frameA.csv", index=False)
    # Frame B
    frame_b = merged[(merged.frame == "B") & merged.manifest_digest.notna()]
    period_rows = []
    for period, part in frame_b.groupby("stratum"):
        n = len(part)
        period_rows.append({"period": period, "images": n,
                            "any_default_hybrid": int((part.n_default_hybrid > 0).sum()),
                            "T3": int((part.level == "T3").sum()), "T2": int((part.level == "T2").sum()),
                            "T1": int((part.level == "T1").sum()), "T0": int((part.level == "T0").sum()),
                            "system_default_hybrid": int((part.system_default_hybrid == True).sum()),  # noqa: E712
                            "system_known": int(part.system_default_hybrid.notna().sum()),
                            "python_default_hybrid": int((part.python_default_hybrid == True).sum()),  # noqa: E712
                            "python_known": int(part.python_default_hybrid.notna().sum()),
                            "mean_tls_stacks": float(part.n_tls_stacks.mean()),
                            "any_default_hybrid_wilson": wilson(int((part.n_default_hybrid > 0).sum()), n)})
    pd.DataFrame(period_rows).to_csv(RESULTS / "image_frameB.csv", index=False)
    numbers["frameB_periods"] = period_rows
    frame_b[["repository", "stratum", "tag", "level", "system_openssl", "python_ssl_openssl", "n_tls_stacks",
             "families"]].sort_values(["repository", "stratum"]).to_csv(RESULTS / "image_frameB_detail.csv", index=False)
    all_scanned = merged[merged.manifest_digest.notna()]
    numbers["private_key_headers_total"] = int(all_scanned.private_key_headers.sum())
    numbers["private_key_images"] = int((all_scanned.private_key_headers > 0).sum())
    classes = Counter()
    for value in all_scanned.private_key_by_class:
        for key, count in json.loads(value).items():
            classes[key] += count
    numbers["private_key_by_class"] = dict(classes)
    numbers["cosign_signed_images"] = int((all_scanned.cosign_signature == True).sum())  # noqa: E712
    (RESULTS / "image_numbers.json").write_text(json.dumps(numbers, indent=1, default=str))
    print(json.dumps({k: v for k, v in numbers.items() if k not in ("instance_family_status",)}, indent=1, default=str)[:5000])


if __name__ == "__main__":
    main()
