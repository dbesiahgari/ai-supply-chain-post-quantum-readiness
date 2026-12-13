"""Write results.md: every number the manuscript uses, with value, script, input,
command and seed. Numbers are read from results/ so nothing is typed by hand.
The manuscript builder (scripts/build_manuscript.py) reads the same table via
results_table() so the paper and results.md cannot drift apart.
"""

import csv
import json
from pathlib import Path

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"


def load(name):
    return json.loads((RESULTS / name).read_text())


def csv_rows(name):
    with (RESULTS / name).open() as handle:
        return list(csv.DictReader(handle))


def pct(value, digits=1):
    return f"{100 * value:.{digits}f}%"


def wilson_text(text):
    low, high = [float(x) for x in text.strip("[]").split(",")]
    return f"[{100 * low:.1f}, {100 * high:.1f}]"


def wilson(k, n, z=1.959964):
    """Wilson score interval (Wilson 1927), the same formula scripts/analyze_images.py uses."""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return centre - half, centre + half


def results_table():
    hf = load("hf_numbers.json")
    img = load("image_numbers.json")
    planted = load("planted_summary.json")
    lab = load("tls_lab.json")
    mosca = load("mosca_inputs.json")
    grid = {row["asset"]: row for row in csv_rows("mosca_grid.csv")}
    strata = {row["stratum"]: row for row in csv_rows("image_frameA.csv")}
    periods = csv_rows("image_frameB.csv")
    tiers = {row["tier"]: row for row in csv_rows("hf_by_download_tier.csv")}
    years = {row["year"]: row for row in csv_rows("hf_by_year.csv")}
    algorithms = {row["family"]: row for row in csv_rows("hf_signature_algorithms.csv")}
    embedded = csv_rows("tls_lab_embedded_clients.csv")
    defaults = csv_rows("tls_lab_client_defaults.csv")

    hf_cmd = "python scripts/analyze_hf.py"
    img_cmd = "python scripts/analyze_images.py"
    hf_in = "data/derived/hf_census_features.csv.gz, hf_signature_inspection.csv, hf_checksum_inspection.csv"
    img_in = "data/raw/images/*.json, data/image_sample.csv"
    sample = hf["sample"]
    rows = []

    def add(key, value, meaning, script, inputs, command, seed="none"):
        rows.append({"id": key, "value": value, "meaning": meaning, "script": script,
                     "input": inputs, "command": command, "seed": seed})

    # Hugging Face census
    add("H1", f"{hf['census_models']:,}", "public model repositories in the census (created before 2026-12-09T08:22:48Z)",
        "scripts/fetch_hf_census.py", "Hub API /api/models", "python scripts/fetch_hf_census.py")
    add("H2", f"{hf['census_downloads_30d']:,}", "sum of 30-day downloads over the census", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H3", f"{hf['signature_candidate_files']:,} files / {hf['signature_candidate_repos']:,} repos",
        "signature candidates by file name", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H4", f"{hf['confirmed_signature_files']:,} files / {hf['confirmed_signature_repos']:,} repos / "
        f"{hf['confirmed_signature_authors']} accounts", "content-confirmed signatures", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H5", f"{hf['signature_candidates_not_fetchable']} files in {hf['signature_candidates_not_fetchable_repos']} repos",
        "candidates that could not be fetched (gated or removed)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H6", pct(hf["name_rule_precision_overall"]), "precision of the signature file-name rule (confirmed / candidates)",
        hf_cmd.split()[1], hf_in, hf_cmd)
    for level in ("R0", "R1", "R2", "R3"):
        entry = hf["levels"][level]
        add(f"H7-{level}", f"{entry['repos']:,} repos ({pct(entry['share_repos'], 3)}); downloads {pct(entry['share_downloads'], 2)}",
            f"provenance level {level}", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H8", f"{hf['top_author']} {pct(hf['top_author_share_of_signed_repos'])}; top 3 {pct(hf['top3_author_share_of_signed_repos'])}",
        "share of signed repositories held by the largest signing account(s)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H9", f"{hf['signed_excluding_top_author']}", "signed repositories outside the largest account", hf_cmd.split()[1], hf_in, hf_cmd)
    for family, row in algorithms.items():
        add(f"H10-{family}", f"{int(row['files']):,} files / {int(row['repos']):,} repos ({pct(float(row['share_of_files']))} of files)",
            f"confirmed signatures, algorithm {family}", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H11", f"{hf['sigstore_bundle_files']} files / {hf['sigstore_bundle_repos']} repos; {hf['sigstore_with_tlog_files']} with a transparency-log entry",
        "Sigstore bundles", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H12", f"{hf['pq_signature_files']} file / {hf['pq_signature_repos']} repo", "post-quantum (ML-DSA) signatures", hf_cmd.split()[1], hf_in, hf_cmd)
    top_tier = tiers[">=100k"]
    add("H13", f"{pct(float(top_tier['signed_share']), 2)} {wilson_text('[' + top_tier['signed_share_wilson_low'] + ',' + top_tier['signed_share_wilson_high'] + ']')}"
        f" of {int(top_tier['repos']):,} repos", "signed share among repos with >=100k 30-day downloads (Wilson 95% CI)",
        hf_cmd.split()[1], hf_in, hf_cmd)
    add("H14", f"{pct(float(top_tier['download_share']))}", "share of all 30-day downloads in the >=100k tier", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H15", ", ".join(f"{year}: {int(row['signed'])}" for year, row in years.items()), "signed repos by creation year",
        hf_cmd.split()[1], hf_in, hf_cmd)
    add("H16", f"{pct(hf['checksum_repo_share'], 2)}", "repos with a checksum manifest (by name)", hf_cmd.split()[1], hf_in, hf_cmd)
    kinds = hf["checksum_sample_kinds"]
    add("H17", f"{hf['checksum_sample_with_digest']}/{hf['checksum_sample_fetched']} hold digests; sha256 {kinds.get('sha256', 0)}, md5 {kinds.get('md5', 0)}, sha512 {kinds.get('sha512', 0)}",
        "content of a seeded sample of checksum manifests", "scripts/inspect_hf_candidates.py", "census candidates",
        "python scripts/inspect_hf_candidates.py", "9092")
    add("H18", f"pickle-based {pct(hf['pickle_any_share'])}; safetensors only {pct(hf['safetensors_only_share'])}",
        "weight formats (share of repos)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H19", f"{pct(hf['licence_none_share'])}", "repos with no licence tag", hf_cmd.split()[1], hf_in, hf_cmd)
    age = hf["model_age"]
    add("H20", f"median {age['download_weighted_median_age_years']:.2f} y; p75 {age['download_weighted_p75_age_years']:.2f} y; "
        f">=1 y {pct(age['download_share_age_ge_1y'])}, >=2 y {pct(age['download_share_age_ge_2y'])}, >=3 y {pct(age['download_share_age_ge_3y'])}",
        "download-weighted model age (lower bound: createdAt starts 2022-03-02)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H21", f"{hf['key_or_cert_by_name_repos']}", "repos with key or certificate files by name (never opened)", hf_cmd.split()[1], hf_in, hf_cmd)

    def ci(triple, digits=1):
        return f"{100 * triple[0]:.{digits}f}% [{100 * triple[1]:.{digits}f}, {100 * triple[2]:.{digits}f}]"

    add("S1", f"{sample['drawn']} drawn ({sample['content_scanned']} scanned, {sample['fetch_outcomes'].get('gated_metadata_only', 0)} gated)",
        "stratified sample, 400 per download tier", "scripts/inspect_hf_sample.py", "census features",
        "python scripts/inspect_hf_sample.py", "9092")
    add("S2", ci(sample["has_lfs"]), "repos with LFS files, population-weighted (95% CI); every LFS file has a SHA-256 oid",
        hf_cmd.split()[1], "data/derived/hf_sample.csv", hf_cmd, "9092")
    add("S3", f"{sample['pem_hit_repos_unweighted']} repos, {sample['text_files_scanned']:,} text files",
        "PEM private-key headers in the sample", hf_cmd.split()[1], "data/derived/hf_sample.csv", hf_cmd, "9092")
    add("S4", ci(sample["safetensors_metadata_hash_or_signature_key"]),
        "safetensors headers whose metadata holds a hash-like key (sshs_model_hash etc.); none is a signature",
        hf_cmd.split()[1], "data/derived/hf_sample.csv", hf_cmd, "9092")

    # Images
    add("I1", f"{img['sample_rows']} rows, {img['sample_scannable']} scanned, {img['compressed_gb_total']:.1f} GB compressed streamed",
        "container sample", "scripts/run_image_sample.py", "data/image_sample.csv", "python scripts/run_image_sample.py", "9092")
    add("I2", f"{img['tls_stack_instances']:,}", "TLS stack instances found", img_cmd.split()[1], img_in, img_cmd)
    counts = img["instance_status_counts"]
    add("I3", ", ".join(f"{key} {value}" for key, value in counts.items()), "instance status counts", img_cmd.split()[1], img_in, img_cmd)
    for stratum in ("A1", "A2"):
        row = strata[stratum]
        add(f"I4-{stratum}", f"scanned {row['scanned']}, unscannable {row['unscannable']}; "
            + "; ".join(f"{level} {pct(float(row[level + '_share']))} {wilson_text(row[level + '_wilson'])}" for level in ("T0", "T1", "T2", "T3")),
            f"transport levels, stratum {stratum} (Wilson 95% CI)", img_cmd.split()[1], img_in, img_cmd, "9092")
        add(f"I5-{stratum}", f"system OpenSSL default-hybrid {row['system_default_hybrid']}/{row['system_default_hybrid_known']}; "
            f"Python ssl default-hybrid {row['python_default_hybrid']}/{row['python_default_hybrid_known']}; "
            f"median TLS stacks {float(row['median_tls_stacks']):.0f}; more than one library family {pct(float(row['multi_family_share']))}",
            f"secondary measures, stratum {stratum}", img_cmd.split()[1], img_in, img_cmd, "9092")
    weighted = img["frameA_weighted_levels"]
    add("I6", "; ".join(f"{level} {ci(weighted[level])}" for level in ("T0", "T1", "T2", "T3")),
        "transport levels, Frame A weighted (A1 weight 1, A2 weight 900/60)", img_cmd.split()[1], img_in, img_cmd, "9092")
    b_images = sum(int(p["images"]) for p in periods)
    b_sys = sum(int(p["system_default_hybrid"]) for p in periods)
    b_sys_known = sum(int(p["system_known"]) for p in periods)
    b_py = sum(int(p["python_default_hybrid"]) for p in periods)
    b_py_known = sum(int(p["python_known"]) for p in periods)
    add("I7", f"{b_images} images; system OpenSSL default-hybrid {b_sys}/{b_sys_known}; Python ssl default-hybrid {b_py}/{b_py_known}",
        "Frame B (10 framework repos, one tag per half-year 2024H1-2026H2)", img_cmd.split()[1], img_in, img_cmd, "9092")
    add("I8", ", ".join(f"{p['period']}: {p['any_default_hybrid']}/{p['images']}" for p in periods),
        "Frame B images with any default-hybrid stack, by half-year", img_cmd.split()[1], img_in, img_cmd, "9092")
    add("I9", f"{img['private_key_headers_total']:,} headers in {img['private_key_images']} of {img['sample_scannable']} images",
        "PEM private-key header pattern hits (counted, never stored or tested)", img_cmd.split()[1], img_in, img_cmd)
    add("I10", ", ".join(f"{key} {value}" for key, value in img["private_key_by_class"].items()), "pattern hits by path class",
        img_cmd.split()[1], img_in, img_cmd)
    add("I11", f"{img['cosign_signed_images']}", "images with a cosign signature tag", img_cmd.split()[1], img_in, img_cmd)
    add("I12", f"{img['libssl_marker_mismatch_images']}", "images where an OpenSSL >=3.5 libssl lacked the X25519MLKEM768 marker",
        img_cmd.split()[1], img_in, img_cmd)

    # Detector accuracy
    container = planted["container"]
    tp = sum(v["tp"] for v in container.values())
    fn = sum(v["fn"] for v in container.values())
    fp = sum(v["fp"] for v in container.values())
    tn = sum(v["tn"] for v in container.values())
    add("D1", f"TP {tp}, FN {fn}, FP {fp}, TN {tn} over {len(container)} detectors", "planted container artefacts",
        "scripts/planted_tests.py", "tests/planted/", "python scripts/planted_tests.py")
    hfp = planted["hf"]
    add("D2", f"TP {hfp['signature_tp']}, FN {hfp['signature_fn']}, FP {hfp['signature_fp']}, TN {hfp['signature_tn']}; "
        f"family correct {hfp['family_correct_among_confirmed']}; checksum rows {hfp['checksum_rows_correct']}",
        "planted model-repository artefacts", "scripts/planted_tests.py", "tests/planted/", "python scripts/planted_tests.py")
    add("D3", f"{planted['private_key_headers_found']}/{planted['private_key_headers_expected']}", "planted PEM private-key headers found",
        "scripts/planted_tests.py", "tests/planted/", "python scripts/planted_tests.py")
    add("D4", f"labels {lab['labels_correct']}/{lab['servers']}; preference {lab['prefers_hybrid_correct']}/{lab['prefers_hybrid_checked']}",
        "TLS group classifier on local servers (127.0.0.1 only)", "scripts/tls_lab.py", "tls_lab/Dockerfile",
        "python scripts/tls_lab.py")
    ok = [r for r in embedded if not r["result"].startswith("unclear")]
    add("D5", "; ".join(f"{r['client']} vs {r['server']}: {r['result'].split(' ')[0]}" for r in ok if r["server"] == "hybrid-only"),
        "embedded TLS clients against a hybrid-only local server", "scripts/tls_lab_embedded.py", "tls_lab/Dockerfile",
        "python scripts/tls_lab_embedded.py")
    add("D6", "; ".join(f"{r['client']}: {'OK' if r['handshake_completed'] == 'True' else 'FAIL'}" for r in defaults if r["server"] == "hybrid-only"),
        "default clients against a hybrid-only local server", "scripts/tls_lab.py", "tls_lab/Dockerfile", "python scripts/tls_lab.py")

    # Derived rows used in the manuscript text
    for stratum in ("A1", "A2"):
        row = strata[stratum]
        hits = int(row["T2"]) + int(row["T3"])
        low, high = wilson(hits, int(row["scanned"]))
        add(f"I13-{stratum}", f"{hits}/{row['scanned']} ({pct(hits / int(row['scanned']))}) [{100 * low:.1f}, {100 * high:.1f}]",
            f"images at T2 or T3 (any default-hybrid stack), stratum {stratum} (Wilson 95% CI)", "scripts/write_results_md.py", "results/image_frameA.csv", "python scripts/write_results_md.py", "9092")
    shares = hf["format_shares"]
    add("H22", "; ".join(f"{name} {pct(value)}" for name, value in sorted(shares.items(), key=lambda kv: -kv[1])),
        "repos holding each weight format (a repo can hold several)", hf_cmd.split()[1], hf_in, hf_cmd)
    for row in csv_rows("hf_signature_formats.csv"):
        add(f"H23-{row['format']}", f"{int(row['files']):,} files / {int(row['repos']):,} repos", f"confirmed signature format {row['format']}",
            hf_cmd.split()[1], hf_in, hf_cmd)
    import pandas as pd
    inspection = pd.read_csv(BUILD / "data" / "derived" / "hf_signature_inspection.csv")
    by_length = inspection[(inspection.confirmed == True) & inspection.algorithm.fillna("").str.contains("by length")]  # noqa: E712
    add("H24", f"{len(by_length)} files ({pct(len(by_length) / hf['confirmed_signature_files'])} of confirmed)",
        "confirmed signatures whose algorithm is inferred from length only (raw bytes; random bytes of that size would pass)",
        "scripts/write_results_md.py", "data/derived/hf_signature_inspection.csv", "python scripts/write_results_md.py")
    instances = pd.read_csv(RESULTS / "image_instances.csv")
    instances = instances[~instances.pyca_cryptography]
    hybrid = instances[instances.status == "default-hybrid"]
    openssl_hybrid = hybrid[hybrid.family == "openssl"]
    in_python = int(openssl_hybrid.path.str.contains("site-packages|dist-packages|conda").sum())
    add("I14", f"{len(hybrid)} default-hybrid: go {int((hybrid.family == 'go').sum())}, rustls/aws-lc-rs {int((hybrid.family == 'rustls/aws-lc-rs').sum())}, "
        f"openssl {len(openssl_hybrid)} (of which {in_python} under site-packages, dist-packages or conda paths, "
        f"{int((openssl_hybrid.path_class == 'system-library').sum())} classed system-library)",
        "composition of default-hybrid instances", "scripts/write_results_md.py", "results/image_instances.csv",
        "python scripts/write_results_md.py")
    family_totals = instances.groupby("family").size().to_dict()
    add("I15", ", ".join(f"{k} {v}" for k, v in sorted(family_totals.items())), "TLS stack instances per family",
        "scripts/write_results_md.py", "results/image_instances.csv", "python scripts/write_results_md.py")
    levels_b = pd.read_csv(RESULTS / "image_levels.csv")
    levels_b = levels_b[(levels_b.frame == "B") & levels_b.level.notna()]
    ubuntu = levels_b[levels_b.os.fillna("").str.startswith("Ubuntu")]
    add("I16", f"{len(ubuntu)} of {len(levels_b)} Frame B images on Ubuntu (16.04 to 24.04); system OpenSSL default-hybrid among them "
        f"{int((ubuntu.system_default_hybrid == True).sum())}", "Frame B base systems",  # noqa: E712
        "scripts/write_results_md.py", "results/image_levels.csv", "python scripts/write_results_md.py")
    ecdsa = inspection[(inspection.confirmed == True) & inspection.algorithm.fillna("").str.startswith("ECDSA")]  # noqa: E712
    add("H27", ", ".join(f"{k} {v}" for k, v in ecdsa.format.value_counts().items()), "formats of ECDSA-signed files",
        "scripts/write_results_md.py", "data/derived/hf_signature_inspection.csv", "python scripts/write_results_md.py")
    add("I17", f"{b_py_known - b_py} of {b_py_known}", "Frame B images with Python whose ssl OpenSSL is not default-hybrid",
        "scripts/write_results_md.py", "results/image_frameB.csv", "python scripts/write_results_md.py", "9092")
    import collections
    with (BUILD / "data" / "image_sample.csv").open() as handle:
        sample_rows = list(csv.DictReader(handle))
    owners = collections.Counter((r["stratum"], r["repository"].split("/")[0]) for r in sample_rows
                                 if r["frame"] == "A" and not r["platform_digest"])
    add("I18", ", ".join(f"{k[0]} {k[1]} {v}" for k, v in sorted(owners.items())), "unscannable Frame A repositories by namespace",
        "scripts/write_results_md.py", "data/image_sample.csv", "python scripts/write_results_md.py", "9092")
    top = csv_rows("hf_signing_top_authors.csv")[0]
    add("H26", f"{top['id']}: {int(top['files']):,} files / {int(top['repos']):,} repos", "largest signing account",
        hf_cmd.split()[1], hf_in, hf_cmd)
    for row in csv_rows("hf_name_rule_precision.csv"):
        add(f"H25-{row['name_rule']}", f"{int(row['count']):,} candidates, {int(float(row['sum'])):,} confirmed",
            f"signature name rule {row['name_rule']}", hf_cmd.split()[1], hf_in, hf_cmd)
    for name, row in planted["container"].items():
        add(f"D7-{name}", f"TP {row['tp']}, FN {row['fn']}, FP {row['fp']}, TN {row['tn']}; version {row['version_correct']}; "
            f"PQ marker {row['pq_marker_correct']}", f"planted container detector {name}", "scripts/planted_tests.py",
            "tests/planted/", "python scripts/planted_tests.py")
    for row in csv_rows("tls_lab_classifier.csv"):
        add(f"D8-{row['server']}", f"truth {row['truth_label']}, classifier {row['classifier_label']}; prefers hybrid truth "
            f"{row['truth_prefers_hybrid'] or 'n/a'}, classifier {row['classifier_prefers_hybrid']}", f"TLS lab server {row['server']} ({row['config']})",
            "scripts/tls_lab.py", "tls_lab/Dockerfile", "python scripts/tls_lab.py")
    examples = load("worked_examples.json")
    for key in ("image_t0", "image_t2"):
        ex = examples[key]
        add(f"W-{key}", f"{ex['repository']}:{ex['tag']} pushed {ex['pushed']} -> {ex['level']}; system OpenSSL {ex['system_openssl']}; "
            f"Python ssl {ex['python_ssl_openssl']}; " + ", ".join(f"{i['family']} {i['version']} {i['status']} x{i['files']}" for i in ex["instances"]),
            "worked example", "scripts/worked_examples.py", "results/image_levels.csv", "python scripts/worked_examples.py")
    for key in ("hf_r3", "hf_r2", "hf_candidate_rejected"):
        add(f"W-{key}", ", ".join(f"{k}={v}" for k, v in examples[key].items()), "worked example", "scripts/worked_examples.py",
            "data/derived/hf_signature_inspection.csv", "python scripts/worked_examples.py")

    # Review round 1 (the independent review)
    review = load("review_measures.json")
    rcmd = "python scripts/analyze_review_measures.py"
    rin = "results/image_instances.csv, results/hfxet_*.csv, data/raw/image_configs.jsonl"
    add("H6b", f"{pct(hf['confirmed_signature_files'] / (hf['signature_candidate_files'] - hf['signature_candidates_not_fetchable']))} of "
        f"{hf['signature_candidate_files'] - hf['signature_candidates_not_fetchable']:,} fetched; "
        f"{pct(hf['confirmed_signature_files'] / hf['signature_candidate_files'])} of all {hf['signature_candidate_files']:,} candidates",
        "name-rule precision with both denominators (L2)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H13b", f"{int(top_tier['signed'])} of {int(top_tier['repos']):,}; {100 * float(top_tier['signed_share']):.2f}% "
        f"[{100 * float(top_tier['signed_share_wilson_low']):.2f}, {100 * float(top_tier['signed_share_wilson_high']):.2f}]",
        "repos with a signature artefact in the >=100k tier, two-decimal Wilson CI (L3)", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H28", f"{hf['length_only_files']} files in {hf['length_only_repos']} repos, of which {hf['pq_by_length_files']} has an ML-DSA length",
        "artefacts whose algorithm only their length suggests, reported as unknown (M4); R3 = 0", hf_cmd.split()[1], hf_in, hf_cmd)
    add("H28b", f"{hf['length_only_raw_files']} raw byte strings and {hf['length_only_der_files']} DER ECDSA signatures (curve by length)",
        "split of the length-only files by format (round 2, N7)", hf_cmd.split()[1], hf_in, hf_cmd)
    xs = hf["xet_enabled"]
    add("H29", f"{sum(v[0] for v in xs['by_tier'].values())} of {xs['checked']} xetEnabled (all tiers 400/400)",
        "Xet status of the stratified sample (H1)", "scripts/hf_sample_xet.py, scripts/analyze_hf.py", "data/derived/hf_sample_xet.csv",
        "python scripts/hf_sample_xet.py && python scripts/analyze_hf.py", "9092")
    coverage = load("hf_signature_coverage.json")
    for label, key in (("largest account", "top_author_only"), ("other accounts", "excluding_top_author"), ("all", "with_weight_files")):
        c = coverage[key]
        add(f"C1-{label}", f"{c['repos']} repos: all covered {c['all_weights_covered']}, some {c['some_covered']}, none {c['none_covered']} "
            f"(repo-level artefact {c['none_covered_with_repo_level_artefact']}); weight files signed {c['weight_files_covered']:,} of {c['weight_files']:,}",
            f"per-file signature coverage, {label} (M1)", "scripts/hf_signature_coverage.py", "data/raw/hf_census/page_*.json.gz",
            "python scripts/hf_signature_coverage.py")
    v = load("hf_sigstore_verification.json")
    add("V1", f"{v['signature_valid']}/{v['sampled']} valid; {v['subjects']} files named: {v['subjects_matching_hub']} match Hub SHA-256, "
        f"{v['subjects_mismatching_hub']} differ, {v['subjects_without_hub_digest']} missing; {v['bundles_all_subjects_match']} bundles match in full",
        "offline check of 30 random Sigstore bundles (M1)", "scripts/verify_sigstore_sample.py", "Hub files", "python scripts/verify_sigstore_sample.py", "9092")
    a = load("hf_audit.json")
    add("D9", f"confirmed {a['tp']}/{a['tp'] + a['fp']} agree [{100 * a['precision_wilson'][0]:.1f}, 100]; rejected {a['tn']}/{a['tn'] + a['fn']} agree "
        f"[{100 * a['rejected_correct_wilson'][0]:.1f}, 100]; {a['uncertain']} uncertain", "blind audit of 200 real Hub candidates (M4)",
        "scripts/hf_audit_sample.py, scripts/hf_audit_score.py", "data/derived/hf_audit_labels.csv", "python scripts/hf_audit_score.py", "9092")
    versions = csv_rows("hfxet_versions.csv")
    hello = {r["version"]: r for r in csv_rows("hfxet_clienthello.csv")}
    groups = {}
    for row in versions:
        stack = row["tls_stack"].split(" (")[0] if "OpenSSL" in row["tls_stack"] else f"rustls with {row['provider']}"
        groups.setdefault(stack, []).append(row)
    for stack, members in groups.items():
        first, last = members[0], members[-1]
        h = hello.get(first["version"], {})
        add(f"X1-{first['version']}", f"{first['version']} to {last['version']} ({first['uploaded']} to {last['uploaded']}): {stack}; offers "
            f"{h.get('offered_groups', '').replace('|', ' ')}; key share {h.get('key_shares', '')}",
            "hf_xet key exchange by release (H1)", "scripts/hfxet_versions.py, scripts/tls_lab_hfxet.py", "PyPI wheels (SHA-256 in results/hfxet_versions.csv)",
            "python scripts/hfxet_versions.py && python scripts/tls_lab_hfxet.py")
    for row in csv_rows("hfxet_server_negotiation.csv"):
        add(f"X2-{row['server']}-{row['hf_xet']}", f"HRR {row['hello_retry_request']}; negotiated {row['negotiated_group'] or 'none (failed)'}",
            f"hf_xet {row['hf_xet']} against {row['server']} on 127.0.0.1 (H1)", "scripts/tls_lab_hfxet_server.py", "tls_lab/Dockerfile",
            "python scripts/tls_lab_hfxet_server.py")
    s_cmd = "python scripts/tls_lab_server_choice.py"
    for row in csv_rows("tls_lab_server_choice.csv"):
        add(f"K1-{row['server']}-{row['offer'].split()[0]}-{row['offer'].split(' ', 1)[1]}",
            f"client groups {row['client_groups']}; key shares {row['client_key_shares']}; HRR {row['hello_retry_request'] or 'none'}; "
            f"final group {row['negotiated_group'] or 'none'} ({row['outcome']}); {row['runs']} runs agree {row['runs_agree']}",
            f"{row['server']} (default configuration) against offer {row['offer']} on 127.0.0.1 (finish round)",
            "scripts/tls_lab_server_choice.py", "tls_lab/Dockerfile, data/planted_sources (Go and Node.js archives), hf_xet wheels", s_cmd)
    choice = load("server_choice.json")
    c_cmd = "python scripts/analyze_server_choice.py"
    c_in = "results/tls_lab_server_choice.csv, results/image_download_client.csv, results/image_instances.csv"
    for scope in ("A1", "A2", "frameB", "all"):
        c = choice[scope]
        add(f"K2-{scope}", f"resolved {c['resolved']}; matched {c['matched']}; hybrid with a hybrid-first offer {c['hybrid_with_hybrid_first_offer']}; "
            f"hybrid with the hf_xet 1.3.0 offer {c['hybrid_with_hybrid_last_offer']}; lab servers "
            + ", ".join(f"{k} {v}" for k, v in c["lab_servers"].items()),
            f"entry processes matched to lab servers, {scope} (finish round)", "scripts/analyze_server_choice.py", c_in, c_cmd)
    add("K3", ", ".join(f"{k} {v}" for k, v in choice["go_default_hybrid_entry_versions"].items()),
        "Go versions of the default-hybrid Go entry binaries (finish round)", "scripts/analyze_server_choice.py", c_in, c_cmd)
    for entry in choice["entries"]:
        add(f"K4-{entry['repository']}:{entry['tag']}", f"{entry['entry']} ({entry['stack']}{', ' + entry['go_version'].replace('|', ' or ') if entry['go_version'] else ''}) "
            f"-> {entry['lab_server']}; hybrid-first offer {entry['hybrid_first_offer_outcome'] or 'not tested'}; "
            f"hf_xet 1.3.0 offer {entry['hybrid_last_offer_outcome'] or 'not tested'}",
            "entry process and the lab server matched to it (finish round)", "scripts/analyze_server_choice.py", c_in, c_cmd)
    add("K5", ", ".join(f"{k} {v}" for k, v in choice["A1_hybrid_last_offer_by_role"].items()),
        "A1 entry processes that would choose hybrid for the hf_xet 1.3.0 offer, by program role judged from the "
        "program and repository names (added after the finish check)", "scripts/analyze_server_choice.py", c_in, c_cmd)
    dependency = next(r for r in csv_rows("hfhub_xet_dependency.csv") if r["hf_xet_default_dependency"] == "True")
    add("X3", f"huggingface_hub {dependency['version']} ({dependency['uploaded']}): {dependency['requirement']}",
        "first release with hf_xet as a default dependency (H1)", "scripts/hfhub_xet_dependency.py", "PyPI metadata",
        "python scripts/hfhub_xet_dependency.py")
    for key in ("download_A1", "download_A2", "download_frameB", "download_all"):
        d = review[key]
        add(f"X4-{key.split('_')[1]}", f"{d['images']} images; huggingface_hub {d['with_huggingface_hub']}, hf_xet {d['with_hfxet']}, hf_xet offers hybrid "
            f"{d['hfxet_offers_hybrid']}, hybrid key share first {d['hfxet_hybrid_key_share_first']}; Python ssl default-hybrid among hub images "
            f"{d['hub_python_ssl_default_hybrid']}/{d['hub_python_ssl_known']}", f"model-download client, {key.split('_')[1]} (H1)", "scripts/analyze_review_measures.py", rin, rcmd)
    s = review["sensitivity_A1"]
    add("I19", ", ".join(f"{k} {s[k]}" for k in s if not k.endswith("wilson")), "A1 sensitivity of the default-hybrid count (M2)",
        "scripts/analyze_review_measures.py", rin, rcmd, "9092")
    e = review["entry_A1"]
    add("I20", f"resolved {e['resolved']} of 89; default-hybrid {e['resolved_default_hybrid']}; classes {e['classes']}",
        "A1 entry process from image config (M2)", "scripts/fetch_image_configs.py, scripts/analyze_review_measures.py", "data/raw/image_configs.jsonl", rcmd)
    cnf = review["openssl_configs"]
    add("I21", f"{cnf['images']} images; with a config file {cnf['with_config_file']}; overriding groups {cnf['with_group_settings']}",
        "OpenSSL configuration files where the level rests on a standalone OpenSSL 3.5 (M2)", "scripts/scan_openssl_configs.py",
        "data/raw/image_openssl_configs.jsonl", "python scripts/scan_openssl_configs.py")
    dom = img["frameA_eligible_domain"]
    add("I22", f"eligible top 1,000 about {dom['top1000_eligible_estimate']:.0f}; A2 part {dom['A2_eligible_estimate']:.0f} [{dom['A2_eligible_ci'][0]:.0f}, {dom['A2_eligible_ci'][1]:.0f}] of 900",
        "eligible domain size (M3)", img_cmd.split()[1], img_in, img_cmd, "9092")
    for p in periods:
        add(f"I23-{p['period']}", f"{p['any_default_hybrid']}/{p['images']} {wilson_text(p['any_default_hybrid_wilson'])}",
            "Frame B any default-hybrid stack with Wilson CI (M3)", img_cmd.split()[1], img_in, img_cmd, "9092")

    # Mosca
    for asset, row in grid.items():
        add(f"M-{asset}", f"x={row['x_years']}, y>={row['y_years_lower']}, x+y={row['x_plus_y']}; E(z=5)={row['E_z5']}, "
            f"E(z=10)={row['E_z10']}, E(z=15)={row['E_z15']}, E(z=20)={row['E_z20']}", f"Mosca exposure, {asset}",
            "scripts/analyze_mosca.py", "results/hf_numbers.json, results/image_frameB.csv", "python scripts/analyze_mosca.py")
    add("M-y", f"signature y >= {mosca['y_signature_lower_bound_years']:.2f}; transport y >= {mosca['y_transport_years'][0]:.2f} ({mosca['y_transport_note']})",
        "migration-time inputs", "scripts/analyze_mosca.py", "results/", "python scripts/analyze_mosca.py")
    add("M-y-client", f"client y = {mosca['y_client_years']:.2f} years ({mosca['y_client_note']}); before the first release "
        f"{mosca['y_client_vendor_years']:.2f}; after it {mosca['y_client_install_years']:.2f}",
        "measured migration time of the weight-download client (one client, not the system)", "scripts/analyze_mosca.py",
        "results/adoption.json", "python scripts/analyze_mosca.py")
    add("M-y-client-first", f"client y = {mosca['y_client_first_crossing_years']:.2f} years with the first 90% crossing instead of the sustained one",
        "measured client migration time, first-crossing reading (finish round)", "scripts/analyze_mosca.py",
        "results/adoption.json", "python scripts/analyze_mosca.py")

    # Install-weighted migration (innovation round 1)
    adoption = load("adoption.json")
    a_in = "data/raw/pypi_installs/ (PyPI download dataset, CC BY 4.0, via ClickPy)"
    a_cmd = "python scripts/analyze_adoption.py"
    manifest = json.loads((BUILD / "data" / "raw" / "pypi_installs" / "manifest.json").read_text())
    add("A-queries", f"{manifest['queries_total']} queries, run {manifest['run_at_utc']}", "ClickPy queries made for the install counts",
        "scripts/fetch_pypi_installs.py", "ClickPy public SQL service, user play", "python scripts/fetch_pypi_installs.py")
    add("A0", f"window {adoption['window_days']} days; {adoption['replicates']:,} bootstrap replicates; seed {adoption['seed']}",
        "migration-time settings", "scripts/analyze_adoption.py", a_in, a_cmd, str(adoption["seed"]))
    for project, p in adoption["projects"].items():
        tag = "A-xet" if project == "hf-xet" else "A-hub"
        add(f"{tag}-release", f"{project} {p['threshold']} released {p['released']} ({p['meaning']})", "threshold release",
            "scripts/analyze_adoption.py", "results/hfxet_versions.csv, results/hfhub_xet_dependency.csv", a_cmd)
        for key in ("t50_first", "t50_sustained", "t90_first", "t90_sustained"):
            e = p[key]
            ci = e.get("bootstrap_95ci_days")
            add(f"{tag}-{key}", f"{e['days']} days ({e.get('date')}); 95% CI {ci[0]} to {ci[1]} days; lowest share after "
                f"{100 * e['lowest_share_after']:.1f}%; bootstrap reached {e['bootstrap_reached']}",
                f"{project}: days from release to the {key.split('_')[0][1:]}% {key.split('_')[1]} crossing of the 7-day installs share",
                "scripts/analyze_adoption.py", a_in, a_cmd, str(adoption["seed"]))
        add(f"{tag}-census", f"share {100 * p['share_at_census']:.1f}%; installs in census week {p['installs_in_census_week']:,}; "
            f"all installs {p['installs_total']:,}", f"{project}: migrated share on 2026-12-09", "scripts/analyze_adoption.py", a_in, a_cmd)
        if "share_range_day7_to_t50_first" in p:
            low, high = p["share_range_day7_to_t50_first"]
            add(f"{tag}-plateau", f"{100 * low:.1f}% to {100 * high:.1f}% from day 7 to day {p['t50_first']['days'] - 1}",
                f"{project}: share before the first 50% crossing", "scripts/analyze_adoption.py", a_in, a_cmd)
        mix = p["installer_mix_last_365_days"]
        add(f"{tag}-installers", ", ".join(f"{k} {100 * v:.1f}%" for k, v in mix.items()),
            f"{project}: installer mix, last 365 days", "scripts/analyze_adoption.py", a_in, a_cmd)
        for label, s in p["sensitivity"].items():
            add(f"{tag}-sens-{label.replace(' ', '-')}", ", ".join(f"{k} {100 * v:.1f}%" if k in ("share_at_census", "installs_share") else f"{k} {v}" for k, v in s.items()),
                f"{project}: crossing days, {label}", "scripts/analyze_adoption.py", a_in, a_cmd)
        for window, w in p["window_sensitivity"].items():
            add(f"{tag}-window-{window}", ", ".join(f"{k} {v}" for k, v in w.items()),
                f"{project}: crossing days with a {window}-day window (finish round)", "scripts/analyze_adoption.py", a_in, a_cmd)
        add(f"{tag}-data", f"{p['days_in_data']} days from {p['first_day_in_data']}; days without rows {p['days_without_rows']}; "
            f"days where per-version and per-day totals differ {p['days_version_sum_differs_from_daily_total']}, at most "
            f"{100 * p['max_relative_difference']:.1f}%", f"{project}: data checks", "scripts/analyze_adoption.py", a_in, a_cmd)
    return rows


def main():
    rows = results_table()
    lines = [
        "# results.md: every number in the manuscript",
        "",
        "Run from the build folder with the venv active (`uv venv && uv pip sync requirements.lock`).",
        "Each row names the script that computes the value, its input and the command. Seeds apply to",
        "the sampling scripts (seed 9092); analysis scripts are deterministic.",
        "",
        "## Versions and access",
        "",
        "* Python 3.12.10; packages pinned in `requirements.lock` (pandas 3.1.2, numpy 2.2.6, scipy 1.16.3,",
        "  matplotlib 3.11.2, huggingface-hub 2.6.0, python-docx 1.2.0, requests 2.34.2).",
        "* Hugging Face Hub API census: started 2026-12-09T08:22:48Z, finished 2026-12-09T09:01:42Z,",
        "  3,313 pages (`data/raw/hf_census/state.json`). Data: repository metadata under the Hugging Face",
        "  Terms of Service; models keep their own licences (62% carry none, H19). We release only",
        "  derived per-repository features and counts.",
        "* Docker Hub: category search accessed 2026-12-09T08:24:48Z (`data/raw/dockerhub_category/meta.json`;",
        "  15,102 results reported, first 1,000 served). Images read by digest from registry-1.docker.io as",
        "  anonymous pulls (`data/raw/registry_pull_log.jsonl`); every digest is in `data/image_sample.csv`.",
        "  Image contents are not redistributed; only per-image inventories (`data/raw/images/*.json`).",
        "* TLS lab: `alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2` with",
        "  openssl 3.5.10-r0, python3 3.12.16-r0, gnutls-utils 3.8.14-r0 (`tls_lab/Dockerfile`), run 2026-12-09T08:55:50Z,",
        "  only on 127.0.0.1. Lab image id in `results/tls_lab.json`.",
        "* PyPI install counts: PyPI download dataset (`bigquery-public-data.pypi.file_downloads`, Python Software",
        "  Foundation, CC BY 4.0, https://docs.pypi.org/api/bigquery/) read through ClickPy's public SQL service",
        "  (https://sql-clickhouse.clickhouse.com/, anonymous user `play`) on 2026-12-11 by `scripts/fetch_pypi_installs.py`,",
        "  the per-version table one month per query; queries, run time, row counts and SHA-256 in",
        "  `data/raw/pypi_installs/manifest.json`. No BigQuery account; no Hugging Face, Docker Hub or CDN server contacted.",
        "* Sizes not released in git: raw Hub API pages 562 MB (`du -sh data/raw/hf_census`), census feature table",
        "  104 MB (`data/derived/hf_census_features.csv.gz`, SHA-256 in the `.sha256` file next to it).",
        "* Mosca z: Global Risk Institute Quantum Threat Timeline Report 2025 (Mosca and Piani, March 2026),",
        "  author's copy `data/sources/gri_qtt_2025.pdf` (not redistributed), p. 6 and section 4.2.1: ~15% within 5 years (optimistic), ~28% (pessimistic) to",
        "  ~49% (optimistic) within 10 years, ~51% by 15 and ~69% by 20 years (pessimistic).",
        "",
        "## Numbers",
        "",
        "| ID | Value | Meaning | Script | Input | Command | Seed |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        cells = [row[k].replace("|", "/") for k in ("id", "value", "meaning", "script", "input", "command", "seed")]
        lines.append("| " + " | ".join(cells) + " |")
    lines += [
        "",
        "## Numbers in the text that the scripts do not compute",
        "",
        "Listed so the number audit in `scripts/build_manuscript.py` can match every number in the manuscript.",
        "",
        "| Number in the text | What it is | Source |",
        "|---|---|---|",
        "| 49.3% of 32,011 domains | Figure quoted from Dubey and Varshney 2026 | `citation-check-final.md` |",
        "| 114,361 commits in 179 projects | Figure quoted from Saha Dip et al. 2026 | `citation-check-final.md` |",
        "| 128,338 repositories; 23.9% verified | Figures quoted from Schorlemmer et al. 2024 | `citation-check-final.md` |",
        "| 760,460 models | Figure quoted from Stalnaker et al. 2026 | `citation-check-final.md` |",
        "| 73.5% of hybrid-supporting server IP addresses | Figure quoted from Arifin and Chung 2026 (arXiv:2612.10319, abstract) | `citation-check-final.md` |",
        "| 99.3% and 97.8% | H7-R0 share of repositories (99.309%) and of downloads (97.84%), rounded | row H7-R0 above |",
        "| 268 | H24 length-only files (269) minus the one whose length matches ML-DSA | row H24 above |",
        "| 461 GB | I1 compressed volume streamed (460.9 GB), rounded | row I1 above |",
        "| 11691 | Prefix of the image digest sha256:11691e035a36 (worked example) | `data/image_sample.csv` |",
        "| RSA-2048, ML-DSA-65, HTTP 429, PEP 440 | Names of an algorithm, a parameter set, a status code and a standard | none |",
        "| 99, 999 | Labels of the download tiers (10 to 99, 100 to 999) | `docs/measurement-rules.md` |",
    ]
    lines += [
        "",
        "## Worked examples (measurement rules, docs/measurement-rules.md section 5)",
        "",
        "Generated by `python scripts/worked_examples.py` into `results/worked_examples.md` and copied into the manuscript.",
        "",
        "## Not used",
        "",
        "* uv 0.9.0 and 0.13.13 (rustls) against the lab: inconclusive (the client stopped before TLS: no",
        "  interpreter found). Dropped; the paper makes no claim about uv.",
        "* No third-party TLS endpoint was probed. The original paper's live-endpoint part is dropped.",
        "* D4 preference: the released run (2026-12-09T15:07:30Z) gives 5/5. A first run at 08:55:50Z gave 5/6 because the",
        "  SecP256r1MLKEM768-only server was labelled as preferring hybrid; the probe offers only X25519MLKEM768 and X25519, so",
        "  preference is undefined for that server and its label was changed to None before the released run.",
        "* hf_sample has_xet (0 in every repository) came from a listing field that never carries Xet data; it is not used.",
    ]
    (BUILD / "results.md").write_text("\n".join(lines) + "\n")
    print(f"{len(rows)} rows")


if __name__ == "__main__":
    main()
