"""Model-repository results (census + inspections + stratified sample).

Inputs: data/derived/hf_census_features.csv.gz, hf_census_candidate_files.csv,
hf_signature_inspection.csv, hf_checksum_inspection.csv, hf_sample.csv,
hf_sample_design.json. Output: results/hf_*.csv and results/hf_numbers.json.
Census figures are population values (no sampling error). Sample figures use
stratified (design-weighted) estimators with 95% intervals.
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd
from statsmodels.stats.proportion import proportion_confint

BUILD = Path(__file__).resolve().parents[1]
DERIVED = BUILD / "data" / "derived"
RESULTS = BUILD / "results"
TIER_BINS = [-1, 0, 9, 99, 999, 99999, np.inf]
TIER_LABELS = ["0", "1-9", "10-99", "100-999", "1k-99k", ">=100k"]
CENSUS_DATE = pd.Timestamp("2026-12-09T08:22:48Z")


def family(algorithm):
    algorithm = str(algorithm)
    # Review issue M4: an algorithm inferred from the byte length of a raw signature is not read
    # from the artefact (random bytes of that length pass), so it is reported as unknown.
    if "by length" in algorithm:
        return "unknown (raw, length only)"
    for name in ("ML-DSA", "SLH-DSA"):
        if name in algorithm:
            return name
    if algorithm.startswith("ECDSA"):
        return "ECDSA"
    if algorithm.startswith("RSA"):
        return "RSA"
    if "Ed25519" in algorithm and "ECDSA" in algorithm:
        return "Ed25519 or ECDSA (raw, by length)"
    if "Ed25519" in algorithm or "EdDSA" in algorithm:
        return "EdDSA"
    if algorithm.startswith("DSA"):
        return "DSA"
    return "unknown"


def stratified_proportion(sample, flag, population):
    """Design-weighted proportion with a normal-approximation 95% interval (stratified SRS)."""
    total = sum(population.values())
    estimate, variance = 0.0, 0.0
    for tier, size in population.items():
        rows = sample[sample.tier == tier]
        n = len(rows)
        if n == 0:
            continue
        p = rows[flag].mean()
        weight = size / total
        estimate += weight * p
        fpc = 1 - n / size if size > n else 0.0
        variance += weight ** 2 * fpc * p * (1 - p) / max(n - 1, 1)
    half = 1.96 * variance ** 0.5
    return estimate, max(0.0, estimate - half), min(1.0, estimate + half)


def main():
    RESULTS.mkdir(exist_ok=True)
    census = pd.read_csv(DERIVED / "hf_census_features.csv.gz", low_memory=False)
    census["tier"] = pd.cut(census.downloads_30d, bins=TIER_BINS, labels=TIER_LABELS).astype(str)
    census["created"] = pd.to_datetime(census.created_at, utc=True, errors="coerce")
    n_models = len(census)
    downloads = census.downloads_30d.sum()
    numbers = {"census_models": int(n_models), "census_downloads_30d": int(downloads),
               "census_cutoff_utc": "2026-12-09T08:22:48Z"}

    inspection = pd.read_csv(DERIVED / "hf_signature_inspection.csv")
    # A PGP armour with no signature packet (for example an encrypted message) is not a signature.
    pgp_without_signature = (inspection.format == "pgp") & (inspection.algorithm == "pgp-alg-None")
    inspection.loc[pgp_without_signature, "confirmed"] = False
    inspection["confirmed"] = inspection.confirmed.astype(str) == "True"
    inspection["family"] = inspection.algorithm.map(family)
    confirmed = inspection[inspection.confirmed]
    numbers["signature_candidate_files"] = int(len(inspection))
    numbers["signature_candidate_repos"] = int(inspection.id.nunique())
    numbers["signature_candidates_not_fetchable"] = int((inspection.fetch != "ok").sum())
    numbers["signature_candidates_not_fetchable_repos"] = int(inspection.loc[inspection.fetch != "ok", "id"].nunique())
    numbers["confirmed_signature_files"] = int(len(confirmed))
    numbers["confirmed_signature_repos"] = int(confirmed.id.nunique())
    numbers["confirmed_signature_authors"] = int(confirmed.id.str.split("/").str[0].nunique())
    name_rule = inspection[inspection.fetch == "ok"].groupby("name_rule").confirmed.agg(["sum", "count"])
    name_rule["precision"] = name_rule["sum"] / name_rule["count"]
    name_rule.to_csv(RESULTS / "hf_name_rule_precision.csv")
    numbers["name_rule_precision_overall"] = float(name_rule["sum"].sum() / name_rule["count"].sum())

    files_by_family = confirmed.family.value_counts()
    repo_families = confirmed.groupby("id").family.agg(lambda f: "|".join(sorted(set(f))))
    repos_by_family = confirmed.groupby("family").id.nunique()
    formats = confirmed.groupby("format").agg(files=("id", "size"), repos=("id", "nunique"))
    formats.to_csv(RESULTS / "hf_signature_formats.csv")
    algo = pd.DataFrame({"files": files_by_family, "repos": repos_by_family}).fillna(0).astype(int)
    algo["share_of_files"] = algo.files / algo.files.sum()
    algo.to_csv(RESULTS / "hf_signature_algorithms.csv")
    by_length = confirmed.algorithm.astype(str).str.contains("by length")
    numbers["length_only_files"] = int(by_length.sum())
    numbers["length_only_repos"] = int(confirmed[by_length].id.nunique())
    numbers["length_only_raw_files"] = int((by_length & (confirmed.format == "raw_signature")).sum())
    numbers["length_only_der_files"] = int((by_length & (confirmed.format == "der_ecdsa_signature")).sum())
    numbers["pq_by_length_files"] = int((by_length & confirmed.algorithm.astype(str).str.contains("ML-DSA|SLH-DSA")).sum())
    numbers["pq_signature_files"] = int(confirmed.family.isin(["ML-DSA", "SLH-DSA"]).sum())
    numbers["pq_signature_repos"] = int(confirmed[confirmed.family.isin(["ML-DSA", "SLH-DSA"])].id.nunique())
    numbers["sigstore_bundle_files"] = int((confirmed.format == "sigstore_bundle").sum())
    numbers["sigstore_bundle_repos"] = int(confirmed[confirmed.format == "sigstore_bundle"].id.nunique())
    numbers["sigstore_with_tlog_files"] = int((confirmed.has_tlog.astype(str) == "True").sum())
    authors = confirmed.groupby(confirmed.id.str.split("/").str[0]).agg(files=("id", "size"), repos=("id", "nunique"))
    authors = authors.sort_values("repos", ascending=False)
    authors.head(20).to_csv(RESULTS / "hf_signing_top_authors.csv")
    numbers["top_author_share_of_signed_repos"] = float(authors.repos.iloc[0] / authors.repos.sum())
    numbers["top_author"] = authors.index[0]
    numbers["top3_author_share_of_signed_repos"] = float(authors.repos.iloc[:3].sum() / authors.repos.sum())

    # Publisher integrity (checksum manifests): census name rule, content precision from the sample.
    candidates = pd.read_csv(DERIVED / "hf_census_candidate_files.csv")
    checksum_repos = set(candidates.loc[candidates["class"] == "checksum", "id"])
    checksum_check = pd.read_csv(DERIVED / "hf_checksum_inspection.csv")
    ok = checksum_check[checksum_check.fetch == "ok"]
    numbers["checksum_sample_fetched"] = int(len(ok))
    numbers["checksum_sample_with_digest"] = int((ok.content_kind != "no_hex_digest").sum())
    numbers["checksum_sample_kinds"] = ok.content_kind.value_counts().to_dict()
    numbers["checksum_sample_name_md5_content_md5"] = int(((ok.name_rule == "md5_manifest") & (ok.content_kind == "md5")).sum())
    numbers["checksum_sample_name_md5"] = int((ok.name_rule == "md5_manifest").sum())

    signed_repos = set(confirmed.id)
    pq_repos = set(confirmed[confirmed.family.isin(["ML-DSA", "SLH-DSA"])].id)
    census["signed"] = census.id.isin(signed_repos)
    census["checksum"] = census.id.isin(checksum_repos)
    census["level"] = np.select([census.id.isin(pq_repos), census.signed, census.checksum], ["R3", "R2", "R1"], "R0")
    levels = census.groupby("level").agg(repos=("id", "size"), downloads=("downloads_30d", "sum"))
    levels = levels.reindex(["R0", "R1", "R2", "R3"], fill_value=0)
    levels["share_repos"] = levels.repos / n_models
    levels["share_downloads"] = levels.downloads / downloads
    levels.to_csv(RESULTS / "hf_provenance_levels.csv")
    numbers["levels"] = {level: {"repos": int(row.repos), "share_repos": float(row.share_repos),
                                 "share_downloads": float(row.share_downloads)} for level, row in levels.iterrows()}
    numbers["signed_repo_share"] = float(census.signed.mean())
    numbers["signed_download_share"] = float(census.loc[census.signed, "downloads_30d"].sum() / downloads)
    numbers["checksum_repo_share"] = float(census.checksum.mean())
    numbers["publisher_crypto_repo_share"] = float((census.signed | census.checksum).mean())

    by_tier = census.groupby("tier").agg(repos=("id", "size"), signed=("signed", "sum"), checksum=("checksum", "sum"),
                                         downloads=("downloads_30d", "sum")).reindex(TIER_LABELS)
    by_tier["signed_share"] = by_tier.signed / by_tier.repos
    ci = [proportion_confint(int(s), int(n), method="wilson") for s, n in zip(by_tier.signed, by_tier.repos)]
    by_tier["signed_share_wilson_low"] = [c[0] for c in ci]
    by_tier["signed_share_wilson_high"] = [c[1] for c in ci]
    by_tier["download_share"] = by_tier.downloads / downloads
    by_tier.to_csv(RESULTS / "hf_by_download_tier.csv")
    census["year"] = census.created.dt.year
    by_year = census.groupby("year").agg(repos=("id", "size"), signed=("signed", "sum"), checksum=("checksum", "sum"))
    by_year["signed_per_100k"] = by_year.signed / by_year.repos * 1e5
    by_year.to_csv(RESULTS / "hf_by_year.csv")
    numbers["signed_excluding_top_author"] = int(census.signed.sum() - authors.repos.iloc[0])

    formats_share = {c[4:]: float(census[c].mean()) for c in census.columns if c.startswith("fmt_")}
    numbers["format_shares"] = formats_share
    numbers["pickle_any_share"] = float(((census.fmt_pytorch_pickle + census.fmt_pickle_other) > 0).mean())
    numbers["safetensors_only_share"] = float(((census.fmt_safetensors == 1) & (census.fmt_pytorch_pickle == 0)
                                               & (census.fmt_pickle_other == 0)).mean())
    numbers["key_or_cert_by_name_repos"] = int((census.n_key_or_cert_files > 0).sum())
    numbers["licence_none_share"] = float(census.licence.isna().mean())

    # Mosca x: age of the models people still download (download-weighted age distribution).
    age_years = (CENSUS_DATE - census.created).dt.days / 365.25
    weights = census.downloads_30d
    age = {}
    for threshold in (1, 2, 3, 4):
        age[f"download_share_age_ge_{threshold}y"] = float(weights[age_years >= threshold].sum() / downloads)
    order = np.argsort(age_years.values)
    cumulative = np.cumsum(weights.values[order]) / downloads
    age["download_weighted_median_age_years"] = float(age_years.values[order][np.searchsorted(cumulative, 0.5)])
    age["download_weighted_p75_age_years"] = float(age_years.values[order][np.searchsorted(cumulative, 0.75)])
    age["oldest_createdAt_in_census"] = str(census.created.min())
    age["note"] = "createdAt starts at the Hub's 2022-03-02 migration for older models, so ages are lower bounds"
    numbers["model_age"] = age

    sample_path = DERIVED / "hf_sample.csv"
    if sample_path.exists():
        sample = pd.read_csv(sample_path)
        design = json.loads((DERIVED / "hf_sample_design.json").read_text())
        population = design["population"]
        usable = sample[sample.fetch.isin(["ok", "gated_metadata_only"])].copy()
        usable["has_lfs"] = usable.n_lfs > 0
        usable["all_lfs_sha256"] = (usable.n_lfs > 0) & (usable.n_lfs_sha256 == usable.n_lfs)
        usable["has_xet"] = usable.n_xet > 0
        scanned = usable[usable.fetch == "ok"].copy()
        scanned["pem_hit"] = scanned.pem_private_key_headers > 0
        st = scanned[scanned.safetensors_checked.astype(str) == "True"].copy()
        st["metadata_has_hash_or_signature"] = st.safetensors_metadata_keys.fillna("").str.contains(
            r"(?i)sha|hash|digest|sig", regex=True)
        st["metadata_nonempty"] = st.safetensors_metadata_keys.fillna("") != ""
        numbers["sample"] = {
            "drawn": int(len(sample)), "usable": int(len(usable)), "content_scanned": int(len(scanned)),
            "fetch_outcomes": sample.fetch.value_counts().to_dict(),
            "has_lfs": stratified_proportion(usable, "has_lfs", population),
            "all_lfs_files_have_sha256_among_has_lfs": float(usable.loc[usable.has_lfs, "all_lfs_sha256"].mean()),
            "has_xet": stratified_proportion(usable, "has_xet", population),
            "pem_hit": stratified_proportion(scanned, "pem_hit", population),
            "pem_hit_repos_unweighted": int(scanned.pem_hit.sum()),
            "pem_headers_total_unweighted": int(scanned.pem_private_key_headers.sum()),
            "text_files_scanned": int(scanned.n_text_files_scanned.sum()),
            "safetensors_headers_read": int(len(st)),
            "safetensors_metadata_nonempty": stratified_proportion(st, "metadata_nonempty", population),
            "safetensors_metadata_hash_or_signature_key": stratified_proportion(st, "metadata_has_hash_or_signature", population),
            "safetensors_metadata_keys_top": st.safetensors_metadata_keys.fillna("").str.split("|").explode()
            .value_counts().head(10).to_dict(),
        }
    xet_path = DERIVED / "hf_sample_xet.csv"
    if xet_path.exists():
        # Review issue H1: Xet status per sampled repository (expand[]=xetEnabled), design-weighted.
        design = json.loads((DERIVED / "hf_sample_design.json").read_text())
        xet = pd.read_csv(xet_path)
        xet = xet[xet.status == 200].copy()
        xet["tier"] = xet.tier.astype(str)
        xet["xet"] = xet.xet_enabled.astype(str) == "True"
        estimate = stratified_proportion(xet, "xet", design["population"])
        numbers["xet_enabled"] = {"checked": int(len(xet)), "share": list(estimate),
                                  "by_tier": {t: [int(g.xet.sum()), int(len(g))] for t, g in xet.groupby("tier")}}
    (RESULTS / "hf_numbers.json").write_text(json.dumps(numbers, indent=1, default=str))
    print(json.dumps(numbers, indent=1, default=str)[:6000])


if __name__ == "__main__":
    main()
