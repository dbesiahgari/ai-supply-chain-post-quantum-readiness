"""How much of a signed repository does its signature cover? (review issue M1)

For every repository with a content-confirmed signature artefact, the census file list (raw
Hub API pages) gives its weight files (hf_rules.FORMAT_PATTERNS). A weight file W counts as
covered by a per-file signature when a confirmed signature artefact is named W plus a
signature suffix (.sig, .asc, .gpg, .p7s, .sigstore, .sigstore.json, .sigstore.bundle,
.minisig). Artefacts that sign a manifest of many files (OpenSSF model.sig, in-toto or DSSE
attestations) are recorded as repo-level; their subject lists were not read, so their
coverage is unknown.

Output: results/hf_signature_coverage.csv (one row per signed repository) and
results/hf_signature_coverage.json (summary).
"""

import gzip
import json
import re
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hf_rules  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
PAGES = BUILD / "data" / "raw" / "hf_census"
SUFFIX = re.compile(r"\.(sig|asc|gpg|p7s|minisig|sigstore|sigstore\.json|sigstore\.bundle)$", re.I)
REPO_LEVEL = re.compile(r"((^|/)model\.sig|\.intoto\.jsonl?|\.dsse(\.json)?|(^|/)attestation[^/]*\.json|\.att\.json)$", re.I)


def is_weight(path):
    return any(p.search(path) for _, p in hf_rules.FORMAT_PATTERNS)


def main():
    inspection = pd.read_csv(BUILD / "data" / "derived" / "hf_signature_inspection.csv")
    confirmed = inspection[inspection.confirmed == True]  # noqa: E712
    signed = {repo: set(group.path) for repo, group in confirmed.groupby("id")}
    files = {}
    for page in sorted(PAGES.glob("page_*.json.gz")):
        with gzip.open(page, "rt", encoding="utf-8") as handle:
            for model in json.load(handle):
                if model["id"] in signed:
                    files[model["id"]] = [s["rfilename"] for s in model.get("siblings") or []]
    rows = []
    for repo, sigs in signed.items():
        names = files.get(repo, [])
        weights = [n for n in names if is_weight(n) and not SUFFIX.search(n)]
        targets = {SUFFIX.sub("", s) for s in sigs if SUFFIX.search(s) and not REPO_LEVEL.search(s)}
        covered = [w for w in weights if w in targets]
        rows.append({"id": repo, "author": repo.split("/")[0], "weight_files": len(weights), "covered_per_file": len(covered),
                     "share_covered": (len(covered) / len(weights)) if weights else None,
                     "repo_level_artefacts": sum(1 for s in sigs if REPO_LEVEL.search(s)),
                     "signature_artefacts": len(sigs), "in_census_listing": repo in files})
    table = pd.DataFrame(rows)
    table.to_csv(BUILD / "results" / "hf_signature_coverage.csv", index=False)
    with_weights = table[table.weight_files > 0]
    top = with_weights.author.value_counts().index[0]

    def summary(part):
        return {"repos": int(len(part)),
                "all_weights_covered": int((part.share_covered == 1).sum()),
                "some_covered": int(((part.share_covered > 0) & (part.share_covered < 1)).sum()),
                "none_covered": int((part.share_covered == 0).sum()),
                "none_covered_with_repo_level_artefact": int(((part.share_covered == 0) & (part.repo_level_artefacts > 0)).sum()),
                "weight_files": int(part.weight_files.sum()), "weight_files_covered": int(part.covered_per_file.sum()),
                "median_share_covered": float(part.share_covered.median())}
    out = {"signed_repos": int(len(table)), "in_census_listing": int(table.in_census_listing.sum()),
           "signed_repos_without_weight_files": int((table.weight_files == 0).sum()),
           "with_weight_files": summary(with_weights), "top_author": top,
           "top_author_only": summary(with_weights[with_weights.author == top]),
           "excluding_top_author": summary(with_weights[with_weights.author != top])}
    (BUILD / "results" / "hf_signature_coverage.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
