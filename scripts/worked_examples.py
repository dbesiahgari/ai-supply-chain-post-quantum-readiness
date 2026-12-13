"""Worked examples of the measurement rules, from real records (docs/measurement-rules.md section 5).

Output: results/worked_examples.md and results/worked_examples.json (read by the manuscript builder).
"""

import json
from pathlib import Path

import pandas as pd

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
DERIVED = BUILD / "data" / "derived"


def image_example(levels, instances, repository, tag):
    row = levels[(levels.repository == repository) & (levels.tag == tag)].iloc[0]
    own = instances[(instances.repository == repository) & (instances.tag == tag) & (~instances.pyca_cryptography)]
    summary = own.groupby(["family", "version", "status"], dropna=False).size().reset_index(name="files")
    return {
        "repository": repository, "tag": tag, "digest": row.manifest_digest, "pushed": str(row.pushed)[:10],
        "level": row.level, "system_openssl": row.system_openssl, "python_ssl_openssl": row.python_ssl_openssl,
        "instances": [{"family": r.family, "version": "" if pd.isna(r.version) else str(r.version),
                       "status": r.status, "files": int(r.files)} for r in summary.itertuples()],
    }


def main():
    levels = pd.read_csv(RESULTS / "image_levels.csv")
    instances = pd.read_csv(RESULTS / "image_instances.csv")
    signatures = pd.read_csv(DERIVED / "hf_signature_inspection.csv")
    examples = {
        "image_t0": image_example(levels, instances, "pytorch/pytorch", "latest"),
        "image_t2": image_example(levels, instances, "vllm/vllm-openai", "v0.27.0-ubuntu2404"),
    }
    confirmed = signatures[signatures.confirmed == True]  # noqa: E712
    pq = confirmed[confirmed.pq == True].iloc[0]  # noqa: E712
    sigstore = confirmed[(confirmed.format == "sigstore_bundle")].iloc[0]
    examples["hf_r3"] = {"id": pq.id, "path": pq.path, "format": pq.format, "algorithm": pq.algorithm}
    examples["hf_r2"] = {"id": sigstore.id, "path": sigstore.path, "format": sigstore.format,
                         "algorithm": sigstore.algorithm, "has_tlog": bool(sigstore.has_tlog)}
    unconfirmed = signatures[(signatures.confirmed == False) & (signatures.fetch == "ok")]  # noqa: E712
    named_json = unconfirmed[(unconfirmed.name_rule == "signature_named_json") & unconfirmed.path.str.endswith("signature.json") & ~unconfirmed.id.str.contains("nsfw", case=False)].sort_values("id").iloc[0]
    examples["hf_candidate_rejected"] = {"id": named_json.id, "path": named_json.path, "name_rule": named_json.name_rule}
    (RESULTS / "worked_examples.json").write_text(json.dumps(examples, indent=1, default=str))

    lines = ["# Worked examples", ""]
    for key in ("image_t0", "image_t2"):
        ex = examples[key]
        lines.append(f"## {ex['repository']}:{ex['tag']} ({ex['digest'][:19]}..., pushed {ex['pushed']}) -> {ex['level']}")
        lines.append("")
        lines.append(f"System OpenSSL {ex['system_openssl']}; OpenSSL used by Python ssl {ex['python_ssl_openssl']}.")
        lines.append("")
        lines.append("| family | version | status | files |")
        lines.append("|---|---|---|---|")
        lines += [f"| {i['family']} | {i['version']} | {i['status']} | {i['files']} |" for i in ex["instances"]]
        lines.append("")
    for key in ("hf_r3", "hf_r2", "hf_candidate_rejected"):
        lines.append(f"## {key}: " + ", ".join(f"{k}={v}" for k, v in examples[key].items()))
        lines.append("")
    (RESULTS / "worked_examples.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
