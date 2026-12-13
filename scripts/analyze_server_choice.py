"""What would the images' own entry processes choose as TLS servers? (finish round, 2026-12-12)

Joins the loopback server-choice lab (results/tls_lab_server_choice.csv, scripts/tls_lab_server_choice.py)
with the entry processes resolved from the image configurations (results/image_download_client.csv,
scripts/analyze_review_measures.py). Each resolved entry process is matched to one lab server by its
TLS stack, following docs/measurement-rules.md section 9, item 5. Whether a process terminates TLS
itself was not checked, so the counts say what its stack would choose if it did.

Output: results/server_choice.json
"""

import csv
import json
from collections import Counter
from pathlib import Path

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
HYBRID_FIRST = "O1 s_client default"
HYBRID_LAST = "O3 hf_xet 1.3.0"
# Added after the runs, after the independent finish check (docs/measurement-rules.md section 9, item 6):
# entry programs whose file name and repository mark them as a launcher, boot stub, bootstrapper,
# device plugin or command-line tool. Judged from those two names only; what each program does was not checked.
LAUNCHERS_AND_CLIS = {"launcher", "boot", "container-bootstrapper64", "intel_gpu_device_plugin", "scw"}


def rows(name):
    with (RESULTS / name).open() as handle:
        return list(csv.DictReader(handle))


def lab_server(entry):
    """docs/measurement-rules.md section 9, item 5."""
    family, status = entry["entry_class"], entry["entry_status"]
    base = entry["entry_argv0"].rsplit("/", 1)[-1]
    if family == "binary:go":
        return {"default-hybrid": "Go 1.24.13 crypto/tls", "draft-hybrid": "Go 1.23.12 crypto/tls",
                "none": "Go 1.22.12 crypto/tls"}[status]
    if family == "binary:openssl" and status == "default-hybrid":
        return "Node.js v24.24.0 tls" if base == "node" else "OpenSSL 3.5.10 s_server"
    if family == "python":
        return "Python 3.12 ssl on OpenSSL 3.5.10" if status == "default-hybrid" else "no hybrid group (version rule)"
    return "not tested (" + family.split(":", 1)[-1] + ")"


def entry_role(entry):
    """docs/measurement-rules.md section 9, item 6 (added after the runs)."""
    base = entry["entry_argv0"].rsplit("/", 1)[-1]
    if base in LAUNCHERS_AND_CLIS:
        return "launcher or CLI"
    if base.startswith("python") or base == "node":
        return "interpreter"
    return "named program"


def main():
    lab = {(r["server"], r["offer"]): r for r in rows("tls_lab_server_choice.csv")}
    servers = sorted({server for server, _ in lab})
    by_server = {}
    for server in servers:
        by_server[server] = {offer: {"outcome": r["outcome"], "hello_retry_request": r["hello_retry_request"],
                                     "negotiated_group": r["negotiated_group"]}
                             for (s, offer), r in lab.items() if s == server}
    instances = rows("image_instances.csv")
    entries = [r for r in rows("image_download_client.csv") if r["entry_class"] != "unresolved"]
    detail, out = [], {"hybrid_first_offer": HYBRID_FIRST, "hybrid_last_offer": HYBRID_LAST, "servers": by_server}
    for entry in entries:
        server = lab_server(entry)
        base = entry["entry_argv0"].rsplit("/", 1)[-1]
        go_versions = sorted({i["version"] for i in instances if i["manifest_digest"] == entry["manifest_digest"]
                              and i["family"] == "go" and i["path"].rsplit("/", 1)[-1] == base})
        first = lab.get((server, HYBRID_FIRST), {}).get("outcome", "")
        last = lab.get((server, HYBRID_LAST), {}).get("outcome", "")
        if server == "no hybrid group (version rule)":
            first = last = "classical"
        detail.append({"frame": entry["frame"], "stratum": entry["stratum"], "repository": entry["repository"],
                       "tag": entry["tag"], "entry": entry["entry_argv0"], "stack": f"{entry['entry_class']} {entry['entry_status']}",
                       "lab_server": server, "go_version": "|".join(go_versions),
                       "hybrid_first_offer_outcome": first, "hybrid_last_offer_outcome": last,
                       "role": entry_role(entry)})
    for scope, keep in (("A1", lambda d: d["stratum"] == "A1"), ("A2", lambda d: d["stratum"] == "A2"),
                        ("frameB", lambda d: d["frame"] == "B"), ("all", lambda d: True)):
        part = [d for d in detail if keep(d)]
        tested = [d for d in part if not d["lab_server"].startswith("not tested")]
        out[scope] = {
            "resolved": len(part), "matched": len(tested),
            "lab_servers": dict(sorted(Counter(d["lab_server"] for d in part).items())),
            "hybrid_with_hybrid_first_offer": sum(d["hybrid_first_offer_outcome"] == "hybrid" for d in tested),
            "hybrid_with_hybrid_last_offer": sum(d["hybrid_last_offer_outcome"] == "hybrid" for d in tested),
        }
    go_default = [d for d in detail if d["lab_server"] == "Go 1.24.13 crypto/tls"]
    out["go_default_hybrid_entry_versions"] = dict(sorted(Counter(d["go_version"] for d in go_default).items()))
    out["A1_hybrid_last_offer_by_role"] = dict(sorted(Counter(
        d["role"] for d in detail if d["stratum"] == "A1" and d["hybrid_last_offer_outcome"] == "hybrid").items()))
    out["entries"] = detail
    (RESULTS / "server_choice.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "entries"}, indent=1))


if __name__ == "__main__":
    main()
