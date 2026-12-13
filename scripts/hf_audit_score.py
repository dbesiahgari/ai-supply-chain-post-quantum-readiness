"""Score the classifier against the labels in data/derived/hf_audit_labels.csv (review issue M4).

Labels were assigned by reading data/derived/hf_audit_blind.txt (bytes only, no classifier
verdict). S = signature or signed attestation, N = not a signature, U = cannot tell.
The labeller was an AI agent (the same AI coding agent setup that ran the study), not a person;
see the manuscript's limitations. Output: results/hf_audit.json
"""
import csv
import json
from pathlib import Path

BUILD = Path(__file__).resolve().parents[1]


def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return [round(c - h, 4), round(c + h, 4)]


def main():
    with (BUILD / "data" / "derived" / "hf_audit_sample.csv").open() as handle:
        sample = {int(r["n"]): r for r in csv.DictReader(handle)}
    with (BUILD / "data" / "derived" / "hf_audit_labels.csv").open() as handle:
        labels = {int(r["n"]): r for r in csv.DictReader(handle)}
    tp = fp = fn = tn = unsure = 0
    disagreements = []
    for n, row in sample.items():
        label = labels[n]["label"]
        predicted = row["classifier_confirmed"] == "True"
        if label == "U":
            unsure += 1
            continue
        truth = label == "S"
        tp += predicted and truth
        fp += predicted and not truth
        fn += (not predicted) and truth
        tn += (not predicted) and not truth
        if predicted != truth:
            disagreements.append({"n": n, "path": row["path"].rsplit("/", 1)[-1], "label": label,
                                  "classifier_confirmed": predicted, "classifier_format": row["classifier_format"],
                                  "note": labels[n]["note"]})
    out = {"sampled_confirmed": sum(r["classifier_confirmed"] == "True" for r in sample.values()),
           "sampled_rejected": sum(r["classifier_confirmed"] == "False" for r in sample.values()),
           "uncertain": unsure, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
           "precision": round(tp / (tp + fp), 4), "precision_wilson": wilson(tp, tp + fp),
           "rejected_correct": round(tn / (tn + fn), 4), "rejected_correct_wilson": wilson(tn, tn + fn),
           "disagreements": disagreements}
    (BUILD / "results" / "hf_audit.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
