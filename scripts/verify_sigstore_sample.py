"""Offline verification of a random sample of Sigstore bundles found on the Hub (review issue M1).

For 30 confirmed Sigstore bundles (seed 9092) the bundle is downloaded again and checked:
1. the DSSE (or message) signature verifies under the public key in the bundle's certificate;
2. every in-toto subject (file name and SHA-256) is compared with the Hub's own SHA-256 for that
   file in the same repository (paths-info API, LFS oid, read-only metadata).
Not checked: the certificate chain to the Sigstore root, the signer identity, and the
transparency-log inclusion proof. So "verifies" here means the signature is valid for the key in
the bundle and covers the stated files, not that the signer is who they claim to be.

Output: results/hf_sigstore_verification.csv and .json
"""

import base64
import csv
import json
import random
from pathlib import Path
from urllib.parse import quote

import pandas as pd
import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

BUILD = Path(__file__).resolve().parents[1]
SEED = 9092
session = requests.Session()
session.headers["User-Agent"] = "pq-ai-supply-chain-study/1.0 (research measurement)"


def pae(payload_type, payload):
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type.encode(), len(payload), payload)


def certificate(bundle):
    material = bundle.get("verificationMaterial", {})
    raw = (material.get("certificate") or {}).get("rawBytes")
    if not raw:
        chain = (material.get("x509CertificateChain") or {}).get("certificates") or []
        raw = chain[0]["rawBytes"] if chain else None
    return x509.load_der_x509_certificate(base64.b64decode(raw)) if raw else None


def hub_sha256(repo, paths):
    """SHA-256 of each file as the Hub stores it: the LFS oid, or, for small non-LFS files, the hash
    of the file downloaded again (at most 5 MB)."""
    import hashlib
    response = session.post(f"https://huggingface.co/api/models/{repo}/paths-info/main", data={"paths": paths}, timeout=60)
    if response.status_code != 200:
        return {}
    out = {}
    for item in response.json():
        oid = (item.get("lfs") or {}).get("oid")
        if not oid and item.get("type") == "file" and item.get("size", 0) <= 5_000_000:
            data = session.get(f"https://huggingface.co/{repo}/resolve/main/{quote(item['path'])}", timeout=120).content
            oid = hashlib.sha256(data).hexdigest()
        out[item["path"]] = oid
    return out


def check(repo, path):
    url = f"https://huggingface.co/{repo}/resolve/main/{quote(path)}"
    bundle = session.get(url, timeout=60).json()
    cert = certificate(bundle)
    result = {"id": repo, "path": path, "media_type": bundle.get("mediaType"), "key": "", "signature_valid": None,
              "subjects": 0, "subjects_matching_hub": 0, "subjects_without_hub_digest": 0, "note": ""}
    if cert is None:
        result["note"] = "no certificate in bundle (public-key hint only)"
        return result
    key = cert.public_key()
    result["key"] = type(key).__name__.replace("_", "")
    try:
        if "dsseEnvelope" in bundle:
            envelope = bundle["dsseEnvelope"]
            payload = base64.b64decode(envelope["payload"])
            signature = base64.b64decode(envelope["signatures"][0]["sig"])
            key.verify(signature, pae(envelope["payloadType"], payload), ec.ECDSA(hashes.SHA256()))
            result["signature_valid"] = True
            statement = json.loads(payload)
            subjects = statement.get("subject", [])
            if statement.get("predicateType", "").startswith("https://model_signing") and not subjects:
                subjects = []
            predicate = statement.get("predicate") or {}
            base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
            pairs = [(base + r["name"], r.get("digest")) for r in predicate.get("resources") or []]
            if not pairs:
                pairs = [(base + s.get("name", ""), s.get("digest", {}).get("sha256")) for s in subjects]
            result["subjects"] = len(pairs)
            known = hub_sha256(repo, [name for name, _ in pairs][:100])
            for name, digest in pairs:
                hub = known.get(name)
                if hub is None:
                    result["subjects_without_hub_digest"] += 1
                elif hub == digest:
                    result["subjects_matching_hub"] += 1
            if predicate.get("resources"):
                result["note"] = f"model_signing manifest with {len(pairs)} resources"
        elif "messageSignature" in bundle:
            message = bundle["messageSignature"]
            digest = base64.b64decode(message["messageDigest"]["digest"])
            from cryptography.hazmat.primitives.asymmetric import utils
            key.verify(base64.b64decode(message["signature"]), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            result["signature_valid"] = True
            target = path[: -len(".sigstore.json")] if path.endswith(".sigstore.json") else path.rsplit(".", 1)[0]
            hub = hub_sha256(repo, [target]).get(target)
            result["subjects"] = 1
            if hub is None:
                result["subjects_without_hub_digest"] = 1
            elif hub == digest.hex():
                result["subjects_matching_hub"] = 1
    except InvalidSignature:
        result["signature_valid"] = False
    except Exception as error:  # a malformed bundle is recorded, not fatal
        result["note"] = f"{type(error).__name__}: {str(error)[:80]}"
    return result


def main():
    inspection = pd.read_csv(BUILD / "data" / "derived" / "hf_signature_inspection.csv")
    bundles = inspection[(inspection.confirmed.astype(str) == "True") & (inspection.format == "sigstore_bundle")]
    rows = [check(r.id, r.path) for r in bundles.loc[random.Random(SEED).sample(list(bundles.index), 30)].itertuples()]
    with (BUILD / "results" / "hf_sigstore_verification.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = {"sampled": len(rows), "signature_valid": sum(r["signature_valid"] is True for r in rows),
               "signature_invalid": sum(r["signature_valid"] is False for r in rows),
               "not_checked": sum(r["signature_valid"] is None for r in rows),
               "bundles_with_subjects": sum(r["subjects"] > 0 for r in rows),
               "subjects": sum(r["subjects"] for r in rows), "subjects_matching_hub": sum(r["subjects_matching_hub"] for r in rows),
               "subjects_without_hub_digest": sum(r["subjects_without_hub_digest"] for r in rows),
               "subjects_mismatching_hub": sum(r["subjects"] - r["subjects_matching_hub"] - r["subjects_without_hub_digest"] for r in rows),
               "bundles_all_subjects_match": sum(r["subjects"] > 0 and r["subjects_matching_hub"] == r["subjects"] for r in rows),
               "repos": len({r["id"] for r in rows})}
    (BUILD / "results" / "hf_sigstore_verification.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
