"""Planted-asset tests for every detector (fix-plan row 4c).

Container detectors: real library binaries with known versions (Alpine
packages, official Go and Node.js archives, PyPI wheels) are planted into a
synthetic two-layer image together with decoys (a text file that quotes version
strings, a library removed by a whiteout, a directory hidden by an opaque
whiteout, a library overwritten by a text file, a Go binary without crypto/tls,
PEM-like text without a private-key header). The image is scanned with
image_scanner.scan_layers and each planted item is scored.

Model-repository detectors: synthetic repositories hold real signatures made in
the lab container (tests/planted/generate_signatures.sh: ECDSA P-256, RSA,
Ed25519, ML-DSA-65, SLH-DSA certificates; PGP RSA and Ed25519; CMS) packed into
the formats seen on the Hub, plus decoys. Each file goes through the file-name
rule and the content classifier.

Sources are downloaded once into data/planted_sources/ (git-ignored); their
SHA-256 digests are written to results/planted_sources.csv.

Outputs: results/planted_container.csv, results/planted_hf.csv,
results/planted_summary.json
"""

import base64
import csv
import hashlib
import io
import json
import lzma
import os
import random
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hf_rules import classify_checksum, classify_signature  # noqa: E402
from image_scanner import scan_layers  # noqa: E402
from signature_formats import classify_signature_bytes  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
CACHE = BUILD / "data" / "planted_sources"
GENERATED = BUILD / "tests" / "planted" / "generated"
RESULTS = BUILD / "results"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine"
APK_SOURCES = [
    # (release, repo, package, version, file inside package, family, truth version)
    ("v3.16", "main", "libcrypto1.1", "1.1.1w-r1", "lib/libcrypto.so.1.1", "openssl", "1.1.1w"),
    ("v3.16", "main", "libcrypto3", "3.0.11-r0", "lib/libcrypto.so.3", "openssl", "3.0.11"),
    ("v3.19", "main", "libcrypto3", "3.1.8-r1", "lib/libcrypto.so.3", "openssl", "3.1.8"),
    ("v3.21", "main", "libcrypto3", "3.3.7-r2", "lib/libcrypto.so.3", "openssl", "3.3.7"),
    ("v3.21", "main", "libssl3", "3.3.7-r2", "lib/libssl.so.3", "openssl-libssl", "3.3.7"),
    ("v3.23", "main", "libcrypto3", "3.5.10-r0", "lib/libcrypto.so.3", "openssl", "3.5.10"),
    ("v3.23", "main", "libssl3", "3.5.10-r0", "lib/libssl.so.3", "openssl-libssl", "3.5.10"),
    ("v3.16", "main", "gnutls", "3.7.7-r1", None, "gnutls", "3.7.7"),
    ("v3.23", "main", "gnutls", "3.8.14-r0", None, "gnutls", "3.8.14"),
    ("v3.19", "main", "nss", "3.99-r0", None, "nss", "3.99"),
    ("v3.23", "main", "nss", "3.123.1-r0", None, "nss", "3.123.1"),
    ("v3.16", "main", "mbedtls", "2.28.8-r0", None, "mbedtls", "2.28.8"),
    ("v3.23", "main", "mbedtls", "3.6.8-r0", None, "mbedtls", "3.6.8"),
    ("v3.23", "community", "wolfssl", "5.9.1-r0", None, "wolfssl", "5.9.1"),
    # Held out: added after test v1, never used while changing the detectors.
    ("v3.21", "main", "nss", "3.109-r0", None, "nss", "3.109"),
    ("v3.21", "community", "wolfssl", "5.7.4-r0", None, "wolfssl", "5.7.4"),
    # A consumer that links OpenSSL dynamically: must NOT carry the implementation marker.
    ("v3.23", "community", "libssh", "0.11.4-r0", None, "openssl-consumer", None),
]
GO_SOURCES = [("go1.22.12", "4fa4f869b0f7fc6bb1eb2660e74657fbf04cdd290b5aef905585c86051b34d43"),
              ("go1.23.12", "d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90"),
              ("go1.24.13", "1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730")]
NODE_SOURCES = ["v20.19.0", "v24.24.0"]
WHEELS = [("cryptography", "42.0.8"), ("cryptography", "45.0.7"), ("grpcio", "1.68.1"), ("grpcio", "1.62.2"),
          ("uv", "0.4.30"), ("uv", "0.9.0")]
UV_TRUTH = {"0.4.30": "0.23.16", "0.9.0": "0.23.29"}  # rustls in uv's Cargo.lock at that tag (ring provider)
sources_log = []


def download(url, name, sha256=None):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    if not path.exists():
        with requests.get(url, stream=True, timeout=300) as response:
            response.raise_for_status()
            with path.open("wb") as handle:
                for chunk in response.iter_content(1 << 20):
                    handle.write(chunk)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if sha256 and digest != sha256:
        raise RuntimeError(f"checksum mismatch for {name}")
    sources_log.append({"name": name, "url": url, "sha256": digest})
    return path


def apk_member(path, member_hint, family):
    """Return (member name, bytes) of the library inside an Alpine package."""
    with tarfile.open(path, "r:gz") as archive:
        members = [m for m in archive.getmembers() if m.isfile()]
        if member_hint:
            base = member_hint.rsplit("/", 1)[-1]  # Alpine moved some libraries from lib/ to usr/lib/
            chosen = [m for m in members if m.name == member_hint or m.name.endswith("/" + base)]
        else:
            prefix = {"gnutls": "usr/lib/libgnutls.so", "nss": "usr/lib/libnss3.so", "openssl-consumer": "usr/lib/libssh.so", "mbedtls": "usr/lib/libmbedcrypto.so",
                      "wolfssl": "usr/lib/libwolfssl.so"}[family]
            chosen = [m for m in members if m.name.startswith(prefix)]
        member = chosen[0]
        return member.name, archive.extractfile(member).read()


def pypi_wheel(name, version):
    payload = requests.get(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60).json()
    files = [f for f in payload["urls"] if f["packagetype"] == "bdist_wheel"
             and "manylinux" in f["filename"] and "x86_64" in f["filename"]
             and ("abi3" in f["filename"] or "cp312" in f["filename"] or "py3-none" in f["filename"])]
    files.sort(key=lambda f: ("manylinux2014" not in f["filename"], f["filename"]))
    item = files[0]
    return download(item["url"], item["filename"], item["digests"]["sha256"]), item["filename"]


def cryptography_truth(wheel_path):
    """OpenSSL version that a cryptography wheel reports, by importing it from a temp target."""
    target = CACHE / ("target-" + wheel_path.stem)
    if not target.exists():
        subprocess.run(["uv", "pip", "install", "--quiet", "--python", sys.executable, "--no-deps",
                        "--target", str(target), str(wheel_path)], check=True)
    code = ("import sys; sys.path.insert(0, sys.argv[1]);"
            "from cryptography.hazmat.backends.openssl.backend import backend;"
            "print(backend.openssl_version_text())")
    output = subprocess.run([sys.executable, "-c", code, str(target)], capture_output=True, text=True)
    text = output.stdout.strip()
    return text.split()[1] if text.startswith("OpenSSL") else None


def tar_bytes(entries):
    """entries: list of (name, bytes or None for directory)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def container_test():
    layer1, layer2, truths = [], [], []

    def plant(path, data, family, version, pq_expect=None, tls_expect=None, layer=layer1, present=True, note=""):
        layer.append((path, data))
        truths.append({"path": path, "family": family, "version": version, "present": present,
                       "pq_marker_expect": pq_expect, "go_tls_expect": tls_expect, "note": note})

    for release, repo, package, version, member, family, truth in APK_SOURCES:
        name = f"{package}-{version}.apk"
        path = download(f"{ALPINE}/{release}/{repo}/x86_64/{name}", f"{release}-{name}")
        member_name, data = apk_member(path, member, family)
        planted = f"usr/lib/planted/{release}/{member_name.rsplit('/', 1)[-1]}"
        if family == "openssl-libssl":
            plant(planted, data, family, truth, pq_expect=truth.startswith("3.5"), note="libssl carries the TLS group table")
        else:
            plant(planted, data, family, truth)
    # Decoy and whiteout cases built from OpenSSL 3.0.11, 3.1.8, 3.3.7 and 3.5.10 libcrypto copies.
    crypto = {t[6]: apk_member(CACHE / f"{t[0]}-{t[2]}-{t[3]}.apk", t[4], t[5])[1]
              for t in APK_SOURCES if t[2] == "libcrypto3"}
    plant("opt/app/libhidden.so", crypto["3.5.10"], "openssl", "3.5.10", note="renamed library")
    plant("usr/lib/removed/libcrypto.so.3", crypto["3.0.11"], "openssl", "3.0.11", present=False,
          note="removed by whiteout in layer 2")
    layer2.append(("usr/lib/removed/.wh.libcrypto.so.3", b""))
    plant("opt/vendor/lib/libcrypto.so.3", crypto["3.1.8"], "openssl", "3.1.8", present=False,
          note="hidden by opaque whiteout in layer 2")
    layer2.append(("opt/vendor/.wh..wh..opq", b""))
    plant("usr/lib/overwritten/libcrypto.so.3", crypto["3.3.7"], "openssl", "3.3.7", present=False,
          note="overwritten by a text file in layer 2")
    layer2.append(("usr/lib/overwritten/libcrypto.so.3", b"not a library\n"))
    plant("usr/share/doc/README.txt", b"Built with OpenSSL 3.5.0 8 Apr 2025 and X25519MLKEM768\n", "openssl",
          "3.5.0", present=False, note="text decoy (not an ELF file)")
    for version, sha256 in GO_SOURCES:
        path = download(f"https://go.dev/dl/{version}.linux-amd64.tar.gz", f"{version}.linux-amd64.tar.gz", sha256)
        with tarfile.open(path, "r:gz") as archive:
            go_binary = archive.extractfile("go/bin/go").read()
            gofmt = archive.extractfile("go/bin/gofmt").read()
        pq = {"go1.22.12": "none", "go1.23.12": "Kyber_draft_hybrid", "go1.24.13": "X25519MLKEM768"}[version]
        plant(f"usr/local/{version}/bin/go", go_binary, "go-crypto-tls", version, pq_expect=pq, tls_expect=True)
        plant(f"usr/local/{version}/bin/gofmt", gofmt, "go-crypto-tls", version, pq_expect="none", tls_expect=False,
              note="Go binary without crypto/tls")
    index = requests.get("https://nodejs.org/dist/index.json", timeout=60).json()
    for version in NODE_SOURCES:
        openssl = next(r["openssl"] for r in index if r["version"] == version)
        path = download(f"https://nodejs.org/dist/{version}/node-{version}-linux-x64.tar.xz", f"node-{version}.tar.xz")
        with tarfile.open(fileobj=lzma.open(path)) as archive:
            node = archive.extractfile(f"node-{version}-linux-x64/bin/node").read()
        plant(f"usr/local/node-{version}/bin/node", node, "openssl", openssl.split("+")[0],
              note=f"OpenSSL statically linked in Node.js {version} (nodejs.org index: {openssl})")
    for name, version in WHEELS:
        wheel, filename = pypi_wheel(name, version)
        with zipfile.ZipFile(wheel) as archive:
            if name == "cryptography":
                member = next(n for n in archive.namelist() if n.endswith("_rust.abi3.so"))
                truth = cryptography_truth(wheel)
                plant(f"usr/lib/python3/site-packages/cryptography-{version}/{member.rsplit('/', 1)[-1]}",
                      archive.read(member), "openssl", truth, note=f"OpenSSL static in {filename}")
            elif name == "grpcio":
                member = next(n for n in archive.namelist() if "cygrpc" in n and n.endswith(".so"))
                plant(f"usr/lib/python3/site-packages/grpcio-{version}/cygrpc.so", archive.read(member),
                      "boringssl", None, note=f"BoringSSL static in {filename}")
            else:
                member = next(n for n in archive.namelist() if n.endswith("/scripts/uv") or n.endswith("/bin/uv"))
                plant(f"usr/local/uv-{version}/uv", archive.read(member), "rust-rustls", UV_TRUTH[version],
                      note="rustls with ring provider (uv Cargo.lock)")
    layer1.append(("etc/keys/a.pem", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
                                      b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"))
    layer1.append(("srv/b.txt", b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"))
    layer1.append(("srv/c.txt", b"Keep the PRIVATE KEY safe.\n-----BEGIN PUBLIC KEY-----\nAAAA\n"))
    inventory = scan_layers([(io.BytesIO(tar_bytes(layer1)), "application/vnd.oci.image.layer.v1.tar"),
                             (io.BytesIO(tar_bytes(layer2)), "application/vnd.oci.image.layer.v1.tar")])
    instances = {}
    for instance in inventory["library_instances"]:
        instances.setdefault(instance["path"], []).append(instance)
    markers = {item["path"]: item["pq_markers"] for item in inventory["pq_marker_files"]}
    for instance in inventory["library_instances"]:
        markers.setdefault(instance["path"], instance["pq_markers"])
    rows = []
    for truth in truths:
        found = instances.get(truth["path"], [])
        family = truth["family"]
        if family == "openssl-consumer":
            openssl_here = [f for f in found if f["library"] == "openssl"]
            row = {**truth, "detected": bool(openssl_here), "detected_version": openssl_here[0]["version"] if openssl_here else "",
                   "family_ok": "", "version_ok": "", "pq_marker_ok": "",
                   "implementation_marker_ok": not any(f.get("implementation_marker") for f in openssl_here)}
            rows.append(row)
            continue
        if family == "openssl-consumer":
            openssl_here = [f for f in found if f["library"] == "openssl"]
            row = {**truth, "detected": bool(openssl_here), "detected_version": openssl_here[0]["version"] if openssl_here else "",
                   "family_ok": "", "version_ok": "", "pq_marker_ok": "",
                   "implementation_marker_ok": not any(f.get("implementation_marker") for f in openssl_here)}
            rows.append(row)
            continue
        if family == "openssl-libssl":
            detected = truth["path"] in markers or not truth["present"]
            row = {**truth, "detected": truth["path"] in markers, "detected_version": "",
                   "family_ok": "", "version_ok": "", "pq_marker_ok": ("X25519MLKEM768" in markers.get(truth["path"], []))
                   == bool(truth["pq_marker_expect"])}
        else:
            match = [f for f in found if f["library"] == family]
            detected = bool(match)
            version = match[0]["version"] if match else ""
            row = {**truth, "detected": detected, "detected_version": version,
                   "family_ok": detected == truth["present"],
                   "version_ok": (version == truth["version"] or (version or "").startswith(truth["version"] or "~"))
                   if detected and truth["present"] and truth["version"] else "",
                   "pq_marker_ok": ""}
            if family in ("openssl", "boringssl") and detected and truth["present"]:
                row["implementation_marker_ok"] = bool(match[0].get("implementation_marker"))
            if family == "go-crypto-tls" and detected:
                expect = truth["pq_marker_expect"]
                got = match[0]["pq_markers"]
                row["pq_marker_ok"] = (expect == "none" and not ({"X25519MLKEM768", "Kyber_draft_hybrid"} & set(got))) or \
                    (expect != "none" and expect in got)
                row["go_tls_ok"] = match[0].get("go_links_crypto_tls") == truth["go_tls_expect"]
        rows.append(row)
    key_hits = sum(inventory["private_key_hits"].values())
    return rows, {"private_key_headers_expected": 3, "private_key_headers_found": key_hits}


def sigstore_bundle(cert_der, with_cert=True):
    material = {"certificate": {"rawBytes": base64.b64encode(cert_der).decode()}} if with_cert else \
        {"publicKey": {"hint": "planted"}}
    material["tlogEntries"] = [{"logIndex": "1"}]
    return json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                       "verificationMaterial": material,
                       "messageSignature": {"signature": base64.b64encode(b"x" * 70).decode()}}).encode()


def hf_test():
    gen = {p.name: p.read_bytes() for p in GENERATED.iterdir()}
    rng = random.Random(9092)
    cases = []

    def case(path, data, is_signature, family, note=""):
        cases.append((path, data, is_signature, family, note))

    family_of = {"ecp256": "ECDSA", "rsa": "RSA", "ed25519": "EdDSA", "mldsa65": "ML-DSA", "slhdsa": "SLH-DSA"}
    for alg, family in family_of.items():
        case(f"model-{alg}/model.sig", sigstore_bundle(gen[f"cert_{alg}.der"]), True, family, "sigstore bundle with certificate")
        case(f"model-{alg}/weights.safetensors.sigstore.json", sigstore_bundle(gen[f"cert_{alg}.der"]), True, family)
    case("model-key/model.sig", sigstore_bundle(b"", with_cert=False), True, "unknown", "sigstore bundle, public-key method")
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(b"{}").decode(),
                "signatures": [{"sig": base64.b64encode(gen["rawsig_ecp256.bin"]).decode()}]}
    case("model-dsse/lineage.intoto.jsonl", json.dumps(envelope).encode(), True, "unknown", "DSSE envelope")
    case("model-pgp/model.safetensors.sig", gen["pgp_rsa.sig"], True, "RSA")
    case("model-pgp/model.safetensors.asc", gen["pgp_rsa.asc"], True, "RSA")
    case("model-pgp-ed/model.gguf.sig", gen["pgp_ed25519.sig"], True, "EdDSA")
    case("model-pgp-ed/model.gguf.asc", gen["pgp_ed25519.asc"], True, "EdDSA")
    case("model-cms/SHA256SUMS.p7s", gen["pkcs7_rsa.p7s"], True, "RSA")
    case("model-raw/model.bin.sig", gen["rawsig_rsa.bin"], True, "RSA", "raw RSA-2048 signature")
    case("model-raw/cosign.sig", base64.b64encode(gen["rawsig_ecp256.bin"]), True, "ECDSA", "base64 DER ECDSA (cosign)")
    case("model-raw/ed.sig", gen["rawsig_ed25519.bin"], True, "EdDSA", "raw Ed25519, 64 bytes")
    case("model-raw/mldsa.sig", gen["rawsig_mldsa65.bin"], True, "ML-DSA", "raw ML-DSA-65")
    case("model-raw/slhdsa.sig", gen["rawsig_slhdsa.bin"], True, "SLH-DSA", "raw SLH-DSA-SHA2-128s")
    minisign = b"untrusted comment: signature from minisign secret key\n" + base64.b64encode(b"Ed" + os.urandom(72)) + b"\n"
    case("model-minisign/app.minisig.sig", minisign, True, "EdDSA", "minisign text")
    case("model-tauri/app.AppImage.sig", base64.b64encode(minisign), True, "EdDSA", "minisign wrapped in base64")
    case("model-unusual/signature.bin", gen["rawsig_rsa.bin"], True, "RSA", "signature under a name the rule does not match")
    case("model-unusual/model.cosign.bundle", sigstore_bundle(gen["cert_ecp256.der"]), True, "ECDSA",
         "sigstore bundle under a name the rule does not match")
    case("run-1/provenance.json", json.dumps({"seed": 3, "git": "abc", "dataset": "x"}).encode(), False, None, "experiment metadata")
    case("signatures.json", b"[]", False, None)
    case("signature.json", json.dumps({"signature": "none"}).encode(), False, None)
    case("ecg/101.asc", b"0.12 0.15 0.11\n0.10 0.09 0.13\n", False, None, "numeric data in .asc")
    case("random/odd.sig", bytes(rng.getrandbits(8) for _ in range(300)), False, None, "random bytes, 300")
    case("random/rsa_sized.sig", bytes(rng.getrandbits(8) for _ in range(256)), False, None,
         "random bytes of RSA-2048 signature size (known blind spot)")
    case("src/sigmoid.py", b"def sigmoid(x):\n    return 1\n", False, None, "name decoy")
    rows = []
    for path, data, is_signature, family, note in cases:
        name_hit = classify_signature(path) is not None
        verdict = classify_signature_bytes(path, data) if name_hit else {"confirmed": False, "algorithm": None}
        algorithm = verdict.get("algorithm") or ""
        detected_family = ("ML-DSA" if "ML-DSA" in algorithm else "SLH-DSA" if "SLH-DSA" in algorithm else
                           "ECDSA" if algorithm.startswith("ECDSA") else "RSA" if algorithm.startswith("RSA") else
                           "EdDSA" if ("Ed25519" in algorithm or "EdDSA" in algorithm) else "unknown")
        rows.append({"path": path, "truth_signature": is_signature, "truth_family": family or "",
                     "name_rule_hit": name_hit, "confirmed": bool(verdict.get("confirmed")),
                     "detected_algorithm": algorithm, "family_ok": (detected_family == family) if is_signature and verdict.get("confirmed") else "",
                     "note": note})
    checks = [("SHA256SUMS", "".join(f"{os.urandom(32).hex()}  model-{i}.safetensors\n" for i in range(3)), "sha256"),
              ("weights.md5", f"{os.urandom(16).hex()}  weights.bin\n", "md5"),
              ("checksums.txt", "no digests here\n", "no_hex_digest")]
    from inspect_hf_candidates import checksum_kind
    for name, text, expect in checks:
        rows.append({"path": name, "truth_signature": False, "truth_family": f"checksum:{expect}",
                     "name_rule_hit": classify_checksum(name) is not None, "confirmed": "",
                     "detected_algorithm": checksum_kind(text.encode()), "family_ok": checksum_kind(text.encode()) == expect,
                     "note": "checksum manifest"})
    return rows


def write_csv(path, rows):
    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def main():
    RESULTS.mkdir(exist_ok=True)
    container_rows, key_check = container_test()
    hf_rows = hf_test()
    write_csv(RESULTS / "planted_container.csv", container_rows)
    write_csv(RESULTS / "planted_hf.csv", hf_rows)
    write_csv(RESULTS / "planted_sources.csv", sources_log)
    summary = {"container": {}, "hf": {}, **key_check}
    families = sorted({r["family"] for r in container_rows})
    for family in families:
        rows = [r for r in container_rows if r["family"] == family]
        tp = sum(1 for r in rows if r["present"] and r["detected"])
        fn = sum(1 for r in rows if r["present"] and not r["detected"])
        fp = sum(1 for r in rows if not r["present"] and r["detected"])
        tn = sum(1 for r in rows if not r["present"] and not r["detected"])
        versions = [r["version_ok"] for r in rows if r["version_ok"] != ""]
        pq = [r["pq_marker_ok"] for r in rows if r["pq_marker_ok"] != ""]
        go_tls = [r.get("go_tls_ok") for r in rows if r.get("go_tls_ok") not in (None, "")]
        implementation = [r.get("implementation_marker_ok") for r in rows if r.get("implementation_marker_ok") not in (None, "")]
        summary["container"][family] = {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
                                        "version_correct": f"{sum(versions)}/{len(versions)}",
                                        "pq_marker_correct": f"{sum(pq)}/{len(pq)}",
                                        "go_crypto_tls_flag_correct": f"{sum(go_tls)}/{len(go_tls)}" if go_tls else "",
                                        "implementation_marker_correct": f"{sum(implementation)}/{len(implementation)}" if implementation else ""}
    sig_rows = [r for r in hf_rows if r["truth_family"] == "" or not str(r["truth_family"]).startswith("checksum")]
    tp = sum(1 for r in sig_rows if r["truth_signature"] and r["confirmed"])
    fn = sum(1 for r in sig_rows if r["truth_signature"] and not r["confirmed"])
    fp = sum(1 for r in sig_rows if not r["truth_signature"] and r["confirmed"])
    tn = sum(1 for r in sig_rows if not r["truth_signature"] and not r["confirmed"])
    name_tp = sum(1 for r in sig_rows if r["truth_signature"] and r["name_rule_hit"])
    family_rows = [r["family_ok"] for r in sig_rows if r["family_ok"] != ""]
    summary["hf"] = {"signature_tp": tp, "signature_fn": fn, "signature_fp": fp, "signature_tn": tn,
                     "name_rule_recall": f"{name_tp}/{sum(1 for r in sig_rows if r['truth_signature'])}",
                     "family_correct_among_confirmed": f"{sum(family_rows)}/{len(family_rows)}",
                     "checksum_rows_correct": f"{sum(1 for r in hf_rows if str(r['truth_family']).startswith('checksum') and r['family_ok'])}/3"}
    (RESULTS / "planted_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
