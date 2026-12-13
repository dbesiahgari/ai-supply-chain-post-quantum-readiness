"""File-name rules for model repositories (shared by the census, the deep
inspection and the planted-asset tests).

The rules classify a repository file by its path only. They decide which files
are *candidates*; deep inspection (inspect_hf_sample.py) then opens candidate
signature files and confirms or rejects them. See docs/measurement-rules.md.
"""

import re

# Publisher provenance artefacts: detached signatures, signature bundles and attestations.
SIGNATURE_PATTERNS = [
    ("sigstore_bundle", re.compile(r"(\.sigstore(\.json)?|\.sigstore\.bundle|(^|/)model\.sig)$", re.I)),
    ("detached_sig", re.compile(r"\.sig$", re.I)),
    ("pgp_signature", re.compile(r"\.(asc|gpg)$", re.I)),
    ("pkcs7_signature", re.compile(r"\.(p7s|p7m|p7b)$", re.I)),
    ("in_toto_attestation", re.compile(r"(\.intoto\.jsonl?|\.dsse(\.json)?|(^|/)attestation[^/]*\.json|\.att\.json)$", re.I)),
    ("signature_named_json", re.compile(r"(^|/)(signatures?|provenance)\.json$", re.I)),
]
# Publisher integrity artefacts: checksum manifests.
CHECKSUM_PATTERNS = [
    ("sha2_manifest", re.compile(r"(^|/)(sha256sums?|sha512sums?|sha256sum|checksums?)(\.txt|\.sha256|\.json)?$|\.(sha256|sha512|sha384)$", re.I)),
    ("md5_manifest", re.compile(r"(^|/)md5sums?(\.txt)?$|\.md5$", re.I)),
    ("sha1_manifest", re.compile(r"(^|/)sha1sums?(\.txt)?$|\.sha1$", re.I)),
]
# Key or certificate material by file name (counted only; never opened for secrets).
KEY_FILE_PATTERN = re.compile(r"(\.pem|\.key|\.p12|\.pfx|\.jks|\.keystore|\.crt|\.cer|\.der)$|(^|/)id_(rsa|ecdsa|ed25519|dsa)$", re.I)
# Weight and model file formats.
FORMAT_PATTERNS = [
    ("safetensors", re.compile(r"\.safetensors$", re.I)),
    ("pytorch_pickle", re.compile(r"(\.bin$|\.pt$|\.pth$|\.ckpt$)", re.I)),
    ("pickle_other", re.compile(r"\.(pkl|pickle|joblib)$", re.I)),
    ("gguf", re.compile(r"\.gguf$", re.I)),
    ("onnx", re.compile(r"\.onnx$", re.I)),
    ("keras_h5", re.compile(r"\.(h5|keras|hdf5)$", re.I)),
    ("tensorflow_savedmodel", re.compile(r"(saved_model\.pb|\.pb)$", re.I)),
    ("tflite", re.compile(r"\.tflite$", re.I)),
    ("flax_msgpack", re.compile(r"\.msgpack$", re.I)),
    ("numpy", re.compile(r"\.(npz|npy)$", re.I)),
    ("coreml", re.compile(r"\.(mlmodel|mlpackage)$", re.I)),
]
# Text-like files scanned for private-key headers in the deep sample.
TEXT_EXTENSIONS = re.compile(r"\.(py|json|ya?ml|txt|md|cfg|toml|ini|sh|env|pem|key|crt|conf|js|ts|ipynb|xml|csv|tsv)$|"
                             r"(^|/)(Dockerfile|Makefile|README|LICENSE|\.env[^/]*)$", re.I)
# Decoys a naive substring rule would wrongly count (used in the planted-asset test).
NOT_SIGNATURES = re.compile(r"(sigmoid|signal|signature_?pad|design|assign)", re.I)


def classify_signature(path):
    for name, pattern in SIGNATURE_PATTERNS:
        if pattern.search(path):
            return name
    return None


def classify_checksum(path):
    for name, pattern in CHECKSUM_PATTERNS:
        if pattern.search(path):
            return name
    return None


def file_formats(paths):
    found = set()
    for path in paths:
        for name, pattern in FORMAT_PATTERNS:
            if pattern.search(path):
                found.add(name)
    return found
