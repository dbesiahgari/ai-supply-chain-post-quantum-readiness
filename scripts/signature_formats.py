"""Content-level classification of signature artefacts (shared by the census
inspection and the planted-asset test).

`classify_signature_bytes(path, data)` returns a dict:
  confirmed  : True when the bytes are a cryptographic signature, signature
               bundle or signed attestation; False otherwise
  format     : sigstore_bundle | dsse_envelope | pgp | minisign_signify |
               der_ecdsa_signature | raw_signature | pkcs7 | json_metadata |
               not_signature | unknown
  algorithm  : e.g. ECDSA-P256, RSA, Ed25519, ML-DSA-65, unknown
  pq         : True for a post-quantum (ML-DSA, SLH-DSA, LMS/XMSS, PQ-composite) algorithm
"""

import base64
import json
import re

# Signature-algorithm OIDs seen in SubjectPublicKeyInfo of signing certificates.
OID_ALGORITHMS = {
    "1.2.840.10045.2.1": "ECDSA", "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
    "1.2.840.113549.1.9.16.3.17": "HSS-LMS",
}
CURVE_OIDS = {"1.2.840.10045.3.1.7": "P256", "1.3.132.0.34": "P384", "1.3.132.0.35": "P521"}
PQ_NAMES = ("ML-DSA", "SLH-DSA", "HSS-LMS", "XMSS", "Dilithium", "Falcon", "SPHINCS")
PGP_ALGORITHMS = {1: "RSA", 2: "RSA", 3: "RSA", 17: "DSA", 19: "ECDSA", 22: "EdDSA-legacy", 27: "Ed25519",
                  28: "Ed448", 30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s",
                  33: "SLH-DSA-SHAKE-128f", 34: "SLH-DSA-SHAKE-256s"}  # RFC 9580 Table 18; RFC 9980
# Signature sizes in bytes from FIPS 204 (ML-DSA-44/65/87) and FIPS 205 (SLH-DSA 128s/128f/192s/192f/256s/256f).
ML_DSA_SIZES = (2420, 3309, 4627)
SLH_DSA_SIZES = (7856, 17088, 16224, 35664, 29792, 49856)
SIGNATURE_KEYS = {"signature", "signatures", "sig", "messageSignature", "dsseEnvelope", "verificationMaterial"}


def read_der_length(data, index):
    first = data[index]
    if first < 0x80:
        return first, index + 1
    count = first & 0x7F
    return int.from_bytes(data[index + 1:index + 1 + count], "big"), index + 1 + count


def decode_oid(body):
    values = [body[0] // 40, body[0] % 40]
    number = 0
    for byte in body[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(number)
            number = 0
    return ".".join(str(v) for v in values)


def oids_in_der(data):
    """All OBJECT IDENTIFIER values in a DER blob (a flat scan, enough to find SPKI OIDs)."""
    found = []
    index = 0
    while index < len(data) - 2:
        if data[index] == 0x06:
            length = data[index + 1]
            if 0 < length < 32 and index + 2 + length <= len(data):
                try:
                    found.append(decode_oid(data[index + 2:index + 2 + length]))
                except IndexError:
                    pass
                index += 2 + length
                continue
        index += 1
    return found


def certificate_algorithm(der):
    """Public-key algorithm of the subject key in a DER certificate (first SPKI OID after the issuer)."""
    oids = oids_in_der(der)
    algorithm = None
    for position, oid in enumerate(oids):
        if oid in OID_ALGORITHMS and OID_ALGORITHMS[oid] not in ("RSA-PSS",):
            algorithm = OID_ALGORITHMS[oid]
            if algorithm == "ECDSA" and position + 1 < len(oids) and oids[position + 1] in CURVE_OIDS:
                algorithm = f"ECDSA-{CURVE_OIDS[oids[position + 1]]}"
    return algorithm or "unknown"


def b64(value):
    value = value.strip()
    return base64.b64decode(value + "=" * (-len(value) % 4))


def is_pq(algorithm):
    return any(name in (algorithm or "") for name in PQ_NAMES)


def classify_sigstore(document):
    material = document.get("verificationMaterial") or {}
    algorithm = "unknown"
    certificate = material.get("certificate", {}).get("rawBytes")
    chain = (material.get("x509CertificateChain") or {}).get("certificates") or []
    if not certificate and chain:
        certificate = chain[0].get("rawBytes")
    if certificate:
        algorithm = certificate_algorithm(b64(certificate))
    elif material.get("publicKey"):
        hint = material["publicKey"].get("hint", "")
        algorithm = f"public-key ({'hint present' if hint else 'no hint'}; algorithm not in bundle)"
    media_type = document.get("mediaType", "")
    return {"confirmed": True, "format": "sigstore_bundle", "algorithm": algorithm,
            "media_type": media_type, "has_tlog": bool(material.get("tlogEntries"))}


def parse_pgp_packets(data):
    """Return the public-key algorithm id of the first signature packet, or None."""
    index = 0
    while index < len(data):
        header = data[index]
        if not header & 0x80:
            return None
        if header & 0x40:  # new format
            tag = header & 0x3F
            first = data[index + 1]
            if first < 192:
                length, start = first, index + 2
            elif first < 224:
                length, start = ((first - 192) << 8) + data[index + 2] + 192, index + 3
            else:
                length, start = int.from_bytes(data[index + 2:index + 6], "big"), index + 6
        else:
            tag = (header >> 2) & 0x0F
            length_type = header & 0x03
            size = {0: 1, 1: 2, 2: 4}.get(length_type, 0)
            length = int.from_bytes(data[index + 1:index + 1 + size], "big") if size else len(data) - index - 1
            start = index + 1 + size
        if tag == 2:
            body = data[start:start + length]
            version = body[0]
            if version == 3:
                return body[15] if len(body) > 15 else None
            if version in (4, 5, 6):  # version, signature type, public-key algorithm, hash algorithm
                return body[2] if len(body) > 2 else None
            return None
        index = start + length
    return None


def classify_signature_bytes(path, data):
    text_head = data[:4096].decode("utf-8", "replace")
    stripped = text_head.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            document = None
        if isinstance(document, dict):
            if "verificationMaterial" in document and ("messageSignature" in document or "dsseEnvelope" in document):
                return classify_sigstore(document)
            if "payloadType" in document and "signatures" in document and document["signatures"]:
                return {"confirmed": True, "format": "dsse_envelope", "algorithm": "unknown (key not in envelope)"}
            if SIGNATURE_KEYS & set(document.keys()):
                value = next(document[key] for key in SIGNATURE_KEYS if key in document)
                if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9+/=_-]{40,}", value.strip()):
                    return {"confirmed": True, "format": "json_embedded_signature", "algorithm": "unknown"}
            return {"confirmed": False, "format": "json_metadata", "algorithm": None}
        if isinstance(document, list):
            return {"confirmed": False, "format": "json_metadata", "algorithm": None}
    if "-----BEGIN PGP SIGNATURE-----" in text_head or "-----BEGIN PGP MESSAGE-----" in text_head:
        body = re.search(r"-----BEGIN PGP (?:SIGNATURE|MESSAGE)-----\s*(?:[^\n]*:[^\n]*\n)*\s*([A-Za-z0-9+/=\s]+?)\n=", text_head + "\n=")
        algorithm = "unknown"
        if body:
            try:
                algorithm_id = parse_pgp_packets(b64("".join(body.group(1).split())))
                algorithm = PGP_ALGORITHMS.get(algorithm_id, f"pgp-alg-{algorithm_id}")
            except Exception:
                pass
        return {"confirmed": True, "format": "pgp", "algorithm": algorithm}
    if text_head.startswith("untrusted comment:"):
        return {"confirmed": True, "format": "minisign_signify", "algorithm": "Ed25519"}
    if data[:1] in (b"\x88", b"\x89") or (data[:1] and data[0] & 0xC0 == 0xC0 and data[0] & 0x3F == 2):
        algorithm_id = None
        try:
            algorithm_id = parse_pgp_packets(data)
        except Exception:
            pass
        if algorithm_id is not None:
            return {"confirmed": True, "format": "pgp", "algorithm": PGP_ALGORITHMS.get(algorithm_id, f"pgp-alg-{algorithm_id}")}
    if "-----BEGIN PKCS7-----" in text_head or (data[:2] == b"\x30\x82" and "1.2.840.113549.1.7.2" in oids_in_der(data[:64])):
        oids = oids_in_der(data if data[:1] == b"\x30" else b"")
        algorithms = [OID_ALGORITHMS[o] for o in oids if o in OID_ALGORITHMS]
        return {"confirmed": True, "format": "pkcs7", "algorithm": algorithms[0] if algorithms else "unknown"}
    candidate = stripped.strip()
    if re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", candidate):
        raw = b64(candidate)
        if raw.startswith(b"untrusted comment:"):  # minisign text wrapped in base64 (e.g. Tauri updater)
            return {"confirmed": True, "format": "minisign_signify", "algorithm": "Ed25519"}
        if raw[:1] == b"\x30" and len(raw) in range(68, 74):
            return {"confirmed": True, "format": "der_ecdsa_signature", "algorithm": "ECDSA-P256 (by length)"}
        if raw[:1] == b"\x30" and len(raw) in range(100, 106):
            return {"confirmed": True, "format": "der_ecdsa_signature", "algorithm": "ECDSA-P384 (by length)"}
        if len(raw) in (256, 384, 512):
            return {"confirmed": True, "format": "raw_signature", "algorithm": "RSA (by length)"}
        if len(raw) == 64:
            return {"confirmed": True, "format": "raw_signature", "algorithm": "Ed25519 or ECDSA raw (by length)"}
        if len(raw) in ML_DSA_SIZES:
            return {"confirmed": True, "format": "raw_signature", "algorithm": "ML-DSA (by length)"}
        if len(raw) in SLH_DSA_SIZES:
            return {"confirmed": True, "format": "raw_signature", "algorithm": "SLH-DSA (by length)"}
    if len(data) in (256, 384, 512) and not data[:64].isascii():
        return {"confirmed": True, "format": "raw_signature", "algorithm": "RSA (by length)"}
    if len(data) == 64 and not data.isascii():
        return {"confirmed": True, "format": "raw_signature", "algorithm": "Ed25519 or ECDSA raw (by length)"}
    if len(data) in ML_DSA_SIZES and not data[:64].isascii():
        return {"confirmed": True, "format": "raw_signature", "algorithm": "ML-DSA (by length)"}
    if len(data) in SLH_DSA_SIZES and not data[:64].isascii():
        return {"confirmed": True, "format": "raw_signature", "algorithm": "SLH-DSA (by length)"}
    return {"confirmed": False, "format": "not_signature", "algorithm": None}
