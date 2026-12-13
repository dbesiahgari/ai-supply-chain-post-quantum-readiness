"""TLS 1.3 key-exchange group classifier (stdlib only, no cryptography needed).

The classifier never completes a handshake. It sends a ClientHello that offers a
chosen list of named groups and reads the server's first reply:

* a ServerHello names the group it accepted in its key_share extension;
* a HelloRetryRequest names the group the server wants a key share for;
* an alert means none of the offered groups (or versions) is acceptable.

Four probes per server (all offer TLS 1.3 and TLS 1.2):
  classical : x25519, secp256r1, secp384r1 (key share for x25519)
  hybrid    : X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (no key share)
  pq_only   : MLKEM512, MLKEM768, MLKEM1024 (no key share)
  preference: X25519MLKEM768 then x25519 (key share for x25519 only)

Labels: "no-tls13" when the server answers TLS 1.2 to the classical probe,
"pq-only-capable" when the pq_only probe selects an ML-KEM group,
"hybrid-capable" when the hybrid probe selects a hybrid group, else
"classical-only". `prefers_hybrid` is True when the preference probe draws a
HelloRetryRequest for the hybrid group although an x25519 share was sent.

Used in this study ONLY against servers started on 127.0.0.1 by tls_lab.py.
"""

import os
import socket
import struct

GROUPS = {
    "x25519": 0x001D, "secp256r1": 0x0017, "secp384r1": 0x0018,
    "X25519MLKEM768": 0x11EC, "SecP256r1MLKEM768": 0x11EB, "SecP384r1MLKEM1024": 0x11ED,
    "MLKEM512": 0x0200, "MLKEM768": 0x0201, "MLKEM1024": 0x0202,
}
GROUP_NAMES = {value: name for name, value in GROUPS.items()}
HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
PURE_PQ = {"MLKEM512", "MLKEM768", "MLKEM1024"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
SIGNATURE_SCHEMES = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0807, 0x0904, 0x0905, 0x0906]
CIPHER_SUITES = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030]
PROBES = {
    "classical": (["x25519", "secp256r1", "secp384r1"], "x25519"),
    "hybrid": (["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"], None),
    "pq_only": (["MLKEM512", "MLKEM768", "MLKEM1024"], None),
    "preference": (["X25519MLKEM768", "x25519"], "x25519"),
}


def extension(ext_type, body):
    return struct.pack("!HH", ext_type, len(body)) + body


def client_hello(server_name, groups, share_group):
    group_list = b"".join(struct.pack("!H", GROUPS[g]) for g in groups)
    extensions = b""
    name = server_name.encode()
    extensions += extension(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    extensions += extension(43, bytes([4]) + struct.pack("!HH", 0x0304, 0x0303))
    extensions += extension(10, struct.pack("!H", len(group_list)) + group_list)
    extensions += extension(11, b"\x01\x00")  # ec_point_formats: uncompressed (TLS 1.2 servers)
    schemes = b"".join(struct.pack("!H", s) for s in SIGNATURE_SCHEMES)
    extensions += extension(13, struct.pack("!H", len(schemes)) + schemes)
    shares = b""
    if share_group == "x25519":
        key = os.urandom(32)
        shares = struct.pack("!HH", GROUPS["x25519"], len(key)) + key
    extensions += extension(51, struct.pack("!H", len(shares)) + shares)
    extensions += extension(45, b"\x01\x01")
    suites = b"".join(struct.pack("!H", c) for c in CIPHER_SUITES)
    body = (struct.pack("!H", 0x0303) + os.urandom(32) + bytes([32]) + os.urandom(32)
            + struct.pack("!H", len(suites)) + suites + b"\x01\x00"
            + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def read_handshake_messages(sock, wanted_types, max_records=12):
    """Return handshake messages [(type, body)] read until one of wanted_types arrives."""
    buffer = b""
    messages = []
    for _ in range(max_records):
        header = read_exact(sock, 5)
        content_type, _, length = struct.unpack("!BHH", header)
        payload = read_exact(sock, length)
        if content_type == 0x15:
            return messages or [("alert", payload)]
        if content_type != 0x16:
            continue
        buffer += payload
        while len(buffer) >= 4:
            msg_length = int.from_bytes(buffer[1:4], "big")
            if len(buffer) < 4 + msg_length:
                break
            messages.append((buffer[0], buffer[4:4 + msg_length]))
            buffer = buffer[4 + msg_length:]
        if any(message[0] in wanted_types for message in messages):
            return messages
    return messages


def parse_server_hello(body):
    version = struct.unpack("!H", body[0:2])[0]
    random = body[2:34]
    session_length = body[34]
    position = 35 + session_length
    cipher = struct.unpack("!H", body[position:position + 2])[0]
    position += 3
    result = {"hrr": random == HRR_RANDOM, "legacy_version": version, "cipher": hex(cipher),
              "selected_version": "TLS1.2" if version == 0x0303 else hex(version), "group": None}
    if position + 2 > len(body):
        return result
    ext_total = struct.unpack("!H", body[position:position + 2])[0]
    position += 2
    end = position + ext_total
    while position + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", body[position:position + 4])
        data = body[position + 4:position + 4 + ext_len]
        if ext_type == 43 and len(data) >= 2:
            result["selected_version"] = "TLS1.3" if struct.unpack("!H", data[:2])[0] == 0x0304 else hex(data[0])
        if ext_type == 51 and len(data) >= 2:
            group = struct.unpack("!H", data[:2])[0]
            result["group"] = GROUP_NAMES.get(group, hex(group))
        position += 4 + ext_len
    return result


def parse_tls12_group(messages):
    for msg_type, body in messages:
        if msg_type == 12 and len(body) >= 3 and body[0] == 3:  # ServerKeyExchange, named_curve
            group = struct.unpack("!H", body[1:3])[0]
            return GROUP_NAMES.get(group, hex(group))
    return None


def run_probe(host, port, groups, share_group, server_name="localhost", timeout=5.0):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(client_hello(server_name, groups, share_group))
        try:
            messages = read_handshake_messages(sock, {2})
        except (ConnectionError, socket.timeout) as error:
            return {"outcome": "closed", "detail": str(error)}
        if messages and messages[0][0] == "alert":
            alert = messages[0][1]
            return {"outcome": "alert", "alert": alert[1] if len(alert) > 1 else None}
        hello = next((body for msg_type, body in messages if msg_type == 2), None)
        if hello is None:
            return {"outcome": "no-server-hello"}
        parsed = parse_server_hello(hello)
        if parsed["selected_version"] == "TLS1.2" and not parsed["hrr"]:
            try:
                more = messages + read_handshake_messages(sock, {12, 14})
            except (ConnectionError, socket.timeout):
                more = messages
            parsed["group"] = parse_tls12_group(more)
        parsed["outcome"] = "hrr" if parsed["hrr"] else "server_hello"
        return parsed


def classify(host, port):
    results = {name: run_probe(host, port, groups, share) for name, (groups, share) in PROBES.items()}
    classical = results["classical"]
    hybrid_group = results["hybrid"].get("group") if results["hybrid"].get("outcome") in ("hrr", "server_hello") else None
    pq_group = results["pq_only"].get("group") if results["pq_only"].get("outcome") in ("hrr", "server_hello") else None
    preference = results["preference"]
    if classical.get("selected_version") == "TLS1.2" and not hybrid_group and not pq_group:
        label = "no-tls13"
    elif pq_group in PURE_PQ:
        label = "pq-only-capable"
    elif hybrid_group in HYBRID:
        label = "hybrid-capable"
    elif classical.get("outcome") in ("hrr", "server_hello"):
        label = "classical-only"
    else:
        label = "no-common-group"
    prefers_hybrid = preference.get("outcome") == "hrr" and preference.get("group") in HYBRID or \
        (preference.get("outcome") == "server_hello" and preference.get("group") in HYBRID)
    return {"label": label, "hybrid_group": hybrid_group, "pq_group": pq_group,
            "prefers_hybrid": bool(prefers_hybrid), "probes": results}


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(classify(sys.argv[1], int(sys.argv[2])), indent=1))
