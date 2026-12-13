"""Local TLS lab, part 4 (review issue H1): which key-exchange groups does hf_xet offer?

For every final hf_xet release on PyPI (wheels from scripts/hfxet_versions.py), the wheel is
unpacked into a temporary directory and hf_xet is asked to download a file from a Xet CAS
endpoint at https://127.0.0.1:<port>. A capture server on 127.0.0.1 reads the first TLS
ClientHello, records its supported_groups and key_share extensions, and closes the connection.
No handshake is completed and nothing leaves the host: the endpoint is the loopback address,
and proxy variables are cleared for the client process.

Output: results/hfxet_clienthello.csv (version, offered groups in order, key shares sent,
whether X25519MLKEM768 is offered and whether a hybrid key share is sent first).
"""

import csv
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import zipfile
from pathlib import Path

BUILD = Path(__file__).resolve().parents[1]
CACHE = BUILD / "data" / "planted_sources" / "hf_xet"
OUT = BUILD / "results" / "hfxet_clienthello.csv"
GROUPS = {0x001D: "X25519", 0x0017: "P-256", 0x0018: "P-384", 0x0019: "P-521", 0x001E: "X448",
          0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024"}
HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}

CLIENT = r'''
import sys, time
sys.path.insert(0, sys.argv[1])
import hf_xet
port = int(sys.argv[2])
if hasattr(hf_xet, "PyXetDownloadInfo"):
    info = hf_xet.PyXetDownloadInfo(sys.argv[3], "0" * 64, 1024)
else:
    info = hf_xet.PyPointerFile(sys.argv[3], "0" * 64, 1024)
try:
    hf_xet.download_files([info], f"https://127.0.0.1:{port}", ("lab-token", int(time.time()) + 3600), None, None)
except Exception as error:
    print("client-error", type(error).__name__, str(error)[:200])
'''


def name(code):
    return GROUPS.get(code, f"0x{code:04x}")


def parse_client_hello(data):
    if len(data) < 9 or data[0] != 22 or data[5] != 1:
        return None
    body = data[9:]
    offset = 2 + 32
    offset += 1 + body[offset]
    (suites_len,) = struct.unpack_from(">H", body, offset)
    offset += 2 + suites_len
    offset += 1 + body[offset]
    (ext_len,) = struct.unpack_from(">H", body, offset)
    offset += 2
    end = offset + ext_len
    groups, shares, sni = [], [], ""
    while offset + 4 <= end:
        ext_type, length = struct.unpack_from(">HH", body, offset)
        ext = body[offset + 4: offset + 4 + length]
        if ext_type == 10:
            groups = [name(struct.unpack_from(">H", ext, 2 + 2 * i)[0]) for i in range(struct.unpack_from(">H", ext, 0)[0] // 2)]
        elif ext_type == 51:
            pos = 2
            while pos + 4 <= len(ext):
                group, key_len = struct.unpack_from(">HH", ext, pos)
                shares.append(name(group))
                pos += 4 + key_len
        elif ext_type == 0 and length > 5:
            sni = ext[5:].decode(errors="replace")
        offset += 4 + length
    return {"groups": groups, "shares": shares, "sni": sni}


def capture_once(server, holder):
    server.settimeout(45)
    try:
        conn, _ = server.accept()
    except socket.timeout:
        return
    conn.settimeout(10)
    data = b""
    try:
        while len(data) < 5 or len(data) < 5 + struct.unpack_from(">H", data, 3)[0]:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    conn.close()
    holder["hello"] = parse_client_hello(data)
    holder["first_bytes"] = data[:8].hex()


def run_version(row):
    wheel = CACHE / row["wheel"]
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(wheel) as archive:
            archive.extractall(tmp)
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        port = server.getsockname()[1]
        holder = {}
        thread = threading.Thread(target=capture_once, args=(server, holder))
        thread.start()
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env["NO_PROXY"] = "*"
        try:
            result = subprocess.run([sys.executable, "-c", CLIENT, tmp, str(port), str(Path(tmp) / "out.bin")],
                                    env=env, capture_output=True, text=True, timeout=60)
            client_note = (result.stdout + result.stderr).strip().splitlines()[-1:] or [""]
        except subprocess.TimeoutExpired:
            client_note = ["client timed out (killed after 60 s)"]
        thread.join(timeout=50)
        server.close()
    hello = holder.get("hello")
    return {
        "version": row["version"], "uploaded": row["uploaded"], "tls_stack": row["tls_stack"],
        "captured": hello is not None,
        "offered_groups": "|".join(hello["groups"]) if hello else "",
        "key_shares": "|".join(hello["shares"]) if hello else "",
        "offers_hybrid": bool(hello and HYBRID & set(hello["groups"])),
        "hybrid_first_share": bool(hello and hello["shares"] and hello["shares"][0] in HYBRID),
        "client_note": client_note[0][:200] if not hello else "",
    }


def main():
    with (BUILD / "results" / "hfxet_versions.csv").open() as handle:
        versions = list(csv.DictReader(handle))
    rows = []
    for row in versions:
        record = run_version(row)
        rows.append(record)
        print(record["version"], record["captured"], record["offered_groups"], record["key_shares"], record["client_note"], flush=True)
    with OUT.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
