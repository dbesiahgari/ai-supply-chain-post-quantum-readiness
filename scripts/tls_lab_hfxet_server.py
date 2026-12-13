"""Local TLS lab, part 5 (review issue H1): what does a hybrid-capable server negotiate with hf_xet?

hf_xet 1.3.0 and later offer X25519MLKEM768 but send only an X25519 key share
(results/hfxet_clienthello.csv). Whether the connection ends up hybrid then depends on the
server. This script starts OpenSSL 3.5.10 s_server in the lab container, bound to 127.0.0.1
only, with (a) its default groups and (b) X25519MLKEM768 only, points one hf_xet build of each
TLS stack at it, and reads the server's -trace output for a HelloRetryRequest and the group in
the ServerHello key_share. The client then fails certificate checks (self-signed lab
certificate); only the key exchange is recorded. Every command has a timeout.

Output: results/hfxet_server_negotiation.csv
"""

import csv
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tls_lab_hfxet  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "results" / "hfxet_server_negotiation.csv"
IMAGE = "pq-tls-lab:ai-supply-chain-post-quantum-readiness"
PORT = 24460
VERSIONS = ["1.1.2", "1.1.3", "1.2.1", "1.3.0", "1.8.2"]
SERVERS = {
    "openssl-3.5-default-groups": [],
    "openssl-3.5-hybrid-only": ["-groups", "X25519MLKEM768"],
}


def run_client(row, port):
    import os
    import tempfile
    import zipfile
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(tls_lab_hfxet.CACHE / row["wheel"]) as archive:
            archive.extractall(tmp)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env["NO_PROXY"] = "*"
        try:
            result = subprocess.run([sys.executable, "-c", tls_lab_hfxet.CLIENT, tmp, str(port), str(Path(tmp) / "o")],
                                    env=env, capture_output=True, text=True, timeout=40)
            return (result.stdout + result.stderr).strip()[-200:]
        except subprocess.TimeoutExpired:
            return "client timed out after 40 s"


def main():
    with (BUILD / "results" / "hfxet_versions.csv").open() as handle:
        versions = {r["version"]: r for r in csv.DictReader(handle)}
    rows = []
    for server_name, extra in SERVERS.items():
        for version in VERSIONS:
            name = f"hfxet-srv-{PORT}"
            subprocess.run(["timeout", "30", "docker", "rm", "-f", name], capture_output=True)
            subprocess.run(["timeout", "60", "docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{PORT}:4433",
                            IMAGE, "timeout", "120", "openssl", "s_server", "-accept", "4433", "-cert", "ecdsa.crt",
                            "-key", "ecdsa.key", "-www", "-trace"] + extra, check=True, capture_output=True)
            time.sleep(2)
            note = run_client(versions[version], PORT)
            time.sleep(1)
            logs = subprocess.run(["timeout", "30", "docker", "logs", name], capture_output=True, text=True).stdout
            subprocess.run(["timeout", "30", "docker", "rm", "-f", name], capture_output=True)
            # Each ServerHello in the trace is followed by its key_share extension. A key_share of
            # length 2 carries only a group: that ServerHello is a HelloRetryRequest.
            hellos = re.findall(r"ServerHello, Length=\d+.*?extension_type=key_share\(51\), length=(\d+)\s+NamedGroup: (\S+)", logs, re.S)
            first = hellos[:2]
            hrr = bool(first) and first[0][0] == "2"
            negotiated = (first[1][1] if hrr and len(first) > 1 else (first[0][1] if first else ""))
            rows.append({"server": server_name, "hf_xet": version, "client_stack": versions[version]["tls_stack"],
                         "hello_retry_request": hrr, "negotiated_group": negotiated,
                         "first_client_key_share": (re.search(r"ClientHello.*?key_share\(51\), length=\d+\s+NamedGroup: (\S+)", logs, re.S) or [None, ""])[1], "client_note": note.replace("\n", " ")[:160]})
            print(rows[-1], flush=True)
    with OUT.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
