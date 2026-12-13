"""Local TLS lab: validate the group classifier and test client defaults.

Every server runs in a container built from tls_lab/Dockerfile and is published
on 127.0.0.1 only. No third-party host is contacted.

Part 1 (classifier validation): for each configured server, compare the
classifier label (tls_probe.classify) with the label implied by the server's
configured group list (ground truth), and record what a full OpenSSL 3.5
handshake negotiates as a reference.

Part 2 (client defaults): connect default-configured clients (OpenSSL s_client,
the lab's Python ssl, GnuTLS gnutls-cli, and the host's Python) to a server that
accepts ONLY X25519MLKEM768, and to a classical-only server. A client that
completes the hybrid-only handshake offers the hybrid group by default.

Output: results/tls_lab_classifier.csv, results/tls_lab_client_defaults.csv,
results/tls_lab.json.
"""

import csv
import json
import ssl
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tls_probe  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
IMAGE = "pq-tls-lab:ai-supply-chain-post-quantum-readiness"
BASE_PORT = 24430
OPENSSL_SERVER = ["openssl", "s_server", "-accept", "4433", "-cert", "ecdsa.crt", "-key", "ecdsa.key", "-www", "-quiet"]

# name, server command suffix, ground-truth label, ground-truth prefers_hybrid
SERVERS = [
    ("openssl-classical", OPENSSL_SERVER + ["-groups", "X25519:P-256"], "classical-only", False),
    ("openssl-hybrid-only", OPENSSL_SERVER + ["-groups", "X25519MLKEM768"], "hybrid-capable", True),
    ("openssl-hybrid-then-classical", OPENSSL_SERVER + ["-groups", "X25519MLKEM768:X25519"], "hybrid-capable", None),
    ("openssl-classical-then-hybrid", OPENSSL_SERVER + ["-groups", "X25519:X25519MLKEM768"], "hybrid-capable", None),
    ("openssl-p256-hybrid-only", OPENSSL_SERVER + ["-groups", "SecP256r1MLKEM768"], "hybrid-capable", None),
    ("openssl-pq-only", OPENSSL_SERVER + ["-groups", "MLKEM768"], "pq-only-capable", False),
    ("openssl-pq-hybrid-classical", OPENSSL_SERVER + ["-groups", "MLKEM768:X25519MLKEM768:X25519"], "pq-only-capable", None),
    ("openssl-tls12-only", OPENSSL_SERVER + ["-tls1_2", "-groups", "P-256"], "no-tls13", False),
    ("openssl-default-groups", OPENSSL_SERVER, "hybrid-capable", None),
    ("openssl-default-mldsa-cert", ["openssl", "s_server", "-accept", "4433", "-cert", "mldsa.crt", "-key", "mldsa.key",
                                    "-www", "-quiet"], "hybrid-capable", None),
    ("gnutls-default", ["gnutls-serv", "-p", "4433", "--x509certfile", "ecdsa.crt", "--x509keyfile", "ecdsa.key",
                        "--priority", "NORMAL"], "classical-only", False),
]


def docker(*arguments, check=True):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, check=check)


def start_server(name, command, port):
    container = f"pq-ai-supply-chain-post-quantum-readiness-{name}"
    docker("rm", "-f", container, check=False)
    docker("run", "-d", "--name", container, "-p", f"127.0.0.1:{port}:4433", IMAGE, *command)
    for _ in range(50):
        try:
            import socket
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return container
        except OSError:
            time.sleep(0.2)
    return container


def reference_handshake(port):
    result = docker("run", "--rm", "--network", "host", IMAGE, "sh", "-c",
                    f"echo Q | openssl s_client -connect 127.0.0.1:{port} -brief "
                    f"-groups MLKEM768:X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256 2>&1", check=False)
    output = result.stdout
    group = None
    version = None
    for line in output.splitlines():
        if "Negotiated TLS1.3 group:" in line or "Negotiated group:" in line:
            group = line.split(":", 1)[1].strip()
        if line.startswith("Protocol version:"):
            version = line.split(":", 1)[1].strip()
        if "Server Temp Key:" in line and group is None:
            group = line.split(":", 1)[1].strip()
    return {"reference_version": version, "reference_group": group}


def client_default_tests(hybrid_port, classical_port):
    rows = []
    python_check = ("import ssl,socket,sys\n"
                    "ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE\n"
                    "try:\n"
                    "  s=ctx.wrap_socket(socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=5),server_hostname='localhost')\n"
                    "  print('OK', s.version(), ssl.OPENSSL_VERSION)\n"
                    "except Exception as e: print('FAIL', type(e).__name__, ssl.OPENSSL_VERSION)\n")
    clients = {
        "openssl-3.5 s_client (lab)": lambda port: docker("run", "--rm", "--network", "host", IMAGE, "sh", "-c",
                                                          f"echo Q | openssl s_client -connect 127.0.0.1:{port} -brief 2>&1", check=False).stdout,
        "python3.12 ssl (lab, OpenSSL 3.5)": lambda port: docker("run", "--rm", "--network", "host", IMAGE, "python3", "-c",
                                                                 python_check, str(port), check=False).stdout,
        "gnutls-cli 3.8 (lab)": lambda port: docker("run", "--rm", "--network", "host", IMAGE, "sh", "-c",
                                                    f"echo | gnutls-cli --insecure -p {port} 127.0.0.1 2>&1 | head -40", check=False).stdout,
        "python3.12 ssl (host venv)": lambda port: subprocess.run([sys.executable, "-c", python_check, str(port)],
                                                                  capture_output=True, text=True).stdout,
    }
    for client, run in clients.items():
        for server_name, port in (("hybrid-only", hybrid_port), ("classical-only", classical_port)):
            output = run(port)
            success = ("Protocol version: TLSv1.3" in output or output.startswith("OK")
                       or "Handshake was completed" in output)
            group = None
            for line in output.splitlines():
                if "group:" in line.lower() and "Negotiated" in line:
                    group = line.split(":", 1)[1].strip()
            rows.append({"client": client, "server": server_name, "handshake_completed": success,
                         "negotiated_group": group, "output_head": " | ".join(output.splitlines()[:3])[:300]})
    return rows


def main():
    RESULTS.mkdir(exist_ok=True)
    docker("image", "inspect", IMAGE)
    rows = []
    containers = []
    ports = {}
    for index, (name, command, truth_label, truth_prefers) in enumerate(SERVERS):
        port = BASE_PORT + index
        containers.append(start_server(name, command, port))
        ports[name] = port
    time.sleep(1.0)
    try:
        for name, command, truth_label, truth_prefers in SERVERS:
            port = ports[name]
            verdict = tls_probe.classify("127.0.0.1", port)
            reference = reference_handshake(port)
            rows.append({
                "server": name, "config": " ".join(command[command.index("-groups") + 1:command.index("-groups") + 2])
                if "-groups" in command else ("priority NORMAL" if "gnutls" in name else "OpenSSL default"),
                "truth_label": truth_label, "classifier_label": verdict["label"],
                "label_correct": verdict["label"] == truth_label,
                "truth_prefers_hybrid": truth_prefers, "classifier_prefers_hybrid": verdict["prefers_hybrid"],
                "hybrid_group": verdict["hybrid_group"], "pq_group": verdict["pq_group"],
                **reference, "probes": json.dumps(verdict["probes"]),
            })
        defaults = client_default_tests(ports["openssl-hybrid-only"], ports["openssl-classical"])
    finally:
        for container in containers:
            docker("rm", "-f", container, check=False)
    with (RESULTS / "tls_lab_classifier.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    with (RESULTS / "tls_lab_client_defaults.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(defaults[0].keys()))
        writer.writeheader()
        writer.writerows(defaults)
    image_id = docker("image", "inspect", IMAGE, "--format", "{{.Id}}").stdout.strip()
    summary = {
        "lab_image_id": image_id, "host_python_openssl": ssl.OPENSSL_VERSION,
        "servers": len(rows), "labels_correct": sum(r["label_correct"] for r in rows),
        "prefers_hybrid_checked": sum(1 for r in rows if r["truth_prefers_hybrid"] is not None),
        "prefers_hybrid_correct": sum(1 for r in rows if r["truth_prefers_hybrid"] is not None
                                      and r["truth_prefers_hybrid"] == r["classifier_prefers_hybrid"]),
        "run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (RESULTS / "tls_lab.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    for row in rows:
        print(row["server"], row["truth_label"], row["classifier_label"], row["truth_prefers_hybrid"],
              row["classifier_prefers_hybrid"], row["reference_group"])
    for row in defaults:
        print(row["client"], row["server"], row["handshake_completed"], row["negotiated_group"], row["output_head"][:120])


if __name__ == "__main__":
    main()
