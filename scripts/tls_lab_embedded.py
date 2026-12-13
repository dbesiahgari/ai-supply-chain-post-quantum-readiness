"""Part 3 of the local TLS lab: do embedded TLS stacks offer hybrid groups by default?

Starts two OpenSSL 3.5 servers on 127.0.0.1 (hybrid-only: X25519MLKEM768;
classical-only: X25519:P-256) and connects default-configured clients built
from the exact archives used in the planted-asset test:

* Go 1.22.12, 1.23.12 and 1.24.13 (crypto/tls with a nil tls.Config.CurvePreferences);
* Node.js v20.19.0 (OpenSSL 3.0.x statically linked) and v24.24.0 (OpenSSL 3.5.x).

Clients run in debian:trixie-slim (pinned by digest) with --network host and
reach only 127.0.0.1. Output: results/tls_lab_embedded_clients.csv
"""

import csv
import subprocess
import re
import tarfile
import zipfile
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tls_lab import IMAGE, OPENSSL_SERVER, docker, start_server  # noqa: E402
from planted_tests import pypi_wheel  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
SOURCES = BUILD / "data" / "planted_sources"
RESULTS = BUILD / "results"
CLIENT_IMAGE = "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
GO_CLIENT = """package main
import ("crypto/tls"; "fmt"; "os")
func main() {
  conn, err := tls.Dial("tcp", os.Args[1], &tls.Config{InsecureSkipVerify: true})
  if err != nil { fmt.Println("FAIL", err); return }
  state := conn.ConnectionState()
  fmt.Printf("OK version=%x\\n", state.Version)
  conn.Close()
}
"""
NODE_CLIENT = ("const tls=require('tls');const s=tls.connect({host:'127.0.0.1',port:+process.argv[2],"
               "rejectUnauthorized:false},()=>{console.log('OK',s.getProtocol(),process.versions.openssl);s.end()});"
               "s.on('error',e=>console.log('FAIL',e.code||e.message,process.versions.openssl));")


def run_client(command):
    result = subprocess.run(["docker", "run", "--rm", "--network", "host", "-v", f"{SOURCES}:/src:ro",
                             "-v", f"{BUILD / 'tests' / 'planted'}:/w:ro", CLIENT_IMAGE, "sh", "-c", command],
                            capture_output=True, text=True, timeout=600)
    return (result.stdout + result.stderr).strip().splitlines()


def main():
    (BUILD / "tests" / "planted" / "client.go").write_text(GO_CLIENT)
    (BUILD / "tests" / "planted" / "client.js").write_text(NODE_CLIENT)
    servers = {"hybrid-only": (OPENSSL_SERVER + ["-groups", "X25519MLKEM768"], 24460),
               "classical-only": (OPENSSL_SERVER + ["-groups", "X25519:P-256"], 24461)}
    containers = [start_server(f"embedded-{name}", command, port) for name, (command, port) in servers.items()]
    time.sleep(1)
    rows = []
    try:
        for version in ("go1.22.12", "go1.23.12", "go1.24.13"):
            build = (f"mkdir -p /tmp/g && tar -xzf /src/{version}.linux-amd64.tar.gz -C /tmp/g && "
                     f"cp /w/client.go /tmp/client.go && cd /tmp && "
                     f"CGO_ENABLED=0 GOCACHE=/tmp/cache GOPATH=/tmp/gp /tmp/g/go/bin/go run client.go")
            for server, (_, port) in servers.items():
                output = run_client(f"{build} 127.0.0.1:{port}")
                rows.append({"client": f"Go {version[2:]} crypto/tls (default config)", "server": server,
                             "result": output[-1] if output else "no output"})
        for version in ("v20.19.0", "v24.24.0"):
            binary = SOURCES / f"node-{version}-bin"
            if not binary.exists():
                with tarfile.open(SOURCES / f"node-{version}.tar.xz") as archive:
                    binary.write_bytes(archive.extractfile(f"node-{version}-linux-x64/bin/node").read())
                binary.chmod(0o755)
            for server, (_, port) in servers.items():
                output = run_client(f"/src/node-{version}-bin /w/client.js {port}")
                rows.append({"client": f"Node.js {version} tls (default)", "server": server,
                             "result": output[-1] if output else "no output"})
        for version in ("0.9.0", "0.13.13"):
            binary = SOURCES / f"uv-{version}-bin"
            if not binary.exists():
                wheel, _ = pypi_wheel("uv", version)
                with zipfile.ZipFile(wheel) as archive:
                    member = next(n for n in archive.namelist() if n.endswith("/scripts/uv") or n.endswith("/bin/uv"))
                    binary.write_bytes(archive.read(member))
                binary.chmod(0o755)
            for server, (_, port) in servers.items():
                # uv fetches a package index over HTTPS; the lab server answers any path, so a completed
                # handshake shows up as an index parse error, a failed one as a TLS/connection error.
                output = run_client(f"echo pkgx | /src/uv-{version}-bin pip compile - --no-cache --python-version 3.12 "
                                    f"--no-python-downloads --index-url https://127.0.0.1:{port}/simple "
                                    f"--allow-insecure-host 127.0.0.1 2>&1 | tail -3")
                text = " ".join(output)
                verdict = "FAIL handshake" if "HandshakeFailure" in text else (
                    "OK handshake" if "No solution found" in text else "unclear")
                rows.append({"client": f"uv {version} (rustls)", "server": server, "result": f"{verdict}: {text[:240]}"})
    finally:
        for container in containers:
            docker("rm", "-f", container, check=False)
    with (RESULTS / "tls_lab_embedded_clients.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["client", "server", "result"])
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(row)


if __name__ == "__main__":
    main()
