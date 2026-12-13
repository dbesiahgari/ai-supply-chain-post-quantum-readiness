"""Local TLS lab, part 6: which side chooses the key-exchange group?

hf_xet 1.3.0 and later offer X25519MLKEM768 last with an X25519 key share only
(results/hfxet_clienthello.csv), so whether a connection ends hybrid depends on the server's
choice. This script runs the server side of every TLS library family the lab has, each in its
default configuration, and points four kinds of offer at it (docs/measurement-rules.md,
section 9):

* O1 hybrid first, hybrid and X25519 key shares (OpenSSL 3.5.10 s_client default);
* O2 hybrid first, X25519 key share only (s_client);
* O3 hybrid last, X25519 key share only (the real hf_xet 1.3.0 and 1.8.2 wheels, and s_client);
* O4 classical only (hf_xet 1.2.1, and s_client).

Servers: OpenSSL 3.5.10 s_server, Python 3.12 ssl on OpenSSL 3.5.10 and GnuTLS 3.8.14 from the
lab image (tls_lab/Dockerfile); Go 1.22.12, 1.23.12 and 1.24.13 crypto/tls and Node.js v20.19.0
and v24.24.0 from the archives of the planted-asset test, run in the pinned Debian image. A relay
on 127.0.0.1 sits between client and server and reads the plaintext handshake: the groups and
key shares of each ClientHello, whether the server sent a HelloRetryRequest and for which
group, and the group in the final ServerHello. Every socket is on 127.0.0.1; no third-party
host is contacted and no sampled image is run. Each pair runs twice and both runs must agree.

Output: results/tls_lab_server_choice.csv
"""

import csv
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tls_lab import IMAGE, OPENSSL_SERVER  # noqa: E402
from tls_lab_embedded import CLIENT_IMAGE, SOURCES  # noqa: E402
import tls_lab_hfxet  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
OUT = BUILD / "results" / "tls_lab_server_choice.csv"
SERVER_PORT = 24470
RELAY_PORT = 24471
RUNS = 2  # docs/measurement-rules.md section 9, item 4
CLIENT_TIMEOUT = 40  # the same client timeout as scripts/tls_lab_hfxet_server.py
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")  # RFC 8446, 4.1.3

GO_SERVER = """package main
import ("crypto/tls"; "fmt"; "io"; "net"; "os")
func main() {
  cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
  if err != nil { panic(err) }
  ln, err := tls.Listen("tcp", os.Args[1], &tls.Config{Certificates: []tls.Certificate{cert}})
  if err != nil { panic(err) }
  fmt.Println("READY")
  for {
    conn, err := ln.Accept()
    if err != nil { continue }
    go func(c net.Conn) { t := c.(*tls.Conn); if t.Handshake() == nil { io.WriteString(t, "ok\\n") }; t.Close() }(conn)
  }
}
"""
NODE_SERVER = ("const tls=require('tls'),fs=require('fs');"
               "const s=tls.createServer({key:fs.readFileSync(process.argv[3]),cert:fs.readFileSync(process.argv[4])},"
               "c=>{c.end('ok\\n')});s.on('tlsClientError',()=>{});"
               "s.listen(+process.argv[2],'127.0.0.1',()=>console.log('READY'));")
PYTHON_SERVER = ("import socket, ssl\n"
                 "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                 "ctx.load_cert_chain('ecdsa.crt', 'ecdsa.key')\n"
                 "srv = socket.create_server(('0.0.0.0', 4433))\n"
                 "while True:\n"
                 "    conn, _ = srv.accept()\n"
                 "    try:\n"
                 "        with ctx.wrap_socket(conn, server_side=True) as tls:\n"
                 "            tls.sendall(b'ok\\n')\n"
                 "    except Exception:\n"
                 "        conn.close()\n")

# server name -> (stack, how it is started)
LAB_SERVERS = {
    "OpenSSL 3.5.10 s_server": OPENSSL_SERVER,
    "Python 3.12 ssl on OpenSSL 3.5.10": ["python3", "-c", PYTHON_SERVER],
    "GnuTLS 3.8.14 gnutls-serv": ["gnutls-serv", "-p", "4433", "--x509certfile", "ecdsa.crt", "--x509keyfile", "ecdsa.key",
                                  "--priority", "NORMAL"],
}
GO_VERSIONS = ["go1.22.12", "go1.23.12", "go1.24.13"]
NODE_VERSIONS = ["v20.19.0", "v24.24.0"]

# offer name -> (kind, argument): s_client group lists or an hf_xet release
OFFERS = {
    "O1 s_client default": ("s_client", []),
    "O2 s_client hybrid first, X25519 share": ("s_client", ["-groups", "X25519MLKEM768:*X25519:P-256:P-384"]),
    "O3 s_client hybrid last, X25519 share": ("s_client", ["-groups", "X25519:P-256:P-384:X25519MLKEM768"]),
    "O3 hf_xet 1.3.0": ("hf_xet", "1.3.0"),
    "O3 hf_xet 1.8.2": ("hf_xet", "1.8.2"),
    "O4 s_client classical": ("s_client", ["-groups", "X25519:P-256"]),
    "O4 hf_xet 1.2.1": ("hf_xet", "1.2.1"),
}


def run(*arguments, timeout=120, check=False):
    return subprocess.run(list(arguments), capture_output=True, text=True, timeout=timeout, check=check)


def records(stream):
    """Plaintext handshake messages (type, body) before the first encrypted record."""
    offset, messages = 0, []
    while offset + 5 <= len(stream):
        kind = stream[offset]
        (length,) = struct.unpack_from(">H", stream, offset + 3)
        fragment = stream[offset + 5: offset + 5 + length]
        offset += 5 + length
        if kind == 23:
            break
        if kind == 22 and len(fragment) >= 4:
            messages.append((fragment[0], fragment[4:]))
    return messages


def parse_server_hello(body):
    random = body[2:34]
    offset = 34
    offset += 1 + body[offset]
    offset += 3
    (ext_len,) = struct.unpack_from(">H", body, offset)
    offset += 2
    end, group, version = offset + ext_len, None, "0x0303"
    while offset + 4 <= end:
        ext_type, length = struct.unpack_from(">HH", body, offset)
        ext = body[offset + 4: offset + 4 + length]
        if ext_type == 51 and len(ext) >= 2:
            group = tls_lab_hfxet.name(struct.unpack_from(">H", ext, 0)[0])
        elif ext_type == 43 and len(ext) == 2:
            version = f"0x{struct.unpack_from('>H', ext, 0)[0]:04x}"
        offset += 4 + length
    return {"hrr": random == HRR_RANDOM, "group": group, "version": version}


class Relay:
    """Forward one or more connections from RELAY_PORT to SERVER_PORT; keep the first one's bytes."""

    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", RELAY_PORT), reuse_port=False)
        self.listener.settimeout(1)
        self.first = None
        self.done = threading.Event()
        self.stop = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop:
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            streams = {"c2s": bytearray(), "s2c": bytearray()}
            if self.first is None:
                self.first = streams
                keep = True
            else:
                keep = False
            threading.Thread(target=self.pair, args=(client, streams, keep), daemon=True).start()

    def pair(self, client, streams, keep):
        try:
            server = socket.create_connection(("127.0.0.1", SERVER_PORT), timeout=10)
        except OSError:
            client.close()
            if keep:
                self.done.set()
            return

        def pump(source, sink, buffer):
            try:
                while True:
                    data = source.recv(65536)
                    if not data:
                        break
                    buffer += data
                    sink.sendall(data)
            except OSError:
                pass
            for end in (source, sink):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        threads = [threading.Thread(target=pump, args=(client, server, streams["c2s"]), daemon=True),
                   threading.Thread(target=pump, args=(server, client, streams["s2c"]), daemon=True)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(CLIENT_TIMEOUT)
        client.close()
        server.close()
        if keep:
            self.done.set()

    def close(self):
        self.stop = True
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.thread.join(5)
        self.listener.close()


def summarise(streams):
    hellos = [tls_lab_hfxet.parse_client_hello(bytes([22, 3, 1]) + struct.pack(">H", len(body) + 4) + bytes([1]) +
                                                 struct.pack(">I", len(body))[1:] + body)
              for kind, body in records(bytes(streams["c2s"])) if kind == 1]
    servers = [parse_server_hello(body) for kind, body in records(bytes(streams["s2c"])) if kind == 2]
    first = hellos[0] if hellos else {"groups": [], "shares": []}
    hrr = [s for s in servers if s["hrr"]]
    final = [s for s in servers if not s["hrr"]]
    return {
        "client_groups": " ".join(first["groups"]), "client_key_shares": " ".join(first["shares"]),
        "hello_retry_request": hrr[0]["group"] if hrr else "",
        "negotiated_group": final[0]["group"] if final else "",
        "tls_version": final[0]["version"] if final else "",
        "outcome": ("hybrid" if final and final[0]["group"] in tls_lab_hfxet.HYBRID else
                    "classical" if final else "no ServerHello (handshake failed)"),
    }


def start_lab_server(command):
    name = f"pq-ai-supply-chain-post-quantum-readiness-choice-{SERVER_PORT}"
    run("docker", "rm", "-f", name, timeout=30)
    run("docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{SERVER_PORT}:4433", IMAGE,
        "timeout", "1800", *command, timeout=60, check=True)
    return name


def start_debian_server(command, workdir):
    name = f"pq-ai-supply-chain-post-quantum-readiness-choice-{SERVER_PORT}"
    run("docker", "rm", "-f", name, timeout=30)
    run("docker", "run", "-d", "--rm", "--name", name, "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{SOURCES}:/src:ro", "-v", f"{workdir}:/w:ro", CLIENT_IMAGE, "timeout", "1800", *command,
        timeout=60, check=True)
    return name


def wait_ready(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def client_command(kind, argument, versions, tmp):
    if kind == "s_client":
        return ["timeout", str(CLIENT_TIMEOUT), "docker", "run", "--rm", "--network", "host", IMAGE, "sh", "-c",
                f"echo Q | openssl s_client -connect 127.0.0.1:{RELAY_PORT} -servername localhost "
                + " ".join(argument) + " >/dev/null 2>&1"], None
    target = Path(tmp) / argument
    if not target.exists():
        with zipfile.ZipFile(tls_lab_hfxet.CACHE / versions[argument]["wheel"]) as archive:
            archive.extractall(target)
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env["NO_PROXY"] = "*"
    return [sys.executable, "-c", tls_lab_hfxet.CLIENT, str(target), str(RELAY_PORT), str(target / "o")], env


def probe(command, env):
    relay = Relay()
    try:
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        relay.done.wait(CLIENT_TIMEOUT)
        process.kill()
        process.wait(30)
        time.sleep(0.3)
        return summarise(relay.first) if relay.first is not None else {"outcome": "no connection"}
    finally:
        relay.close()


def build_go(workdir):
    (workdir / "server.go").write_text(GO_SERVER)
    for version in GO_VERSIONS:
        script = (f"mkdir -p /tmp/g && tar -xzf /src/{version}.linux-amd64.tar.gz -C /tmp/g && "
                  f"cp /w/server.go /tmp/server.go && cd /tmp && CGO_ENABLED=0 GOMAXPROCS=2 GOFLAGS=-p=2 GOCACHE=/tmp/cache GOPATH=/tmp/gp "
                  f"HOME=/tmp /tmp/g/go/bin/go build -o /out/server-{version} server.go")
        run("docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{SOURCES}:/src:ro",
            "-v", f"{workdir}:/w:ro", "-v", f"{workdir}:/out", CLIENT_IMAGE, "sh", "-c", script, timeout=900, check=True)


def main():
    with (BUILD / "results" / "hfxet_versions.csv").open() as handle:
        versions = {r["version"]: r for r in csv.DictReader(handle)}
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp) / "w"
        workdir.mkdir()
        for name in ("ecdsa.crt", "ecdsa.key"):
            (workdir / name).write_text(run("docker", "run", "--rm", IMAGE, "cat", name, check=True).stdout)
        (workdir / "server.js").write_text(NODE_SERVER)
        build_go(workdir)
        servers = [(name, "lab", command) for name, command in LAB_SERVERS.items()]
        servers += [(f"Go {v[2:]} crypto/tls", "debian", [f"/w/server-{v}", f"127.0.0.1:{SERVER_PORT}", "/w/ecdsa.crt",
                                                          "/w/ecdsa.key"]) for v in GO_VERSIONS]
        servers += [(f"Node.js {v} tls", "debian", [f"/src/node-{v}-bin", "/w/server.js", str(SERVER_PORT), "/w/ecdsa.key",
                                                    "/w/ecdsa.crt"]) for v in NODE_VERSIONS]
        for server_name, where, command in servers:
            container = start_lab_server(command) if where == "lab" else start_debian_server(command, workdir)
            try:
                if not wait_ready(SERVER_PORT):
                    sys.exit(f"server did not start: {server_name}")
                for offer, (kind, argument) in OFFERS.items():
                    runs = []
                    for _ in range(RUNS):
                        command_line, env = client_command(kind, argument, versions, tmp)
                        runs.append(probe(command_line, env))
                    agree = all(r == runs[0] for r in runs)
                    rows.append({"server": server_name, "offer": offer, **runs[0], "runs": RUNS, "runs_agree": agree})
                    print(rows[-1], flush=True)
            finally:
                run("docker", "rm", "-f", container, timeout=60)
    fields = ["server", "offer", "client_groups", "client_key_shares", "hello_retry_request", "negotiated_group",
              "tls_version", "outcome", "runs", "runs_agree"]
    with OUT.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, restval="")
        writer.writeheader()
        writer.writerows(rows)
    if not all(r["runs_agree"] for r in rows):
        sys.exit("runs disagree; see the CSV")


if __name__ == "__main__":
    main()
