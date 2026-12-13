"""Static cryptography inventory of a container image read layer by layer.

The scanner reads each layer tarball as a stream (no unpacking to disk), applies
OCI whiteouts in layer order, and records for the final file system:

* TLS and crypto library instances found in ELF files, by embedded version
  strings (OpenSSL, LibreSSL, BoringSSL, AWS-LC, NSS, mbed TLS, wolfSSL),
  Go build information, and Rust crate paths (rustls, ring, aws-lc-rs, ...);
* post-quantum algorithm and TLS group identifiers compiled into each ELF file;
* OS package databases (dpkg status, apk installed) and Python dist-info
  metadata for crypto-relevant packages;
* counts of PEM private-key header matches by location class. File contents
  around a match are never stored; only the count, the path class and, in a
  separate private file, the path.

`scan_layers(streams)` is the pure entry point used by both the registry runner
and the planted-asset tests.
"""

import gzip
import io
import re
import tarfile
from collections import defaultdict

import hyperscan
import zstandard
from isal import igzip

ELF_MAGIC = b"\x7fELF"
GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"

VERSION_PATTERNS = {
    "openssl": re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:[+-][\w.+-]*)? +\d{1,2} [A-Z][a-z]{2} \d{4}"),
    "libressl": re.compile(rb"LibreSSL (\d+\.\d+\.\d+)"),
    "boringssl": re.compile(rb"\(compatible; BoringSSL\)|\x00BoringSSL\x00"),
    "aws-lc": re.compile(rb"AWS-LC (?:FIPS )?(\d+\.\d+\.\d+)"),
    "nss": re.compile(rb"NSS (\d+\.\d+(?:\.\d+)?)(?: Basic ECC)?(?: Extended ECC)?\x00"),
    "mbedtls": re.compile(rb"[Mm]bed ?TLS (\d+\.\d+\.\d+)"),
    "wolfssl": re.compile(rb"wolfSSL (?:version )?(\d+\.\d+\.\d+)"),
    "gnutls": re.compile(rb"GnuTLS (\d+\.\d+\.\d+)"),
}
RUST_CRATE = re.compile(
    rb"(?:registry/src/[^/\x00]{1,80}/|/)(rustls|ring|aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|openssl|openssl-sys|"
    rb"native-tls|boring|boring-sys|rustls-post-quantum|tokio-rustls|hyper-rustls)-(\d+\.\d+\.\d+)/")
PQ_MARKERS = {
    "X25519MLKEM768": re.compile(rb"X25519MLKEM768|X25519_MLKEM768|x25519_mlkem768|mlkem768x25519|X25519-MLKEM768"),
    "SecP256r1MLKEM768": re.compile(rb"SecP256r1MLKEM768|SECP256R1_MLKEM768|secp256r1mlkem768"),
    "MLKEM_standalone_group": re.compile(rb"(?<![\w-])MLKEM768(?![\w])|(?<![\w-])MLKEM1024(?![\w])"),
    "Kyber_draft_hybrid": re.compile(rb"X25519Kyber768Draft00|X25519Kyber768|x25519_kyber768|X25519_KYBER768|xyber768"),
    "ML-KEM_algorithm": re.compile(rb"ML-KEM-768|ML-KEM-512|ML-KEM-1024|id-alg-ml-kem"),
    "ML-DSA_algorithm": re.compile(rb"ML-DSA-44|ML-DSA-65|ML-DSA-87|id-ml-dsa"),
    "SLH-DSA_algorithm": re.compile(rb"SLH-DSA-SHA2|SLH-DSA-SHAKE"),
}
# Libraries whose version is a bare string ("3.99", "5.9.1"); identified by file name
# (planted-asset test v1 missed them by version-string search; see results/planted_summary.json).
NAMED_LIBRARIES = {
    "nss": (re.compile(r"(^|/)libnss3\.so"), re.compile(rb"\x00(3\.\d{2,3}(?:\.\d+)?)(?: Basic ECC| Extended ECC)?\x00")),
    "wolfssl": (re.compile(r"(^|/)libwolfssl\.so"), re.compile(rb"\x00(\d\.\d{1,2}\.\d{1,2})\x00")),
}

# Cheap literal prefilters: a regex runs on a chunk only when one of its anchors occurs.
VERSION_ANCHORS = {
    "openssl": (b"OpenSSL ",), "libressl": (b"LibreSSL ",), "boringssl": (b"BoringSSL",),
    "aws-lc": (b"AWS-LC ",), "nss": (b"NSS ",), "mbedtls": (b"bed TLS ", b"bedTLS "),
    "wolfssl": (b"wolfSSL ",), "gnutls": (b"GnuTLS ",),
}
PQ_ANCHORS = {
    "X25519MLKEM768": (b"MLKEM768", b"mlkem768", b"MLKEM768"),
    "SecP256r1MLKEM768": (b"MLKEM768", b"mlkem768"),
    "MLKEM_standalone_group": (b"MLKEM768", b"MLKEM1024"),
    "Kyber_draft_hybrid": (b"Kyber768", b"kyber768", b"KYBER768", b"xyber768"),
    "ML-KEM_algorithm": (b"ML-KEM-", b"id-alg-ml-kem"),
    "ML-DSA_algorithm": (b"ML-DSA-", b"id-ml-dsa"),
    "SLH-DSA_algorithm": (b"SLH-DSA-",),
}
GO_TLS_ANCHOR = b"crypto/tls."
# The OPENSSL_ia32cap environment-variable name is read by the CPU-feature code of
# OpenSSL-family implementations (OpenSSL, BoringSSL, AWS-LC, LibreSSL). A binary
# that only compiled against OpenSSL headers carries the version text but not this.
IMPLEMENTATION_ANCHOR = b"OPENSSL_ia32cap"
RUST_ANCHORS = (b"rustls-", b"ring-0.", b"aws-lc-", b"openssl-0.", b"openssl-sys-", b"native-tls-", b"boring-")
ALL_ANCHORS = sorted({a for group in VERSION_ANCHORS.values() for a in group}
                     | {a for group in PQ_ANCHORS.values() for a in group}
                     | set(RUST_ANCHORS) | {b"PRIVATE KEY-----", b"\xff Go buildinf:", GO_TLS_ANCHOR, IMPLEMENTATION_ANCHOR})
_ANCHOR_DB = hyperscan.Database()
_ANCHOR_DB.compile(expressions=[re.escape(anchor) for anchor in ALL_ANCHORS],
                   ids=list(range(len(ALL_ANCHORS))), elements=len(ALL_ANCHORS),
                   flags=[hyperscan.HS_FLAG_SINGLEMATCH] * len(ALL_ANCHORS))


def anchors_in(data):
    """Return the set of anchor literals present in data (one Hyperscan pass)."""
    found = set()

    def on_match(anchor_id, start, end, flags, context):
        found.add(ALL_ANCHORS[anchor_id])

    _ANCHOR_DB.scan(data, match_event_handler=on_match)
    return found


PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----")
PY_PACKAGES = {
    "cryptography", "pyopenssl", "grpcio", "certifi", "urllib3", "requests", "httpx",
    "aiohttp", "pycryptodome", "pycryptodomex", "paramiko", "oqs", "liboqs-python",
    "pqcrypto", "boto3", "botocore", "torch", "tensorflow", "vllm", "transformers",
    "huggingface-hub", "safetensors", "jax", "jaxlib", "sigstore", "model-signing",
}
METADATA_PATH = re.compile(r"var/lib/dpkg/status$|lib/apk/db/installed$|\.(dist|egg)-info/(METADATA|PKG-INFO)$|"
                           r"(^|/)release$|(^|/)etc/os-release$|(^|/)usr/lib/os-release$")
DPKG_PACKAGES = re.compile(r"^(libssl\d[\w.]*|openssl|libgnutls\d+(?:t64)?|libnss3(?:t64)?|libmbedtls\d*|libwolfssl\d*|"
                           r"libssl1\.\d|libcrypto\d*|ca-certificates|libgcrypt\d+|nodejs|openjdk-\d+-\w+)$")


STANDALONE_LITERAL = re.compile(rb"MLKEM768|MLKEM1024")
WORD_BYTES = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def standalone_mlkem_group(data):
    """True when 'MLKEM768' or 'MLKEM1024' occurs as a whole word (a pure ML-KEM TLS group name)."""
    for match in STANDALONE_LITERAL.finditer(data):
        before = data[match.start() - 1] if match.start() > 0 else 0
        after = data[match.end()] if match.end() < len(data) else 0
        if before not in WORD_BYTES and after not in WORD_BYTES:
            return True
    return False


SSL_MODULE = re.compile(r"(^|/)_ssl[\w.-]*\.so$")


def elf_needed(data):
    """DT_NEEDED and DT_RUNPATH/DT_RPATH of a 64-bit little-endian ELF file, from section headers."""
    import struct
    if data[:4] != ELF_MAGIC or data[4] != 2 or data[5] != 1:
        return {"needed": [], "runpath": []}
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = []
    for index in range(shnum):
        base = shoff + index * shentsize
        if base + 64 > len(data):
            break
        sh_type, sh_offset, sh_size, sh_link = (struct.unpack_from("<I", data, base + 4)[0],
                                                struct.unpack_from("<Q", data, base + 24)[0],
                                                struct.unpack_from("<Q", data, base + 32)[0],
                                                struct.unpack_from("<I", data, base + 40)[0])
        sections.append((sh_type, sh_offset, sh_size, sh_link))
    needed, runpath = [], []
    for sh_type, offset, size, link in sections:
        if sh_type != 6 or link >= len(sections):  # SHT_DYNAMIC
            continue
        str_offset = sections[link][1]
        for entry in range(offset, offset + size, 16):
            tag, value = struct.unpack_from("<qQ", data, entry)
            if tag == 0:
                break
            if tag in (1, 15, 29):
                end = data.index(b"\x00", str_offset + value)
                text = data[str_offset + value:end].decode("utf-8", "replace")
                (needed if tag == 1 else runpath).append(text)
    return {"needed": needed, "runpath": runpath}


def read_go_version(data):
    """Return the Go toolchain version from Go build information, or None."""
    position = data.find(GO_BUILDINFO_MAGIC)
    if position < 0:
        return None
    header = data[position:position + 32]
    flags = header[15] if len(header) > 15 else 0
    if flags & 0x2:
        offset = position + 32
        length, shift, index = 0, 0, offset
        while index < len(data):
            byte = data[index]
            length |= (byte & 0x7F) << shift
            index += 1
            if byte < 0x80:
                break
            shift += 7
        version = data[index:index + length].decode("ascii", "replace")
        if version.startswith("go"):
            return version
    match = re.search(rb"go1\.\d+(?:\.\d+)?", data[position:position + (1 << 16)])
    if match:
        return match.group(0).decode()
    match = re.search(rb"\x00(go1\.\d+(?:\.\d+)?)\x00", data)
    return match.group(1).decode() if match else "go-unknown"


def path_class(path):
    lowered = path.lower()
    if "site-packages/" in lowered or "dist-packages/" in lowered:
        return "python-package"
    if "/node_modules/" in lowered:
        return "node-module"
    if re.search(r"(^|/)(tests?|testing|testdata|test_data|fixtures|examples?)(/|$)", lowered):
        return "test-or-example"
    if lowered.startswith(("etc/", "./etc/")):
        return "etc"
    if lowered.startswith(("usr/lib", "lib", "usr/lib64", "lib64", "usr/local/lib")):
        return "system-library"
    if lowered.startswith(("usr/bin", "bin", "usr/sbin", "sbin", "usr/local/bin")):
        return "system-binary"
    return "other"


CHUNK_BYTES = 32 * 1024 * 1024
OVERLAP_BYTES = 4096  # longer than any marker; matches split across chunks are still seen


def iter_chunks(handle, first=b""):
    """Yield overlapping windows of a file so large ELF files never sit in memory whole."""
    tail = b""
    pending = first
    while True:
        block = handle.read(CHUNK_BYTES)
        data = pending + block
        pending = b""
        if not data:
            break
        yield tail + data
        tail = data[-OVERLAP_BYTES:]
        if not block:
            break


def scan_elf(chunks, path=""):
    """Return a finding dict for one ELF file (given as chunks), or None when nothing relevant."""
    named = [(family, pattern) for family, (name_rule, pattern) in NAMED_LIBRARIES.items() if name_rule.search(path)]
    finding = {"libraries": [], "pq_markers": [], "rust_crates": {}}
    versions = defaultdict(set)
    markers = set()
    go_version = None
    go_uses_tls = False
    for data in chunks:
        for family, pattern in named:
            if not versions.get(family):
                match = pattern.search(data)
                if match:
                    versions[family].add(match.group(1).decode())
        present = anchors_in(data)
        if not present:
            continue
        if GO_TLS_ANCHOR in present:
            go_uses_tls = True
        if IMPLEMENTATION_ANCHOR in present:
            finding["openssl_family_implementation"] = True
        for name, pattern in VERSION_PATTERNS.items():
            if not any(anchor in present for anchor in VERSION_ANCHORS[name]):
                continue
            for match in pattern.findall(data):
                versions[name].add(None if name == "boringssl" else match.decode())
        if go_version is None and GO_BUILDINFO_MAGIC in present:
            go_version = read_go_version(data)
        if any(anchor in present for anchor in RUST_ANCHORS):
            for crate, version in RUST_CRATE.findall(data):
                finding["rust_crates"].setdefault(crate.decode(), set()).add(version.decode())
        for marker, pattern in PQ_MARKERS.items():
            if marker in markers or not any(anchor in present for anchor in PQ_ANCHORS[marker]):
                continue
            if marker == "MLKEM_standalone_group":
                if standalone_mlkem_group(data):
                    markers.add(marker)
                continue
            if pattern.search(data):
                markers.add(marker)
    for name in list(VERSION_PATTERNS) + [f for f in NAMED_LIBRARIES if f not in VERSION_PATTERNS]:
        for version in sorted(versions.get(name, ()), key=lambda v: v or ""):
            finding["libraries"].append({"library": name, "version": version})
    if go_version:
        finding["libraries"].append({"library": "go-crypto-tls", "version": go_version,
                                     "go_links_crypto_tls": go_uses_tls})
    finding["pq_markers"] = sorted(markers)
    if finding["rust_crates"]:
        for crate in ("rustls", "boring", "aws-lc-rs", "ring", "openssl"):
            if crate in finding["rust_crates"]:
                for version in sorted(finding["rust_crates"][crate]):
                    finding["libraries"].append({"library": f"rust-{crate}", "version": version})
        finding["rust_crates"] = {k: sorted(v) for k, v in finding["rust_crates"].items()}
    if finding["libraries"] or finding["pq_markers"]:
        return finding
    return None


def parse_dpkg_status(text):
    packages = {}
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith(" "):
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip()
        name = fields.get("Package")
        if name and DPKG_PACKAGES.match(name) and "installed" in fields.get("Status", ""):
            packages[name] = fields.get("Version")
    return packages


def parse_apk_installed(text):
    packages = {}
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
        name = fields.get("P")
        if name and (name.startswith(("libssl", "libcrypto", "openssl", "gnutls", "nss", "mbedtls",
                                      "wolfssl", "ca-certificates", "nodejs", "openjdk"))):
            packages[name] = fields.get("V")
    return packages


def parse_dist_info_metadata(text):
    name = version = None
    for line in text.splitlines()[:40]:
        if line.startswith("Name:"):
            name = line.split(":", 1)[1].strip().lower().replace("_", "-")
        elif line.startswith("Version:"):
            version = line.split(":", 1)[1].strip()
        if name and version:
            break
    return name, version


def normalise(path):
    path = path.lstrip("./")
    while path.startswith("/"):
        path = path[1:]
    return path


def open_layer(raw_stream, media_type):
    if media_type and "zstd" in media_type:
        return zstandard.ZstdDecompressor().stream_reader(raw_stream)
    if media_type and media_type.endswith(("tar", "tar+")):
        return raw_stream
    return igzip.IGzipFile(fileobj=raw_stream)


def scan_layer(stream, media_type):
    """Scan one layer. Return (entries, removed_paths, opaque_dirs, regular_file_count)."""
    reader = open_layer(stream, media_type)
    layer_entries = {}
    removed = []
    opaque_dirs = []
    regular_files = 0
    with tarfile.open(fileobj=reader, mode="r|") as archive:
        for member in archive:
            path = normalise(member.name)
            base = path.rsplit("/", 1)[-1]
            parent = path.rsplit("/", 1)[0] if "/" in path else ""
            if base == ".wh..wh..opq":
                opaque_dirs.append(parent)
                continue
            if base.startswith(".wh."):
                removed.append((parent + "/" if parent else "") + base[4:])
                continue
            if not member.isfile():
                layer_entries[path] = None  # a link or directory hides an earlier file at this path
                continue
            regular_files += 1
            handle = archive.extractfile(member)
            head = handle.read(4) if handle else b""
            record = {"size": member.size}
            if head == ELF_MAGIC and SSL_MODULE.search(path):
                data = head + handle.read()
                record["ssl_module"] = elf_needed(data)
                finding = scan_elf([data], path)
                if finding:
                    record["elf"] = finding
            elif head == ELF_MAGIC:
                finding = scan_elf(iter_chunks(handle, head), path)
                if finding:
                    record["elf"] = finding
            elif not METADATA_PATH.search(path):
                key_hits = 0
                for chunk in iter_chunks(handle, head):
                    if b"PRIVATE KEY-----" in anchors_in(chunk):
                        key_hits += len(PRIVATE_KEY.findall(chunk))
                if key_hits:
                    record["private_key_headers"] = key_hits
            else:
                # Metadata files are small text files: parse them whole.
                data = head + handle.read()
                parse_metadata_file(path, data, record)
            layer_entries[path] = record if len(record) > 1 else None
    return layer_entries, removed, opaque_dirs, regular_files


def parse_metadata_file(path, data, record):
    key_hits = len(PRIVATE_KEY.findall(data)) if b"PRIVATE KEY-----" in data else 0
    if key_hits:
        record["private_key_headers"] = key_hits
    text = data.decode("utf-8", "replace")
    if path.endswith("var/lib/dpkg/status"):
        record["dpkg"] = parse_dpkg_status(text)
    elif path.endswith("lib/apk/db/installed"):
        record["apk"] = parse_apk_installed(text)
    elif re.search(r"\.(dist|egg)-info/(METADATA|PKG-INFO)$", path):
        name, version = parse_dist_info_metadata(text)
        if name in PY_PACKAGES:
            record["python_package"] = {"name": name, "version": version}
    elif re.search(r"(^|/)release$", path) and "JAVA_VERSION" in text:
        match = re.search(r'JAVA_VERSION="([^"]+)"', text)
        if match:
            record["java"] = match.group(1)
    elif re.search(r"(^|/)etc/os-release$|(^|/)usr/lib/os-release$", path):
        record["os_release"] = {
            key: value.strip('"') for key, value in
            (line.split("=", 1) for line in text.splitlines() if "=" in line)
            if key in ("ID", "VERSION_ID", "PRETTY_NAME")}


def merge_layers(layer_results):
    """Apply layers in order with OCI whiteout rules; keep records that hold findings."""
    files = {}
    file_counts = []
    for layer_index, (entries, removed, opaque_dirs, regular_files) in enumerate(layer_results):
        file_counts.append(regular_files)
        for directory in opaque_dirs:
            prefix = directory + "/"
            for existing in [p for p in files if p.startswith(prefix)]:
                del files[existing]
        for target in removed:
            files.pop(target, None)
            prefix = target + "/"
            for existing in [p for p in files if p.startswith(prefix)]:
                del files[existing]
        for path, record in entries.items():
            files.pop(path, None)
            if record is not None:
                record["layer"] = layer_index
                files[path] = record
    inventory = summarise(files)
    inventory["layer_file_counts"] = file_counts
    return inventory


def scan_layers(layer_streams):
    """Scan an ordered iterable of (stream, media_type). Return the image inventory."""
    return merge_layers([scan_layer(stream, media_type) for stream, media_type in layer_streams])


def summarise(files):
    inventory = {
        "library_instances": [],
        "pq_marker_files": [],
        "os_packages": {},
        "python_packages": {},
        "java": [],
        "os_release": None,
        "private_key_hits": defaultdict(int),
        "private_key_paths": [],
        "python_ssl_modules": [],
        "scanner_version": 4,
    }
    for path, record in sorted(files.items()):
        elf = record.get("elf")
        if elf:
            for library in elf["libraries"]:
                inventory["library_instances"].append({
                    **library, "path": path, "path_class": path_class(path),
                    "implementation_marker": bool(elf.get("openssl_family_implementation")),
                    "pq_markers": elf["pq_markers"], "rust_crates": elf.get("rust_crates", {}),
                })
            if elf["pq_markers"] and not elf["libraries"]:
                inventory["pq_marker_files"].append({"path": path, "pq_markers": elf["pq_markers"]})
        if "ssl_module" in record:
            inventory["python_ssl_modules"].append({"path": path, **record["ssl_module"]})
        if "dpkg" in record:
            inventory["os_packages"].update({f"deb:{k}": v for k, v in record["dpkg"].items()})
        if "apk" in record:
            inventory["os_packages"].update({f"apk:{k}": v for k, v in record["apk"].items()})
        if "python_package" in record:
            package = record["python_package"]
            inventory["python_packages"].setdefault(package["name"], set()).add(package["version"])
        if "java" in record:
            inventory["java"].append({"version": record["java"], "path": path})
        if "os_release" in record and (path.endswith("etc/os-release") or inventory["os_release"] is None):
            inventory["os_release"] = record["os_release"]
        if record.get("private_key_headers"):
            inventory["private_key_hits"][path_class(path)] += record["private_key_headers"]
            inventory["private_key_paths"].append(path)
    inventory["python_packages"] = {k: sorted(v) for k, v in inventory["python_packages"].items()}
    inventory["private_key_hits"] = dict(inventory["private_key_hits"])
    return inventory


def scan_tar_bytes(tar_bytes_list):
    """Helper for tests: scan uncompressed layer tarballs given as bytes."""
    return scan_layers((io.BytesIO(data), "application/vnd.oci.image.layer.v1.tar") for data in tar_bytes_list)
