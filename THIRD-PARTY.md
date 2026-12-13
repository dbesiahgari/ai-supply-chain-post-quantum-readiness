# Third-party sources

Third-party data and software keep their own terms. The study's own code is MIT (`LICENSE`)
and its own data is CC BY 4.0 (`LICENSE-DATA`); neither licence covers the rows below.

"Shipped" means a copy is in the code repository or the archive. "Linked" means only the URL
and SHA-256 are given; the scripts download the file and check the hash.

## Data

| Source | What we use | Licence or terms | Link | Shipped or linked |
|---|---|---|---|---|
| Hugging Face Hub API | Model listing pages (`data/raw/hf_census/`, archive only), identifiers, file names and counts derived from them | Hugging Face terms of service; each model keeps its own licence | https://huggingface.co/terms-of-service | Shipped (metadata only, no model content) |
| Hugging Face Hub files | Short excerpts of 200 audited files (`data/derived/hf_audit_sample.csv`, `hf_audit_blind.txt`) | Each repository's own licence and the Hub terms | https://huggingface.co/terms-of-service | Shipped (excerpts only, see `LICENSE-DATA`) |
| Docker Hub API and registry | Category search results, tag lists, image configurations, per-image crypto inventories (`data/raw/dockerhub_*`, `data/raw/images/`, `data/raw/image_*.jsonl`) | Docker terms of service; each image keeps its own licence | https://www.docker.com/legal/docker-terms-service/ | Shipped (metadata and inventories only, no image content) |
| PyPI download statistics (`bigquery-public-data.pypi.file_downloads`, published by PyPI), read through ClickPy (ClickHouse's public copy, anonymous user `play`) | Daily installs per version of hf-xet and huggingface-hub, aggregated by day, version, installer group and operating system group (`data/raw/pypi_installs/`) | CC BY 4.0 (https://docs.pypi.org/api/bigquery/); ClickPy code Apache-2.0, service under the ClickHouse website terms and acceptable use policy | https://docs.pypi.org/api/bigquery/ and https://github.com/ClickHouse/clickpy | Shipped (aggregates, CC BY 4.0, attributed) |
| GRI Quantum Threat Timeline Report 2025 (evolutionQ, Global Risk Institute) | Expert likelihood figures for the Mosca illustration | Publisher copyright | https://8928696.fs1.hubspotusercontent-na1.net/hubfs/8928696/evolutionQ_GRI-Quantum_Threat_Timeline_report-2025.pdf | Linked (cited by URL) |
| Computers & Security guide for authors, Elsevier AI policy | Journal guidance only | Publisher copyright | https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors | Linked (not released) |

## Software and binaries used as test inputs

The scripts download these and check the SHA-256 listed in `results/planted_sources.csv`
(Alpine packages, Go, Node.js, PyPI wheels) and `results/hfxet_versions.csv` (39 hf_xet wheels).
Licences below are read from each package's own metadata (`.PKGINFO` for Alpine, `METADATA`
for wheels, `LICENSE` for Go and Node.js).

| Source | Licence | Link | Shipped or linked |
|---|---|---|---|
| Alpine OpenSSL `libcrypto3`, `libssl3` (3.0.11 to 3.5.10) | Apache-2.0 | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine `libcrypto1.1` 1.1.1w | OpenSSL | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine GnuTLS 3.7.7, 3.8.14 | LGPL-2.1-or-later | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine NSS 3.99, 3.109, 3.123.1 | MPL-2.0 | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine wolfSSL 5.7.4, 5.9.1 | GPL-2.0-only | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine mbed TLS 2.28.8, 3.6.8 | Apache-2.0 (3.6.8: Apache-2.0 OR GPL-2.0-or-later) | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Alpine libssh 0.11.4 | LGPL-2.1-or-later, BSD-2-Clause | https://dl-cdn.alpinelinux.org/alpine/ | Linked |
| Go 1.22.12, 1.23.12, 1.24.13 | BSD-3-Clause | https://go.dev/dl/ | Linked |
| Node.js v20.19.0, v24.24.0 | MIT (with bundled third-party notices) | https://nodejs.org/dist/ | Linked |
| cryptography 42.0.8, 45.0.7 (PyPI) | Apache-2.0 OR BSD-3-Clause | https://pypi.org/project/cryptography/ | Linked |
| grpcio 1.62.2, 1.68.1 (PyPI) | Apache-2.0 | https://pypi.org/project/grpcio/ | Linked |
| uv 0.4.30, 0.9.0, 0.13.13 (PyPI) | MIT OR Apache-2.0 | https://pypi.org/project/uv/ | Linked |
| hf_xet 0.1.0 to 1.8.2 (PyPI, 39 wheels) | Apache-2.0 | https://pypi.org/project/hf-xet/ | Linked |
| Python packages in `requirements.lock` | Each package's own licence | https://pypi.org/ | Linked (installed by `uv pip sync`) |
| TLS lab image `tls_lab/pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz` (Alpine 3.23 with OpenSSL, Python 3.12, GnuTLS utils, GnuPG) | Mixed: Apache-2.0, PSF-2.0, MIT, LGPL, GPL-2.0-only, GPL-3.0-or-later and others, one per Alpine package | https://pkgs.alpinelinux.org/ and https://gitlab.alpinelinux.org/alpine/aports | Shipped (archive only) |

## Files derived from linked archives

Some scripts unpack a binary from a linked archive. These files are not shipped; their SHA-256
lets a reader check the unpacked copy.

| File (in `data/planted_sources/`) | Taken from | Member | SHA-256 of the file |
|---|---|---|---|
| `node-v20.19.0-bin` | https://nodejs.org/dist/v20.19.0/node-v20.19.0-linux-x64.tar.xz (SHA-256 b4e336584d62abefad31baecff7af167268be9bb7dd11f1297112e6eed3ca0d5) | `node-v20.19.0-linux-x64/bin/node` | 34bc6627675906f8431892630b5e91fc4cc9f1e03ce15e9716025aa551e5c823 |
| `node-v24.24.0-bin` | https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz (SHA-256 e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17) | `node-v24.24.0-linux-x64/bin/node` | 33a44002e9325102d5c6b62ded489d780fa5de598991538bc3c83187718ce48f |
| `uv-0.9.0-bin` | uv-0.9.0 wheel in `results/planted_sources.csv` (SHA-256 8fcd2f0d52ab16faa055ca2969d1d94ae1b1397ba5a0962332c500dd81b0f893) | `uv-0.9.0.data/scripts/uv` | 7a5edb3df972672634b1e17ec97901736b12f45686df44d4bbc88518af656daf |
| `uv-0.13.13-bin` | https://files.pythonhosted.org/packages/98/42/8826fee580a06e9f8dff54ea832cd742f802f1d0e8e8472b3326b2b487ef/uv-0.13.13-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl (SHA-256 282acd989aab172885143c209d8ecf3b5cce1d38a8756f243567853039f26dde) | `uv-0.13.13.data/scripts/uv` | fda5e412160c585c039bea2c455e43e7d1897f9894a2a76e5f6530fd8be7f313 |
| `target-cryptography-*` folders | the two cryptography wheels in `results/planted_sources.csv` | whole wheel, unpacked | not hashed (unpacked folders) |

The uv 0.13.13 binaries fed only the inconclusive uv test, which is not in the paper.
