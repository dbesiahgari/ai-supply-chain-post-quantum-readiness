# Post-quantum readiness of the open AI supply chain: data and code

Measurement study of post-quantum readiness in (1) all public Hugging Face model
repositories, (2) a stated sample of 171 Docker Hub images and (3) every final release of
hf_xet, the client huggingface_hub uses to download model weights. Detectors are tested on
planted artefacts and on TLS servers run only on 127.0.0.1. The signature classifier was also
checked on 200 real Hub files labelled by the same AI system that wrote it, not by a person, so
that result is an agreement rate, not an independent estimate of precision. The container
detectors were tested only on planted file systems. `results.md` lists the computed numbers with
the script, input, command and seed that produce each one; the next section says where the paper
differs from it.

Data collection ran on 2026-12-09; the PyPI install counts (up to that day) were read on 2026-12-11. Hub and image contents change daily, so a fresh run
measures a different day; the deposited inputs reproduce the published numbers.

## How the paper uses these results

* The repository holds more than the paper reports. Weight formats (pickle), licence tags, PEM
  private-key headers and cosign image tags (rows H18, H19, H22, S3, I9 and I11 of `results.md`)
  are side results that the paper does not report.
* The paper gives the top-100 images with a default-hybrid TLS stack as a range, 46 to 58 of 89,
  depending on which stacks are counted. It treats T0 to T3 as categories, not as a ranking.
* The paper counts every Mosca migration time from FIPS 203 (2024-08-13), so its TLS system rows
  use y >= 2.32 years. The TLS rows of `results/mosca_grid.csv` and `results.md` count from
  OpenSSL 3.5.0 (y >= 1.67). The paper shows the hf_xet time (1.79 years) as one component and
  computes no exposure from it.
* Three counts in the paper have no row of their own in `results.md`: 563 artefacts with no
  readable algorithm (269 + 294, rows H24 and H10-unknown), 74 of the 100 confirmed audit files
  from one account (`data/derived/hf_audit_sample.csv`), and 13 of 60 empty Frame B cells
  (`results/image_levels.csv`).

## Where the data is

| Location | Holds |
|---|---|
| Code repository (https://github.com/dbesiahgari/ai-supply-chain-post-quantum-readiness) | The repository files: all code, results, results.md, figures and the data listed under Layout, without the three large files below. `python scripts/package_release.py --export <new folder>` writes exactly this set, with no git history |
| Archive ([10.5281/zenodo.25163384](https://doi.org/10.5281/zenodo.25163384)), file `ai-supply-chain-post-quantum-readiness-zenodo.zip` | The repository files, plus `data/derived/hf_census_features.csv.gz` (104 MB), `data/raw/hf_census/` (3,313 raw Hub API pages, 562 MB, and `state.json`) and `tls_lab/pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz` (the built lab image) |
| Not released | `private/` (paths of files with a PEM private-key header; see Ethics), the author's working and review notes, third-party documents (`data/sources/`: the GRI report and journal guidance, cited by URL), third-party binaries (library packages and hf_xet wheels, listed by URL and SHA-256 in `results/planted_sources.csv`, `results/hfxet_versions.csv` and `THIRD-PARTY.md`) |

Checksums: `data/derived/hf_census_features.csv.gz.sha256` (the .gz, written with gzip mtime 0)
and `data/derived/hf_census_features.csv.sha256` (the decompressed CSV, which is what a rebuild
from the raw pages must match). The archive's `MANIFEST.sha256` lists every file.

## Layout

| Path | What it holds |
|---|---|
| `docs/measurement-rules.md` | Counting and scoring rules. The census and image rules were fixed before any image result was analysed; later amendments and exploratory additions are dated, with the reason |
| `scripts/` | Every collection, scan, test, analysis, figure and packaging script |
| `data/image_sample.csv` | The image sample: frame, stratum, repository, tag, index and platform digests |
| `data/raw/images/*.json` | One crypto inventory per scanned image (no image content) |
| `data/raw/image_configs.jsonl`, `data/raw/image_openssl_configs.jsonl` | ENTRYPOINT and CMD of each image; OpenSSL configuration files where they matter |
| `data/raw/dockerhub_*`, `data/raw/registry_pull_log.jsonl` | Docker Hub API responses used to draw the sample; pull log |
| `data/raw/pypi_installs/` | Daily PyPI installs per version of hf-xet and huggingface-hub (PyPI download dataset, CC BY 4.0, read through ClickPy), with the queries in `manifest.json` |
| `data/derived/` | Hub signature and checksum inspections, the stratified sample and its Xet status, the audit sample and its labels (assigned by the AI system that wrote the classifier), census counts |
| `tests/planted/` | Planted-asset inputs and the script that makes real test signatures with throwaway keys |
| `tls_lab/Dockerfile` | Local TLS lab image (Alpine digest and package versions pinned) |
| `results/` | All result CSV and JSON files; `results.md` is built from them |
| `manuscript/figures/` | Figures (PDF and 300 dpi PNG) |

## Rerun from a clean clone

Requirements: Linux x86-64, Python 3.12, [uv](https://docs.astral.sh/uv/), at least 4 GB of
free RAM (`analyze_hf.py` peaks at 2.7 GB, measured), and Docker for the lab steps. No paid
API and no cloud account are used.

```bash
git clone <repository> pq-ai-supply-chain && cd pq-ai-supply-chain
uv venv --python 3.12 .venv
uv pip sync --python .venv/bin/python requirements.lock
```

### Step 1. Recompute every number from the deposited inputs (minutes)

Copy `data/derived/hf_census_features.csv.gz` and `data/raw/hf_census/` from the archive into the
clone, check them, then run the analysis chain:

```bash
(cd data/derived && sha256sum -c hf_census_features.csv.gz.sha256)
zcat data/derived/hf_census_features.csv.gz | sha256sum   # must equal data/derived/hf_census_features.csv.sha256
.venv/bin/python scripts/analyze_hf.py
.venv/bin/python scripts/hf_signature_coverage.py
.venv/bin/python scripts/hf_audit_score.py
.venv/bin/python scripts/analyze_images.py
.venv/bin/python scripts/analyze_review_measures.py
.venv/bin/python scripts/analyze_server_choice.py
.venv/bin/python scripts/analyze_adoption.py
.venv/bin/python scripts/analyze_mosca.py
.venv/bin/python scripts/worked_examples.py
.venv/bin/python scripts/write_results_md.py
.venv/bin/python scripts/make_figures.py
git status --short results/ results.md
```

`git status` should show no change in `results/` or `results.md`.

### Step 2. Rerun the detector tests and the hf_xet lab (about 1 hour, needs Docker)

```bash
docker build -t pq-tls-lab:ai-supply-chain-post-quantum-readiness tls_lab
.venv/bin/python scripts/planted_tests.py
.venv/bin/python scripts/tls_lab.py
.venv/bin/python scripts/tls_lab_embedded.py
.venv/bin/python scripts/hfxet_versions.py
.venv/bin/python scripts/tls_lab_hfxet.py
.venv/bin/python scripts/tls_lab_hfxet_server.py
.venv/bin/python scripts/tls_lab_server_choice.py
docker rmi pq-tls-lab:ai-supply-chain-post-quantum-readiness
```

If the pinned Alpine packages are no longer on the mirrors, load the deposited image instead
of building: `gunzip -c tls_lab/pq-tls-lab-ai-supply-chain-post-quantum-readiness.tar.gz | docker load` (image id
`sha256:3f33828b309e6a0858c317260b2494346c0666b1176b60b0580c7d9daa4cc603`). It holds
throwaway self-signed certificates and keys used only on 127.0.0.1. The planted tests and
`hfxet_versions.py` download pinned packages and wheels and check their SHA-256. Every lab
server binds to 127.0.0.1 and nothing else is contacted.

### Step 3. Recollect from the live services (hours; gives a new day's data)

```bash
nice -n 10 .venv/bin/python scripts/fetch_hf_census.py
nice -n 10 .venv/bin/python scripts/build_hf_features.py
nice -n 10 .venv/bin/python scripts/inspect_hf_candidates.py
nice -n 10 .venv/bin/python scripts/inspect_hf_sample.py
nice -n 10 .venv/bin/python scripts/hf_sample_xet.py
nice -n 10 .venv/bin/python scripts/hf_audit_sample.py
nice -n 10 .venv/bin/python scripts/verify_sigstore_sample.py
.venv/bin/python scripts/hfhub_xet_dependency.py
.venv/bin/python scripts/fetch_pypi_installs.py
.venv/bin/python scripts/fetch_dockerhub_category.py
.venv/bin/python scripts/build_image_sample.py
nice -n 10 .venv/bin/python scripts/run_image_sample.py
nice -n 10 .venv/bin/python scripts/fetch_image_configs.py
nice -n 10 .venv/bin/python scripts/scan_openssl_configs.py
```

The census reads about 3,300 API pages and paces itself on the Hub's rate-limit header. The
image scan streams about 461 GB of compressed layers as anonymous pulls and writes nothing but
the inventories to disk. Sampling scripts use seed 9092; a new census draws a different sample
because the population has changed. `fetch_pypi_installs.py` reads PyPI's public download
dataset through ClickPy's anonymous `play` user (about 56 queries, counted in `manifest.json`;
the service allows 200 an hour). It contacts no Hugging Face, Docker Hub or
CDN server. The audit labels (`data/derived/hf_audit_labels.csv`) were
assigned by reading `data/derived/hf_audit_blind.txt`; a new sample needs new labels.

### Packaging the deposit

`python scripts/package_release.py --export <new folder>` writes `release/ai-supply-chain-post-quantum-readiness-zenodo.zip` and
the repository files into the new folder (outside the build tree, no git history). It fails if
any file contains the build host's user name, home path or host name, or if a build or review
note is included. The repository is published from that folder (`git init` there), so no
working note or third-party document reaches it, also not through history.

## Ethics and data use

Only public APIs were read, anonymously, paced on their rate-limit headers. No image was run.
No third-party TLS endpoint was contacted. Private keys found in images were counted by header
pattern only; no key was copied, stored or tested, and the file paths stay in `private/`,
which is not released. If you find a live key in a public image, report it privately to the
publisher and to Docker Hub. Model and image contents keep their own licences and are not
redistributed, except the short excerpts of the 200 audited Hub files listed in `LICENSE-DATA`.

## Licence

Code: MIT (`LICENSE`). Data produced by the study: CC BY 4.0 (`LICENSE-DATA`, full licence
text included), with the exceptions listed there for third-party metadata. Third-party sources
keep their own terms; `THIRD-PARTY.md` lists each one with its licence and whether it ships.
Copyright holder: Dinesh Besiahgari. Citation metadata: `CITATION.cff`.
