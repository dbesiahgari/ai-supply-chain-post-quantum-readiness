# Measurement rules (written before the analysis was run)

These rules fix what counts as cryptography, how each artefact is scored, and
which denominator each share uses. They answer fix-plan rows 1 and 2 of the
review of the original paper. Code that applies them: `scripts/hf_rules.py`,
`scripts/signature_formats.py`, `scripts/image_scanner.py`,
`scripts/analyze_hf.py`, `scripts/analyze_images.py`.

## 1. Model repositories (Hugging Face Hub)

### 1.1 What counts as a cryptographic asset

Each repository can hold three kinds of asset. They are counted separately and
never added together.

| Kind | Rule | Who chose it | Counted as "publisher cryptography"? |
|---|---|---|---|
| P. Platform integrity | Git object ids (SHA-1) of every file; the SHA-256 object id of every file stored through Git LFS; Xet chunk hashes | The Hub | No. Present by construction in every repository. Reported once, as a property of the platform. |
| I. Publisher integrity | A checksum manifest in the repository: file name matches `SHA256SUMS`, `*.sha256`, `*.sha512`, `checksums.txt`, `MD5SUMS`, `*.md5`, `*.sha1` (full patterns in `hf_rules.CHECKSUM_PATTERNS`) | The publisher | Yes |
| S. Publisher provenance | A file whose name matches a signature pattern (`model.sig`, `*.sigstore(.json)`, `*.sig`, `*.asc`, `*.gpg`, `*.p7s`, `*.intoto.jsonl`, `*.dsse`, `attestation*.json`, `signature(s).json`, `provenance.json`) AND whose content is confirmed as a signature, signature bundle or signed attestation by `signature_formats.classify_signature_bytes` | The publisher | Yes |

A name match alone is a *candidate*. Only content-confirmed files count as S.
Key or certificate files (`*.pem`, `*.key`, `*.p12`, `id_rsa`, ...) are counted by
name only and never opened.

A repository "carries publisher cryptography" when it has at least one I or one
confirmed S asset. Platform integrity (P) is reported separately, so the share of
repositories with "any hash" and the share with "publisher cryptography" cannot
contradict each other: the first is 100% by construction, the second is measured.

### 1.2 Provenance level (the score for a model repository)

The original weighted 0-100 score had weights that "reflect our judgment" and an
undefined case for repositories without cryptography. It is replaced by an
ordinal level with no weights. Every repository gets a level; a missing
signature is level 0, not "not applicable".

| Level | Rule |
|---|---|
| R0 | No publisher integrity and no confirmed signature (platform hashes only) |
| R1 | Publisher checksum manifest, no confirmed signature |
| R2 | At least one confirmed signature, every confirmed signature uses a quantum-vulnerable algorithm (RSA, DSA, ECDSA, EdDSA) or an algorithm that cannot be read from the artefact |
| R3 | At least one confirmed signature uses a post-quantum algorithm (ML-DSA, SLH-DSA, LMS/XMSS, or a PQ composite) |

An algorithm that cannot be read (for example a DSSE envelope without the key)
is reported as "unknown" and kept in R2, because no evidence of a PQ signature
exists; the count of such cases is reported.

### 1.3 Denominators

* Census shares: all public model repositories listed by the Hub API with
  `createdAt` before the census start (2026-12-09T08:22:48Z). Unit: repository.
* Download-weighted shares: the same repositories weighted by their 30-day
  download count reported by the API. Unit: download.
* Signature algorithm shares: confirmed signature files, and separately
  repositories with at least one confirmed signature. Both are reported; the
  unit is always named.

## 2. Container images (Docker Hub)

### 2.1 What counts as a TLS stack

A TLS stack instance is one file in the image's final file system (after OCI
whiteouts) that contains one of:

* an OpenSSL, LibreSSL, BoringSSL, AWS-LC, NSS, GnuTLS, mbed TLS or wolfSSL
  version string (shared library, or statically linked into another binary);
* Go build information AND the `crypto/tls.` symbol prefix (a Go binary that
  links crypto/tls);
* a Rust `rustls-<version>` crate path;
* a Java runtime `release` file.

### 2.2 Post-quantum status of one instance

| Status | Rule | Source |
|---|---|---|
| default-hybrid | OpenSSL >= 3.5.0 (default keyshares X25519MLKEM768 and X25519); Go >= 1.24 (X25519MLKEM768 enabled by default when `Config.CurvePreferences` is nil); rustls >= 0.23.22 with the aws-lc-rs provider present; Java >= 27 (JEP 527 default list starts with X25519MLKEM768) | OpenSSL 3.5.0 NEWS.md; Go 1.24 release notes; rustls 0.23.22 and 0.23.27 release notes; JEP 527 |
| draft-hybrid | Go 1.23 (X25519Kyber768Draft00 by default, pre-standard code point); a binary with only the Kyber draft group name | Go 1.23 release notes |
| compiled-in | The binary contains a standard hybrid group name (X25519MLKEM768, SecP256r1MLKEM768) but its default list is not documented for that build (BoringSSL, AWS-LC, NSS, GnuTLS) | binary marker |
| none | Everything else | |

Version rules are checked against binary markers: an OpenSSL >= 3.5 libssl must
contain the X25519MLKEM768 group name. Disagreements are reported, not hidden.

### 2.3 Transport level (the score for an image)

| Level | Rule |
|---|---|
| T0 | No TLS stack instance is default-hybrid or compiled-in |
| T1 | At least one instance is compiled-in or draft-hybrid, none is default-hybrid |
| T2 | At least one instance is default-hybrid, and at least one other instance is not (mixed image) |
| T3 | Every TLS stack instance in the image is default-hybrid |

Secondary measures: system OpenSSL (from the OS package database) >= 3.5; the
OpenSSL used by the image's Python `ssl` module (resolved from the `_ssl`
module's DT_NEEDED and RUNPATH); number of distinct TLS library families.

### 2.4 Denominators

Frame A shares: scannable images in Frame A (one current tag per repository),
reported separately for stratum A1 (ranks 1-100, a census) and stratum A2
(simple random sample of ranks 101-1,000), and combined with stratum weights
(A1 weight 1; A2 weight 900/60 per sampled repository; unscannable repositories
are removed from both numerator and denominator and counted).
Frame B shares: images per half-year.

## 3. Detector accuracy

Every detector (signature content classifier, checksum name rule, each TLS
library family, Go and Rust detection, whiteout handling, PEM key counter) is
tested on planted synthetic artefacts with a known ground truth
(`scripts/planted_tests.py`). Precision and recall are reported per detector.

## 4. Mosca exposure

Exposure E = max(0, x + y - z) (Mosca 2018). The parameters are ranges with
sources, not single guesses:

* x (verification lifetime of a model signature): measured from the census, as
  the age distribution of models that are still downloaded (30-day downloads).
* y (migration time): measured from Frame B, as the time between a library
  release that makes hybrid key exchange default and the half-year in which
  images adopt it; for signatures, from the first appearance of ML-DSA
  signatures on the Hub (if any).
* z (years to a cryptographically relevant quantum computer): the expert
  likelihoods in the Global Risk Institute Quantum Threat Timeline Report 2025
  (Mosca and Piani, March 2026): about 28% to 49% within 10 years, about 51%
  (pessimistic reading) by 15 years and about 69% by 20 years.

Results are a grid over these ranges, not a point.

## 5. Worked examples

Filled in from real records after the run; see results.md section "Worked
examples".

## 6. Amendments made after planted-asset test v1 (before any image result was analysed)

Recorded here so the order of decisions is visible. `results/planted_summary_v1.json`
keeps the first test result.

1. Test v1 missed NSS and wolfSSL (their version is a bare string such as `3.99`)
   and BoringSSL inside grpcio (which reports `BoringSSL`, not
   `OpenSSL 1.1.1 (compatible; BoringSSL)`). Fix: NSS and wolfSSL are identified
   by file name (`libnss3.so*`, `libwolfssl.so*`) plus the bare version string;
   BoringSSL also by the NUL-delimited string `BoringSSL`. The final test adds
   held-out versions (NSS 3.109, wolfSSL 5.7.4, grpcio 1.62.2) that were not used
   while changing the code.
2. An ELF file that carries an OpenSSL version string can be a consumer compiled
   against OpenSSL headers (for example libssh) rather than an implementation.
   Rule 2.1 is tightened: an OpenSSL-family instance counts as a TLS stack only
   when the file also carries the `OPENSSL_ia32cap` string read by the
   implementation's CPU-feature code. Tested on a libssh consumer (must not
   count) and on every planted implementation (must count).
3. For a Go binary the `crypto/tls.` prefix is required (rule 2.1); test v1 had
   already passed this.

## 7. Amendments after a pre-submission check (2026-12-09, after all results were known)

Recorded so readers can see they were made after the results. None changes a count of
artefacts; they change how artefacts are named and grouped.

1. Level R2 is renamed "carries a signature artefact". Parsing a file as a signature is not
   verification; coverage (scripts/hf_signature_coverage.py) and an offline check of 30 Sigstore
   bundles (scripts/verify_sigstore_sample.py) are reported next to it.
2. An algorithm inferred only from the byte length of a raw signature is reported as
   "unknown (raw, length only)", because random bytes of that length pass (planted test). R3
   therefore requires a parsed post-quantum algorithm; the one ML-DSA-length file moves from R3
   to R2.
3. An armoured PGP block with no signature packet is not a signature artefact (one file in the
   census, already excluded by analyze_hf.py before the review; now stated here).
4. The Frame A weighted interval uses the ratio estimator with Taylor linearisation over the
   eligible domain (scripts/analyze_images.py), replacing a stratified approximation that
   conditioned on the domain size.
5. Added measures: model-download client per image (hf_xet present, release matched by rustls
   version and provider, key exchange measured in the lab), A1 sensitivity of the
   default-hybrid count, entry process from the image configuration, OpenSSL configuration
   files, Xet status of the Hub sample.

## 8. Added in innovation round 1 (2026-12-11): install-weighted client migration time

Recorded so readers can see which choices were fixed before the install counts were read and
which were added after.

Fixed before the counts were read (from the round brief):
1. Migrated releases: hf_xet 1.3.0 and later (first release of the rustls and aws-lc-rs line,
   which offers X25519MLKEM768 by default) and huggingface_hub 0.31.0 and later (first release
   with hf_xet as a default dependency), under PEP 440 version order.
2. Levels: 50% and 90% of installs. Source: PyPI download counts read through ClickPy's
   anonymous user, no BigQuery account. A bootstrap by day for the interval.
3. Mosca: the measured y feeds scripts/analyze_mosca.py, and the text says that Mosca's y is
   the migration time of a whole system, not one client, and that installs include CI.
   (Adding it as separate rows, measured from FIPS 203 and next to the unchanged bound rows,
   was decided while building.)

Chosen after a first exploratory look at the counts:
4. A 7-day window. The first look used the mean of 7 daily shares and gave 66 days to 90% for
   hf_xet; the script uses the ratio of the 7 days' sums (installs-weighted), which gives 71.
5. Sensitivity by installer (pip, uv, without mirrors and proxies).

Added after the first crossing days were computed by the script:
6. The "sustained" reading (the day from which the share stays at or above the level up to
   the census), next to the first crossing. Added because hf_xet first reached 90% and fell
   back, and huggingface_hub stayed between 45.8% and 49.8% for weeks before reaching 50%, so the
   first crossing alone is fragile. The client y in Table 13 uses the sustained 90% reading,
   which is the later of the two.
7. Linux installs only, because the lab tested only the Linux x86-64 wheel of each release.

Changed after review (2026-12-12):
8. The paper gives the crossing days without intervals. The bootstrap by day of item 2 still runs
   and its intervals stay in `results/adoption.json` and `results.md`, but they are not reported:
   for a share that sits near a level for weeks, resampling days says little about the day it
   crosses, and the huggingface_hub first 50% interval did not contain its own point value. A
   window-length sensitivity was not added, because it would put new numbers in the paper. The
   installer, mirror and platform subsets show how far the days move.

## 9. Added in the finish round (2026-12-12, written before these measures were run)

Window length of the install share (answers the review point that the crossing days carry no
interval):
1. The crossing days of Section 8 are recomputed, without a bootstrap, with windows of 1, 14 and
   28 days next to the 7-day window (1 = no smoothing; 14 and 28 = two and four weekly cycles).
   The 7-day reading stays the primary one; the paper reports how far the days move.

Which side chooses the group (loopback lab, no third-party server, no sampled image run):
2. Servers, each in its default configuration with the lab's ECDSA P-256 certificate and bound
   to 127.0.0.1: OpenSSL 3.5.10 `s_server`, Python 3.12 `ssl` on OpenSSL 3.5.10 and GnuTLS
   3.8.14 `gnutls-serv` (all from the lab image), Go 1.22.12, 1.23.12 and 1.24.13 `crypto/tls`
   (a `tls.Config` holding only the certificate) and Node.js v20.19.0 and v24.24.0
   `tls.createServer` (key and certificate only), from the archives of the planted-asset test.
3. Offers: (O1) hybrid first with hybrid and X25519 key shares, the OpenSSL 3.5.10 `s_client`
   default; (O2) hybrid first with an X25519 key share only; (O3) hybrid last with an X25519
   key share only, the real hf_xet 1.3.0 and 1.8.2 wheels, plus an `s_client` copy of that
   order; (O4) classical only, hf_xet 1.2.1 and `s_client -groups X25519:P-256`. The offer each
   client actually sent is read from its ClientHello, not assumed.
4. A relay on 127.0.0.1 between client and server records the ClientHello groups and key
   shares, whether the server sent a HelloRetryRequest (and for which group) and the group in
   the final ServerHello. Each pair runs twice; both runs must agree.
5. Mapping to the images: each resolved entry process of Section 5.2 is matched to one lab
   server by its stack: Go default-hybrid to Go 1.24.13, Go draft-hybrid to Go 1.23.12, Go none
   to Go 1.22.12, an OpenSSL default-hybrid binary to Node.js v24.24.0 when it is `node` and to
   OpenSSL 3.5.10 otherwise, Python default-hybrid to Python on OpenSSL 3.5.10; Python none has
   no hybrid group by the version rule; rustls entries are not tested (no rustls server could be
   built offline). Whether a process terminates TLS itself was not checked, so the count says
   what its stack would choose if it did.

Added after the runs, after the independent finish check of 2026-12-12 (not written before the runs):
6. Role of each entry process, judged from its program file name and its repository name only:
   `launcher`, `boot`, `container-bootstrapper64`, `intel_gpu_device_plugin` and `scw` count as a
   launcher or command-line tool; a `python*` or `node` interpreter counts as an interpreter, whose
   role depends on the script it runs; every other program counts as a named program. What each
   program does was not checked. The lab GnuTLS 3.8.14 is the Alpine build in the lab image, whose
   `gnutls-cli --list` shows no ML-KEM group, so its result describes that build only.

## 10. Changes in how the paper reports these results (2026-12-19)

Recorded after all results were known. No data, script or result file changed.

1. T0 to T3 are reported as nominal categories, not as a ranking. The T0 row of section 2.3 leaves
   out draft-hybrid; as the T1 row and `scripts/analyze_images.py` have it, an image with a
   draft-hybrid instance and no default-hybrid one is T1.
2. The A1 count of images with a default-hybrid stack is reported as the range 46 to 58 of 89.
3. Every Mosca y is counted from FIPS 203 (2024-08-13), so the TLS system rows use y >= 2.32 years
   instead of the 1.67 years counted from OpenSSL 3.5.0 in `results/mosca_grid.csv`. The hf_xet
   time is shown as one component, with no exposure computed from it.
4. The audit of 200 real Hub files is reported as an agreement rate: the labels came from the same
   AI system that wrote the classifier.
5. Weight formats, licence tags, PEM private-key headers and image signature tags are no longer
   reported in the paper. Their results stay in this repository.
