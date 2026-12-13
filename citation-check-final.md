# Final citation check: this paper

Checked 2026-12-09 by `python scripts/check_citations.py manuscript/cited_keys.json`; the four references added
in innovation round 1 (arifin2026, delgado2026, pypibigquery, clickpy) were checked the same way on 2026-12-11
(results in `results/citation_check.json`). DOIs were looked up in the Crossref works API
(OpenAlex as fallback), arXiv IDs in the arXiv export API, and web sources fetched and checked
for the phrases named in `manuscript/references.json`.

## Counts

* References in the manuscript: 63; all are cited in the text and every listed reference is cited.
* Verified: 63. Not found: 0. Other flags: 0.
* By route: DOI 32, arXiv 11, web page or PDF 20.
* Retraction or update links (Crossref `updated-by`): none.
* Preprints cited because no published version exists: Gidney 2025, Ott et al. 2019, Dubey and Varshney 2026, Wolf et al. 2026, Haque et al. 2026, Saha Dip et al. 2026, Liu and Tsai 2026, Erfan et al. 2026 (Crossref search found no published version on 2026-12-09).
* NIST IR 8547 authors are Moody, Perlner, Regenscheid, Robinson and Cooper (the original paper had them wrong).

## Per reference

| # | Key | Verdict | Source opened | Title found | What it is cited for and what supports it |
|---|---|---|---|---|---|
| 1 | shor1997 | verified | https://api.crossref.org/works/10.1137/S0097539795293172 | Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer | Shor breaks factoring and discrete log: title and abstract. |
| 2 | gidney2021 | verified | https://api.crossref.org/works/10.22331/q-2021-04-15-433 | How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits | 20 million noisy qubits for RSA-2048: title. |
| 3 | gidney2025 | verified | https://arxiv.org/abs/2505.15917 | How to factor 2048 bit RSA integers with less than a million noisy qubits | Less than a million noisy qubits: title. |
| 4 | mosca2018 | verified | https://api.crossref.org/works/10.1109/MSP.2018.3761723 | Cybersecurity in an Era with Quantum Computers: Will We Be Ready? | Shelf life, migration time, time to quantum break inequality: abstract. |
| 5 | ohm2020 | verified | https://api.crossref.org/works/10.1007/978-3-030-52683-2_2 | Backstabber’s Knife Collection: A Review of Open Source Software Supply Chain Attacks | Review of open-source supply-chain attacks: title (cited only for what the title states). |
| 6 | zahan2022 | verified | https://api.crossref.org/works/10.1109/ICSE-SEIP55303.2022.9794068 | What are Weak Links in the npm Supply Chain? | Weak links in the npm supply chain: title (cited only for what the title states). |
| 7 | fips203 | verified | https://api.crossref.org/works/10.6028/NIST.FIPS.203 | Module-lattice-based key-encapsulation mechanism standard | ML-KEM standard, August 2024: NIST CSRC record. |
| 8 | fips204 | verified | https://api.crossref.org/works/10.6028/NIST.FIPS.204 | Module-lattice-based digital signature standard | ML-DSA standard, August 2024: NIST CSRC record. |
| 9 | fips205 | verified | https://api.crossref.org/works/10.6028/NIST.FIPS.205 | Stateless hash-based digital signature standard | SLH-DSA standard, August 2024: NIST CSRC record. |
| 10 | nistir8547 | verified | https://api.crossref.org/works/10.6028/NIST.IR.8547 | Transition to Post-Quantum Cryptography Standards | Deprecate after 2030, disallow after 2035: final text (checked in an earlier citation check of this paper); landing page lists Moody first. |
| 11 | ietfhybrid | verified | https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/ | (page or PDF; phrases checked) | Hybrid key exchange design for TLS 1.3: draft title and page. |
| 12 | ietfmlkem | verified | https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/ | (page or PDF; phrases checked) | Defines X25519MLKEM768 and SecP256r1MLKEM768: page holds the group names. |
| 13 | opensslnews | verified | https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/NEWS.md | (page or PDF; phrases checked) | OpenSSL 3.5.0 default keyshares offer X25519MLKEM768: NEWS.md line 'The default TLS keyshares have been changed to offer X25519MLKEM768'. |
| 14 | go124 | verified | https://go.dev/doc/go1.24 | (page or PDF; phrases checked) | X25519MLKEM768 enabled by default in crypto/tls: release notes. |
| 15 | wickramasinghe2026 | verified | https://api.crossref.org/works/10.1145/3777912.3839797 | Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment | 1 million domains; adoption driven by managed infrastructure providers: abstract. |
| 16 | dubey2026 | verified | https://arxiv.org/abs/2606.16473 | Measurement Study of Post-Quantum Readiness of Internet: 2026 | 32,011 domains, 49.3% hybrid key exchange, 0% PQ certificates: abstract. |
| 17 | haque2026 | verified | https://arxiv.org/abs/2611.09707 | Empirical Assessment of Post-Quantum Cryptography Adoption Status in TLS | Scanned 10,000 IPs per protocol; PQC key exchange on 9.1% of HTTPS origin servers, below 1% for most other protocols: arXiv abstract. |
| 18 | grover1996 | verified | https://api.crossref.org/works/10.1145/237814.237866 | A fast quantum mechanical algorithm for database search | Quadratic search speed-up: abstract. |
| 19 | bernstein2017 | verified | https://api.crossref.org/works/10.1038/nature23461 | Post-quantum cryptography | Review of post-quantum cryptography: abstract. |
| 20 | bos2018 | verified | https://api.crossref.org/works/10.1109/EuroSP.2018.00032 | CRYSTALS - Kyber: A CCA-Secure Module-Lattice-Based KEM | Kyber KEM: title (cited only for what the title states). |
| 21 | ducas2018 | verified | https://api.crossref.org/works/10.46586/tches.v2018.i1.238-268 | CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme | Dilithium signatures: title (cited only for what the title states). |
| 22 | go123 | verified | https://go.dev/doc/go1.23 | (page or PDF; phrases checked) | X25519Kyber768Draft00 enabled by default: release notes. |
| 23 | hfapi | verified | https://huggingface.co/docs/hub/api | (page or PDF; phrases checked) | Hub API endpoints: documentation page title. |
| 24 | xetdocs | verified | https://huggingface.co/docs/hub/xet/using-xet-storage | (page or PDF; phrases checked) | huggingface_hub 0.32.0 also installs hf_xet; hf_xet is the Rust client for Xet: page text. |
| 25 | modeltransparency | verified | https://github.com/sigstore/model-transparency | (page or PDF; phrases checked) | Supply chain security for ML (model signing): repository page. |
| 26 | newman2022 | verified | https://api.crossref.org/works/10.1145/3548606.3560596 | Sigstore | Keyless signing, short-lived certificates, transparency log: abstract. |
| 27 | meiklejohn2025 | verified | https://proceedings.mlr.press/v267/meiklejohn25a.html | (page or PDF; phrases checked) | Supply-chain risks of open models; Sigstore to let publishers sign models: arXiv abstract. |
| 28 | hfgpg | verified | https://huggingface.co/docs/hub/security-gpg | (page or PDF; phrases checked) | Commits can be Verified, Unverified or have no signing status: page text. |
| 29 | durumeric2013 | verified | https://api.crossref.org/works/10.1145/2504730.2504755 | Analysis of the HTTPS certificate ecosystem | HTTPS certificate ecosystem by repeated scans: abstract. |
| 30 | sowa2024 | verified | https://api.crossref.org/works/10.1109/QCE60285.2024.00213 | Post-Quantum Cryptography (PQC) Network Instrument: Measuring PQC Adoption Rates and Identifying Migration Pathways | PQC in 0.029% (6,044 of 20,556,816) of OpenSSH connections at NCSA: arXiv abstract. |
| 31 | arifin2026 | verified | https://arxiv.org/abs/2612.10319 | Who Chooses Post-Quantum? Hybrid Key Exchange on Inbound SMTP | Paired ClientHellos to SMTP servers; 73.5% of supporting IPs preferred the hybrid whatever the client's order, mostly by HelloRetryRequest: arXiv abstract (checked 2026-12-11). |
| 32 | delgado2026 | verified | https://arxiv.org/abs/2605.02978 | Observability for Post-Quantum TLS Readiness: A Multi-Surface Evidence Framework | Framework that distinguishes session negotiation from endpoint capability in post-quantum TLS: arXiv abstract (checked 2026-12-11). |
| 33 | feretzakis2026 | verified | https://arxiv.org/abs/2612.05462 | A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange | Twelve loopback nginx/OpenSSL 3.5 endpoints of known behaviour used to score TLS scanners on ML-KEM: arXiv abstract. |
| 34 | ahmed2025 | verified | https://api.crossref.org/works/10.1109/QCE65121.2025.00102 | A Survey of Post-Quantum Cryptography Support in Cryptographic Libraries | Survey of PQC support in nine libraries from documentation and release notes: arXiv abstract. |
| 35 | sahadip2026 | verified | https://arxiv.org/abs/2610.38054 | Understanding Post-Quantum Cryptography Adoption: Practices, Challenges, and Evolution in Open-Source Software | 114,361 commits in 179 repositories; 90% of commits maintain existing support: arXiv abstract. |
| 36 | toruan2026 | verified | https://api.crossref.org/works/10.14722/usec.2026.23076 | When Security Meets Usability: An Empirical Investigation of Post-Quantum Cryptography APIs | Developer study of PQC API usability: arXiv abstract (cited only for difficulty of use). |
| 37 | egele2013 | verified | https://api.crossref.org/works/10.1145/2508859.2516693 | An empirical study of cryptographic misuse in android applications | Frequent cryptographic API misuse (88% of apps): abstract. Cited only for misuse, not for defaults. |
| 38 | schorlemmer2024 | verified | https://api.crossref.org/works/10.1109/SP54263.2024.00215 | Signing in Four Public Software Package Registries: Quantity, Quality, and Influencing Factors | Signing in Maven, PyPI, Docker Hub, Hugging Face; on HF, signed git commits: 1.24K of 2.02M in 2023, 23.9% valid; 128,338 repos with >= 5 commits; registry policy drives adoption: arXiv v2 full text pp. 3, 7, 8, 10, 11. |
| 39 | liu2026 | verified | https://arxiv.org/abs/2610.19498 | What You Sign Is Not What You Run: The Verifiability Gap in Quantized LLM Supply Chains | A GGUF signature attests the quantised bytes; IVR 0/198: arXiv abstract. |
| 40 | jiang2023 | verified | https://api.crossref.org/works/10.1109/ICSE48619.2023.00206 | An Empirical Study of Pre-Trained Model Reuse in the Hugging Face Deep Learning Model Registry | Pre-trained model reuse in Hugging Face, documentation and provenance gaps: abstract. |
| 41 | castano2024 | verified | https://api.crossref.org/works/10.1145/3643991.3644898 | Analyzing the Evolution and Maintenance of ML Models on Hugging Face | Evolution and maintenance of ML models on Hugging Face: title (cited only for what the title states). |
| 42 | stalnaker2026 | verified | https://api.crossref.org/works/10.1145/3776739 | An Empirical Analysis of Machine Learning Model and Dataset Documentation, Supply Chain, and Licensing Challenges on Hugging Face | 760,460 Hugging Face models: documentation, supply chain, licensing: arXiv abstract and Crossref. |
| 43 | erfan2026 | verified | https://arxiv.org/abs/2607.17242 | A Large-Scale Measurement of AI Bill of Materials Completeness in Hugging Face Models | About 97.5K AIBOM artefacts on Hugging Face; provenance fields often missing: arXiv abstract. |
| 44 | zhao2024 | verified | https://api.crossref.org/works/10.1145/3691620.3695271 | Models Are Codes: Towards Measuring Malicious Code Poisoning Attacks on Pre-trained Model Hubs | Malicious code in pre-trained model files (unsafe serialisation): abstract. |
| 45 | shu2017 | verified | https://api.crossref.org/works/10.1145/3029806.3029832 | A Study of Security Vulnerabilities on Docker Hub | Vulnerabilities in Docker Hub images: title (cited only for what the title states). |
| 46 | zerouali2019 | verified | https://api.crossref.org/works/10.1109/SANER.2019.8668013 | On the Relation between Outdated Docker Containers, Severity Vulnerabilities, and Bugs | Outdated packages and vulnerabilities in Docker containers: title (cited only for what the title states). |
| 47 | zerouali2018 | verified | https://api.crossref.org/works/10.1007/978-3-319-90421-4_6 | An Empirical Analysis of Technical Lag in npm Package Dependencies | Defines a technical lag metric for package dependencies and measures it for npm: Springer abstract (checked 2026-12-12). |
| 48 | decan2018 | verified | https://api.crossref.org/works/10.1109/ICSME.2018.00050 | On the Evolution of Technical Lag in the npm Package Dependency Network | Empirical study of technical lag in the npm dependency network over time: arXiv:1806.01545 abstract (checked 2026-12-12). |
| 49 | hohm2023 | verified | https://api.crossref.org/works/10.1007/978-3-031-30122-3_7 | Towards a Maturity Model for Crypto-Agility Assessment | Crypto-agility maturity model: title (cited only for what the title states). |
| 50 | wolf2026 | verified | https://arxiv.org/abs/2611.17003 | Maturity$^2$: Assessing the Maturity of Crypto Agility Maturity Models | Assesses crypto-agility maturity models: arXiv title. |
| 51 | ott2019 | verified | https://arxiv.org/abs/1909.07353 | Identifying Research Challenges in Post Quantum Cryptography Migration and Cryptographic Agility | Research challenges in PQC migration and crypto agility: arXiv abstract. |
| 52 | ecma424 | verified | https://ecma-international.org/publications-and-standards/standards/ecma-424/ | (page or PDF; phrases checked) | CycloneDX, cryptographic bill of materials: Ecma page. |
| 53 | ocilayer | verified | https://github.com/opencontainers/image-spec/blob/main/layer.md | (page or PDF; phrases checked) | Whiteout files in image layers: OCI layer spec page. |
| 54 | rustls | verified | https://github.com/rustls/rustls/releases/tag/v%2F0.23.22 | (page or PDF; phrases checked) | 0.23.22: X25519MLKEM768 supported by default at low priority; 0.23.27: prefer post-quantum key exchange by default (default feature prefer-post-quantum): release pages. |
| 55 | jep527 | verified | https://openjdk.org/jeps/527 | (page or PDF; phrases checked) | Java hybrid key exchange, X25519MLKEM768, release 27: JEP page. |
| 56 | lohr2021 | verified | https://api.crossref.org/works/10.1201/9780429298899 | Sampling | Stratified sampling and weighting: Crossref lists a chapter 'Stratified Sampling' (pp. 79-120) in this edition. |
| 57 | pypibigquery | verified | https://docs.pypi.org/api/bigquery/ | (page or PDF; phrases checked) | PyPI download statistics table and its CC BY 4.0 licence: PyPI documentation page (checked 2026-12-11). |
| 58 | clickpy | verified | https://github.com/ClickHouse/clickpy | (page or PDF; phrases checked) | ClickPy, a ClickHouse copy of the PyPI download data exported from BigQuery: repository README (checked 2026-12-11). |
| 59 | wilson1927 | verified | https://api.crossref.org/works/10.1080/01621459.1927.10502953 | Probable Inference, the Law of Succession, and Statistical Inference | Wilson score interval: the paper itself. |
| 60 | reqwestcargo | verified | https://raw.githubusercontent.com/seanmonstar/reqwest/master/Cargo.toml | (page or PDF; phrases checked) | rustls declared with default-features = false: Cargo.toml line checked. |
| 61 | gotls | verified | https://raw.githubusercontent.com/golang/go/go1.27.4/src/crypto/tls/handshake_server_tls13.go | (page or PDF; phrases checked) | Server picks a post-quantum group first, then a group the client sent a key share for, else its fixed order: code comment and code in handshake_server_tls13.go (go1.27.4; same text in go1.24.0, go1.25.5, go1.26.0). |
| 62 | gri2026 | verified | https://8928696.fs1.hubspotusercontent-na1.net/hubfs/8928696/evolutionQ_GRI-Quantum_Threat_Timeline_report-2025.pdf | (page or PDF; phrases checked) | Expert likelihoods ~15% (5y, optimistic), 28-49% (10y), ~51% (15y) and ~69% (20y, pessimistic): report p. 6 and section 4.2.1 (author's copy data/sources/gri_qtt_2025.pdf, not redistributed). |
| 63 | godebug | verified | https://go.dev/doc/godebug | (page or PDF; phrases checked) | Go 1.24 enabled X25519MLKEM768 by default, revertible with tlsmlkem; GODEBUG defaults are amended to match the Go version in go.mod: page text. |

## Not checked

* Full texts beyond abstracts for the related-work characterisations, except where noted above.
* The ECMA-424 2nd edition text itself (landing page only).
