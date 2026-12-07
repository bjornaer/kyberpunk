# Kyberpunk: Project Spec

Dec 3, 2026 · @Max

## Summary

We build an open-source toolkit that finds RSA and elliptic-curve usage in a system and replaces it with hybrid post-quantum cryptography through a small, hard-to-misuse library. Name: Kyberpunk, package and binary name `kyberpunk`. The name was free on crates.io, PyPI and npm on 3 December 2026; the trademark check is still open.

The primitives are no longer the bottleneck. OpenSSL 3.5 already ships ML-KEM, ML-DSA and SLH-DSA and negotiates hybrid X25519MLKEM768 in TLS by default ([OpenSSL 3.5 release coverage](https://postquantum.com/security-pqc/openssl-3-5-pqc-default/)). High-assurance, formally checked implementations exist in the Linux Foundation's PQ Code Package ([mlkem-native](https://github.com/pq-code-package/mlkem-native), [mldsa-native](https://github.com/pq-code-package/mldsa-native)).

What organisations lack is the path from "we use RSA somewhere" to "we are migrated": knowing where the vulnerable crypto is, what breaks when it changes, and a safe drop-in to change it with. The deadline is now fixed. NIST IR 8547 (final, 27 October 2026) deprecates all quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035, at every key size ([NIST IR 8547, doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547); [CSA summary](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)).

## Goals and non-goals

**Goals**

1. **Find**: inventory every use of RSA, ECDH, ECDSA, EdDSA and DH in code, configs, certificates, keys and live endpoints, as a machine-readable cryptographic bill of materials (CBOM).
2. **Judge**: rank findings by migration urgency (data lifetime, exposure, protocol) against a chosen policy such as NIST IR 8547 dates.
3. **Replace**: give developers a library whose default is hybrid (classical + PQ), so swapping takes a few lines and the safe choice is the easy one.
4. **Prove**: show progress over time, so a team can tell an auditor what is left.
5. **Be trusted**: reuse audited, verified primitives; never ship our own maths.

**Non-goals**

- Designing or implementing new cryptographic algorithms.
- Writing our own ML-KEM or ML-DSA core. We wrap AWS-LC, OpenSSL 3.5+ or PQ Code Package implementations.
- Replacing TLS stacks. We configure and verify them; we do not fork them.
- Symmetric crypto migration (AES-128 and SHA-2 are flagged only as notes, not as findings).
- Quantum key distribution. It needs dedicated hardware and is out of scope for a software library.

## Users and use cases

| User | Job to be done | What they touch first |
| --- | --- | --- |
| Application developer | Replace `RSA.encrypt` or ECDH in a service without becoming a cryptographer | Library: `seal` / `open`, `sign` / `verify` |
| Platform or DevOps engineer | Know which services, certs and endpoints still use RSA/ECC; block regressions in CI | Scanner CLI, CI action, SARIF output |
| Security or compliance lead | Report migration status against a deadline; prioritise by risk | CBOM report, policy profiles, progress dashboard |
| Library or framework maintainer | Offer PQ to their own users through existing interfaces | Language bindings, JCA / RustCrypto / Go adapters |

The first user is the backend developer and platform engineer in a small-to-mid company: they feel the pain, can adopt open source without procurement, and give fast feedback.

## Architecture

Two halves share one data model: a scanner pipeline that finds and ranks quantum-vulnerable crypto, and a thin library that replaces it.

&#91;embedded content: architecture · find-and-judge pipeline, replace path\]

The scanner's findings flow through the policy engine into reports; codemods from the policy engine rewrite application code to call the safe library, which delegates every primitive to a vetted backend. Bindings, the JCA provider and the CI action are wrappers around these same two halves, never separate implementations.

## Security and quality requirements

These apply from the MVP onward; a milestone does not close while any is unmet for the code it ships.

- **No home-made primitives.** ML-KEM, ML-DSA, SLH-DSA, X25519 and Ed25519 come from a vetted backend: AWS-LC via `aws-lc-rs`. One backend only (decided 7 Dec 2026): a second one would double the audit and test surface without a user asking for it. Our code is composition, encoding and API only.
- **Hybrid by default.** Key establishment = X25519 + ML-KEM-768, combined through a KDF so that breaking one component is not enough. Signatures = Ed25519 + ML-DSA-65 composite. A PQ-only mode exists but is opt-in.
- **Misuse resistance.** No raw RSA-style "encrypt with public key" call. Keys are typed (a KEM key cannot be used to sign). Nonces, randomness and KDF labels are never user-supplied.
- **Crypto-agility.** Every ciphertext, signature and key carries an algorithm identifier and format version, so a later swap (for example to FN-DSA or HQC) is a configuration change, not a data migration.
- **Standard encodings.** Use IETF LAMPS OIDs and key formats where they exist; anything not yet standardised is marked experimental and versioned.
- **Constant time and zeroisation.** Secret-dependent branches and memory access are banned in our layer; secrets are wiped on drop. Checked with a timing-leak test in CI (`crates/kyberpunk/tests/timing.rs`).
- **Test evidence.** NIST known-answer tests for every algorithm, cross-implementation interop tests (our output decrypts in OpenSSL and vice versa), property tests, and continuous fuzzing of every parser.
- **Supply chain.** Reproducible builds, signed releases, an SBOM per release, minimal dependencies, pinned backends.
- **The scanner never phones home.** It runs offline; reports stay on the user's machine unless they export them.
- **Disclosure.** A `SECURITY.md` with a private reporting channel and a 90-day disclosure policy before the first public release.

## Milestone 1: MVP

The MVP proves the full loop on a narrow slice: a developer scans a Python or Go service, sees every RSA/ECC use ranked, and replaces one with the library in under an hour.

**Scope**

- **Language and packaging.** Core in Rust (memory safety, easy C ABI, good fit for both a CLI and bindings). One crate for the library, one binary for the scanner, a Python package via PyO3.
- **Scanner CLI (`kyberpunk scan`)**
  - Source code: Python and Go, using tree-sitter queries for the common crypto APIs (`cryptography`, `pycryptodome`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/tls`).
  - Files: PEM/DER certificates and private keys, with algorithm, key size and expiry.
  - Endpoints: TLS probe of a host list, reporting whether X25519MLKEM768 is offered and what the certificate chain signs with.
  - Output: CycloneDX CBOM JSON plus a readable terminal summary.
- **Library (`kyberpunk` crate + Python package)**
  - `kem`: `generate_keypair`, `seal(recipient_pk, plaintext, aad)`, `open(sk, ciphertext, aad)`. Hybrid X25519 + ML-KEM-768 with an AEAD; replaces RSA-OAEP and ECIES-style code.
  - `sig`: `generate_keypair`, `sign`, `verify`. Ed25519 + ML-DSA-65 composite; replaces RSA-PSS, ECDSA, Ed25519.
  - Versioned, self-describing key and ciphertext formats.
  - Backend: `aws-lc-rs` only in the MVP.
  - Standard wire compatibility (added 3 Dec 2026): v1 formats are our own (X-Wing combiner with our label; composite signature without the LAMPS message construction) because aws-lc-rs 1.19 has no seeded ML-KEM keygen and no ML-DSA context string. Before v0.1, check whether a pinned aws-lc-rs release closes either gap; if so, ship byte-compatible X-Wing and LAMPS composite as format v2. If not, v0.1 ships v1 labelled experimental and the gap moves to Milestone 4.
- **Docs.** A migration guide with three before/after recipes: RSA-OAEP to `kem.seal`, ECDSA to `sig.sign`, enabling hybrid TLS in a Go server.

**Out of MVP scope:** other languages, CI integration, policy engine, auto-fixes, X.509 issuance, FIPS validation.

**Acceptance criteria**

- [ ] Scanner finds every seeded RSA/ECC use in a test corpus of at least 20 real open-source Python and Go repos, with every miss and false positive logged. *(4 Dec 2026: corpus of 20 repos in `corpus/`, recall 0.991, precision 0.989; the 5 misses and 6 false positives are logged in `corpus/RESULTS.md` and checked in CI. Not every use is found yet: the remaining misses need type inference.)*
- [x] Library passes NIST ML-KEM and ML-DSA known-answer tests and interoperates with OpenSSL 3.5 for the PQ components. *(4 Dec 2026: `crates/kyberpunk/tests/kat.rs`, `openssl_interop.rs`; our key parser also runs the FIPS 203 encapsulation-key check on load (aws-lc-rs runs it at encapsulation).)* Because our API never takes caller randomness, KATs run against the pinned backend (AWS-LC's own KAT suite, run in our CI), and our composition layer gets its own published test vectors: fixed keys and ciphertexts that must decrypt/verify across releases.
- [x] Fuzzing of every parser runs in CI with no open crashes. *(4 Dec 2026: `fuzz/`, CI job `fuzz`.)*
- [ ] An outside developer completes a recipe from the guide unaided in under 60 minutes (3 test users).
- [x] Tagged v0.1 release, signed, with SBOM and `SECURITY.md`, clearly labelled pre-audit. *(4 Dec 2026: `.github/workflows/release.yml` builds binaries, wheels, Node.js addons, sdist and CycloneDX SBOMs, with Sigstore build-provenance attestations and SHA256SUMS; the git tag itself is not GPG-signed. aws-lc-rs 1.19.0 is still the latest release, so v0.1 ships format v1 labelled experimental and standard-compatible formats move to Milestone 4.)*

**Release timing (decided 4 Dec 2026):** the v0.1 tag is not cut when Milestone 1 closes. It ships after Milestones 2 and 3 are done (Milestones 4 and 5 follow v0.1); the registries hold 0.0.1 name reservations until then.

**Fast follow-up after v0.1 (decided 4 Dec 2026, done 6 Dec 2026): CNSA 2.0 parameter sets.** CNSA 2.0 (NSA FAQ v2.2) requires ML-KEM-1024 and ML-DSA-87; v0.1 offers ML-KEM-768 and ML-DSA-65 only, so the `cnsa-2.0` policy gives deadlines but not compliance. The follow-up release adds ML-KEM-1024 and ML-DSA-87 suites to the library under new format IDs (existing IDs keep their meaning) in every binding, and a scanner check that flags parameter sets below CNSA 2.0 when `--policy cnsa-2.0` is used. Standalone (non-hybrid) suites are needed for that, because NSA counts a hybrid as compliant only where it has published guidance for the protocol.

**Ranking in the MVP (added 4 Dec 2026):** the summary above promises ranked findings, but the policy engine is Milestone 3. Until then the scanner applies a fixed triage order: P1 key exchange, encryption, private keys and endpoints without hybrid TLS (harvest now, decrypt later); P2 other code use (signatures, key generation); P3 certificates and public keys.

## Milestones 2 to 5

Each milestone widens one axis: reach, judgement, trust, then infrastructure. Order can shift with user feedback, but Milestone 4 (audit) must land before anyone is told the library is production-ready.

| Milestone | Theme | Key deliverables | Exit criteria |
| --- | --- | --- | --- |
| 2. Reach | More languages, CI | Scanner for Java, JavaScript/TypeScript, C/C++, Rust; bindings for Go, Java (JCA provider), Node; SARIF output; GitHub Action and GitLab template that fail a build on new RSA/ECC; discoverability for people and AI agents (README, problem-phrase recipes, Agent Skill, MCP server, `--json`, stable exit codes, `explain`, llms.txt, repo metadata; see `docs/tasks/discoverability.md`) | Scanner precision and recall measured per language on a public corpus; JCA provider usable through standard `Cipher` / `Signature` names; 5 external projects running it in CI |
| 3. Judge | Policy and prioritisation | Policy profiles (NIST IR 8547, CNSA 2.0, BSI, custom YAML); risk scoring by data lifetime and exposure (harvest-now-decrypt-later first); codemods that rewrite common patterns to the library; size-impact warnings (keys, signatures, certificate chains, MTU) | Every finding carries a deadline and a fix; codemods proven on the corpus without breaking tests; a security lead can export a status report for one org |
| 4. Trust | Assurance | External audit of library and scanner; continuous fuzzing (ClusterFuzzLite daily since 6 Dec 2026; OSS-Fuzz once the project qualifies, same build files); timing-leak checks in CI (dudect-style, `tests/timing.rs`); FIPS mode that only calls a FIPS 140-3 validated backend (done 6 Dec 2026 for Rust and the C ABI: [fips](fips.md)); v1.0 API freeze ([review](tasks/v1-formats-and-api.md)). Byte-compatible X-Wing, HPKE-PQ and LAMPS composite formats come after their RFCs, as new suites next to v1 (decided 6 Dec 2026: none is an RFC yet) | Audit findings fixed and report published; no known critical issues; semver 1.0 released |
| 5. Infrastructure | Beyond application code | Checks and fixes for OpenSSL, nginx, HAProxy, OpenSSH, Kubernetes ingress and cert-manager; cloud KMS and HSM (PKCS#11) inventory; hybrid / composite X.509 tooling for private CAs; passive network scan from packet captures; progress dashboard | One reference org migrated end to end, with before/after CBOM showing the reduction |

## Long-term roadmap

The full target is a toolkit that can take any mid-sized organisation from first scan to zero quantum-vulnerable public-key crypto before the 2030 deprecation date.

&#91;embedded content: roadmap · 5 milestones, 2 gates, long-term phase\]

Everything after the v1.0 gate builds on an audited core; nothing before it is marketed as production-ready.

| Area | Covered by M5 | Long-term target |
| --- | --- | --- |
| Algorithms | ML-KEM, ML-DSA, SLH-DSA, hybrids with X25519 / Ed25519 | FN-DSA once FIPS 206 is final; HQC as backup KEM once its standard is final; LMS / XMSS for firmware signing |
| Languages | Python, Go, Java, JS/TS, C/C++, Rust | C#/.NET, Kotlin/Swift (mobile), PHP, Ruby |
| Protocols | TLS 1.3 hybrid groups, X.509 for private CAs | SSH, IPsec/IKEv2, S/MIME and CMS, JWT/JOSE and COSE, MLS messaging, DNSSEC |
| Infrastructure | Web servers, Kubernetes, cloud KMS, PKCS#11 HSMs | VPN appliances, load balancers, databases with TLS, code-signing pipelines |
| Platforms | Linux, macOS, Windows | Embedded and IoT (no\_std Rust, small-footprint builds), WebAssembly |
| Assurance | Audit, fuzzing, timing checks, FIPS mode via validated backend | Formal proofs for our composition layer; recurring audits per major version |
| Ecosystem | CI action, SARIF, CycloneDX CBOM | Plugins for IDEs and code hosts; import from commercial scanners; hosting in an open foundation |

## Success metrics, risks and open questions

**Metrics**

- Adoption: weekly downloads of the library and scanner; repos running the CI action.
- Scanner quality: precision and recall per language on the public corpus, tracked per release.
- Time to first fix: minutes from install to one RSA/ECC use replaced (target under 60).
- Migration outcome: findings closed per org over time, from before/after CBOMs.

**Risks**

| Risk | Effect | Mitigation |
| --- | --- | --- |
| A bug in our composition layer breaks security | Loss of trust, possibly fatal for the project | Keep the layer thin, audit before 1.0, label pre-1.0 releases clearly |
| Standards move (hybrid formats, OIDs, FN-DSA, HQC) | Format churn for early users | Versioned formats from day one; experimental flag for anything not final |
| Big vendors ship equivalent scanners | Project loses its niche | Stay open, offline and vendor-neutral; integrate with their outputs instead of competing |
| Scanner noise | Users ignore findings | Measure false positives per release; suppressions with reasons |
| Maintainer bus factor | Project stalls | Seek a home in an open foundation (for example OpenSSF or the PQCA) once v1.0 ships |

**Open questions**

- Hybrid KEM construction: adopt the X-Wing combiner draft, HPKE with a hybrid KEM, or our own documented KDF combiner?
- Licence: Apache-2.0 (matches PQ Code Package and AWS-LC) or dual MIT/Apache-2.0?
- Team size and hours per week, which set real dates for each milestone.
- Will this stay pure open source, or later carry a commercial layer (for example the dashboard) through your SL?

* Trademark: "Kyberpunk" sounds identical to registered CYBERPUNK marks (CD Projekt in the EU and US, plus a US mark covering Class 9). Search EUIPO and TMview in Classes 9 and 42, and get legal advice before any commercial use.

## References

- NIST, [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) (2024).
- Moody D, Perlner R, Regenscheid A, Robinson A, Cooper D (2026). [Transition to Post-Quantum Cryptography Standards, NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). doi:10.6028/NIST.IR.8547.
- Cloud Security Alliance, [NIST IR 8547 Final: Post-Quantum Deadlines Become Vendor Requirements](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/) (30 Oct 2026).
- NIST, [FIPS 206 (FN-DSA) status update, Sixth PQC Standardization Conference](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon) (2025).
- SecurityWeek, [NIST announces HQC as fifth standardized post-quantum algorithm](https://www.securityweek.com/nist-announces-hqc-as-fifth-standardized-post-quantum-algorithm/).
- OpenSSL, [EVP\_PKEY-MLX-KEM: hybrid ML-KEM for TLS 1.3](https://docs.openssl.org/master/man7/EVP_PKEY-MLX-KEM).
- PQ Code Package: [mlkem-native](https://github.com/pq-code-package/mlkem-native), [mldsa-native](https://github.com/pq-code-package/mldsa-native).
- Open Quantum Safe, [liboqs security policy](https://openquantumsafe.org/liboqs/security.html) (prototype status of its integrations).
