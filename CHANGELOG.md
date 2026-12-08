# Changelog

All notable changes. Versions follow [semver](https://semver.org); before 1.0, minor versions may break the API. Wire formats are versioned separately ([FORMAT.md](docs/FORMAT.md)) and never change meaning.

## 0.3.1 (2026-12-08)

### Scanner

- Rust: MLS ciphersuites with a classical key exchange (`Ciphersuite::MLS_128_DHKEMX25519_...` and other DHKEM suites, as named by OpenMLS) are KP001 findings: every message key depends on that key exchange. Hybrid and X-Wing suites are not flagged.
- Rust: rustls's `ring` crypto provider (`rustls::crypto::ring::...`) is a KP003 finding, since it offers no ML-KEM key exchange; the fix is the aws-lc-rs provider.

## 0.3.0 (2026-12-07)

### Library

- `kem::Suite` and `sig::Suite` are `#[non_exhaustive]`, and `Suite::ALL` is a slice (`&'static [Suite]`), so new suites can be added after 1.0 without breaking the API.
- Timing-leak check in CI: Welch's t-test on `kem::open` timings, every suite. Gating: ML-KEM implicit rejection against AEAD-only failure. Report only: fixed against fresh ciphertexts, which shows a 0.05% difference for the hybrid suite that no single component reproduces (documented in `tests/timing.rs` for the audit). A self-test checks the harness catches a deliberate leak.
- Continuous fuzzing: ClusterFuzzLite runs every fuzz target for an hour a day, keeping its corpus; fuzz targets now cover every suite, with CNSA 2.0 seeds.
- FIPS mode: `--features fips` builds against the AWS-LC-FIPS module and refuses the hybrid KEM suite (X25519 and ChaCha20-Poly1305 are not approved); `kyberpunk::fips()`, `Suite::fips_approved()`. Tests check every primitive against the module's service indicator. Rust and the C ABI; see docs/fips.md.
- ML-KEM-1024 `seal` now writes ciphertext id 0x07: the AES-GCM nonce is generated inside the module and sent with the ciphertext (+12 bytes; `KP_MLKEM1024_OVERHEAD` is 1600), because FIPS 140-3 approves GCM encryption only that way. `open` still reads 0.2.0's id 0x06.
- Go: `Seal` and `Sign` no longer panic when the C library reports a too-small buffer.
- aws-lc-rs requirement relaxed from `=1.19.0` to `1.19` (any 1.x from 1.19); CI also tests the newest 1.x.

## 0.2.0 (2026-12-06)

### Library

- CNSA 2.0 parameter sets: ML-KEM-1024 with a SHA-384 key derivation and AES-256-GCM, and plain ML-DSA-87, as new suites with new format IDs (0x04-0x06, 0x14-0x16). Chosen at key generation in every binding (Rust `generate_keypair_with`, Python `suite=`, Node `{ suite }`, Go `GenerateKeypairMLKEM1024` / `GenerateKeypairMLDSA87`, C `kp_*_generate_keypair_mlkem1024` / `_mldsa87`, Java `MLKEM1024` / `MLDSA87`). `seal`, `open`, `sign` and `verify` read the suite from the key. Default suites and existing format IDs are unchanged.
- ML-DSA-87 signatures are plain FIPS 204 after the 4-byte header and verify in OpenSSL; NIST ACVP vectors and OpenSSL interop tests cover both new suites.

### Scanner

- Rule KP008, only with `--policy cnsa-2.0`: post-quantum assets below ML-KEM-1024 / ML-DSA-87 (ML-KEM-512/768 and ML-DSA-44/65 keys and certificates, endpoints that negotiate X25519MLKEM768, Kyberpunk default-suite key generation in code). Custom policies opt in with `cnsa_parameter_sets: true`.

## 0.1.0 (2026-12-04)

First release. Pre-audit: use the scanner freely; treat the library as pre-production until the external audit planned before 1.0.

### Scanner (`kyberpunk`)

- Finds RSA, ECDSA, ECDH, EdDSA, DSA and DH in Python, Go, Java, JavaScript/TypeScript, C/C++ and Rust source; PEM, DER and OpenSSH keys and certificates; and live TLS endpoints (`--tls`), including whether X25519MLKEM768 is offered.
- Rule IDs KP000-KP007, priorities P1-P3, `kyberpunk explain`.
- Output: text, JSON (`kyberpunk.scan/1`), SARIF 2.1.0, CycloneDX 1.6 CBOM. Stable exit codes; `--baseline` for new-findings-only CI.
- Policy deadlines: NIST IR 8547, NIST IR 8547 + OMB M-26-15, BSI TR-02102-1, CNSA 2.0, or custom YAML.
- Risk scores from data lifetime and exposure (`kyberpunk.yaml`); size impact of migration on every finding.
- `kyberpunk report`: organisation status report across repositories, with progress since the previous report.
- `kyberpunk fix`: puts X25519MLKEM768 first in literal TLS group lists (Go, Node.js, OpenSSL C/C++, Rust `openssl`).
- Measured on 40 pinned open-source repositories with hand-labelled truth ([results](corpus/RESULTS.md)).

### Library

- `kem`: X25519 + ML-KEM-768 hybrid with ChaCha20-Poly1305 (`seal` / `open`). `sig`: ML-DSA-65 + Ed25519 composite (`sign` / `verify`). Primitives from AWS-LC via aws-lc-rs 1.19.0.
- Format v1 (`KP` header, format IDs 0x01-0x03 and 0x11-0x13) is experimental and Kyberpunk's own; it is not byte-compatible with X-Wing or the LAMPS composite drafts. Standard-compatible formats are planned for Milestone 4, with v1 readers kept.
- Bindings: Rust, Python, Node.js, Go (cgo over the C ABI), Java (JCA provider over JNI), C.
- NIST known-answer tests, OpenSSL 3.5 interop tests and fuzzing of every parser run in CI.

### Integrations

- GitHub Action and GitLab CI template; Agent Skill; MCP server; llms.txt.

### Known limits

- CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87, which this release does not offer; planned as the next release.
- Linux binaries need glibc 2.28 or later; musl (Alpine) is not supported yet.
- The GitLab template has not been run on GitLab yet.
