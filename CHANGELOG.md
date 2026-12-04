# Changelog

All notable changes. Versions follow [semver](https://semver.org); before 1.0, minor versions may break the API. Wire formats are versioned separately ([FORMAT.md](docs/FORMAT.md)) and never change meaning.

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
