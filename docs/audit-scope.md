# Audit scope

What we ask an external auditor to review before v1.0. Written for audit firms and for
programs that fund audits of open source projects. Status: no audit has been done yet.

## The project in one paragraph

Kyberpunk is a Rust library that wraps post-quantum key encapsulation (ML-KEM) and
signatures (ML-DSA) in a small, misuse-resistant API (`seal`/`open`, `sign`/`verify`),
plus bindings for Python, Node, Go (C ABI), and Java (JCA provider), and a scanner that
finds RSA and elliptic-curve use in code. It implements no cryptographic primitives:
every primitive comes from AWS-LC through `aws-lc-rs`. Our code composes them, defines
the wire formats, and parses untrusted input. License: Apache-2.0. Repository:
https://github.com/bjornaer/kyberpunk

## Priority 1: the core library (about 700 lines of Rust)

`crates/kyberpunk/src` (`kem.rs`, `sig.rs`, `lib.rs`), against the spec in
[FORMAT.md](FORMAT.md).

Questions for the auditor:

1. **Constructions.** Is each construction in FORMAT.md sound for its goal?
   - Hybrid KEM (X25519 + ML-KEM-768, X-Wing combiner with our own label, ChaCha20-Poly1305 with a zero nonce and a single-use key).
   - CNSA 2.0 KEM (ML-KEM-1024, SHA-384 one-step KDF truncated to 32 bytes, AES-256-GCM with a module-generated nonce).
   - Composite signature (ML-DSA-65 + Ed25519 over a labelled message; both must verify).
   - Plain ML-DSA-87.
2. **Does the code match FORMAT.md?** Check byte layouts, labels, the header in the AAD, and the dispatch on format id.
3. **Parsing of untrusted input.** Keys, ciphertexts, and signatures are fixed-length per id. Look at length and id checks, cross-suite confusion (for example, a 0x07 ciphertext relabelled as 0x06), the FIPS 203 `H(ek)` check on secret-key load, and error handling. The opaque `Error` must not leak which check failed.
4. **Secret handling.** Zeroization of secret keys and shared secrets (`Zeroizing`), copies left in memory, and `Debug`/`Display` output that could print secrets.
5. **Side channels in our code.** Our composition must not branch on secrets. We run a dudect-style timing test in CI (`tests/timing.rs`). One documented 9 ns effect on the hybrid suite (fixed vs fresh ciphertext) has no explanation yet; see the test file.
6. **API misuse.** Can a caller supply a nonce, reuse a KEM key to sign, mix suites, or skip verification by mistake?
7. **FIPS build** (`--features fips`, [fips.md](fips.md)). Does it refuse the unapproved hybrid suite? Does it only reach approved services?

## Priority 2: bindings (about 1,200 lines)

The bindings must not weaken the core library's guarantees.

- C ABI (`crates/kyberpunk-ffi`, `include/kyberpunk.h`): buffer sizes, length out-parameters, null handling, and freeing secret buffers.
- Go over cgo (`bindings/go`): slice bounds (one panic was fixed in 0.3.0) and memory ownership.
- Python (PyO3, `crates/kyberpunk-py`), Node (napi-rs, `crates/kyberpunk-node`), and Java JNI + JCA provider (`crates/kyberpunk-jni`, `bindings/java`): secret copies in managed memory, exceptions, and the provider's key and parameter checks.

## Priority 3, optional: scanner (about 4,000 lines)

`crates/kyberpunk-scan` reads untrusted repositories and, only when asked with `--tls`, connects to hosts. Security questions:

- Can a crafted repository make it execute code, write outside its output, or exfiltrate data?
- Can a crafted repository hide RSA or ECC use on purpose?

Detection accuracy is measured separately (`corpus/RESULTS.md`) and is not an audit question.

## Out of scope

- The primitives themselves (AWS-LC). Report bugs there upstream.
- The ML-KEM / ML-DSA standards.
- CI workflows and the release pipeline. These are welcome as a note but are not a goal.
- The MCP server, the Agent Skill, and the docs site.

## What we already have

- **Spec and vectors:**
  - Wire spec: [FORMAT.md](FORMAT.md).
  - Frozen test vectors for every format id: `crates/kyberpunk/tests/vectors/`.
- **Testing:**
  - NIST ACVP known-answer tests for ML-KEM-768/1024 and ML-DSA-65/87 run through our API.
  - Interop tests against OpenSSL 3.5.
  - Fuzzing: cargo-fuzz targets in `fuzz/`, run daily with ClusterFuzzLite. No crashes so far.
  - Timing test in CI: `tests/timing.rs`.
  - FIPS service-indicator tests: `tests/fips.rs`.
- **Release integrity:**
  - Signed build provenance on every release asset (`gh attestation verify`).
  - An SBOM.
  - Pinned dependencies.
- **Design notes:**
  - API and format review: [tasks/v1-formats-and-api.md](tasks/v1-formats-and-api.md).
  - Decisions on standard formats (X-Wing, LAMPS composites), which come after their RFCs: [SPEC.md](SPEC.md).

## Size and effort

The core library and the C ABI are small enough for a short engagement. That is a rough estimate from size and needs to be confirmed by the auditor. The bindings add a few days, and the scanner is a separate, optional piece. We would rather fund a deep review of priority 1 than a shallow review of everything.

## Process

- **Target:** the latest release tag at kickoff. We freeze the formats and API for the duration of the audit.
- **Findings:** report them privately as described in [SECURITY.md](../SECURITY.md).
- **Publication:** we publish the full report, with our fixes, before tagging v1.0.
- **Contact:** maintainer @bjornaer on GitHub.
