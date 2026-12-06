# FIPS mode

Kyberpunk can be built against the FIPS version of its crypto library, AWS-LC-FIPS, for systems that must use FIPS 140-3 validated cryptography. Rust and the C ABI only, built from source; the Python, Node.js, Go and Java packages do not offer it yet.

```
cargo add kyberpunk --features fips          # Rust
cargo build --release -p kyberpunk-ffi --features fips   # C ABI (and Go on top of it)
```

The build compiles the FIPS module from source and needs CMake, Go and a C compiler.

## What changes in a FIPS build

| | FIPS build |
| --- | --- |
| `kem` hybrid suite (`x25519-mlkem768`, the default) | Refused: `generate_keypair`, `from_bytes`, `seal` and `open` fail. X25519 and ChaCha20-Poly1305 are not FIPS-approved. |
| `kem` ML-KEM-1024 suite (`mlkem1024`) | Works. ML-KEM-1024, a SHA-384 key derivation (SP 800-56C) and AES-256-GCM with a nonce generated inside the module. |
| `sig` both suites (`mldsa65-ed25519`, `mldsa87`) | Work. ML-DSA (FIPS 204) and Ed25519 (FIPS 186-5). |

Check at run time with `kyberpunk::fips()` (true when the build uses the FIPS module and the module is in FIPS mode) and `kem::Suite::fips_approved()` / `sig::Suite::fips_approved()`. Code written for FIPS should call `kem::generate_keypair_with(kem::Suite::MlKem1024)` instead of the default.

How we know: `crates/kyberpunk/tests/fips.rs` runs every primitive these suites use through the module's own service indicator, which reports whether a call was a FIPS-approved service, and checks that the primitives the hybrid suite needs are not approved. It runs in CI.

## What this does not claim

- **Not a validated module of its own.** Kyberpunk composes primitives; the FIPS 140-3 validation belongs to the AWS-LC module. NIST lists active certificates for the AWS-LC 4 Cryptographic Module, #5595 (dynamic) and #5596 (static), dated 19 November 2026. A certificate covers the module versions and operating environments in its security policy; aws-lc-rs 1.19 builds a 4.x snapshot from aws-lc-fips-sys 0.14. Check that the exact module version and your platform are covered before you rely on it.
- **Not audited.** Kyberpunk is pre-audit; see the README.
- **No FIPS-approved hybrid.** The module does not approve X25519, so there is no hybrid suite for FIPS builds; ML-KEM-1024 is used on its own.

The service-indicator check, the module and the certificates are facts as of 6 December 2026.
