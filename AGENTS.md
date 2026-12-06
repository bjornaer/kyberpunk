# AGENTS.md

Instructions for AI coding agents working in this repository.

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

## Layout

- `crates/kyberpunk`: the library (Rust). `kem` (X25519 + ML-KEM-768 + ChaCha20-Poly1305; CNSA 2.0 suite ML-KEM-1024 + AES-256-GCM) and `sig` (ML-DSA-65 + Ed25519; CNSA 2.0 suite ML-DSA-87). Formats: `docs/FORMAT.md`.
- `crates/kyberpunk-scan`: the scanner library and the `kyberpunk` binary. One module per language (`source.rs` Python/Go, `java.rs`, `js.rs`, `c.rs`, `rust.rs`), `files.rs` for keys and certificates, `tls.rs` for endpoints, `rules.rs` for rule IDs.
- `crates/kyberpunk-py` + `python/`: Python bindings (PyO3, maturin).
- `crates/kyberpunk-ffi`: C ABI (`include/kyberpunk.h`); `bindings/go`: Go packages over it (cgo).
- `crates/kyberpunk-node` + `bindings/node`: Node.js binding (napi-rs); `npm test` in `bindings/node`.
- `crates/kyberpunk-jni` + `bindings/java`: JCA provider over JNI; `bindings/java/build.sh` builds and tests it.
- `corpus/`: 40 pinned repos with hand-labelled truth; `corpus/run.py` measures recall and precision.
- `fuzz/`: cargo-fuzz targets (nightly), also built by `.clusterfuzzlite/` for the daily `fuzz-batch` workflow. `examples/`: runnable before/after code, run in CI.
- `mcp/`, `skills/`: MCP server and Agent Skill. `docs/`: GitHub Pages site.

## Build and test

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 corpus/run.py                      # rewrites corpus/RESULTS.md; commit it with the change that moved it
python3 corpus/codemods/run.py             # kyberpunk fix on pinned Go repos; rewrites corpus/codemods/RESULTS.md
scripts/build-llms-txt                     # regenerates docs/llms*.txt and skill references
(cd python && maturin develop) && python -m unittest discover -s python/tests
KYBERPUNK_BIN=target/debug/kyberpunk python3 -m unittest mcp/test_kyberpunk_mcp.py
cargo test --release -p kyberpunk --test timing -- --ignored --nocapture --test-threads=1   # timing-leak check
```

CI runs all of these on every PR (`.github/workflows/ci.yml`); `main` is protected and needs a PR with green checks.

## Rules

- Never implement cryptographic primitives. All primitives come from aws-lc-rs; this code only composes, encodes and parses.
- Wire formats are versioned. Never change the meaning of an existing format ID or regenerate `crates/kyberpunk/tests/vectors/kyberpunk-v1*.json`.
- Rule IDs (KP000-KP008) never change meaning; add new ones instead.
- A scanner change that moves `corpus/RESULTS.md` must commit the new results and say why. New detection rules need a fixture test in `crates/kyberpunk-scan/tests/`.
- Docs describe only what exists; anything else is labelled "Planned". No "audited", "production-ready", "FIPS validated" or "quantum-proof" before v1.0.
- Small, atomic commits. Do not add AI attribution trailers to commits or PRs.
