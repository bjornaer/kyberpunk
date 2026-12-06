# kyberpunk C ABI

PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

A C interface to the `kyberpunk` library: hybrid X25519 + ML-KEM-768 encryption (`kp_kem_*`) and ML-DSA-65 + Ed25519 signatures (`kp_sig_*`). Keys, ciphertexts and signatures are the library's versioned byte formats. Header: [`include/kyberpunk.h`](include/kyberpunk.h). The Go binding is built on it.

CNSA 2.0 (US national security systems): `kp_kem_generate_keypair_mlkem1024` (ML-KEM-1024, AES-256-GCM) and `kp_sig_generate_keypair_mldsa87` (plain ML-DSA-87), with their own `KP_MLKEM1024_*` and `KP_MLDSA87_*` sizes. `kp_kem_seal`, `kp_kem_open`, `kp_sig_sign` and `kp_sig_verify` read the suite from the key.

```
cargo build --release -p kyberpunk-ffi     # target/release/libkyberpunk_ffi.{a,so,dylib}
crates/kyberpunk-ffi/test-c.sh             # compiles and runs tests/test.c
```

Link the static library together with the system libraries that `cargo rustc --release -p kyberpunk-ffi --crate-type staticlib -- --print native-static-libs` lists (see `test-c.sh`).

Rules: every function returns `KP_OK` or a negative `KP_ERR_*`; output buffers are yours, and `*out_len` tells you the size written or needed; wipe secret-key buffers after use. Panics never cross into C.
