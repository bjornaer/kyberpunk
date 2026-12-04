# Hybrid X25519 + ML-KEM example

A complete, runnable example of hybrid post-quantum encryption: X25519 and ML-KEM-768 combined, so an attacker has to break both. The primitives come from AWS-LC; Kyberpunk only composes them.

## Rust

```
cargo run -p kyberpunk --example hybrid
```

```rust
use kyberpunk::{kem, sig};

fn main() -> Result<(), kyberpunk::Error> {
    let (pk, sk) = kem::generate_keypair()?;
    let ct = kem::seal(&pk, b"card 4111", b"orders-v1")?;
    assert_eq!(kem::open(&sk, &ct, b"orders-v1")?, b"card 4111");

    let (vk, signing_key) = sig::generate_keypair()?;
    let s = sig::sign(&signing_key, b"webhook body")?;
    sig::verify(&vk, b"webhook body", &s)?;
    Ok(())
}
```

Full file: [`crates/kyberpunk/examples/hybrid.rs`](https://github.com/bjornaer/kyberpunk/blob/main/crates/kyberpunk/examples/hybrid.rs). Expected output:

```
ciphertext 1149 bytes, signature 3377 bytes, kem public key 1220 bytes
```

## Python

```python
from kyberpunk import kem

pk, sk = kem.generate_keypair()
ct = kem.seal(pk, b"card 4111", aad=b"orders-v1")
assert kem.open(sk, ct, aad=b"orders-v1") == b"card 4111"
```

## How it works

`seal` encapsulates to both X25519 and ML-KEM-768, combines the two shared secrets with SHA3-256 (the X-Wing combiner, with Kyberpunk's own label), and encrypts with ChaCha20-Poly1305. Each `seal` uses fresh encapsulations, so no nonce is ever reused. The format is versioned and not byte-compatible with X-Wing yet; see [wire formats](../FORMAT.md).

## Next steps

- [Migrate ECDH to ML-KEM](migrate-ecdh-to-ml-kem.md)
- [NIST IR 8547 deadlines](nist-ir-8547-deadlines-what-to-do.md)
