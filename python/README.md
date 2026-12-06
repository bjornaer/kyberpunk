# kyberpunk

PRE-AUDIT. Wire formats are experimental and will change. Do not use in production.

Hybrid post-quantum encryption and signatures for Python. All primitives come from
AWS-LC via the Rust `kyberpunk` crate; this package only exposes them.

```python
from kyberpunk import kem, sig

pk, sk = kem.generate_keypair()          # X25519 + ML-KEM-768
ct = kem.seal(pk, b"secret", aad=b"orders-v1")
assert kem.open(sk, ct, aad=b"orders-v1") == b"secret"

vk, signing_key = sig.generate_keypair()  # ML-DSA-65 + Ed25519
s = sig.sign(signing_key, b"message")
sig.verify(vk, b"message", s)             # raises KyberpunkError if invalid
```

CNSA 2.0 (US national security systems): `kem.generate_keypair(suite="mlkem1024")`
(ML-KEM-1024, AES-256-GCM) and `sig.generate_keypair(suite="mldsa87")` (plain ML-DSA-87).
`seal`, `open`, `sign` and `verify` read the suite from the key; `pk.suite` names it.

Build from source: `cd python && maturin develop`, then
`python -m unittest discover -s python/tests`.

Source and status: https://github.com/bjornaer/kyberpunk
