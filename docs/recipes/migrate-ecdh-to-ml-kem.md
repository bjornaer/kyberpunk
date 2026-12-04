# Migrate ECDH to ML-KEM

You derive a shared key with ECDH (P-256, X25519) to encrypt data for a recipient. A quantum computer recovers ECDH secrets from recorded traffic. Kyberpunk's `kem` replaces the ECDH-plus-symmetric-cipher pattern with hybrid X25519 + ML-KEM-768 and an AEAD, in one call.

## Find it

```
kyberpunk scan .
```

ECDH and X25519 findings are rule KP001, priority P1.

## Before (ECIES-style ECDH + AES-GCM)

Runs in CI: [`ecdh_before.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdh_before.py), [`ecdh_after.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdh_after.py).

```python
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

recipient = ec.generate_private_key(ec.SECP256R1())
eph = ec.generate_private_key(ec.SECP256R1())
shared = eph.exchange(ec.ECDH(), recipient.public_key())
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"v1").derive(shared)
nonce = os.urandom(12)
ct = AESGCM(key).encrypt(nonce, b"secret", None)
```

## After

```python
from kyberpunk import kem

pk, sk = kem.generate_keypair()           # X25519 + ML-KEM-768
ct = kem.seal(pk, b"secret", aad=b"v1")   # encapsulation, KDF and AEAD inside
assert kem.open(sk, ct, aad=b"v1") == b"secret"
```

No ephemeral keys, KDF parameters or nonces to manage. The combiner follows X-Wing (SHA3-256 over both shared secrets and the X25519 transcript); breaking one of X25519 or ML-KEM is not enough. Details: [wire formats](../FORMAT.md).

## Expected result

The scan no longer reports the ECDH lines; `kem.open` raises `KyberpunkError` on any change to the ciphertext or `aad`.

## Next steps

- [Hybrid X25519 + ML-KEM example](hybrid-x25519-ml-kem-example.md) (Rust and Python)
- TLS key exchange: [Go](replace-rsa-with-post-quantum-go.md), OpenSSL 3.5+ (X25519MLKEM768 by default)
