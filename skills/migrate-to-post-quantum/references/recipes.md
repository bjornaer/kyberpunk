# Recipes by rule

## KP001: RSA encryption, ECDH, X25519 -> kem.seal

Before (Python, cryptography):

```python
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(secret, oaep)
pt = key.decrypt(ct, oaep)
```

After:

```python
from kyberpunk import kem
pk, sk = kem.generate_keypair()                 # X25519 + ML-KEM-768
ct = kem.seal(pk, secret, aad=b"orders-v1")
pt = kem.open(sk, ct, aad=b"orders-v1")
```

ECIES-style ECDH + HKDF + AES-GCM collapses into the same two calls.
Ciphertext overhead: 1,140 bytes. Old ciphertexts must be re-encrypted.

Rust:

```rust
let (pk, sk) = kyberpunk::kem::generate_keypair()?;
let ct = kyberpunk::kem::seal(&pk, plaintext, aad)?;
let pt = kyberpunk::kem::open(&sk, &ct, aad)?;
```

## KP002: RSA/ECDSA/EdDSA signatures -> sig.sign

```python
from kyberpunk import sig
vk, sk = sig.generate_keypair()                 # ML-DSA-65 + Ed25519
s = sig.sign(sk, body)
sig.verify(vk, body, s)
```

Rust: `sig::generate_keypair()?`, `sig::sign(&sk, msg)?`, `sig::verify(&vk, msg, &s)?`.
Signature 3,377 bytes, verifying key 1,988 bytes.

## Keys

`to_bytes()` / `from_bytes()` on every key type (Python: `kem.PublicKey.from_bytes`,
`kem.SecretKey.from_bytes`, `sig.VerifyingKey.from_bytes`, `sig.SigningKey.from_bytes`).
Formats are versioned and self-describing. Store secret keys in a secret store,
not the repo.

## KP003: TLS config

Go:

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
}
```

Node: `ecdhCurve: 'X25519MLKEM768:X25519'`. OpenSSL C API:
`SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")`. Rust openssl crate:
`set_groups_list("X25519MLKEM768:X25519")`. Or remove the explicit list and keep
the library default (OpenSSL 3.5+, Go 1.24+).

Verify: `kyberpunk scan --tls host:443` shows `TLS key exchange X25519MLKEM768`.

Full guide: https://bjornaer.github.io/kyberpunk/migration-guide.html
