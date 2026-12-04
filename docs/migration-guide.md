# Migration guide

Three recipes for moving off RSA and elliptic curves. Each one has runnable
code in [`examples/`](https://github.com/bjornaer/kyberpunk/tree/main/examples)
that CI runs on every change.

Kyberpunk is **pre-audit**: use the scanner freely, and treat the library as
pre-production until the external audit before v1.0.

## 0. Find what to migrate

```
kyberpunk scan .
```

Each finding has a priority. Start with **P1** (key exchange, encryption,
private keys: data recorded today can be decrypted later), then **P2**
(signatures and other code), then **P3** (certificates, replaced at renewal).
Re-run the scan after each recipe; the line you changed should disappear.

## 1. RSA-OAEP to `kem.seal`

Use this for anything that encrypts data to a public key: RSA-OAEP,
RSA PKCS#1 v1.5 encryption, ECIES.

Before ([`rsa_oaep_before.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/rsa_oaep_before.py)):

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(secret, oaep)
pt = key.decrypt(ct, oaep)
```

After ([`rsa_oaep_after.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/rsa_oaep_after.py)):

```python
from kyberpunk import kem

pk, sk = kem.generate_keypair()                 # X25519 + ML-KEM-768
ct = kem.seal(pk, secret, aad=b"orders-v1")
pt = kem.open(sk, ct, aad=b"orders-v1")         # raises KyberpunkError if altered
```

Notes:

- `aad` is authenticated, not encrypted. Put the context there (table, field,
  record ID) so a ciphertext can't be moved to another record. It must be the
  same on `seal` and `open`, and it can only be passed by name.
- Store keys with `pk.to_bytes()` / `sk.to_bytes()` and load them with
  `kem.PublicKey.from_bytes()` / `kem.SecretKey.from_bytes()`.
- Existing RSA ciphertexts don't convert. Decrypt them with the old key and
  `seal` them again, or keep the old key for reading until the data expires.
- A ciphertext is about 1.1 KB larger than the plaintext (1,140 bytes of
  overhead), against 384 bytes for RSA-3072. Check column sizes.

## 2. ECDSA to `sig.sign`

Use this for signatures: ECDSA, RSA-PSS, RSA PKCS#1 v1.5 signatures, Ed25519.

Before ([`ecdsa_before.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdsa_before.py)):

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())
signature = key.sign(body, ec.ECDSA(hashes.SHA256()))
key.public_key().verify(signature, body, ec.ECDSA(hashes.SHA256()))
```

After ([`ecdsa_after.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdsa_after.py)):

```python
from kyberpunk import sig

vk, sk = sig.generate_keypair()                 # ML-DSA-65 + Ed25519
signature = sig.sign(sk, body)
sig.verify(vk, body, signature)                 # raises KyberpunkError if invalid
```

Notes:

- Both component signatures must verify; breaking one algorithm is not enough
  to forge.
- A signature is 3,377 bytes and a verifying key 1,988 bytes (ECDSA P-256: about
  72 and 65). Check header limits if signatures travel in HTTP headers or JWTs.
- Verifiers must switch before signers: ship `sig.verify` everywhere first,
  then start signing with the new key.

## 3. Hybrid TLS in a Go server

Go 1.24 and later offer the hybrid key exchange X25519MLKEM768 by default. A
server only loses it if its `tls.Config` sets `CurvePreferences` without it,
which `kyberpunk scan` reports as `TLS ECDHE (no X25519MLKEM768)`.

Before:

```go
cfg := &tls.Config{
    CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
}
```

After ([`examples/go-hybrid-tls/server.go`](https://github.com/bjornaer/kyberpunk/blob/main/examples/go-hybrid-tls/server.go)):

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768, // hybrid: X25519 + ML-KEM-768
        tls.X25519,         // fallback for clients without PQ support
    },
}
```

Or delete `CurvePreferences` and keep Go's default. Check `go.mod`: a `go`
directive below 1.24, or `GODEBUG=tlsmlkem=0`, turns the default off.

Verify against the running server:

```
kyberpunk scan --tls your-host:443
```

The endpoint should show `ok endpoint TLS key exchange X25519MLKEM768`. The
certificate chain will still show RSA or ECDSA: certificates move to
post-quantum signatures later, through your CA (Milestone 5 on the roadmap).
