# Migrate ECDSA to ML-DSA

You sign webhooks, tokens or files with ECDSA (or RSA-PSS, Ed25519). A quantum computer can forge those signatures. Kyberpunk's `sig` signs with ML-DSA-65 and Ed25519 together; both must verify.

## Find it

```
kyberpunk scan .
```

Signature findings are rule KP002, priority P2.

## Before

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

body = b'{"order": 42}'
key = ec.generate_private_key(ec.SECP256R1())
signature = key.sign(body, ec.ECDSA(hashes.SHA256()))
key.public_key().verify(signature, body, ec.ECDSA(hashes.SHA256()))
```

## After

```python
from kyberpunk import sig

body = b'{"order": 42}'
vk, sk = sig.generate_keypair()           # ML-DSA-65 + Ed25519
signature = sig.sign(sk, body)
sig.verify(vk, body, signature)           # raises KyberpunkError if invalid
```

Both run in CI: [`ecdsa_before.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdsa_before.py), [`ecdsa_after.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/ecdsa_after.py).

## Expected result

`sig.verify` returns `None` for a valid signature and raises `KyberpunkError` otherwise; there is no boolean to forget to check.

## Notes

- Signatures are 3,377 bytes and verifying keys 1,988 bytes (ECDSA P-256: about 72 and 65). Check HTTP header and JWT size limits.
- Roll out verifiers before signers.

## Next steps

- [Migration guide, section 2](../migration-guide.md)
