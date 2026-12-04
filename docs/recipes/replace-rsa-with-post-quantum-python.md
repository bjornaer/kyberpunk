# Replace RSA with post-quantum crypto in Python

Your Python service encrypts data to a public key with RSA-OAEP (or RSA PKCS#1 v1.5). NIST deprecates RSA after 2030, and data recorded today can be decrypted once a large quantum computer exists. Kyberpunk's `kem.seal` does the same job with hybrid X25519 + ML-KEM-768.

## Find it

```
kyberpunk scan --json . | python3 -c "import json,sys; [print(f['id']) for f in json.load(sys.stdin)['findings'] if f['rule']=='KP001']"
```

## Before

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

secret = b"4111 1111 1111 1111"
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(secret, oaep)
assert key.decrypt(ct, oaep) == secret
```

## After

```python
from kyberpunk import kem

secret = b"4111 1111 1111 1111"

pk, sk = kem.generate_keypair()
ct = kem.seal(pk, secret, aad=b"orders-v1")
assert kem.open(sk, ct, aad=b"orders-v1") == secret
```

Both files run in CI: [`rsa_oaep_before.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/rsa_oaep_before.py), [`rsa_oaep_after.py`](https://github.com/bjornaer/kyberpunk/blob/main/examples/python/rsa_oaep_after.py).

Install the library from source for now: `git clone https://github.com/bjornaer/kyberpunk && cd kyberpunk/python && pip install maturin && maturin develop` (the PyPI package is a placeholder until v0.1).

## Expected result

`kyberpunk scan` reports the "before" file and not the "after" file. `kem.open` raises `KyberpunkError` if the ciphertext or `aad` was changed.

## Notes

- `aad` is authenticated, not encrypted, and keyword-only. Use it to bind the ciphertext to its context (table, column, record ID).
- Old RSA ciphertexts don't convert: decrypt with the old key and `seal` again, or keep the old key for reading until the data expires.
- Ciphertexts are 1,140 bytes longer than the plaintext.

## Next steps

- [Migrate ECDSA to ML-DSA](migrate-ecdsa-to-ml-dsa.md)
- [Migration guide](../migration-guide.md)
