"""After: the same job with kyberpunk.kem (X25519 + ML-KEM-768 + AEAD)."""
from kyberpunk import kem

pk, sk = kem.generate_keypair()
ct = kem.seal(pk, b"secret", aad=b"v1")
assert kem.open(sk, ct, aad=b"v1") == b"secret"
print("kem ok")
