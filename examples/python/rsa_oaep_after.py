"""After: the same job with kyberpunk.kem (X25519 + ML-KEM-768)."""
from kyberpunk import kem

secret = b"4111 1111 1111 1111"

pk, sk = kem.generate_keypair()
ct = kem.seal(pk, secret, aad=b"orders-v1")
assert kem.open(sk, ct, aad=b"orders-v1") == secret

# Store keys as bytes; the format is versioned and self-describing.
pk_bytes, sk_bytes = pk.to_bytes(), sk.to_bytes()
assert kem.open(kem.SecretKey.from_bytes(sk_bytes), kem.seal(kem.PublicKey.from_bytes(pk_bytes), b"x")) == b"x"
print("kem ok")
