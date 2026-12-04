"""Before: ECIES-style ECDH + AES-GCM (quantum-vulnerable key exchange)."""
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

# Recipient side
shared2 = recipient.exchange(ec.ECDH(), eph.public_key())
key2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"v1").derive(shared2)
assert AESGCM(key2).decrypt(nonce, ct, None) == b"secret"
print("ecdh ok")
