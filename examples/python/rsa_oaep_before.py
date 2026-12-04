"""Before: encrypt a field with RSA-OAEP (quantum-vulnerable)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

secret = b"4111 1111 1111 1111"
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(secret, oaep)
assert key.decrypt(ct, oaep) == secret
print("rsa-oaep ok")
