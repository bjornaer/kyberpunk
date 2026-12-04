"""Before: sign a webhook body with ECDSA P-256 (quantum-vulnerable)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

body = b'{"order": 42}'

key = ec.generate_private_key(ec.SECP256R1())
signature = key.sign(body, ec.ECDSA(hashes.SHA256()))
key.public_key().verify(signature, body, ec.ECDSA(hashes.SHA256()))  # raises if invalid
print("ecdsa ok")
