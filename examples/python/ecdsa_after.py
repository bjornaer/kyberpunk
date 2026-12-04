"""After: the same job with kyberpunk.sig (ML-DSA-65 + Ed25519)."""
from kyberpunk import KyberpunkError, sig

body = b'{"order": 42}'

vk, sk = sig.generate_keypair()
signature = sig.sign(sk, body)
sig.verify(vk, body, signature)  # raises KyberpunkError if invalid

try:
    sig.verify(vk, b'{"order": 43}', signature)
    raise SystemExit("tampered body verified")
except KyberpunkError:
    pass
print("sig ok")
