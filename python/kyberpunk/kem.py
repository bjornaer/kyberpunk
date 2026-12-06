"""Public-key encryption: X25519 + ML-KEM-768 (default) or ML-KEM-1024 (CNSA 2.0).

Replaces RSA-OAEP and ECIES. `seal(public_key, plaintext, *, aad=b"")` and
`open(secret_key, ciphertext, *, aad=b"")`; `open` raises `KyberpunkError` if
the ciphertext or aad was altered.
"""

from kyberpunk._native import kem as _kem

PublicKey = _kem.PublicKey
SecretKey = _kem.SecretKey
generate_keypair = _kem.generate_keypair
seal = _kem.seal
open = _kem.open  # noqa: A001 - mirrors seal/open naming

__all__ = ["PublicKey", "SecretKey", "generate_keypair", "seal", "open"]
