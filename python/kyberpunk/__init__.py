"""Kyberpunk: hybrid post-quantum `seal`/`open` and `sign`/`verify`.

PRE-AUDIT. Wire formats are experimental and versioned. All primitives come
from AWS-LC via aws-lc-rs; this package only composes and encodes them.

    from kyberpunk import kem
    pk, sk = kem.generate_keypair()          # X25519 + ML-KEM-768
    ct = kem.seal(pk, b"secret", aad=b"orders-v1")
    assert kem.open(sk, ct, aad=b"orders-v1") == b"secret"
"""

from kyberpunk import kem, sig
from kyberpunk._native import KyberpunkError

__all__ = ["KyberpunkError", "kem", "sig"]
