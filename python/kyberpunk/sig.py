"""Signatures: ML-DSA-65 + Ed25519 composite (default) or ML-DSA-87 (CNSA 2.0).

Replaces RSA-PSS, ECDSA and Ed25519. `verify` returns None or raises
`KyberpunkError`; there is no boolean to forget to check.
"""

from kyberpunk._native import sig as _sig

VerifyingKey = _sig.VerifyingKey
SigningKey = _sig.SigningKey
generate_keypair = _sig.generate_keypair
sign = _sig.sign
verify = _sig.verify

__all__ = ["VerifyingKey", "SigningKey", "generate_keypair", "sign", "verify"]
