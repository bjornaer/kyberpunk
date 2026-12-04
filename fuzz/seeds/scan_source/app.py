import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key as gen_ec, SECP256R1
from Crypto.PublicKey import RSA as PyRSA
import cryptography.hazmat.primitives.asymmetric.ed25519 as edmod
from cryptography.hazmat.primitives.asymmetric import x25519  # type-only use below

# rsa.generate_private_key(65537, 2048) in a comment must not count
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ct = key.public_key().encrypt(b"x", padding.OAEP(mgf=None, algorithm=None, label=None))
k2 = gen_ec(SECP256R1())
k3 = PyRSA.generate(2048)
k4 = edmod.Ed25519PrivateKey.generate()
s = "rsa.generate_private_key()"
os.urandom(16)


def f(k: x25519.X25519PublicKey):
    return k


import rsa as pyrsa
pub, priv = pyrsa.newkeys(512)
sig = priv.sign(b"m")
signing_key = PyRSA.generate(2048)
signing_key.sign(b"m")
builder(key_usage=1).sign(b"m")
