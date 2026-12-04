from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)


def encrypt_field(secret: bytes) -> bytes:
    return key.public_key().encrypt(
        secret,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def sign_webhook(body: bytes) -> bytes:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    return signing_key.sign(body, ec.ECDSA(hashes.SHA256()))
