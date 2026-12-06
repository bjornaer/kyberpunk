import unittest

from kyberpunk import KyberpunkError, kem, sig


class Kem(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        pk, sk = kem.generate_keypair()
        ct = kem.seal(pk, b"secret", aad=b"orders-v1")
        self.assertEqual(kem.open(sk, ct, aad=b"orders-v1"), b"secret")
        with self.assertRaises(KyberpunkError):
            kem.open(sk, ct, aad=b"orders-v2")
        bad = bytearray(ct)
        bad[-1] ^= 1
        with self.assertRaises(KyberpunkError):
            kem.open(sk, bytes(bad), aad=b"orders-v1")

    def test_keys_serialize(self):
        pk, sk = kem.generate_keypair()
        pk2 = kem.PublicKey.from_bytes(pk.to_bytes())
        sk2 = kem.SecretKey.from_bytes(sk.to_bytes())
        self.assertEqual(sk2.public_key().to_bytes(), pk.to_bytes())
        self.assertEqual(kem.open(sk2, kem.seal(pk2, b"x")), b"x")

    def test_aad_is_keyword_only(self):
        pk, _ = kem.generate_keypair()
        with self.assertRaises(TypeError):
            kem.seal(pk, b"x", b"aad")


class Sig(unittest.TestCase):
    def test_sign_verify(self):
        vk, sk = sig.generate_keypair()
        s = sig.sign(sk, b"msg")
        self.assertIsNone(sig.verify(vk, b"msg", s))
        with self.assertRaises(KyberpunkError):
            sig.verify(vk, b"msh", s)
        vk2 = sig.VerifyingKey.from_bytes(sk.verifying_key().to_bytes())
        sig.verify(vk2, b"msg", s)

    def test_keys_are_typed(self):
        pk, _ = kem.generate_keypair()
        _, ssk = sig.generate_keypair()
        with self.assertRaises(TypeError):
            sig.sign(pk, b"msg")
        with self.assertRaises(TypeError):
            kem.seal(ssk, b"msg")
        with self.assertRaises(KyberpunkError):
            sig.VerifyingKey.from_bytes(pk.to_bytes())


if __name__ == "__main__":
    unittest.main()


class Cnsa(unittest.TestCase):
    def test_mlkem1024(self):
        pk, sk = kem.generate_keypair(suite="mlkem1024")
        self.assertEqual(pk.suite, "mlkem1024")
        self.assertEqual(kem.generate_keypair()[0].suite, "x25519-mlkem768")
        ct = kem.seal(pk, b"secret", aad=b"a")
        self.assertEqual(kem.open(sk, ct, aad=b"a"), b"secret")
        self.assertEqual(kem.PublicKey.from_bytes(pk.to_bytes()).suite, "mlkem1024")
        _, other = kem.generate_keypair()
        with self.assertRaises(KyberpunkError):
            kem.open(other, ct, aad=b"a")
        with self.assertRaises(ValueError):
            kem.generate_keypair(suite="rsa")

    def test_mldsa87(self):
        vk, sk = sig.generate_keypair(suite="mldsa87")
        self.assertEqual(vk.suite, "mldsa87")
        s = sig.sign(sk, b"msg")
        sig.verify(vk, b"msg", s)
        with self.assertRaises(KyberpunkError):
            sig.verify(sig.generate_keypair()[0], b"msg", s)
