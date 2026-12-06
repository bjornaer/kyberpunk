from kyberpunk import kem, sig

pk, sk = kem.generate_keypair()
vk, ssk = sig.generate_keypair()
pk2, sk2 = kem.generate_keypair(suite="mlkem1024")
vk2, ssk2 = sig.generate_keypair(suite="mldsa87")
