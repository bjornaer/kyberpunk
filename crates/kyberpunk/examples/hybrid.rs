//! Hybrid X25519 + ML-KEM-768 encryption and ML-DSA-65 + Ed25519 signatures.
//! Run: cargo run -p kyberpunk --example hybrid

use kyberpunk::{kem, sig};

fn main() -> Result<(), kyberpunk::Error> {
    // Encrypt to a public key (replaces RSA-OAEP / ECIES).
    let (pk, sk) = kem::generate_keypair()?;
    let ct = kem::seal(&pk, b"card 4111", b"orders-v1")?;
    assert_eq!(kem::open(&sk, &ct, b"orders-v1")?, b"card 4111");

    // Keys and ciphertexts are self-describing bytes.
    let pk_bytes = pk.to_bytes();
    let sk_bytes = sk.to_bytes(); // zeroized on drop
    let pk2 = kem::PublicKey::from_bytes(&pk_bytes)?;
    let sk2 = kem::SecretKey::from_bytes(&sk_bytes)?;
    assert_eq!(kem::open(&sk2, &kem::seal(&pk2, b"x", b"")?, b"")?, b"x");

    // Sign and verify (replaces RSA-PSS / ECDSA / Ed25519).
    let (vk, signing_key) = sig::generate_keypair()?;
    let s = sig::sign(&signing_key, b"webhook body")?;
    sig::verify(&vk, b"webhook body", &s)?;

    println!(
        "ciphertext {} bytes, signature {} bytes, kem public key {} bytes",
        ct.len(),
        s.len(),
        pk_bytes.len()
    );
    Ok(())
}
