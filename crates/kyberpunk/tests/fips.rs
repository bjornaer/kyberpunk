//! FIPS builds only (`cargo test -p kyberpunk --features fips`). Checks, with
//! the AWS-LC-FIPS module's own service indicator, that every primitive the
//! FIPS-approved suites use is approved, that the ones the hybrid suite needs
//! are not (which is why FIPS builds refuse it), and that the suites behave.
//!
//! The indicator counts approved services completed between two calls. It is
//! read around single primitives only: around a whole `seal`, one approved
//! call inside would hide a non-approved one.
#![cfg(feature = "fips")]

use aws_lc_fips_sys::{FIPS_service_indicator_after_call, FIPS_service_indicator_before_call};
use aws_lc_rs::aead::{
    AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, RandomizedNonceKey, UnboundKey,
};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{SHA3_256, SHA384, digest};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    PqdsaKeyPair,
};
use kyberpunk::{kem, sig};

/// Whether the module counted an approved service during `f`.
fn approved<R>(f: impl FnOnce() -> R) -> (bool, R) {
    // SAFETY: plain counters in the FIPS module, no arguments.
    let before = unsafe { FIPS_service_indicator_before_call() };
    let r = f();
    let after = unsafe { FIPS_service_indicator_after_call() };
    (after != before, r)
}

#[test]
fn module_is_in_fips_mode() {
    aws_lc_rs::try_fips_mode().unwrap();
    assert!(kyberpunk::fips());
}

#[test]
fn primitives_of_approved_suites_are_approved() {
    // ML-KEM-1024 suite: ML-KEM-1024, SHA-384 KDF, AES-256-GCM with a module
    // nonce (seal) and the received nonce (open), SHA3-256 for the key check.
    let (ok, dk) = approved(|| DecapsulationKey::generate(&ML_KEM_1024).unwrap());
    assert!(ok, "ML-KEM-1024 keygen");
    let ek = dk.encapsulation_key().unwrap();
    let (ok, (ct, _)) = approved(|| ek.encapsulate().unwrap());
    assert!(ok, "ML-KEM-1024 encapsulate");
    assert!(
        approved(|| dk.decapsulate(ct).unwrap()).0,
        "ML-KEM-1024 decapsulate"
    );
    assert!(approved(|| digest(&SHA384, b"x")).0, "SHA-384");
    assert!(approved(|| digest(&SHA3_256, b"x")).0, "SHA3-256");
    let key = RandomizedNonceKey::new(&AES_256_GCM, &[1; 32]).unwrap();
    let mut buf = b"plaintext".to_vec();
    let (ok, nonce) = approved(|| {
        key.seal_in_place_append_tag(Aad::empty(), &mut buf)
            .unwrap()
    });
    assert!(ok, "AES-256-GCM seal with module nonce");
    let open = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[1; 32]).unwrap());
    let nonce = Nonce::assume_unique_for_key(*nonce.as_ref());
    let (ok, _) = approved(|| {
        open.open_in_place(nonce, Aad::empty(), &mut buf)
            .unwrap()
            .len()
    });
    assert!(ok, "AES-256-GCM open with received nonce");

    // Signature suites: ML-DSA-65/87 from seed, sign, verify; Ed25519 likewise.
    for (name, signing, verifying) in [
        ("ML-DSA-65", &ML_DSA_65_SIGNING, &ML_DSA_65),
        ("ML-DSA-87", &ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let (ok, kp) = approved(|| PqdsaKeyPair::from_seed(signing, &[3; 32]).unwrap());
        assert!(ok, "{name} keygen from seed");
        let mut s = vec![0; signing.signature_len()];
        assert!(approved(|| kp.sign(b"m", &mut s).unwrap()).0, "{name} sign");
        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(verifying, kp.public_key().as_ref());
        assert!(approved(|| pk.verify(b"m", &s).unwrap()).0, "{name} verify");
    }
    let (ok, ed) = approved(|| Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap());
    assert!(ok, "Ed25519 keygen from seed");
    let (ok, s) = approved(|| ed.sign(b"m"));
    assert!(ok, "Ed25519 sign");
    let pk = aws_lc_rs::signature::UnparsedPublicKey::new(&ED25519, ed.public_key().as_ref());
    assert!(
        approved(|| pk.verify(b"m", s.as_ref()).unwrap()).0,
        "Ed25519 verify"
    );
}

/// Why the hybrid suite is refused, and why ML-KEM-1024 seals with a module
/// nonce (format id 0x07) instead of the zero nonce of id 0x06.
#[test]
fn what_fips_builds_avoid_is_not_approved() {
    let a = PrivateKey::generate(&X25519).unwrap();
    let b = PrivateKey::generate(&X25519)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let (ok, _) = approved(|| {
        agreement::agree(&a, UnparsedPublicKey::new(&X25519, b.as_ref()), (), |_| {
            Ok(())
        })
    });
    assert!(!ok, "X25519");
    for (name, alg) in [
        ("ChaCha20-Poly1305", &CHACHA20_POLY1305),
        ("AES-256-GCM, caller nonce", &AES_256_GCM),
    ] {
        let key = LessSafeKey::new(UnboundKey::new(alg, &[1; 32]).unwrap());
        let mut buf = vec![0u8; 8];
        let (ok, _) = approved(|| {
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key([0; 12]),
                Aad::empty(),
                &mut buf,
            )
            .unwrap()
        });
        assert!(!ok, "{name} seal");
    }
}

#[test]
fn suites_in_a_fips_build() {
    // Hybrid KEM refused: generation and loading.
    assert!(!kem::Suite::X25519MlKem768.fips_approved());
    assert!(kem::generate_keypair().is_err());
    let v1: serde_json::Value =
        serde_json::from_str(include_str!("vectors/kyberpunk-v1.json")).unwrap();
    let hex = |v: &serde_json::Value| -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    assert!(kem::PublicKey::from_bytes(&hex(&v1["kem"]["public_key"])).is_err());
    assert!(kem::SecretKey::from_bytes(&hex(&v1["kem"]["secret_key"])).is_err());

    // ML-KEM-1024 works, and still opens 0.2.0's zero-nonce ciphertexts.
    let (pk, sk) = kem::generate_keypair_with(kem::Suite::MlKem1024).unwrap();
    assert_eq!(
        kem::open(&sk, &kem::seal(&pk, b"x", b"a").unwrap(), b"a").unwrap(),
        b"x"
    );
    let cnsa: serde_json::Value =
        serde_json::from_str(include_str!("vectors/kyberpunk-v1-cnsa.json")).unwrap();
    let k = &cnsa["kem"];
    let sk = kem::SecretKey::from_bytes(&hex(&k["secret_key"])).unwrap();
    assert_eq!(
        kem::open(&sk, &hex(&k["ciphertext"]), &hex(&k["aad"])).unwrap(),
        hex(&k["plaintext"])
    );

    // Both signature suites work.
    for &suite in sig::Suite::ALL {
        let (vk, sk) = sig::generate_keypair_with(suite).unwrap();
        sig::verify(&vk, b"m", &sig::sign(&sk, b"m").unwrap()).unwrap();
    }
}
