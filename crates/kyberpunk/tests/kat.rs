//! NIST ACVP known-answer tests (subset in vectors/nist-acvp.json, see its
//! `source`). Backend tests call aws-lc-rs directly: they pin that the backend
//! we ship computes FIPS 203/204 correctly. Key-check tests go through our own
//! `from_bytes`, so they also pin our validation.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768, ML_KEM_1024};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/nist-acvp.json")).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases(name: &str) -> Vec<Value> {
    let v = vectors()[name].as_array().unwrap().clone();
    assert!(!v.is_empty(), "{name}");
    v
}

#[test]
fn mlkem_decapsulation() {
    for (name, alg) in [("mlkem768", &ML_KEM_768), ("mlkem1024", &ML_KEM_1024)] {
        for t in cases(&format!("{name}_decap")) {
            let dk = DecapsulationKey::new(alg, &hex(&t["dk"])).unwrap();
            let k = dk.decapsulate(Ciphertext::from(&hex(&t["c"])[..])).unwrap();
            assert_eq!(k.as_ref(), hex(&t["k"]), "{name} tcId {}", t["tcId"]);
        }
    }
}

/// (vector prefix, our header id for public / secret key, X25519 bytes before ML-KEM)
const KEM_SUITES: [(&str, u8, u8, usize); 2] = [("mlkem768", 1, 2, 32), ("mlkem1024", 4, 5, 0)];

/// FIPS 203 section 7.2 input check, through our public-key parser.
#[test]
fn mlkem_encapsulation_key_check() {
    for (name, id, _, x) in KEM_SUITES {
        for t in cases(&format!("{name}_ek_check")) {
            let bytes = [&[b'K', b'P', 1, id][..], &vec![9u8; x], &hex(&t["ek"])].concat();
            let ok = kyberpunk::kem::PublicKey::from_bytes(&bytes).is_ok();
            assert_eq!(
                ok,
                t["valid"].as_bool().unwrap(),
                "{name} tcId {}",
                t["tcId"]
            );
        }
    }
}

/// FIPS 203 section 7.3 input check, through our secret-key parser.
#[test]
fn mlkem_decapsulation_key_check() {
    for (name, _, id, x) in KEM_SUITES {
        for t in cases(&format!("{name}_dk_check")) {
            let bytes = [&[b'K', b'P', 1, id][..], &vec![1u8; x], &hex(&t["dk"])].concat();
            let ok = kyberpunk::kem::SecretKey::from_bytes(&bytes).is_ok();
            assert_eq!(
                ok,
                t["valid"].as_bool().unwrap(),
                "{name} tcId {}",
                t["tcId"]
            );
        }
    }
}

#[test]
fn mldsa_keygen_from_seed() {
    for (name, alg) in [
        ("mldsa65", &ML_DSA_65_SIGNING),
        ("mldsa87", &ML_DSA_87_SIGNING),
    ] {
        for t in cases(&format!("{name}_keygen")) {
            let kp = PqdsaKeyPair::from_seed(alg, &hex(&t["seed"])).unwrap();
            assert_eq!(
                kp.public_key().as_ref(),
                hex(&t["pk"]),
                "{name} tcId {}",
                t["tcId"]
            );
        }
    }
}

#[test]
fn mldsa_verify() {
    for (name, alg) in [("mldsa65", &ML_DSA_65), ("mldsa87", &ML_DSA_87)] {
        for t in cases(&format!("{name}_sigver")) {
            let pk = hex(&t["pk"]);
            let ok = UnparsedPublicKey::new(alg, &pk)
                .verify(&hex(&t["message"]), &hex(&t["signature"]))
                .is_ok();
            assert_eq!(
                ok,
                t["valid"].as_bool().unwrap(),
                "{name} tcId {}",
                t["tcId"]
            );
        }
    }
}

/// ML-DSA-87 through our own parser and `verify`: plain FIPS 204 behind our header.
#[test]
fn mldsa87_verify_through_our_api() {
    for t in cases("mldsa87_sigver") {
        let vk = kyberpunk::sig::VerifyingKey::from_bytes(
            &[&b"KP\x01\x14"[..], &hex(&t["pk"])].concat(),
        )
        .unwrap();
        let s = [&b"KP\x01\x16"[..], &hex(&t["signature"])].concat();
        let ok = kyberpunk::sig::verify(&vk, &hex(&t["message"]), &s).is_ok();
        assert_eq!(ok, t["valid"].as_bool().unwrap(), "tcId {}", t["tcId"]);
    }
}
