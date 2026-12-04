//! NIST ACVP known-answer tests (subset in vectors/nist-acvp.json, see its
//! `source`). Backend tests call aws-lc-rs directly: they pin that the backend
//! we ship computes FIPS 203/204 correctly. Key-check tests go through our own
//! `from_bytes`, so they also pin our validation.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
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
fn mlkem768_decapsulation() {
    for t in cases("mlkem768_decap") {
        let dk = DecapsulationKey::new(&ML_KEM_768, &hex(&t["dk"])).unwrap();
        let k = dk.decapsulate(Ciphertext::from(&hex(&t["c"])[..])).unwrap();
        assert_eq!(k.as_ref(), hex(&t["k"]), "tcId {}", t["tcId"]);
    }
}

/// FIPS 203 section 7.2 input check, through our public-key parser.
#[test]
fn mlkem768_encapsulation_key_check() {
    for t in cases("mlkem768_ek_check") {
        let bytes = [&b"KP\x01\x01"[..], &[9u8; 32], &hex(&t["ek"])].concat();
        let ok = kyberpunk::kem::PublicKey::from_bytes(&bytes).is_ok();
        assert_eq!(ok, t["valid"].as_bool().unwrap(), "tcId {}", t["tcId"]);
    }
}

/// FIPS 203 section 7.3 input check, through our secret-key parser.
#[test]
fn mlkem768_decapsulation_key_check() {
    for t in cases("mlkem768_dk_check") {
        let bytes = [&b"KP\x01\x02"[..], &[1u8; 32], &hex(&t["dk"])].concat();
        let ok = kyberpunk::kem::SecretKey::from_bytes(&bytes).is_ok();
        assert_eq!(ok, t["valid"].as_bool().unwrap(), "tcId {}", t["tcId"]);
    }
}

#[test]
fn mldsa65_keygen_from_seed() {
    for t in cases("mldsa65_keygen") {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &hex(&t["seed"])).unwrap();
        assert_eq!(
            kp.public_key().as_ref(),
            hex(&t["pk"]),
            "tcId {}",
            t["tcId"]
        );
    }
}

#[test]
fn mldsa65_verify() {
    for t in cases("mldsa65_sigver") {
        let pk = hex(&t["pk"]);
        let ok = UnparsedPublicKey::new(&ML_DSA_65, &pk)
            .verify(&hex(&t["message"]), &hex(&t["signature"]))
            .is_ok();
        assert_eq!(ok, t["valid"].as_bool().unwrap(), "tcId {}", t["tcId"]);
    }
}
