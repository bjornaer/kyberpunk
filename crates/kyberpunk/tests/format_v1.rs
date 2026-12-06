//! Our own wire format must stay readable: these vectors were made once with
//! format v1 and are never regenerated.

use kyberpunk::{kem, sig};
use serde_json::Value;

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn v1_vectors_still_open_and_verify() {
    check(include_str!("vectors/kyberpunk-v1.json"));
    check(include_str!("vectors/kyberpunk-v1-cnsa.json"));
    check(include_str!("vectors/kyberpunk-v1-mlkem1024-nonce.json"));
}

fn check(json: &str) {
    let v: Value = serde_json::from_str(json).unwrap();
    let k = &v["kem"];
    let sk = kem::SecretKey::from_bytes(&hex(&k["secret_key"])).unwrap();
    assert_eq!(sk.public_key().to_bytes(), hex(&k["public_key"]));
    let pt = kem::open(&sk, &hex(&k["ciphertext"]), &hex(&k["aad"])).unwrap();
    assert_eq!(pt, hex(&k["plaintext"]));

    let Some(s) = v.get("sig") else {
        return;
    };
    let vk = sig::VerifyingKey::from_bytes(&hex(&s["verifying_key"])).unwrap();
    sig::verify(&vk, &hex(&s["message"]), &hex(&s["signature"])).unwrap();
}
