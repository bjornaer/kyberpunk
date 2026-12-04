#![no_main]
//! Every KEM parser: public key, secret key, and `open` on arbitrary ciphertext.
use std::sync::OnceLock;

use kyberpunk::kem;
use libfuzzer_sys::fuzz_target;

static SK: OnceLock<kem::SecretKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = kem::PublicKey::from_bytes(data);
    let _ = kem::SecretKey::from_bytes(data);
    let sk = SK.get_or_init(|| kem::generate_keypair().unwrap().1);
    assert!(kem::open(sk, data, b"").is_err(), "forged ciphertext opened");
});
