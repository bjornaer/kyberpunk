#![no_main]
//! Every KEM parser: public key, secret key, and `open` on arbitrary ciphertext.
use std::sync::OnceLock;

use kyberpunk::kem;
use libfuzzer_sys::fuzz_target;

/// One secret key per suite.
static SKS: OnceLock<Vec<kem::SecretKey>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = kem::PublicKey::from_bytes(data);
    let _ = kem::SecretKey::from_bytes(data);
    let sks = SKS.get_or_init(|| {
        kem::Suite::ALL
            .iter()
            .map(|&s| kem::generate_keypair_with(s).unwrap().1)
            .collect()
    });
    for sk in sks {
        assert!(kem::open(sk, data, b"").is_err(), "forged ciphertext opened");
    }
});
