#![no_main]
//! Every signature parser: verifying key, signing key, and `verify` on
//! arbitrary signatures (which must never verify).
use std::sync::OnceLock;

use kyberpunk::sig;
use libfuzzer_sys::fuzz_target;

/// One verifying key per suite.
static VKS: OnceLock<Vec<sig::VerifyingKey>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = sig::VerifyingKey::from_bytes(data);
    let _ = sig::SigningKey::from_bytes(data);
    let vks = VKS.get_or_init(|| {
        sig::Suite::ALL
            .iter()
            .map(|&s| sig::generate_keypair_with(s).unwrap().0)
            .collect()
    });
    for vk in vks {
        assert!(sig::verify(vk, b"fuzz", data).is_err());
    }
});
