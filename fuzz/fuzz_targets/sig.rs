#![no_main]
//! Every signature parser: verifying key, signing key, and `verify` on
//! arbitrary signatures (which must never verify).
use std::sync::OnceLock;

use kyberpunk::sig;
use libfuzzer_sys::fuzz_target;

static VK: OnceLock<sig::VerifyingKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = sig::VerifyingKey::from_bytes(data);
    let _ = sig::SigningKey::from_bytes(data);
    let vk = VK.get_or_init(|| sig::generate_keypair().unwrap().0);
    assert!(sig::verify(vk, b"fuzz", data).is_err());
});
