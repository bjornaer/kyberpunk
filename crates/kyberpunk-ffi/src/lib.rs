//! C ABI for kyberpunk. Byte in, byte out: keys, ciphertexts and signatures are
//! the library's versioned formats (docs/FORMAT.md). Header: include/kyberpunk.h.
//!
//! Every function returns KP_OK (0) or a negative KP_ERR_* code and never
//! unwinds into C. Output buffers are caller-owned; `*out_len` receives the
//! length written (or needed, with KP_ERR_BUFFER).

use std::panic::{UnwindSafe, catch_unwind};
use std::slice;

use kyberpunk::{kem, sig};
use zeroize::Zeroize;

pub const KP_OK: i32 = 0;
/// Operation failed (bad key, tampered ciphertext, invalid signature).
pub const KP_ERR: i32 = -1;
/// Output buffer too small; `*out_len` holds the size needed.
pub const KP_ERR_BUFFER: i32 = -2;
/// NULL pointer where data was required.
pub const KP_ERR_NULL: i32 = -3;

pub const KP_KEM_PUBLIC_KEY_LEN: usize = 1220;
pub const KP_KEM_SECRET_KEY_LEN: usize = 2436;
pub const KP_KEM_OVERHEAD: usize = 1140;
pub const KP_SIG_VERIFYING_KEY_LEN: usize = 1988;
pub const KP_SIG_SIGNING_KEY_LEN: usize = 68;
pub const KP_SIG_SIGNATURE_LEN: usize = 3377;
pub const KP_MLKEM1024_PUBLIC_KEY_LEN: usize = 1572;
pub const KP_MLKEM1024_SECRET_KEY_LEN: usize = 3172;
pub const KP_MLKEM1024_OVERHEAD: usize = 1600;
pub const KP_MLDSA87_VERIFYING_KEY_LEN: usize = 2596;
pub const KP_MLDSA87_SIGNING_KEY_LEN: usize = 36;
pub const KP_MLDSA87_SIGNATURE_LEN: usize = 4631;

/// Borrow `(ptr, len)` as a slice; NULL is allowed only when `len == 0`.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    match (ptr.is_null(), len) {
        (_, 0) => Some(&[]),
        (true, _) => None,
        // SAFETY: caller guarantees `ptr` points to `len` readable bytes.
        (false, _) => Some(unsafe { slice::from_raw_parts(ptr, len) }),
    }
}

/// Copy `data` into `(out, cap)` and set `*out_len`.
unsafe fn output(data: &[u8], out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    if out_len.is_null() {
        return KP_ERR_NULL;
    }
    // SAFETY: checked non-null; caller guarantees it is writable.
    unsafe { *out_len = data.len() };
    if data.len() > cap {
        return KP_ERR_BUFFER;
    }
    if out.is_null() && !data.is_empty() {
        return KP_ERR_NULL;
    }
    // SAFETY: caller guarantees `out` has `cap` writable bytes, cap >= len.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    KP_OK
}

fn guard(f: impl FnOnce() -> i32 + UnwindSafe) -> i32 {
    catch_unwind(f).unwrap_or(KP_ERR)
}

/// Copy a generated key pair into caller buffers of exactly the suite's sizes.
fn write_pair(a: &[u8], out_a: *mut u8, b: &[u8], out_b: *mut u8) -> i32 {
    if out_a.is_null() || out_b.is_null() {
        return KP_ERR_NULL;
    }
    // SAFETY: caller guarantees buffers of the documented sizes, which are
    // the lengths of `a` and `b` (checked by the sizes_match_the_library test).
    unsafe {
        std::ptr::copy_nonoverlapping(a.as_ptr(), out_a, a.len());
        std::ptr::copy_nonoverlapping(b.as_ptr(), out_b, b.len());
    }
    KP_OK
}

fn kem_generate(suite: kem::Suite, pk: *mut u8, sk: *mut u8) -> i32 {
    match kem::generate_keypair_with(suite) {
        Ok((p, s)) => write_pair(&p.to_bytes(), pk, &s.to_bytes(), sk),
        Err(_) => KP_ERR,
    }
}

fn sig_generate(suite: sig::Suite, vk: *mut u8, sk: *mut u8) -> i32 {
    match sig::generate_keypair_with(suite) {
        Ok((v, s)) => write_pair(&v.to_bytes(), vk, &s.to_bytes(), sk),
        Err(_) => KP_ERR,
    }
}

/// Writes a KEM public key (KP_KEM_PUBLIC_KEY_LEN bytes) and secret key
/// (KP_KEM_SECRET_KEY_LEN bytes). Wipe the secret key buffer when done.
///
/// # Safety
/// `pk` and `sk` must point to buffers of at least the sizes above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_kem_generate_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    guard(|| kem_generate(kem::Suite::X25519MlKem768, pk, sk))
}

/// CNSA 2.0 suite: ML-KEM-1024 + AES-256-GCM. Writes a public key
/// (KP_MLKEM1024_PUBLIC_KEY_LEN) and secret key (KP_MLKEM1024_SECRET_KEY_LEN).
/// `kp_kem_seal`/`kp_kem_open` take either suite; ciphertexts are
/// `pt_len + KP_MLKEM1024_OVERHEAD` bytes.
///
/// # Safety
/// As for `kp_kem_generate_keypair`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_kem_generate_keypair_mlkem1024(pk: *mut u8, sk: *mut u8) -> i32 {
    guard(|| kem_generate(kem::Suite::MlKem1024, pk, sk))
}

/// Encrypts `pt` to `pk`; `aad` is authenticated, not encrypted. The
/// ciphertext is `pt_len + KP_KEM_OVERHEAD` bytes.
///
/// # Safety
/// Each `(ptr, len)` pair must describe readable memory; `out` must have
/// `out_cap` writable bytes; `out_len` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_kem_seal(
    pk: *const u8,
    pk_len: usize,
    pt: *const u8,
    pt_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| unsafe {
        let (Some(pk), Some(pt), Some(aad)) =
            (input(pk, pk_len), input(pt, pt_len), input(aad, aad_len))
        else {
            return KP_ERR_NULL;
        };
        match kem::PublicKey::from_bytes(pk).and_then(|k| kem::seal(&k, pt, aad)) {
            Ok(ct) => output(&ct, out, out_cap, out_len),
            Err(_) => KP_ERR,
        }
    })
}

/// Decrypts a `kp_kem_seal` output. KP_ERR if the ciphertext or `aad` was altered.
///
/// # Safety
/// As for `kp_kem_seal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_kem_open(
    sk: *const u8,
    sk_len: usize,
    ct: *const u8,
    ct_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| unsafe {
        let (Some(sk), Some(ct), Some(aad)) =
            (input(sk, sk_len), input(ct, ct_len), input(aad, aad_len))
        else {
            return KP_ERR_NULL;
        };
        match kem::SecretKey::from_bytes(sk).and_then(|k| kem::open(&k, ct, aad)) {
            Ok(mut pt) => {
                let rc = output(&pt, out, out_cap, out_len);
                pt.zeroize();
                rc
            }
            Err(_) => KP_ERR,
        }
    })
}

/// Writes a verifying key (KP_SIG_VERIFYING_KEY_LEN) and signing key
/// (KP_SIG_SIGNING_KEY_LEN). Wipe the signing key buffer when done.
///
/// # Safety
/// `vk` and `sk` must point to buffers of at least the sizes above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_sig_generate_keypair(vk: *mut u8, sk: *mut u8) -> i32 {
    guard(|| sig_generate(sig::Suite::MlDsa65Ed25519, vk, sk))
}

/// CNSA 2.0 suite: plain ML-DSA-87. Writes a verifying key
/// (KP_MLDSA87_VERIFYING_KEY_LEN) and signing key (KP_MLDSA87_SIGNING_KEY_LEN).
/// `kp_sig_sign`/`kp_sig_verify` take either suite; signatures are
/// KP_MLDSA87_SIGNATURE_LEN bytes.
///
/// # Safety
/// As for `kp_sig_generate_keypair`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_sig_generate_keypair_mldsa87(vk: *mut u8, sk: *mut u8) -> i32 {
    guard(|| sig_generate(sig::Suite::MlDsa87, vk, sk))
}

/// Signs `msg`; the signature is KP_SIG_SIGNATURE_LEN bytes.
///
/// # Safety
/// As for `kp_kem_seal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_sig_sign(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    guard(|| unsafe {
        let (Some(sk), Some(msg)) = (input(sk, sk_len), input(msg, msg_len)) else {
            return KP_ERR_NULL;
        };
        match sig::SigningKey::from_bytes(sk).and_then(|k| sig::sign(&k, msg)) {
            Ok(s) => output(&s, out, out_cap, out_len),
            Err(_) => KP_ERR,
        }
    })
}

/// KP_OK if `signature` is a valid signature of `msg` under `vk`, else KP_ERR.
///
/// # Safety
/// Each `(ptr, len)` pair must describe readable memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kp_sig_verify(
    vk: *const u8,
    vk_len: usize,
    msg: *const u8,
    msg_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    guard(|| unsafe {
        let (Some(vk), Some(msg), Some(s)) = (
            input(vk, vk_len),
            input(msg, msg_len),
            input(signature, signature_len),
        ) else {
            return KP_ERR_NULL;
        };
        match sig::VerifyingKey::from_bytes(vk).and_then(|k| sig::verify(&k, msg, s)) {
            Ok(()) => KP_OK,
            Err(_) => KP_ERR,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_library() {
        let (pk, sk) = kem::generate_keypair().unwrap();
        assert_eq!(pk.to_bytes().len(), KP_KEM_PUBLIC_KEY_LEN);
        assert_eq!(sk.to_bytes().len(), KP_KEM_SECRET_KEY_LEN);
        assert_eq!(kem::seal(&pk, b"", b"").unwrap().len(), KP_KEM_OVERHEAD);
        let (vk, ssk) = sig::generate_keypair().unwrap();
        assert_eq!(vk.to_bytes().len(), KP_SIG_VERIFYING_KEY_LEN);
        assert_eq!(ssk.to_bytes().len(), KP_SIG_SIGNING_KEY_LEN);
        assert_eq!(sig::sign(&ssk, b"").unwrap().len(), KP_SIG_SIGNATURE_LEN);

        let (pk, sk) = kem::generate_keypair_with(kem::Suite::MlKem1024).unwrap();
        assert_eq!(pk.to_bytes().len(), KP_MLKEM1024_PUBLIC_KEY_LEN);
        assert_eq!(sk.to_bytes().len(), KP_MLKEM1024_SECRET_KEY_LEN);
        assert_eq!(
            kem::seal(&pk, b"", b"").unwrap().len(),
            KP_MLKEM1024_OVERHEAD
        );
        let (vk, ssk) = sig::generate_keypair_with(sig::Suite::MlDsa87).unwrap();
        assert_eq!(vk.to_bytes().len(), KP_MLDSA87_VERIFYING_KEY_LEN);
        assert_eq!(ssk.to_bytes().len(), KP_MLDSA87_SIGNING_KEY_LEN);
        assert_eq!(
            sig::sign(&ssk, b"").unwrap().len(),
            KP_MLDSA87_SIGNATURE_LEN
        );
    }
}
