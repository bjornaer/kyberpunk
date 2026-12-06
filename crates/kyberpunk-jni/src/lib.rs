//! JNI layer for the Java JCA provider (bindings/java). Static native methods
//! on `io.github.bjornaer.kyberpunk.Native`, byte[] in and out (the library's
//! versioned formats). Crypto failures return null / false; the Java side
//! turns them into the right JCA exception. JNI errors and panics become a
//! RuntimeException (jni's `with_env` catches unwinding).

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint};
use jni::{Env, EnvUnowned};
use kyberpunk::{kem, sig};

type JResult<T> = jni::errors::Result<T>;

fn out<'l>(env: &mut Env<'l>, r: Result<Vec<u8>, kyberpunk::Error>) -> JResult<JByteArray<'l>> {
    match r {
        Ok(v) => env.byte_array_from_slice(&v),
        Err(_) => Ok(JByteArray::default()), // null
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_kemGenerate<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    suite: jint,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            // Index into kem::Suite::ALL: 0 hybrid ML-KEM-768, 1 ML-KEM-1024.
            let r = usize::try_from(suite)
                .ok()
                .and_then(|i| kem::Suite::ALL.get(i).copied())
                .ok_or(kyberpunk::Error)
                .and_then(kem::generate_keypair_with)
                .map(|(_, sk)| sk.to_bytes().to_vec());
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_kemPublicKey<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    sk: JByteArray<'c>,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            let sk = env.convert_byte_array(&sk)?;
            let r = kem::SecretKey::from_bytes(&sk).map(|k| k.public_key().to_bytes());
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_kemSeal<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    pk: JByteArray<'c>,
    pt: JByteArray<'c>,
    aad: JByteArray<'c>,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            let (pk, pt, aad) = (
                env.convert_byte_array(&pk)?,
                env.convert_byte_array(&pt)?,
                env.convert_byte_array(&aad)?,
            );
            let r = kem::PublicKey::from_bytes(&pk).and_then(|k| kem::seal(&k, &pt, &aad));
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_kemOpen<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    sk: JByteArray<'c>,
    ct: JByteArray<'c>,
    aad: JByteArray<'c>,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            let (sk, ct, aad) = (
                env.convert_byte_array(&sk)?,
                env.convert_byte_array(&ct)?,
                env.convert_byte_array(&aad)?,
            );
            let r = kem::SecretKey::from_bytes(&sk).and_then(|k| kem::open(&k, &ct, &aad));
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_sigGenerate<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    suite: jint,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            // Index into sig::Suite::ALL: 0 ML-DSA-65 + Ed25519, 1 ML-DSA-87.
            let r = usize::try_from(suite)
                .ok()
                .and_then(|i| sig::Suite::ALL.get(i).copied())
                .ok_or(kyberpunk::Error)
                .and_then(sig::generate_keypair_with)
                .map(|(_, sk)| sk.to_bytes().to_vec());
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_sigVerifyingKey<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    sk: JByteArray<'c>,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            let sk = env.convert_byte_array(&sk)?;
            let r = sig::SigningKey::from_bytes(&sk).map(|k| k.verifying_key().to_bytes());
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_sigSign<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    sk: JByteArray<'c>,
    msg: JByteArray<'c>,
) -> JByteArray<'c> {
    unowned_env
        .with_env(|env| {
            let (sk, msg) = (env.convert_byte_array(&sk)?, env.convert_byte_array(&msg)?);
            let r = sig::SigningKey::from_bytes(&sk).and_then(|k| sig::sign(&k, &msg));
            out(env, r)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_bjornaer_kyberpunk_Native_sigVerify<'c>(
    mut unowned_env: EnvUnowned<'c>,
    _class: JClass<'c>,
    vk: JByteArray<'c>,
    msg: JByteArray<'c>,
    signature: JByteArray<'c>,
) -> jboolean {
    unowned_env
        .with_env(|env| -> JResult<jboolean> {
            let (vk, msg, s) = (
                env.convert_byte_array(&vk)?,
                env.convert_byte_array(&msg)?,
                env.convert_byte_array(&signature)?,
            );
            let ok = sig::VerifyingKey::from_bytes(&vk)
                .and_then(|k| sig::verify(&k, &msg, &s))
                .is_ok();
            Ok(ok)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}
