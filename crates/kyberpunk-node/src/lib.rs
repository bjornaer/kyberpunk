//! Node.js native addon: thin wrappers over the kyberpunk crate. The public JS
//! API (bindings/node/index.js) shapes these into `kem` and `sig`.

use napi::bindgen_prelude::*;
use napi_derive::napi;

fn fail(_: kyberpunk::Error) -> Error {
    Error::new(Status::GenericFailure, "kyberpunk: operation failed")
}

fn unknown_suite(name: &str) -> Error {
    Error::new(
        Status::InvalidArg,
        format!("kyberpunk: unknown suite {name:?}"),
    )
}

#[napi(js_name = "KemPublicKey")]
pub struct KemPublicKey(kyberpunk::kem::PublicKey);

#[napi(js_name = "KemSecretKey")]
pub struct KemSecretKey(kyberpunk::kem::SecretKey);

#[napi(js_name = "SigVerifyingKey")]
pub struct SigVerifyingKey(kyberpunk::sig::VerifyingKey);

#[napi(js_name = "SigSigningKey")]
pub struct SigSigningKey(kyberpunk::sig::SigningKey);

#[napi]
impl KemPublicKey {
    /// "x25519-mlkem768" or "mlkem1024".
    #[napi(getter)]
    pub fn suite(&self) -> &'static str {
        self.0.suite().name()
    }

    #[napi]
    pub fn to_bytes(&self) -> Buffer {
        self.0.to_bytes().into()
    }

    #[napi(factory)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        kyberpunk::kem::PublicKey::from_bytes(&bytes)
            .map(Self)
            .map_err(fail)
    }
}

#[napi]
impl KemSecretKey {
    #[napi(factory)]
    pub fn generate(suite: String) -> Result<Self> {
        let suite =
            kyberpunk::kem::Suite::from_name(&suite).ok_or_else(|| unknown_suite(&suite))?;
        kyberpunk::kem::generate_keypair_with(suite)
            .map(|(_, sk)| Self(sk))
            .map_err(fail)
    }

    /// Serialised secret key. JS can't wipe the returned Buffer reliably;
    /// keep it short-lived.
    #[napi]
    pub fn to_bytes(&self) -> Buffer {
        self.0.to_bytes().to_vec().into()
    }

    #[napi(factory)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        kyberpunk::kem::SecretKey::from_bytes(&bytes)
            .map(Self)
            .map_err(fail)
    }

    #[napi]
    pub fn public_key(&self) -> Result<KemPublicKey> {
        kyberpunk::kem::PublicKey::from_bytes(&self.0.public_key().to_bytes())
            .map(KemPublicKey)
            .map_err(fail)
    }
}

#[napi]
impl SigVerifyingKey {
    /// "mldsa65-ed25519" or "mldsa87".
    #[napi(getter)]
    pub fn suite(&self) -> &'static str {
        self.0.suite().name()
    }

    #[napi]
    pub fn to_bytes(&self) -> Buffer {
        self.0.to_bytes().into()
    }

    #[napi(factory)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        kyberpunk::sig::VerifyingKey::from_bytes(&bytes)
            .map(Self)
            .map_err(fail)
    }
}

#[napi]
impl SigSigningKey {
    #[napi(factory)]
    pub fn generate(suite: String) -> Result<Self> {
        let suite =
            kyberpunk::sig::Suite::from_name(&suite).ok_or_else(|| unknown_suite(&suite))?;
        kyberpunk::sig::generate_keypair_with(suite)
            .map(|(_, sk)| Self(sk))
            .map_err(fail)
    }

    /// Serialised signing key (two seeds). Keep it short-lived.
    #[napi]
    pub fn to_bytes(&self) -> Buffer {
        self.0.to_bytes().to_vec().into()
    }

    #[napi(factory)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        kyberpunk::sig::SigningKey::from_bytes(&bytes)
            .map(Self)
            .map_err(fail)
    }

    #[napi]
    pub fn verifying_key(&self) -> SigVerifyingKey {
        SigVerifyingKey(self.0.verifying_key())
    }
}

#[napi]
pub fn kem_seal(public_key: &KemPublicKey, plaintext: Buffer, aad: Buffer) -> Result<Buffer> {
    kyberpunk::kem::seal(&public_key.0, &plaintext, &aad)
        .map(Into::into)
        .map_err(fail)
}

#[napi]
pub fn kem_open(secret_key: &KemSecretKey, ciphertext: Buffer, aad: Buffer) -> Result<Buffer> {
    kyberpunk::kem::open(&secret_key.0, &ciphertext, &aad)
        .map(Into::into)
        .map_err(fail)
}

#[napi]
pub fn sig_sign(signing_key: &SigSigningKey, message: Buffer) -> Result<Buffer> {
    kyberpunk::sig::sign(&signing_key.0, &message)
        .map(Into::into)
        .map_err(fail)
}

#[napi]
pub fn sig_verify(
    verifying_key: &SigVerifyingKey,
    message: Buffer,
    signature: Buffer,
) -> Result<()> {
    kyberpunk::sig::verify(&verifying_key.0, &message, &signature).map_err(fail)
}
