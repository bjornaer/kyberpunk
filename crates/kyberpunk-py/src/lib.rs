//! Python bindings: `kyberpunk._native`. Thin wrappers only; all logic lives
//! in the `kyberpunk` crate. Re-exported by `python/kyberpunk/{kem,sig}.py`.

use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(
    kyberpunk,
    KyberpunkError,
    PyException,
    "Operation failed. Deliberately says nothing more, to avoid oracles."
);

fn err(_: kyberpunk::Error) -> PyErr {
    KyberpunkError::new_err("kyberpunk: operation failed")
}

#[pyclass(module = "kyberpunk.kem", name = "PublicKey", frozen)]
struct KemPublicKey(kyberpunk::kem::PublicKey);

#[pyclass(module = "kyberpunk.kem", name = "SecretKey", frozen)]
struct KemSecretKey(kyberpunk::kem::SecretKey);

#[pyclass(module = "kyberpunk.sig", name = "VerifyingKey", frozen)]
struct SigVerifyingKey(kyberpunk::sig::VerifyingKey);

#[pyclass(module = "kyberpunk.sig", name = "SigningKey", frozen)]
struct SigSigningKey(kyberpunk::sig::SigningKey);

#[pymethods]
impl KemPublicKey {
    /// Algorithm suite: "x25519-mlkem768" or "mlkem1024".
    #[getter]
    fn suite(&self) -> &'static str {
        self.0.suite().name()
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        kyberpunk::kem::PublicKey::from_bytes(data)
            .map(Self)
            .map_err(err)
    }
}

#[pymethods]
impl KemSecretKey {
    /// Serialised secret key. The returned `bytes` can't be wiped by Python;
    /// keep it short-lived.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        kyberpunk::kem::SecretKey::from_bytes(data)
            .map(Self)
            .map_err(err)
    }

    fn public_key(&self) -> PyResult<KemPublicKey> {
        kyberpunk::kem::PublicKey::from_bytes(&self.0.public_key().to_bytes())
            .map(KemPublicKey)
            .map_err(err)
    }
}

#[pymethods]
impl SigVerifyingKey {
    /// Algorithm suite: "mldsa65-ed25519" or "mldsa87".
    #[getter]
    fn suite(&self) -> &'static str {
        self.0.suite().name()
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        kyberpunk::sig::VerifyingKey::from_bytes(data)
            .map(Self)
            .map_err(err)
    }
}

#[pymethods]
impl SigSigningKey {
    /// Serialised signing key (two seeds). See `SecretKey.to_bytes`.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.0.to_bytes())
    }

    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        kyberpunk::sig::SigningKey::from_bytes(data)
            .map(Self)
            .map_err(err)
    }

    fn verifying_key(&self) -> SigVerifyingKey {
        SigVerifyingKey(self.0.verifying_key())
    }
}

fn unknown_suite(name: &str) -> PyErr {
    PyValueError::new_err(format!("unknown suite {name:?}"))
}

/// New key pair. `suite`: "x25519-mlkem768" (default, hybrid) or "mlkem1024"
/// (CNSA 2.0: ML-KEM-1024 and AES-256-GCM).
#[pyfunction]
#[pyo3(name = "generate_keypair", signature = (*, suite = "x25519-mlkem768"))]
fn kem_generate_keypair(suite: &str) -> PyResult<(KemPublicKey, KemSecretKey)> {
    let suite = kyberpunk::kem::Suite::from_name(suite).ok_or_else(|| unknown_suite(suite))?;
    let (pk, sk) = kyberpunk::kem::generate_keypair_with(suite).map_err(err)?;
    Ok((KemPublicKey(pk), KemSecretKey(sk)))
}

/// Encrypt `plaintext` to `public_key`. `aad` is authenticated, not encrypted,
/// and must be passed again, unchanged, to `open`.
#[pyfunction]
#[pyo3(signature = (public_key, plaintext, *, aad = b"".as_slice()))]
fn seal<'py>(
    py: Python<'py>,
    public_key: &KemPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ct = kyberpunk::kem::seal(&public_key.0, plaintext, aad).map_err(err)?;
    Ok(PyBytes::new(py, &ct))
}

/// Decrypt a `seal` output. Raises `KyberpunkError` if anything was altered.
#[pyfunction]
#[pyo3(signature = (secret_key, ciphertext, *, aad = b"".as_slice()))]
fn open<'py>(
    py: Python<'py>,
    secret_key: &KemSecretKey,
    ciphertext: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let pt = kyberpunk::kem::open(&secret_key.0, ciphertext, aad).map_err(err)?;
    Ok(PyBytes::new(py, &pt))
}

/// New key pair. `suite`: "mldsa65-ed25519" (default, composite) or
/// "mldsa87" (CNSA 2.0: plain ML-DSA-87).
#[pyfunction]
#[pyo3(name = "generate_keypair", signature = (*, suite = "mldsa65-ed25519"))]
fn sig_generate_keypair(suite: &str) -> PyResult<(SigVerifyingKey, SigSigningKey)> {
    let suite = kyberpunk::sig::Suite::from_name(suite).ok_or_else(|| unknown_suite(suite))?;
    let (vk, sk) = kyberpunk::sig::generate_keypair_with(suite).map_err(err)?;
    Ok((SigVerifyingKey(vk), SigSigningKey(sk)))
}

#[pyfunction]
fn sign<'py>(
    py: Python<'py>,
    signing_key: &SigSigningKey,
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let s = kyberpunk::sig::sign(&signing_key.0, message).map_err(err)?;
    Ok(PyBytes::new(py, &s))
}

/// Returns None if valid; raises `KyberpunkError` otherwise, so a forgotten
/// return value can't turn into an accepted signature.
#[pyfunction]
fn verify(verifying_key: &SigVerifyingKey, message: &[u8], signature: &[u8]) -> PyResult<()> {
    kyberpunk::sig::verify(&verifying_key.0, message, signature).map_err(err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("KyberpunkError", py.get_type::<KyberpunkError>())?;

    let kem = PyModule::new(py, "kem")?;
    kem.add_class::<KemPublicKey>()?;
    kem.add_class::<KemSecretKey>()?;
    kem.add_function(wrap_pyfunction!(kem_generate_keypair, &kem)?)?;
    kem.add_function(wrap_pyfunction!(seal, &kem)?)?;
    kem.add_function(wrap_pyfunction!(open, &kem)?)?;
    m.add_submodule(&kem)?;

    let sig = PyModule::new(py, "sig")?;
    sig.add_class::<SigVerifyingKey>()?;
    sig.add_class::<SigSigningKey>()?;
    sig.add_function(wrap_pyfunction!(sig_generate_keypair, &sig)?)?;
    sig.add_function(wrap_pyfunction!(sign, &sig)?)?;
    sig.add_function(wrap_pyfunction!(verify, &sig)?)?;
    m.add_submodule(&sig)?;
    Ok(())
}
