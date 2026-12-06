//! Kyberpunk: hybrid post-quantum `seal`/`open` and `sign`/`verify`.
//!
//! PRE-AUDIT. Wire formats are experimental and versioned (see `docs/FORMAT.md`).
//! All primitives come from aws-lc-rs; this crate only composes and encodes.

pub mod kem;
pub mod sig;

/// True when this build uses the AWS-LC-FIPS module (`--features fips`) and
/// the module reports that it is in FIPS mode. Only FIPS-approved suites are
/// usable then (`kem::Suite::fips_approved`, `sig::Suite::fips_approved`).
pub fn fips() -> bool {
    cfg!(feature = "fips") && aws_lc_rs::try_fips_mode().is_ok()
}

/// Opaque error: never says *why* an operation failed, to avoid oracles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("kyberpunk: operation failed")
    }
}

impl std::error::Error for Error {}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Error
    }
}

impl From<aws_lc_rs::error::KeyRejected> for Error {
    fn from(_: aws_lc_rs::error::KeyRejected) -> Self {
        Error
    }
}

/// Every serialized object starts with `b"KP" || version || id`.
pub(crate) mod format {
    pub const VERSION: u8 = 1;
    pub const HEADER_LEN: usize = 4;

    pub fn header(id: u8) -> [u8; HEADER_LEN] {
        [b'K', b'P', VERSION, id]
    }

    /// Strips and checks the header, returning the body.
    pub fn body(bytes: &[u8], id: u8) -> Result<&[u8], crate::Error> {
        match bytes.split_first_chunk::<HEADER_LEN>() {
            Some((h, rest)) if *h == header(id) => Ok(rest),
            _ => Err(crate::Error),
        }
    }
}
