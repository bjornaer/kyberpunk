//! Signatures. Two suites, picked at key generation; keys and signatures
//! carry the suite in their format id.
//!
//! - `MlDsa65Ed25519` (default): composite, both must verify. Both components
//!   sign `M' = LABEL || message`, so a composite signature can't be split into
//!   a valid standalone signature over the raw message.
//! - `MlDsa87`: plain FIPS 204 ML-DSA-87 over the message (empty context), the
//!   CNSA 2.0 parameter set. After the 4-byte header, keys and signatures are
//!   standard ML-DSA-87 encodings, so other FIPS 204 implementations verify them.
//!
//! Replaces RSA-PSS, ECDSA and plain Ed25519.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, UnparsedPublicKey,
};
use zeroize::Zeroizing;

use crate::{Error, format};

const ED_PK_LEN: usize = 32;
const ED_SIG_LEN: usize = 64;
const SEED_LEN: usize = 32;

/// Algorithm suite of a key pair. More suites will be added (standard
/// formats once their RFCs are published), so match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suite {
    /// ML-DSA-65 + Ed25519 composite. The default.
    MlDsa65Ed25519,
    /// ML-DSA-87 alone: the CNSA 2.0 parameter set.
    MlDsa87,
}

struct Params {
    id_verifying: u8,
    id_signing: u8,
    id_signature: u8,
    /// Message prefix; empty for plain ML-DSA.
    label: &'static [u8],
    signing: &'static PqdsaSigningAlgorithm,
    verifying: &'static PqdsaVerificationAlgorithm,
    pk_len: usize,
    sig_len: usize,
    ed25519: bool,
}

const COMPOSITE: Params = Params {
    id_verifying: 0x11,
    id_signing: 0x12,
    id_signature: 0x13,
    label: b"kyberpunk/v1/mldsa65-ed25519",
    signing: &ML_DSA_65_SIGNING,
    verifying: &ML_DSA_65,
    pk_len: 1952,
    sig_len: 3309,
    ed25519: true,
};

const CNSA: Params = Params {
    id_verifying: 0x14,
    id_signing: 0x15,
    id_signature: 0x16,
    label: b"",
    signing: &ML_DSA_87_SIGNING,
    verifying: &ML_DSA_87,
    pk_len: 2592,
    sig_len: 4627,
    ed25519: false,
};

impl Suite {
    /// Every suite, in a fixed order: new suites are appended, never inserted.
    pub const ALL: &'static [Suite] = &[Suite::MlDsa65Ed25519, Suite::MlDsa87];

    /// Stable name, as used by the bindings: `mldsa65-ed25519`, `mldsa87`.
    pub fn name(self) -> &'static str {
        match self {
            Suite::MlDsa65Ed25519 => "mldsa65-ed25519",
            Suite::MlDsa87 => "mldsa87",
        }
    }

    pub fn from_name(name: &str) -> Option<Suite> {
        Suite::ALL.iter().copied().find(|s| s.name() == name)
    }

    /// Signature length, header included.
    pub fn signature_len(self) -> usize {
        let p = self.params();
        format::HEADER_LEN + p.sig_len + if p.ed25519 { ED_SIG_LEN } else { 0 }
    }

    /// Every algorithm in the suite is FIPS-approved. True for both current
    /// suites: ML-DSA (FIPS 204) and Ed25519 (FIPS 186-5).
    pub fn fips_approved(self) -> bool {
        true
    }

    fn params(self) -> &'static Params {
        match self {
            Suite::MlDsa65Ed25519 => &COMPOSITE,
            Suite::MlDsa87 => &CNSA,
        }
    }

    fn of(bytes: &[u8], id: fn(&Params) -> u8) -> Result<Suite, Error> {
        let got = *bytes.get(format::HEADER_LEN - 1).ok_or(Error)?;
        Suite::ALL
            .iter()
            .copied()
            .find(|s| id(s.params()) == got)
            .ok_or(Error)
    }
}

pub struct VerifyingKey {
    suite: Suite,
    mldsa: Vec<u8>,
    ed: Option<[u8; ED_PK_LEN]>,
}

/// Stored as 32-byte seeds; aws-lc-rs wipes the expanded keys on drop.
pub struct SigningKey {
    suite: Suite,
    mldsa_seed: Zeroizing<[u8; SEED_LEN]>,
    ed_seed: Option<Zeroizing<[u8; SEED_LEN]>>,
    mldsa: PqdsaKeyPair,
    ed: Option<Ed25519KeyPair>,
}

/// A key pair of the default suite, ML-DSA-65 + Ed25519.
pub fn generate_keypair() -> Result<(VerifyingKey, SigningKey), Error> {
    generate_keypair_with(Suite::MlDsa65Ed25519)
}

pub fn generate_keypair_with(suite: Suite) -> Result<(VerifyingKey, SigningKey), Error> {
    let mut seeds = Zeroizing::new([0u8; 2 * SEED_LEN]);
    SystemRandom::new().fill(&mut *seeds)?;
    let ed = suite.params().ed25519.then(|| &seeds[SEED_LEN..]);
    let sk = SigningKey::from_seeds(suite, &seeds[..SEED_LEN], ed)?;
    Ok((sk.verifying_key(), sk))
}

fn seed(s: &[u8]) -> Result<Zeroizing<[u8; SEED_LEN]>, Error> {
    Ok(Zeroizing::new(s.try_into().map_err(|_| Error)?))
}

impl SigningKey {
    fn from_seeds(suite: Suite, mldsa_seed: &[u8], ed_seed: Option<&[u8]>) -> Result<Self, Error> {
        Ok(Self {
            suite,
            mldsa: PqdsaKeyPair::from_seed(suite.params().signing, mldsa_seed)?,
            ed: ed_seed
                .map(Ed25519KeyPair::from_seed_unchecked)
                .transpose()?,
            mldsa_seed: seed(mldsa_seed)?,
            ed_seed: ed_seed.map(seed).transpose()?,
        })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            suite: self.suite,
            mldsa: self.mldsa.public_key().as_ref().to_vec(),
            ed: self.ed.as_ref().map(|ed| {
                ed.public_key()
                    .as_ref()
                    .try_into()
                    .expect("Ed25519 pk is 32 bytes")
            }),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &format::header(self.suite.params().id_signing)[..],
                &*self.mldsa_seed,
                self.ed_seed.as_ref().map_or(&[], |s| &s[..]),
            ]
            .concat(),
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let suite = Suite::of(bytes, |p| p.id_signing)?;
        let p = suite.params();
        let body = format::body(bytes, p.id_signing)?;
        let n = if p.ed25519 { 2 } else { 1 };
        if body.len() != n * SEED_LEN {
            return Err(Error);
        }
        let (mldsa, ed) = body.split_at(SEED_LEN);
        Self::from_seeds(suite, mldsa, p.ed25519.then_some(ed))
    }
}

impl VerifyingKey {
    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &format::header(self.suite.params().id_verifying)[..],
            &self.mldsa,
            self.ed.as_ref().map_or(&[], |e| &e[..]),
        ]
        .concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let suite = Suite::of(bytes, |p| p.id_verifying)?;
        let p = suite.params();
        let body = format::body(bytes, p.id_verifying)?;
        let ed_len = if p.ed25519 { ED_PK_LEN } else { 0 };
        if body.len() != p.pk_len + ed_len {
            return Err(Error);
        }
        let (mldsa, ed) = body.split_at(p.pk_len);
        Ok(Self {
            suite,
            mldsa: mldsa.to_vec(),
            ed: p
                .ed25519
                .then(|| ed.try_into().map_err(|_| Error))
                .transpose()?,
        })
    }
}

pub fn sign(sk: &SigningKey, message: &[u8]) -> Result<Vec<u8>, Error> {
    let p = sk.suite.params();
    let m = [p.label, message].concat();
    let mut out = format::header(p.id_signature).to_vec();
    let mut mldsa = vec![0u8; p.sig_len];
    sk.mldsa.sign(&m, &mut mldsa)?;
    out.extend_from_slice(&mldsa);
    if let Some(ed) = &sk.ed {
        out.extend_from_slice(ed.try_sign(&m)?.as_ref());
    }
    Ok(out)
}

pub fn verify(vk: &VerifyingKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let p = vk.suite.params();
    let body = format::body(signature, p.id_signature)?;
    if signature.len() != vk.suite.signature_len() {
        return Err(Error);
    }
    let (mldsa, ed) = body.split_at(p.sig_len);
    let m = [p.label, message].concat();
    let ok_m = UnparsedPublicKey::new(p.verifying, &vk.mldsa)
        .verify(&m, mldsa)
        .is_ok();
    let ok_e = vk
        .ed
        .as_ref()
        .is_none_or(|pk| UnparsedPublicKey::new(&ED25519, pk).verify(&m, ed).is_ok());
    if ok_m && ok_e { Ok(()) } else { Err(Error) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_tamper() {
        for &suite in Suite::ALL {
            let (vk, sk) = generate_keypair_with(suite).unwrap();
            let s = sign(&sk, b"msg").unwrap();
            assert_eq!(s.len(), suite.signature_len());
            verify(&vk, b"msg", &s).unwrap();
            assert!(verify(&vk, b"msh", &s).is_err());
            let p = suite.params();
            for i in [3, 4, 100, 4 + p.sig_len - 1, s.len() - 1] {
                let mut bad = s.clone();
                bad[i] ^= 1;
                assert!(verify(&vk, b"msg", &bad).is_err(), "{suite:?} flip at {i}");
            }
            let (other, _) = generate_keypair_with(suite).unwrap();
            assert!(verify(&other, b"msg", &s).is_err());
        }
    }

    #[test]
    fn suites_do_not_mix() {
        let (vk65, sk65) = generate_keypair().unwrap();
        let (vk87, sk87) = generate_keypair_with(Suite::MlDsa87).unwrap();
        assert_eq!(vk87.suite(), Suite::MlDsa87);
        assert!(verify(&vk87, b"m", &sign(&sk65, b"m").unwrap()).is_err());
        assert!(verify(&vk65, b"m", &sign(&sk87, b"m").unwrap()).is_err());
        assert_eq!(Suite::from_name("mldsa87"), Some(Suite::MlDsa87));
    }

    /// ML-DSA-87 signatures are plain FIPS 204: the backend verifies the body directly.
    #[test]
    fn mldsa87_is_plain_fips204() {
        let (vk, sk) = generate_keypair_with(Suite::MlDsa87).unwrap();
        let s = sign(&sk, b"plain").unwrap();
        UnparsedPublicKey::new(&ML_DSA_87, &vk.to_bytes()[4..])
            .verify(b"plain", &s[4..])
            .unwrap();
    }

    #[test]
    fn keys_serialize() {
        for &suite in Suite::ALL {
            let (vk, sk) = generate_keypair_with(suite).unwrap();
            let sk2 = SigningKey::from_bytes(&sk.to_bytes()).unwrap();
            let vk2 = VerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
            assert_eq!(sk2.suite(), suite);
            assert_eq!(sk2.verifying_key().to_bytes(), vk.to_bytes());
            verify(&vk2, b"x", &sign(&sk2, b"x").unwrap()).unwrap();
            assert!(VerifyingKey::from_bytes(&sk.to_bytes()).is_err());
            assert!(crate::kem::PublicKey::from_bytes(&vk.to_bytes()).is_err());
        }
    }
}
