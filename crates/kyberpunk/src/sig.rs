//! Composite signatures: ML-DSA-65 + Ed25519. Both must verify.
//!
//! Replaces RSA-PSS, ECDSA and plain Ed25519. Both components sign
//! `M' = LABEL || message`, so a composite signature can't be split into a
//! valid standalone signature over the raw message.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::Zeroizing;

use crate::{Error, format};

const ID_VERIFYING: u8 = 0x11;
const ID_SIGNING: u8 = 0x12;
const ID_SIGNATURE: u8 = 0x13;
const LABEL: &[u8] = b"kyberpunk/v1/mldsa65-ed25519";

const MLDSA_PK_LEN: usize = 1952;
const MLDSA_SIG_LEN: usize = 3309;
const ED_PK_LEN: usize = 32;
const ED_SIG_LEN: usize = 64;
const SEED_LEN: usize = 32;

pub struct VerifyingKey {
    mldsa: Vec<u8>,
    ed: [u8; ED_PK_LEN],
}

/// Stored as two 32-byte seeds; aws-lc-rs wipes the expanded keys on drop.
pub struct SigningKey {
    mldsa_seed: Zeroizing<[u8; SEED_LEN]>,
    ed_seed: Zeroizing<[u8; SEED_LEN]>,
    mldsa: PqdsaKeyPair,
    ed: Ed25519KeyPair,
}

pub fn generate_keypair() -> Result<(VerifyingKey, SigningKey), Error> {
    let mut seeds = Zeroizing::new([0u8; 2 * SEED_LEN]);
    SystemRandom::new().fill(&mut *seeds)?;
    let sk = SigningKey::from_seeds(&seeds[..SEED_LEN], &seeds[SEED_LEN..])?;
    Ok((sk.verifying_key(), sk))
}

impl SigningKey {
    fn from_seeds(mldsa_seed: &[u8], ed_seed: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            mldsa: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, mldsa_seed)?,
            ed: Ed25519KeyPair::from_seed_unchecked(ed_seed)?,
            mldsa_seed: Zeroizing::new(mldsa_seed.try_into().map_err(|_| Error)?),
            ed_seed: Zeroizing::new(ed_seed.try_into().map_err(|_| Error)?),
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            mldsa: self.mldsa.public_key().as_ref().to_vec(),
            ed: self
                .ed
                .public_key()
                .as_ref()
                .try_into()
                .expect("Ed25519 pk is 32 bytes"),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &format::header(ID_SIGNING)[..],
                &*self.mldsa_seed,
                &*self.ed_seed,
            ]
            .concat(),
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let body = format::body(bytes, ID_SIGNING)?;
        if body.len() != 2 * SEED_LEN {
            return Err(Error);
        }
        Self::from_seeds(&body[..SEED_LEN], &body[SEED_LEN..])
    }
}

impl VerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&format::header(ID_VERIFYING)[..], &self.mldsa, &self.ed].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let body = format::body(bytes, ID_VERIFYING)?;
        if body.len() != MLDSA_PK_LEN + ED_PK_LEN {
            return Err(Error);
        }
        let (mldsa, ed) = body.split_at(MLDSA_PK_LEN);
        Ok(Self {
            mldsa: mldsa.to_vec(),
            ed: ed.try_into().map_err(|_| Error)?,
        })
    }
}

pub fn sign(sk: &SigningKey, message: &[u8]) -> Result<Vec<u8>, Error> {
    let m = [LABEL, message].concat();
    let mut mldsa = vec![0u8; MLDSA_SIG_LEN];
    sk.mldsa.sign(&m, &mut mldsa)?;
    let ed = sk.ed.try_sign(&m)?;
    Ok([&format::header(ID_SIGNATURE)[..], &mldsa, ed.as_ref()].concat())
}

pub fn verify(vk: &VerifyingKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let body = format::body(signature, ID_SIGNATURE)?;
    if body.len() != MLDSA_SIG_LEN + ED_SIG_LEN {
        return Err(Error);
    }
    let (mldsa, ed) = body.split_at(MLDSA_SIG_LEN);
    let m = [LABEL, message].concat();
    let ok_m = UnparsedPublicKey::new(&ML_DSA_65, &vk.mldsa)
        .verify(&m, mldsa)
        .is_ok();
    let ok_e = UnparsedPublicKey::new(&ED25519, &vk.ed)
        .verify(&m, ed)
        .is_ok();
    if ok_m && ok_e { Ok(()) } else { Err(Error) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_tamper() {
        let (vk, sk) = generate_keypair().unwrap();
        let s = sign(&sk, b"msg").unwrap();
        verify(&vk, b"msg", &s).unwrap();
        assert!(verify(&vk, b"msh", &s).is_err());
        for i in [3, 4, 100, 4 + MLDSA_SIG_LEN + 1, s.len() - 1] {
            let mut bad = s.clone();
            bad[i] ^= 1;
            assert!(verify(&vk, b"msg", &bad).is_err(), "flip at {i}");
        }
        let (other, _) = generate_keypair().unwrap();
        assert!(verify(&other, b"msg", &s).is_err());
    }

    #[test]
    fn keys_serialize() {
        let (vk, sk) = generate_keypair().unwrap();
        let sk2 = SigningKey::from_bytes(&sk.to_bytes()).unwrap();
        let vk2 = VerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
        assert_eq!(sk2.verifying_key().to_bytes(), vk.to_bytes());
        verify(&vk2, b"x", &sign(&sk2, b"x").unwrap()).unwrap();
        assert!(VerifyingKey::from_bytes(&sk.to_bytes()).is_err());
        assert!(crate::kem::PublicKey::from_bytes(&vk.to_bytes()).is_err());
    }
}
