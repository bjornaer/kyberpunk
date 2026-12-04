//! Hybrid public-key encryption: X25519 + ML-KEM-768, then ChaCha20-Poly1305.
//!
//! Replaces RSA-OAEP and ECIES. The shared secret is the X-Wing combiner
//! `SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || LABEL)` with our
//! own label (keys are not generated from an X-Wing seed, so this is not wire
//! compatible with X-Wing). Each `seal` makes fresh encapsulations, so the AEAD
//! key is single-use and a fixed zero nonce is safe.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{SHA3_256, digest};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::Zeroizing;

use crate::{Error, format};

const ID_PUBLIC: u8 = 0x01;
const ID_SECRET: u8 = 0x02;
const ID_CIPHERTEXT: u8 = 0x03;
const LABEL: &[u8] = b"kyberpunk/v1/x25519-mlkem768";

const X_LEN: usize = 32;
const MLKEM_PK_LEN: usize = 1184;
const MLKEM_SK_LEN: usize = 2400;
const MLKEM_CT_LEN: usize = 1088;
const TAG_LEN: usize = 16;

pub struct PublicKey {
    x: [u8; X_LEN],
    mlkem: EncapsulationKey,
}

/// Secret material is held by aws-lc-rs, which wipes it on drop.
pub struct SecretKey {
    x: PrivateKey,
    mlkem: DecapsulationKey,
    public: PublicKey,
}

pub fn generate_keypair() -> Result<(PublicKey, SecretKey), Error> {
    let x = PrivateKey::generate(&X25519)?;
    let mlkem = DecapsulationKey::generate(&ML_KEM_768)?;
    let public = PublicKey::from_parts(&x, &mlkem)?;
    let pk = PublicKey::from_parts(&x, &mlkem)?;
    Ok((pk, SecretKey { x, mlkem, public }))
}

impl PublicKey {
    fn from_parts(x: &PrivateKey, mlkem: &DecapsulationKey) -> Result<Self, Error> {
        let xp = x.compute_public_key()?;
        Ok(Self {
            x: xp.as_ref().try_into().map_err(|_| Error)?,
            mlkem: mlkem.encapsulation_key()?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mlkem = self.mlkem.key_bytes().expect("ML-KEM key export");
        [&format::header(ID_PUBLIC)[..], &self.x, mlkem.as_ref()].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let body = format::body(bytes, ID_PUBLIC)?;
        if body.len() != X_LEN + MLKEM_PK_LEN {
            return Err(Error);
        }
        let (x, mlkem) = body.split_at(X_LEN);
        if !ek_modulus_ok(mlkem) {
            return Err(Error);
        }
        Ok(Self {
            x: x.try_into().map_err(|_| Error)?,
            mlkem: EncapsulationKey::new(&ML_KEM_768, mlkem)?,
        })
    }
}

/// FIPS 203 section 7.2 encapsulation-key check: every 12-bit coefficient
/// of the encoded vector must be below q = 3329. aws-lc-rs 1.19 runs this
/// check in `encapsulate`, not on import; we run it on import too so a bad key
/// fails when it is loaded, not on first use (NIST ACVP tcId 136-141, see
/// tests/kat.rs). Public data, so branching is fine.
fn ek_modulus_ok(ek: &[u8]) -> bool {
    const Q: u16 = 3329;
    ek[..MLKEM_PK_LEN - 32]
        .as_chunks::<3>()
        .0
        .iter()
        .all(|&[b0, b1, b2]| {
            let (b0, b1, b2) = (u16::from(b0), u16::from(b1), u16::from(b2));
            (b0 | (b1 & 0x0f) << 8) < Q && (b1 >> 4 | b2 << 4) < Q
        })
}

impl SecretKey {
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let x: Curve25519SeedBin = self.x.as_be_bytes().expect("X25519 key export");
        let mlkem = self.mlkem.key_bytes().expect("ML-KEM key export");
        Zeroizing::new([&format::header(ID_SECRET)[..], x.as_ref(), mlkem.as_ref()].concat())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let body = format::body(bytes, ID_SECRET)?;
        if body.len() != X_LEN + MLKEM_SK_LEN {
            return Err(Error);
        }
        let (x, mlkem) = body.split_at(X_LEN);
        // FIPS 203 dk = dk_pke(1152) || ek(1184) || H(ek)(32) || z(32). aws-lc-rs
        // can't derive ek from raw dk bytes, so slice it out and run the
        // FIPS 203 section 7.3 hash check.
        let ek = &mlkem[1152..1152 + MLKEM_PK_LEN];
        if digest(&SHA3_256, ek).as_ref() != &mlkem[1152 + MLKEM_PK_LEN..][..32] {
            return Err(Error);
        }
        let x = PrivateKey::from_private_key(&X25519, x)?;
        let xp = x.compute_public_key()?;
        let public = PublicKey {
            x: xp.as_ref().try_into().map_err(|_| Error)?,
            mlkem: EncapsulationKey::new(&ML_KEM_768, ek)?,
        };
        let mlkem = DecapsulationKey::new(&ML_KEM_768, mlkem)?;
        Ok(Self { x, mlkem, public })
    }
}

fn x25519(sk: &PrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    agreement::agree(sk, UnparsedPublicKey::new(&X25519, peer), Error, |ss| {
        Ok(Zeroizing::new(ss.to_vec()))
    })
}

fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Result<LessSafeKey, Error> {
    let input = Zeroizing::new([ss_m, ss_x, ct_x, pk_x, LABEL].concat());
    let key = Zeroizing::new(digest(&SHA3_256, &input).as_ref().to_vec());
    Ok(LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key)?))
}

/// Encrypts `plaintext` to `recipient`. `aad` is authenticated, not encrypted.
pub fn seal(recipient: &PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let eph = PrivateKey::generate(&X25519)?;
    let ct_x = eph.compute_public_key()?;
    let ss_x = x25519(&eph, &recipient.x)?;
    let (ct_m, ss_m) = recipient.mlkem.encapsulate()?;
    let key = combine(ss_m.as_ref(), &ss_x, ct_x.as_ref(), &recipient.x)?;

    let header = format::header(ID_CIPHERTEXT);
    let mut out = [&header[..], ct_x.as_ref(), ct_m.as_ref()].concat();
    let mut body = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0; 12]),
        Aad::from([&header[..], aad].concat()),
        &mut body,
    )?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypts a `seal` output. Fails if the ciphertext or `aad` was altered.
pub fn open(sk: &SecretKey, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let body = format::body(ciphertext, ID_CIPHERTEXT)?;
    if body.len() < X_LEN + MLKEM_CT_LEN + TAG_LEN {
        return Err(Error);
    }
    let (ct_x, rest) = body.split_at(X_LEN);
    let (ct_m, sealed) = rest.split_at(MLKEM_CT_LEN);
    let ss_x = x25519(&sk.x, ct_x)?;
    let ss_m = sk.mlkem.decapsulate(Ciphertext::from(ct_m))?;
    let key = combine(ss_m.as_ref(), &ss_x, ct_x, &sk.public.x)?;

    let mut buf = sealed.to_vec();
    let header = format::header(ID_CIPHERTEXT);
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::from([&header[..], aad].concat()),
            &mut buf,
        )?
        .len();
    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let (pk, sk) = generate_keypair().unwrap();
        let ct = seal(&pk, b"hello", b"ctx").unwrap();
        assert_eq!(open(&sk, &ct, b"ctx").unwrap(), b"hello");
        assert!(open(&sk, &ct, b"other").is_err());
        for i in [0, 3, 10, 40, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(open(&sk, &bad, b"ctx").is_err(), "flip at {i}");
        }
        assert!(open(&sk, &ct[..ct.len() - 1], b"ctx").is_err());
    }

    #[test]
    fn keys_serialize() {
        let (pk, sk) = generate_keypair().unwrap();
        let pk2 = PublicKey::from_bytes(&pk.to_bytes()).unwrap();
        let sk2 = SecretKey::from_bytes(&sk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key().to_bytes(), pk.to_bytes());
        let ct = seal(&pk2, b"", b"").unwrap();
        assert_eq!(open(&sk2, &ct, b"").unwrap(), b"");
        assert!(PublicKey::from_bytes(&sk.to_bytes()).is_err());
        assert!(SecretKey::from_bytes(&pk.to_bytes()).is_err());
        let mut bad = sk.to_bytes();
        bad[4 + 32 + 1152 + 5] ^= 1; // inside embedded ek: hash check must catch it
        assert!(SecretKey::from_bytes(&bad).is_err());
    }
}
