//! Public-key encryption. Two suites, picked at key generation; keys,
//! ciphertexts and `seal`/`open` carry the suite in their format id.
//!
//! - `X25519MlKem768` (default): X25519 + ML-KEM-768, then ChaCha20-Poly1305.
//!   The shared secret is the X-Wing combiner
//!   `SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || LABEL)` with
//!   our own label (keys are not generated from an X-Wing seed, so this is not
//!   wire compatible with X-Wing).
//! - `MlKem1024`: ML-KEM-1024 alone, a SHA-384 one-step KDF (SP 800-56C) and
//!   AES-256-GCM: only CNSA 2.0 algorithms, and every step FIPS-approved. The
//!   AES-GCM nonce is generated inside the crypto module and sent with the
//!   ciphertext (id 0x07), as FIPS 140-3 requires for GCM; ciphertexts with
//!   the zero nonce (id 0x06, written by 0.2.0) still open.
//!
//! Replaces RSA-OAEP and ECIES. Each `seal` makes fresh encapsulations, so the
//! AEAD key is single-use and the hybrid suite's fixed zero nonce is safe.
//!
//! FIPS builds (`--features fips`) refuse the hybrid suite: X25519 and
//! ChaCha20-Poly1305 are not FIPS-approved. See `Suite::fips_approved`.

use aws_lc_rs::aead::{
    AES_256_GCM, Aad, Algorithm as Aead, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce,
    RandomizedNonceKey, UnboundKey,
};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{SHA3_256, SHA384, digest};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{
    Algorithm, AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024,
};
use zeroize::Zeroizing;

use crate::{Error, format};

const X_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Algorithm suite of a key pair. More suites will be added (standard
/// formats once their RFCs are published), so match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suite {
    /// X25519 + ML-KEM-768, ChaCha20-Poly1305. The default.
    X25519MlKem768,
    /// ML-KEM-1024, SHA-384, AES-256-GCM: the CNSA 2.0 parameter set.
    MlKem1024,
}

struct Params {
    id_public: u8,
    id_secret: u8,
    /// Ciphertext id written by `seal`.
    id_ciphertext: u8,
    /// Older zero-nonce ciphertext id that `open` still reads.
    id_ciphertext_zero_nonce: Option<u8>,
    /// The AEAD nonce comes from the module and travels in the ciphertext.
    module_nonce: bool,
    label: &'static [u8],
    mlkem: &'static Algorithm<AlgorithmId>,
    pk_len: usize,
    sk_len: usize,
    ct_len: usize,
    x25519: bool,
    aead: &'static Aead,
}

const HYBRID: Params = Params {
    id_public: 0x01,
    id_secret: 0x02,
    id_ciphertext: 0x03,
    id_ciphertext_zero_nonce: None,
    module_nonce: false,
    label: b"kyberpunk/v1/x25519-mlkem768",
    mlkem: &ML_KEM_768,
    pk_len: 1184,
    sk_len: 2400,
    ct_len: 1088,
    x25519: true,
    aead: &CHACHA20_POLY1305,
};

const CNSA: Params = Params {
    id_public: 0x04,
    id_secret: 0x05,
    id_ciphertext: 0x07,
    id_ciphertext_zero_nonce: Some(0x06),
    module_nonce: true,
    label: b"kyberpunk/v1/mlkem1024",
    mlkem: &ML_KEM_1024,
    pk_len: 1568,
    sk_len: 3168,
    ct_len: 1568,
    x25519: false,
    aead: &AES_256_GCM,
};

impl Suite {
    /// Every suite, in a fixed order: new suites are appended, never inserted.
    pub const ALL: &'static [Suite] = &[Suite::X25519MlKem768, Suite::MlKem1024];

    /// Stable name, as used by the bindings: `x25519-mlkem768`, `mlkem1024`.
    pub fn name(self) -> &'static str {
        match self {
            Suite::X25519MlKem768 => "x25519-mlkem768",
            Suite::MlKem1024 => "mlkem1024",
        }
    }

    pub fn from_name(name: &str) -> Option<Suite> {
        Suite::ALL.iter().copied().find(|s| s.name() == name)
    }

    /// Ciphertext length minus plaintext length, for what `seal` writes.
    pub fn overhead(self) -> usize {
        let p = self.params();
        format::HEADER_LEN
            + if p.x25519 { X_LEN } else { 0 }
            + p.ct_len
            + if p.module_nonce { NONCE_LEN } else { 0 }
            + TAG_LEN
    }

    /// Every algorithm in the suite is FIPS-approved: `MlKem1024` yes;
    /// `X25519MlKem768` no (X25519, ChaCha20-Poly1305). FIPS builds refuse
    /// suites that are not.
    pub fn fips_approved(self) -> bool {
        !self.params().x25519
    }

    /// In FIPS builds, an error for suites that are not FIPS-approved.
    fn usable(self) -> Result<Self, Error> {
        if cfg!(feature = "fips") && !self.fips_approved() {
            return Err(Error);
        }
        Ok(self)
    }

    fn params(self) -> &'static Params {
        match self {
            Suite::X25519MlKem768 => &HYBRID,
            Suite::MlKem1024 => &CNSA,
        }
    }

    /// The suite whose `id` field matches the header of `bytes`.
    fn of(bytes: &[u8], id: fn(&Params) -> u8) -> Result<Suite, Error> {
        let got = *bytes.get(format::HEADER_LEN - 1).ok_or(Error)?;
        Suite::ALL
            .iter()
            .copied()
            .find(|s| id(s.params()) == got)
            .ok_or(Error)
    }
}

pub struct PublicKey {
    suite: Suite,
    x: Option<[u8; X_LEN]>,
    mlkem: EncapsulationKey,
}

/// Secret material is held by aws-lc-rs, which wipes it on drop.
pub struct SecretKey {
    x: Option<PrivateKey>,
    mlkem: DecapsulationKey,
    public: PublicKey,
}

/// A key pair of the default suite, X25519 + ML-KEM-768. FIPS builds refuse
/// it; use `generate_keypair_with(Suite::MlKem1024)` there.
pub fn generate_keypair() -> Result<(PublicKey, SecretKey), Error> {
    generate_keypair_with(Suite::X25519MlKem768)
}

pub fn generate_keypair_with(suite: Suite) -> Result<(PublicKey, SecretKey), Error> {
    let p = suite.usable()?.params();
    let x = p
        .x25519
        .then(|| PrivateKey::generate(&X25519))
        .transpose()?;
    let mlkem = DecapsulationKey::generate(p.mlkem)?;
    let public = PublicKey::from_parts(suite, x.as_ref(), &mlkem)?;
    let pk = PublicKey::from_parts(suite, x.as_ref(), &mlkem)?;
    Ok((pk, SecretKey { x, mlkem, public }))
}

fn x_public(x: &PrivateKey) -> Result<[u8; X_LEN], Error> {
    x.compute_public_key()?
        .as_ref()
        .try_into()
        .map_err(|_| Error)
}

impl PublicKey {
    fn from_parts(
        suite: Suite,
        x: Option<&PrivateKey>,
        mlkem: &DecapsulationKey,
    ) -> Result<Self, Error> {
        Ok(Self {
            suite,
            x: x.map(x_public).transpose()?,
            mlkem: mlkem.encapsulation_key()?,
        })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mlkem = self.mlkem.key_bytes().expect("ML-KEM key export");
        let x: &[u8] = self.x.as_ref().map_or(&[], |x| x);
        [
            &format::header(self.suite.params().id_public)[..],
            x,
            mlkem.as_ref(),
        ]
        .concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let suite = Suite::of(bytes, |p| p.id_public)?.usable()?;
        let p = suite.params();
        let body = format::body(bytes, p.id_public)?;
        let x_len = if p.x25519 { X_LEN } else { 0 };
        if body.len() != x_len + p.pk_len {
            return Err(Error);
        }
        let (x, mlkem) = body.split_at(x_len);
        if !ek_modulus_ok(mlkem) {
            return Err(Error);
        }
        Ok(Self {
            suite,
            x: p.x25519
                .then(|| x.try_into().map_err(|_| Error))
                .transpose()?,
            mlkem: EncapsulationKey::new(p.mlkem, mlkem)?,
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
    ek[..ek.len() - 32]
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
        let x: Option<Curve25519SeedBin> = self
            .x
            .as_ref()
            .map(|x| x.as_be_bytes().expect("X25519 key export"));
        let mlkem = self.mlkem.key_bytes().expect("ML-KEM key export");
        Zeroizing::new(
            [
                &format::header(self.public.suite.params().id_secret)[..],
                x.as_ref().map_or(&[], |x| x.as_ref()),
                mlkem.as_ref(),
            ]
            .concat(),
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let suite = Suite::of(bytes, |p| p.id_secret)?.usable()?;
        let p = suite.params();
        let body = format::body(bytes, p.id_secret)?;
        let x_len = if p.x25519 { X_LEN } else { 0 };
        if body.len() != x_len + p.sk_len {
            return Err(Error);
        }
        let (x, mlkem) = body.split_at(x_len);
        // FIPS 203 dk = dk_pke || ek || H(ek)(32) || z(32). aws-lc-rs can't
        // derive ek from raw dk bytes, so slice it out and run the FIPS 203
        // section 7.3 hash check.
        let dk_pke = p.sk_len - p.pk_len - 64;
        let ek = &mlkem[dk_pke..dk_pke + p.pk_len];
        if digest(&SHA3_256, ek).as_ref() != &mlkem[dk_pke + p.pk_len..][..32] {
            return Err(Error);
        }
        let x = p
            .x25519
            .then(|| PrivateKey::from_private_key(&X25519, x))
            .transpose()?;
        let public = PublicKey {
            suite,
            x: x.as_ref().map(x_public).transpose()?,
            mlkem: EncapsulationKey::new(p.mlkem, ek)?,
        };
        let mlkem = DecapsulationKey::new(p.mlkem, mlkem)?;
        Ok(Self { x, mlkem, public })
    }
}

fn x25519(sk: &PrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    agreement::agree(sk, UnparsedPublicKey::new(&X25519, peer), Error, |ss| {
        Ok(Zeroizing::new(ss.to_vec()))
    })
}

/// AEAD key from the KEM outputs. `x` is (ss_x25519, ct_x25519, pk_x25519)
/// for the hybrid suite.
fn derive(p: &Params, ss_m: &[u8], x: Option<(&[u8], &[u8], &[u8])>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match x {
        Some((ss_x, ct_x, pk_x)) => {
            let input = Zeroizing::new([ss_m, ss_x, ct_x, pk_x, p.label].concat());
            digest(&SHA3_256, &input).as_ref().to_vec()
        }
        // SP 800-56C one-step KDF: SHA-384(counter=1 || Z || FixedInfo), first 256 bits.
        None => {
            let input = Zeroizing::new([&[0, 0, 0, 1][..], ss_m, p.label].concat());
            digest(&SHA384, &input).as_ref()[..32].to_vec()
        }
    })
}

/// Encrypts `plaintext` to `recipient`. `aad` is authenticated, not encrypted.
pub fn seal(recipient: &PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let p = recipient.suite.params();
    let header = format::header(p.id_ciphertext);
    let (ct_m, ss_m) = recipient.mlkem.encapsulate()?;
    let mut out = header.to_vec();
    let key = match &recipient.x {
        Some(pk_x) => {
            let eph = PrivateKey::generate(&X25519)?;
            let ct_x = eph.compute_public_key()?;
            let ss_x = x25519(&eph, pk_x)?;
            out.extend_from_slice(ct_x.as_ref());
            derive(p, ss_m.as_ref(), Some((&ss_x, ct_x.as_ref(), pk_x)))
        }
        None => derive(p, ss_m.as_ref(), None),
    };
    out.extend_from_slice(ct_m.as_ref());
    let mut body = plaintext.to_vec();
    let aad = Aad::from([&header[..], aad].concat());
    if p.module_nonce {
        let nonce =
            RandomizedNonceKey::new(p.aead, &key)?.seal_in_place_append_tag(aad, &mut body)?;
        out.extend_from_slice(nonce.as_ref());
    } else {
        LessSafeKey::new(UnboundKey::new(p.aead, &key)?).seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; NONCE_LEN]),
            aad,
            &mut body,
        )?;
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypts a `seal` output. Fails if the ciphertext or `aad` was altered, or
/// was made for a key of another suite.
pub fn open(sk: &SecretKey, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let p = sk.public.suite.params();
    let id = *ciphertext.get(format::HEADER_LEN - 1).ok_or(Error)?;
    let nonce_len = match id {
        _ if id == p.id_ciphertext && p.module_nonce => NONCE_LEN,
        _ if id == p.id_ciphertext || Some(id) == p.id_ciphertext_zero_nonce => 0,
        _ => return Err(Error),
    };
    let body = format::body(ciphertext, id)?;
    let x_len = if p.x25519 { X_LEN } else { 0 };
    if body.len() < x_len + p.ct_len + nonce_len + TAG_LEN {
        return Err(Error);
    }
    let (ct_x, rest) = body.split_at(x_len);
    let (ct_m, rest) = rest.split_at(p.ct_len);
    let (nonce, sealed) = rest.split_at(nonce_len);
    let mut n = [0; NONCE_LEN];
    n[..nonce_len].copy_from_slice(nonce);
    let ss_m = sk.mlkem.decapsulate(Ciphertext::from(ct_m))?;
    let key = match (&sk.x, &sk.public.x) {
        (Some(x), Some(pk_x)) => {
            let ss_x = x25519(x, ct_x)?;
            derive(p, ss_m.as_ref(), Some((&ss_x, ct_x, pk_x)))
        }
        _ => derive(p, ss_m.as_ref(), None),
    };

    let mut buf = sealed.to_vec();
    let header = format::header(id);
    let len = LessSafeKey::new(UnboundKey::new(p.aead, &key)?)
        .open_in_place(
            Nonce::assume_unique_for_key(n),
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

    /// Suites this build can use (FIPS builds skip the hybrid one).
    fn suites() -> impl Iterator<Item = Suite> {
        Suite::ALL.iter().copied().filter(|s| s.usable().is_ok())
    }

    #[test]
    fn roundtrip_and_tamper() {
        for suite in suites() {
            let (pk, sk) = generate_keypair_with(suite).unwrap();
            let ct = seal(&pk, b"hello", b"ctx").unwrap();
            assert_eq!(ct.len(), 5 + suite.overhead());
            assert_eq!(open(&sk, &ct, b"ctx").unwrap(), b"hello");
            assert!(open(&sk, &ct, b"other").is_err());
            for i in [0, 3, 10, 40, ct.len() - 1] {
                let mut bad = ct.clone();
                bad[i] ^= 1;
                assert!(open(&sk, &bad, b"ctx").is_err(), "{suite:?} flip at {i}");
            }
            assert!(open(&sk, &ct[..ct.len() - 1], b"ctx").is_err());
        }
    }

    #[test]
    #[cfg(not(feature = "fips"))] // needs the hybrid suite
    fn suites_do_not_mix() {
        let (pk768, sk768) = generate_keypair().unwrap();
        let (pk1024, sk1024) = generate_keypair_with(Suite::MlKem1024).unwrap();
        assert_eq!(pk1024.suite(), Suite::MlKem1024);
        assert!(open(&sk1024, &seal(&pk768, b"x", b"").unwrap(), b"").is_err());
        assert!(open(&sk768, &seal(&pk1024, b"x", b"").unwrap(), b"").is_err());
        assert_eq!(Suite::from_name("mlkem1024"), Some(Suite::MlKem1024));
        assert_eq!(Suite::from_name("rsa"), None);
        // ML-KEM-1024 writes 0x07 (module nonce); relabelling it as the older
        // zero-nonce 0x06 must not open.
        let mut ct = seal(&pk1024, b"x", b"").unwrap();
        assert_eq!((ct[3], ct.len()), (0x07, 1 + Suite::MlKem1024.overhead()));
        ct[3] = 0x06;
        assert!(open(&sk1024, &ct, b"").is_err());
    }

    #[test]
    fn keys_serialize() {
        for suite in suites() {
            let (pk, sk) = generate_keypair_with(suite).unwrap();
            let pk2 = PublicKey::from_bytes(&pk.to_bytes()).unwrap();
            let sk2 = SecretKey::from_bytes(&sk.to_bytes()).unwrap();
            assert_eq!(pk2.suite(), suite);
            assert_eq!(sk2.public_key().to_bytes(), pk.to_bytes());
            let ct = seal(&pk2, b"", b"").unwrap();
            assert_eq!(open(&sk2, &ct, b"").unwrap(), b"");
            assert!(PublicKey::from_bytes(&sk.to_bytes()).is_err());
            assert!(SecretKey::from_bytes(&pk.to_bytes()).is_err());
            let x_len = if suite == Suite::X25519MlKem768 {
                32
            } else {
                0
            };
            let dk_pke = suite.params().sk_len - suite.params().pk_len - 64;
            let mut bad = sk.to_bytes();
            bad[4 + x_len + dk_pke + 5] ^= 1; // inside embedded ek: hash check must catch it
            assert!(SecretKey::from_bytes(&bad).is_err());
        }
        assert!(PublicKey::from_bytes(b"KP").is_err());
    }
}
