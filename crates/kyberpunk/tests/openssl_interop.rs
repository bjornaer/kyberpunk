//! Interop with OpenSSL >= 3.5 for the post-quantum components, both ways.
//! Our objects are sliced per docs/FORMAT.md and wrapped in the standard
//! LAMPS SPKI / PKCS#8 encodings that OpenSSL reads.
//!
//! Skips when `openssl` is missing or too old, unless
//! KYBERPUNK_REQUIRE_OPENSSL is set (CI sets it).

use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::kem::{
    Algorithm, AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024,
};
use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87, PqdsaVerificationAlgorithm, UnparsedPublicKey};
use kyberpunk::{kem, sig};

/// id-alg-ml-kem-* / id-ml-dsa-* (2.16.840.1.101.3.4.{4,3}.n), DER-encoded.
fn oid(arc: u8, n: u8) -> Vec<u8> {
    vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, n]
}

/// (suite, ML-KEM OID, backend algorithm, X25519 bytes before the ML-KEM key)
fn kem_suites() -> [(kem::Suite, Vec<u8>, &'static Algorithm<AlgorithmId>, usize); 2] {
    [
        (kem::Suite::X25519MlKem768, oid(4, 2), &ML_KEM_768, 32),
        (kem::Suite::MlKem1024, oid(4, 3), &ML_KEM_1024, 0),
    ]
}

/// (suite, OpenSSL name, OID, backend algorithm, pk len, sig len, message label)
#[allow(clippy::type_complexity)]
fn sig_suites() -> [(
    sig::Suite,
    &'static str,
    Vec<u8>,
    &'static PqdsaVerificationAlgorithm,
    usize,
    usize,
    &'static [u8],
); 2] {
    [
        (
            sig::Suite::MlDsa65Ed25519,
            "ML-DSA-65",
            oid(3, 0x12),
            &ML_DSA_65,
            1952,
            3309,
            b"kyberpunk/v1/mldsa65-ed25519",
        ),
        (
            sig::Suite::MlDsa87,
            "ML-DSA-87",
            oid(3, 0x13),
            &ML_DSA_87,
            2592,
            4627,
            b"",
        ),
    ]
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let len = match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    };
    [&[tag][..], &len, body].concat()
}

fn spki(oid: &[u8], key: &[u8]) -> Vec<u8> {
    let alg = der(0x30, oid);
    der(
        0x30,
        &[alg, der(0x03, &[&[0u8][..], key].concat())].concat(),
    )
}

/// PKCS#8 with the LAMPS ML-KEM `expandedKey` choice.
fn pkcs8_mlkem_expanded(oid: &[u8], dk: &[u8]) -> Vec<u8> {
    let body = [der(0x02, &[0]), der(0x30, oid), der(0x04, &der(0x04, dk))].concat();
    der(0x30, &body)
}

struct Openssl(PathBuf);

impl Openssl {
    fn new(test: &str) -> Option<Self> {
        let ok = Command::new("openssl")
            .args(["list", "-kem-algorithms"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-KEM-768"));
        if !ok {
            assert!(
                std::env::var_os("KYBERPUNK_REQUIRE_OPENSSL").is_none(),
                "OpenSSL >= 3.5 required"
            );
            eprintln!("skipping {test}: no OpenSSL with ML-KEM");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("kyberpunk-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self(dir))
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        std::fs::write(self.0.join(name), data).unwrap();
        self.path(name)
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }

    fn run(&self, args: &[&str]) {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Openssl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(Path::new(&self.0));
    }
}

#[test]
fn mlkem_openssl_encaps_we_decaps() {
    let Some(o) = Openssl::new("kem1") else {
        return;
    };
    for (suite, oid, alg, x) in kem_suites() {
        let (pk, sk) = kem::generate_keypair_with(suite).unwrap();
        let ek = &pk.to_bytes()[4 + x..];
        let dk = sk.to_bytes()[4 + x..].to_vec();

        let pub_der = o.write("pub.der", &spki(&oid, ek));
        o.run(&[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            &pub_der,
            "-keyform",
            "DER",
            "-out",
            &o.path("ct"),
            "-secret",
            &o.path("ss"),
        ]);

        let ours = DecapsulationKey::new(alg, &dk).unwrap();
        let ss = ours
            .decapsulate(Ciphertext::from(&o.read("ct")[..]))
            .unwrap();
        assert_eq!(ss.as_ref(), o.read("ss"), "{suite:?}");
    }
}

#[test]
fn mlkem_we_encaps_openssl_decaps() {
    let Some(o) = Openssl::new("kem2") else {
        return;
    };
    for (suite, oid, alg, x) in kem_suites() {
        let (pk, sk) = kem::generate_keypair_with(suite).unwrap();
        let ek = EncapsulationKey::new(alg, &pk.to_bytes()[4 + x..]).unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();

        let key = o.write(
            "priv.der",
            &pkcs8_mlkem_expanded(&oid, &sk.to_bytes()[4 + x..]),
        );
        let ct = o.write("ct", ct.as_ref());
        o.run(&[
            "pkeyutl",
            "-decap",
            "-inkey",
            &key,
            "-keyform",
            "DER",
            "-in",
            &ct,
            "-secret",
            &o.path("ss"),
        ]);
        assert_eq!(o.read("ss"), ss.as_ref(), "{suite:?}");
    }
}

#[test]
fn mldsa_our_signature_verifies_in_openssl() {
    let Some(o) = Openssl::new("dsa1") else {
        return;
    };
    for (suite, _, oid, _, pk_len, sig_len, label) in sig_suites() {
        let (vk, sk) = sig::generate_keypair_with(suite).unwrap();
        let msg = b"interop";
        let s = sig::sign(&sk, msg).unwrap();
        let mldsa_pk = &vk.to_bytes()[4..4 + pk_len];
        let mldsa_sig = &s[4..4 + sig_len];

        let pub_der = o.write("pub.der", &spki(&oid, mldsa_pk));
        let m = o.write("m", &[label, msg].concat());
        let sigf = o.write("sig", mldsa_sig);
        o.run(&[
            "pkeyutl", "-verify", "-pubin", "-inkey", &pub_der, "-keyform", "DER", "-rawin", "-in",
            &m, "-sigfile", &sigf,
        ]);
    }
}

/// ML-DSA-87 is plain FIPS 204, so an OpenSSL signature verifies through our
/// own `sig::verify` once wrapped in our header.
#[test]
fn mldsa_openssl_signature_verifies() {
    let Some(o) = Openssl::new("dsa2") else {
        return;
    };
    for (suite, name, _, alg, pk_len, _, _) in sig_suites() {
        o.run(&["genpkey", "-algorithm", name, "-out", &o.path("key.pem")]);
        o.run(&[
            "pkey",
            "-in",
            &o.path("key.pem"),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            &o.path("pub.der"),
        ]);
        let m = o.write("m", b"from openssl");
        o.run(&[
            "pkeyutl",
            "-sign",
            "-inkey",
            &o.path("key.pem"),
            "-rawin",
            "-in",
            &m,
            "-out",
            &o.path("sig"),
        ]);

        let spki = o.read("pub.der");
        let pk = &spki[spki.len() - pk_len..];
        UnparsedPublicKey::new(alg, pk)
            .verify(b"from openssl", &o.read("sig"))
            .unwrap();
        if suite == sig::Suite::MlDsa87 {
            let vk = sig::VerifyingKey::from_bytes(&[&b"KP\x01\x14"[..], pk].concat()).unwrap();
            let s = [&b"KP\x01\x16"[..], &o.read("sig")].concat();
            sig::verify(&vk, b"from openssl", &s).unwrap();
        }
    }
}
