//! Interop with OpenSSL >= 3.5 for the post-quantum components, both ways.
//! Our objects are sliced per docs/FORMAT.md and wrapped in the standard
//! LAMPS SPKI / PKCS#8 encodings that OpenSSL reads.
//!
//! Skips when `openssl` is missing or too old, unless
//! KYBERPUNK_REQUIRE_OPENSSL is set (CI sets it).

use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use kyberpunk::{kem, sig};

const OID_MLKEM768: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
];
const OID_MLDSA65: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
const SIG_LABEL: &[u8] = b"kyberpunk/v1/mldsa65-ed25519";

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
fn pkcs8_mlkem_expanded(dk: &[u8]) -> Vec<u8> {
    let body = [
        der(0x02, &[0]),
        der(0x30, OID_MLKEM768),
        der(0x04, &der(0x04, dk)),
    ]
    .concat();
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
fn mlkem768_openssl_encaps_we_decaps() {
    let Some(o) = Openssl::new("kem1") else {
        return;
    };
    let (pk, sk) = kem::generate_keypair().unwrap();
    let ek = &pk.to_bytes()[4 + 32..];
    let dk = sk.to_bytes()[4 + 32..].to_vec();

    let pub_der = o.write("pub.der", &spki(OID_MLKEM768, ek));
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

    let ours = DecapsulationKey::new(&ML_KEM_768, &dk).unwrap();
    let ss = ours
        .decapsulate(Ciphertext::from(&o.read("ct")[..]))
        .unwrap();
    assert_eq!(ss.as_ref(), o.read("ss"));
}

#[test]
fn mlkem768_we_encaps_openssl_decaps() {
    let Some(o) = Openssl::new("kem2") else {
        return;
    };
    let (pk, sk) = kem::generate_keypair().unwrap();
    let ek = EncapsulationKey::new(&ML_KEM_768, &pk.to_bytes()[4 + 32..]).unwrap();
    let (ct, ss) = ek.encapsulate().unwrap();

    let key = o.write("priv.der", &pkcs8_mlkem_expanded(&sk.to_bytes()[4 + 32..]));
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
    assert_eq!(o.read("ss"), ss.as_ref());
}

#[test]
fn mldsa65_our_signature_verifies_in_openssl() {
    let Some(o) = Openssl::new("dsa1") else {
        return;
    };
    let (vk, sk) = sig::generate_keypair().unwrap();
    let msg = b"interop";
    let s = sig::sign(&sk, msg).unwrap();
    let mldsa_pk = &vk.to_bytes()[4..4 + 1952];
    let mldsa_sig = &s[4..4 + 3309];

    let pub_der = o.write("pub.der", &spki(OID_MLDSA65, mldsa_pk));
    let m = o.write("m", &[SIG_LABEL, msg].concat());
    let sigf = o.write("sig", mldsa_sig);
    o.run(&[
        "pkeyutl", "-verify", "-pubin", "-inkey", &pub_der, "-keyform", "DER", "-rawin", "-in", &m,
        "-sigfile", &sigf,
    ]);
}

#[test]
fn mldsa65_openssl_signature_verifies_in_backend() {
    let Some(o) = Openssl::new("dsa2") else {
        return;
    };
    o.run(&[
        "genpkey",
        "-algorithm",
        "ML-DSA-65",
        "-out",
        &o.path("key.pem"),
    ]);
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
    let pk = &spki[spki.len() - 1952..];
    UnparsedPublicKey::new(&ML_DSA_65, pk)
        .verify(b"from openssl", &o.read("sig"))
        .unwrap();
}
