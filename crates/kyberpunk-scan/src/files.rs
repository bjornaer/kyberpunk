//! Certificates and keys on disk: PEM (any label) and raw DER.

use std::path::Path;

use x509_parser::der_parser::ber::{BerObject, BerObjectContent};
use x509_parser::der_parser::parse_der;
use x509_parser::objects::{oid_registry, oid2sn};
use x509_parser::prelude::*;

use crate::Finding;

const DER_EXT: &[&str] = &["der", "cer", "crt", "key", "p8", "pk8"];

/// Returns findings for one file. Non-crypto files yield nothing.
pub fn scan(path: &Path, data: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        for pem in Pem::iter_from_buffer(data).flatten() {
            out.extend(object(
                &path.display().to_string(),
                &pem.label,
                &pem.contents,
            ));
        }
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DER_EXT.contains(&e.to_ascii_lowercase().as_str()))
    {
        out.extend(object(&path.display().to_string(), "", data));
    }
    out
}

pub fn object(location: &str, label: &str, der: &[u8]) -> Option<Finding> {
    let f = |kind, (algorithm, vulnerable), detail| Finding {
        location: location.to_owned(),
        line: None,
        kind,
        algorithm,
        vulnerable,
        detail,
    };
    if label == "OPENSSH PRIVATE KEY" {
        return Some(f("private-key", ssh_key_type(der), String::new()));
    }
    if (label.is_empty() || label.contains("CERTIFICATE"))
        && let Ok((_, cert)) = X509Certificate::from_der(der)
    {
        let detail = format!(
            "subject={}; expires={}; signed with {}",
            cert.subject(),
            cert.validity().not_after,
            name(&cert.signature_algorithm.algorithm),
        );
        return Some(f("certificate", spki(cert.public_key()), detail));
    }
    if (label.is_empty() || label == "PUBLIC KEY")
        && let Ok((_, key)) = SubjectPublicKeyInfo::from_der(der)
    {
        return Some(f("public-key", spki(&key), String::new()));
    }
    if label.contains("PRIVATE KEY") || label.is_empty() {
        let (_, obj) = parse_der(der).ok()?;
        let mut w = Walk::default();
        w.visit(&obj);
        let alg = match label {
            "RSA PRIVATE KEY" => classify(RSA, None, Some(w.max_int_bits)),
            "EC PRIVATE KEY" => classify(EC, w.oids.first().map(String::as_str), None),
            _ => {
                let alg = w.oids.first()?;
                let bits = (alg == RSA).then_some(w.max_int_bits);
                classify(alg, w.oids.get(1).map(String::as_str), bits)
            }
        };
        return Some(f("private-key", alg, String::new()));
    }
    None
}

fn spki(k: &SubjectPublicKeyInfo) -> (String, bool) {
    let alg = k.algorithm.algorithm.to_id_string();
    let curve = k
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    let bits = (alg == RSA).then(|| k.parsed().map(|p| p.key_size()).unwrap_or(0));
    classify(&alg, curve.as_deref(), bits)
}

fn name(oid: &x509_parser::der_parser::oid::Oid) -> String {
    oid2sn(oid, oid_registry()).map_or_else(|_| oid.to_id_string(), str::to_owned)
}

const RSA: &str = "1.2.840.113549.1.1.1";
const EC: &str = "1.2.840.10045.2.1";

/// Maps an algorithm OID (plus curve / size) to a display name and whether a
/// quantum computer breaks it.
fn classify(alg: &str, curve: Option<&str>, bits: Option<usize>) -> (String, bool) {
    let curve_name = |c: Option<&str>| match c {
        Some("1.2.840.10045.3.1.7") => "P-256".into(),
        Some("1.3.132.0.34") => "P-384".into(),
        Some("1.3.132.0.35") => "P-521".into(),
        Some("1.3.132.0.10") => "secp256k1".into(),
        Some(o) => o.to_string(),
        None => "unknown curve".into(),
    };
    match alg {
        RSA => (format!("RSA-{}", bits.unwrap_or(0)), true),
        EC => (format!("EC {}", curve_name(curve)), true),
        "1.3.101.112" => ("Ed25519".into(), true),
        "1.3.101.113" => ("Ed448".into(), true),
        "1.3.101.110" => ("X25519".into(), true),
        "1.3.101.111" => ("X448".into(), true),
        "1.2.840.10040.4.1" => ("DSA".into(), true),
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => ("DH".into(), true),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".into(), false),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".into(), false),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".into(), false),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512".into(), false),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768".into(), false),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024".into(), false),
        // Rest of the NIST PQC arcs (SLH-DSA etc.).
        o if o.starts_with("2.16.840.1.101.3.4.3.") || o.starts_with("2.16.840.1.101.3.4.4.") => {
            (format!("PQC {o}"), false)
        }
        o => (format!("unknown {o}"), false),
    }
}

fn ssh_key_type(blob: &[u8]) -> (String, bool) {
    // ponytail: substring match on the embedded public key type, not a full
    // openssh-key-v1 parser; good enough to name the algorithm.
    for (needle, name) in [
        (&b"ssh-rsa"[..], "RSA (OpenSSH)"),
        (b"ecdsa-sha2-", "ECDSA (OpenSSH)"),
        (b"ssh-ed25519", "Ed25519 (OpenSSH)"),
        (b"ssh-dss", "DSA (OpenSSH)"),
    ] {
        if blob.windows(needle.len()).any(|w| w == needle) {
            return (name.into(), true);
        }
    }
    ("unknown OpenSSH key".into(), false)
}

/// Collects OIDs (in order) and the largest INTEGER, descending into nested DER.
#[derive(Default)]
struct Walk {
    oids: Vec<String>,
    max_int_bits: usize,
}

impl Walk {
    fn visit(&mut self, o: &BerObject) {
        match &o.content {
            BerObjectContent::OID(oid) => self.oids.push(oid.to_id_string()),
            BerObjectContent::Integer(b) => {
                let b = &b[b.iter().take_while(|&&x| x == 0).count()..];
                let bits = b
                    .first()
                    .map_or(0, |f| b.len() * 8 - f.leading_zeros() as usize);
                self.max_int_bits = self.max_int_bits.max(bits);
            }
            BerObjectContent::Sequence(v) | BerObjectContent::Set(v) => {
                v.iter().for_each(|c| self.visit(c))
            }
            BerObjectContent::Tagged(_, _, c) => self.visit(c),
            BerObjectContent::OctetString(d) => self.nested(d),
            BerObjectContent::Unknown(any) => self.nested(any.data),
            _ => {}
        }
    }

    fn nested(&mut self, d: &[u8]) {
        if let Ok(([], o)) = parse_der(d) {
            self.visit(&o);
        }
    }
}
