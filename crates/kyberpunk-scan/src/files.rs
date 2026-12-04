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
        for (label, der) in pem_blocks(data) {
            out.extend(object(&path.display().to_string(), &label, &der));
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

/// Lenient PEM: tolerates indentation, quotes, `\\n` escapes, string
/// concatenation and RFC 1421 headers, as found when keys live in source code.
fn pem_blocks(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(data).replace("\\n", "\n");
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find("-----BEGIN ") {
        rest = &rest[i + 11..];
        let Some(j) = rest.find("-----") else { break };
        let label = rest[..j].to_owned();
        rest = &rest[j + 5..];
        let end = format!("-----END {label}-----");
        let Some(k) = rest.find(&end) else { continue };
        // ponytail: longest base64 run per line (>= 4 chars) drops quotes,
        // `+` concatenation and prefixes; a line holding two runs would break.
        let b64_lines: Vec<String> = rest[..k]
            .lines()
            .filter(|l| !l.contains(':'))
            .filter_map(|l| {
                let is_b64 = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
                let t = l.trim();
                if t.chars().all(|c| is_b64(c) || c == ' ') {
                    // Plain PEM line; OpenSSL ignores stray spaces inside it.
                    return Some(t.replace(' ', "")).filter(|r| !r.is_empty());
                }
                l.split(|c: char| !is_b64(c))
                    .max_by_key(|r| r.len())
                    .filter(|r| r.len() >= 4)
                    .map(str::to_owned)
            })
            .collect();
        let b64 = b64_lines.concat();
        rest = &rest[k + end.len()..];
        // A real body has long base64 lines; marker strings with code
        // between them (`PREFIX = "-----BEGIN ..."; ... SUFFIX = "-----END"`) don't.
        let real = b64_lines.iter().any(|r| r.len() >= 40);
        if real {
            out.push((label, lenient_base64(&b64)));
        }
    }
    out
}

/// Base64 as OpenSSL reads it: padding optional, stray trailing bits and a
/// dangling final character ignored. Real repos contain such PEM files.
fn lenient_base64(s: &str) -> Vec<u8> {
    static ENC: std::sync::OnceLock<data_encoding::Encoding> = std::sync::OnceLock::new();
    let enc = ENC.get_or_init(|| {
        let mut spec = data_encoding::BASE64_NOPAD.specification();
        spec.check_trailing_bits = false;
        spec.encoding().expect("valid base64 spec")
    });
    let mut s: String = s.chars().filter(|&c| c != '=').collect();
    if s.len() % 4 == 1 {
        s.pop();
    }
    enc.decode(s.as_bytes()).unwrap_or_default()
}

pub fn object(location: &str, label: &str, der: &[u8]) -> Option<Finding> {
    let f = |kind, (algorithm, vulnerable), detail| Finding {
        location: location.to_owned(),
        line: None,
        kind,
        algorithm,
        vulnerable,
        detail,
        baseline: false,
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
    // Old or odd certificates x509-parser rejects: find the key algorithm OID.
    if matches!(
        label,
        "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE"
    ) && let Ok((_, obj)) = parse_der(der)
    {
        let mut w = Walk::default();
        w.visit(&obj);
        let found = w.oids.iter().enumerate().find_map(|(i, o)| {
            let (alg, vulnerable) = classify(o, w.oids.get(i + 1).map(String::as_str), None);
            (vulnerable && !alg.starts_with("unknown")).then_some((alg, vulnerable))
        });
        if let Some(alg) = found {
            return Some(f("certificate", alg, "not fully parsed".into()));
        }
    }
    if (label.is_empty() || label == "PUBLIC KEY")
        && let Ok((_, key)) = SubjectPublicKeyInfo::from_der(der)
    {
        return Some(f("public-key", spki(&key), String::new()));
    }
    if label == "RSA PUBLIC KEY" {
        let mut w = Walk::default();
        w.visit(&parse_der(der).ok()?.1);
        return Some(f(
            "public-key",
            classify(RSA, None, Some(w.max_int_bits)),
            String::new(),
        ));
    }
    if label == "ENCRYPTED PRIVATE KEY" && !der.is_empty() {
        // Valid DER (EncryptedPrivateKeyInfo), but the key algorithm is inside
        // the ciphertext. Assume vulnerable: almost every such key is RSA/EC.
        let alg = ("encrypted PKCS#8 (algorithm hidden)".into(), true);
        return Some(f("private-key", alg, "encrypted".into()));
    }
    if label.contains("PRIVATE KEY") || label.is_empty() {
        // Encrypted or unparsable body: the label still names the algorithm,
        // but only if the body really was base64 (not marker strings in code).
        let Ok((_, obj)) = parse_der(der) else {
            if der.is_empty() {
                return None;
            }
            let alg = match label {
                "RSA PRIVATE KEY" => classify(RSA, None, None),
                "EC PRIVATE KEY" => classify(EC, None, None),
                "DSA PRIVATE KEY" => classify(DSA, None, None),
                _ => return None,
            };
            return Some(f("private-key", alg, "body not parsed (encrypted?)".into()));
        };
        let mut w = Walk::default();
        w.visit(&obj);
        let alg = match label {
            "RSA PRIVATE KEY" => classify(RSA, None, Some(w.max_int_bits)),
            "EC PRIVATE KEY" => classify(EC, w.oids.first().map(String::as_str), None),
            "DSA PRIVATE KEY" => classify(DSA, None, None),
            _ => {
                let alg = w.oids.first()?;
                let bits = (alg == RSA || alg == RSA_PSS).then_some(w.max_int_bits);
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
    // RSA-PSS keys hold a plain RSAPublicKey; x509-parser only parses rsaEncryption.
    let bits = (alg == RSA || alg == RSA_PSS).then(|| {
        let mut w = Walk::default();
        if let Ok((_, o)) = parse_der(&k.subject_public_key.data) {
            w.visit(&o);
        }
        w.max_int_bits
    });
    classify(&alg, curve.as_deref(), bits)
}

fn name(oid: &x509_parser::der_parser::oid::Oid) -> String {
    oid2sn(oid, oid_registry()).map_or_else(|_| oid.to_id_string(), str::to_owned)
}

const RSA: &str = "1.2.840.113549.1.1.1";
const EC: &str = "1.2.840.10045.2.1";
const DSA: &str = "1.2.840.10040.4.1";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";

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
        RSA => match bits {
            Some(b) if b > 0 => (format!("RSA-{b}"), true),
            _ => ("RSA".into(), true),
        },
        RSA_PSS => match bits {
            Some(b) if b > 0 => (format!("RSA-PSS-{b}"), true),
            _ => ("RSA-PSS".into(), true),
        },
        EC => (format!("EC {}", curve_name(curve)), true),
        "1.3.101.112" => ("Ed25519".into(), true),
        "1.3.101.113" => ("Ed448".into(), true),
        "1.3.101.110" => ("X25519".into(), true),
        "1.3.101.111" => ("X448".into(), true),
        DSA => ("DSA".into(), true),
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = include_str!("../tests/fixtures/keys/p256.pub.pem");

    #[test]
    fn pem_in_source_strings() {
        let body: Vec<&str> = KEY.lines().filter(|l| !l.starts_with("-----")).collect();
        let indented = format!(
            "x = '''\n    -----BEGIN PUBLIC KEY-----\n    {}\n    -----END PUBLIC KEY-----'''",
            body.join("\n    ")
        );
        let escaped = format!(
            "{{\"k\": \"-----BEGIN PUBLIC KEY-----\\n{}\\n-----END PUBLIC KEY-----\\n\"}}",
            body.join("\\n")
        );
        let go = format!(
            "k := \"-----BEGIN PUBLIC KEY-----\\n\" +\n{}\"-----END PUBLIC KEY-----\"",
            body.iter()
                .map(|l| format!("\t\"{l}\\n\" +\n"))
                .collect::<String>()
        );
        for src in [indented, escaped, go] {
            let f = scan(Path::new("x.py"), src.as_bytes());
            assert_eq!(f.len(), 1, "{src}");
            assert_eq!(f[0].algorithm, "EC P-256", "{src}");
        }
    }

    #[test]
    fn encrypted_and_legacy_labels() {
        let enc = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nq83vEjRWeJASNFZ4kBI0VniQEjRWeJASNFZ4kBI0VniQEjRWeJASNFZ4kBI0VniQ\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(scan(Path::new("k"), enc.as_bytes())[0].algorithm, "RSA");
        let dsa = enc.replace("RSA", "DSA");
        assert_eq!(scan(Path::new("k"), dsa.as_bytes())[0].algorithm, "DSA");
        assert!(scan(Path::new("k"), b"key = '-----BEGIN PUBLIC KEY-----'").is_empty());
    }
}
