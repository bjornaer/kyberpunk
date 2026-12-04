//! Java: JCA engines take the algorithm as a string (`Cipher.getInstance("RSA/...")`),
//! so we read string arguments. Plus BouncyCastle / JCA spec constructors, and
//! type-only imports when a file has nothing else.

use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::Finding;

/// JCA engine class -> verb for the detail. "encrypt" / "exchange" make it P1.
const ENGINES: &[(&str, &str)] = &[
    ("Cipher", "encrypt"),
    ("KeyAgreement", "key exchange"),
    ("Signature", "sign"),
    ("KeyPairGenerator", "keygen"),
    ("KeyFactory", "key factory"),
];

/// Constructors that pin a quantum-vulnerable algorithm.
const CLASSES: &[(&str, &str, &str)] = &[
    ("RSAKeyPairGenerator", "RSA", "keygen"),
    ("RSAKeyGenerationParameters", "RSA", "keygen"),
    ("RSAKeyGenParameterSpec", "RSA", "keygen"),
    ("RSAPublicKeySpec", "RSA", "key"),
    ("RSAPrivateKeySpec", "RSA", "key"),
    ("RSAPrivateCrtKeySpec", "RSA", "key"),
    ("RSAEngine", "RSA", "encrypt"),
    ("RSABlindedEngine", "RSA", "encrypt"),
    ("OAEPEncoding", "RSA", "encrypt"),
    ("PKCS1Encoding", "RSA", "encrypt"),
    ("PSSSigner", "RSA", "sign"),
    ("RSADigestSigner", "RSA", "sign"),
    ("ECKeyPairGenerator", "EC", "keygen"),
    ("ECKeyGenerationParameters", "EC", "keygen"),
    ("ECGenParameterSpec", "EC", "curve"),
    ("ECPublicKeySpec", "EC", "key"),
    ("ECPrivateKeySpec", "EC", "key"),
    ("ECDSASigner", "ECDSA", "sign"),
    ("ECDHBasicAgreement", "ECDH", "key exchange"),
    ("ECDHCBasicAgreement", "ECDH", "key exchange"),
    ("ECIESKeyEncapsulation", "EC", "encrypt"),
    ("Ed25519KeyPairGenerator", "Ed25519", "keygen"),
    ("Ed25519Signer", "Ed25519", "sign"),
    ("Ed448KeyPairGenerator", "Ed448", "keygen"),
    ("Ed448Signer", "Ed448", "sign"),
    ("X25519KeyPairGenerator", "X25519", "keygen"),
    ("X25519Agreement", "X25519", "key exchange"),
    ("X448Agreement", "X448", "key exchange"),
    ("XECPublicKeySpec", "X25519/X448", "key exchange"),
    ("XECPrivateKeySpec", "X25519/X448", "key exchange"),
    ("DSAKeyPairGenerator", "DSA", "keygen"),
    ("DSASigner", "DSA", "sign"),
    ("DSAParameterSpec", "DSA", "keygen"),
    ("DHBasicAgreement", "DH", "key exchange"),
    ("DHParameterSpec", "DH", "key exchange"),
    ("DHPublicKeySpec", "DH", "key exchange"),
    ("DHPrivateKeySpec", "DH", "key exchange"),
    ("RSAMultiPrimePrivateCrtKeySpec", "RSA", "key"),
    ("RSAOtherPrimeInfo", "RSA", "key"),
    ("ECPoint", "EC", "key"),
    ("ECParameterSpec", "EC", "curve"),
    ("EllipticCurve", "EC", "curve"),
    ("ECFieldFp", "EC", "curve"),
    ("ECFieldF2m", "EC", "curve"),
    ("EdECPublicKeySpec", "EdDSA", "key"),
    ("EdECPrivateKeySpec", "EdDSA", "key"),
    ("EdECPoint", "EdDSA", "key"),
    ("DSAPublicKeySpec", "DSA", "key"),
    ("DSAPrivateKeySpec", "DSA", "key"),
];

/// Import prefixes whose classes are RSA/EC/DSA/DH/EdDSA/XDH specific.
const TYPE_IMPORTS: &[(&str, &str)] = &[
    ("java.security.interfaces.RSA", "RSA"),
    ("java.security.interfaces.EC", "EC"),
    ("java.security.interfaces.EdEC", "EdDSA"),
    ("java.security.interfaces.XEC", "X25519/X448"),
    ("java.security.interfaces.DSA", "DSA"),
    ("javax.crypto.interfaces.DH", "DH"),
    ("java.security.spec.RSA", "RSA"),
    ("java.security.spec.EC", "EC"),
    ("java.security.spec.DSA", "DSA"),
    ("java.security.spec.EdEC", "EdDSA"),
    ("java.security.spec.XEC", "X25519/X448"),
    ("javax.crypto.spec.DH", "DH"),
];

/// BouncyCastle classes are algorithm-specific by name prefix.
const BC_PREFIXES: &[(&str, &str)] = &[
    ("RSA", "RSA"),
    ("EC", "EC"),
    ("Ed25519", "Ed25519"),
    ("Ed448", "Ed448"),
    ("X25519", "X25519"),
    ("X448", "X448"),
    ("DSA", "DSA"),
    ("DH", "DH"),
];

/// Algorithm named by a JCA transformation / algorithm string, if vulnerable.
pub(crate) fn jca_alg(s: &str) -> Option<&'static str> {
    let u = s.to_ascii_uppercase();
    let base = u.split('/').next().unwrap_or(&u);
    if [
        "ML-", "MLKEM", "MLDSA", "SLH-DSA", "SLHDSA", "HSS", "LMS", "XMSS",
    ]
    .iter()
    .any(|p| u.contains(p))
    {
        return None; // post-quantum or hash-based
    }
    Some(match base {
        b if b.contains("ECDSA") => "ECDSA",
        b if b.contains("ECDH") => "ECDH",
        b if b.contains("ECIES") || b == "EC" => "EC",
        b if b.contains("ED25519") => "Ed25519",
        b if b.contains("ED448") => "Ed448",
        b if b.contains("EDDSA") => "EdDSA",
        b if b.contains("X25519") => "X25519",
        b if b.contains("X448") => "X448",
        "XDH" => "X25519/X448",
        b if b.contains("RSA") => "RSA",
        b if b.contains("DSA") => "DSA",
        "DH" | "DHX" | "DIFFIEHELLMAN" => "DH",
        _ => return None,
    })
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("grammar ABI");
    let Some(tree) = parser.parse(src, None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut imports = Vec::new();
    walk(tree.root_node(), src, path, &mut out, &mut imports);
    if out.is_empty() {
        out = imports;
    }
    out
}

fn text<'a>(n: Node, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

fn finding(path: &Path, n: Node, alg: &str, detail: String) -> Finding {
    Finding {
        location: path.display().to_string(),
        line: Some(n.start_position().row + 1),
        kind: "code",
        algorithm: alg.to_owned(),
        vulnerable: true,
        detail,
        baseline: false,
    }
}

fn walk(n: Node, src: &[u8], path: &Path, out: &mut Vec<Finding>, imports: &mut Vec<Finding>) {
    match n.kind() {
        "method_invocation"
            if n.child_by_field_name("name")
                .is_some_and(|m| text(m, src) == "getInstance") =>
        {
            let object = n.child_by_field_name("object").map_or("", |o| text(o, src));
            let engine = object.rsplit('.').next().unwrap_or(object);
            // A string literal, or a named constant like `KeyAlgorithm.RSA`.
            let first_arg = n
                .child_by_field_name("arguments")
                .and_then(|a| a.named_child(0))
                .and_then(|a| match a.kind() {
                    "string_literal" => Some(text(a, src).trim_matches('"')),
                    "field_access" => text(a, src).rsplit('.').next(),
                    _ => None,
                });
            if let (Some((_, verb)), Some(s)) =
                (ENGINES.iter().find(|(e, _)| *e == engine), first_arg)
                && let Some(alg) = jca_alg(s)
            {
                out.push(finding(
                    path,
                    n,
                    alg,
                    format!("{verb}: {engine}.getInstance(\"{s}\")"),
                ));
            }
        }
        "object_creation_expression" => {
            let ty = n.child_by_field_name("type").map_or("", |t| text(t, src));
            let class = ty.rsplit('.').next().unwrap_or(ty);
            if let Some((_, alg, verb)) = CLASSES.iter().find(|(c, _, _)| *c == class) {
                out.push(finding(path, n, alg, format!("{verb}: new {class}")));
            }
        }
        "import_declaration" => {
            let name = text(n, src)
                .trim_start_matches("import")
                .trim()
                .trim_start_matches("static")
                .trim();
            let class = name.trim_end_matches(';').rsplit('.').next().unwrap_or("");
            let bc = name
                .starts_with("org.bouncycastle.")
                .then(|| BC_PREFIXES.iter().find(|(p, _)| class.starts_with(p)))
                .flatten();
            if let Some((_, alg)) = TYPE_IMPORTS
                .iter()
                .find(|(p, _)| name.starts_with(p))
                .or(bc)
            {
                imports.push(finding(
                    path,
                    n,
                    alg,
                    format!("import {}", name.trim_end_matches(';')),
                ));
            }
            return;
        }
        _ => {}
    }
    for i in 0..n.child_count() {
        if let Some(c) = n.child(i) {
            walk(c, src, path, out, imports);
        }
    }
}
