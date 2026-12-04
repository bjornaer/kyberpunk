//! C and C++: crypto APIs are global names, so no import resolution. OpenSSL /
//! BoringSSL, libsodium, mbedTLS and wolfSSL calls, algorithm identifiers
//! (`EVP_PKEY_RSA`, `NID_X9_62_prime256v1`), algorithm strings passed to
//! `EVP_PKEY_*`, TLS group lists, and algorithm-specific headers.

use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::Finding;

/// Identifiers that name a quantum-vulnerable algorithm or curve.
const IDENTS: &[(&str, &str, &str)] = &[
    ("EVP_PKEY_RSA", "RSA", "key"),
    ("EVP_PKEY_RSA_PSS", "RSA", "key"),
    ("EVP_PKEY_EC", "EC", "key"),
    ("EVP_PKEY_X25519", "X25519", "key exchange"),
    ("EVP_PKEY_X448", "X448", "key exchange"),
    ("EVP_PKEY_ED25519", "Ed25519", "key"),
    ("EVP_PKEY_ED448", "Ed448", "key"),
    ("EVP_PKEY_DH", "DH", "key exchange"),
    ("EVP_PKEY_DHX", "DH", "key exchange"),
    ("EVP_PKEY_DSA", "DSA", "key"),
    ("NID_X9_62_prime256v1", "EC P-256", "curve"),
    ("NID_secp384r1", "EC P-384", "curve"),
    ("NID_secp521r1", "EC P-521", "curve"),
    ("NID_secp256k1", "EC secp256k1", "curve"),
    ("NID_X25519", "X25519", "key exchange"),
    ("NID_X448", "X448", "key exchange"),
    ("NID_ED25519", "Ed25519", "key"),
    ("NID_ED448", "Ed448", "key"),
    ("NID_rsaEncryption", "RSA", "key"),
    ("MBEDTLS_PK_RSA", "RSA", "key"),
    ("MBEDTLS_PK_RSA_ALT", "RSA", "key"),
    ("MBEDTLS_PK_ECKEY", "EC", "key"),
    ("MBEDTLS_PK_ECKEY_DH", "ECDH", "key exchange"),
    ("MBEDTLS_PK_ECDSA", "ECDSA", "key"),
    ("GCRY_PK_RSA", "RSA", "key"),
    ("GCRY_PK_ECC", "EC", "key"),
    ("GCRY_PK_ECDSA", "ECDSA", "key"),
    ("GCRY_PK_ECDH", "ECDH", "key exchange"),
    ("GCRY_PK_DSA", "DSA", "key"),
    ("GCRY_PK_EDDSA", "EdDSA", "key"),
];

/// libgcrypt names the algorithm inside s-expression strings.
fn gcry_sexp_alg(s: &str) -> Option<&'static str> {
    let s = s.to_ascii_lowercase();
    [
        ("(rsa", "RSA"),
        ("(ecdsa", "ECDSA"),
        ("(ecdh", "ECDH"),
        ("ed25519", "Ed25519"),
        ("curve25519", "X25519"),
        ("(ecc", "EC"),
        ("nistp", "EC"),
        ("(dsa", "DSA"),
    ]
    .iter()
    .find(|(p, _)| s.contains(p))
    .map(|(_, a)| *a)
}

/// Headers whose only purpose is one quantum-vulnerable algorithm.
const HEADERS: &[(&str, &str)] = &[
    ("openssl/rsa.h", "RSA"),
    ("openssl/ec.h", "EC"),
    ("openssl/ecdsa.h", "ECDSA"),
    ("openssl/ecdh.h", "ECDH"),
    ("openssl/dsa.h", "DSA"),
    ("openssl/dh.h", "DH"),
    ("mbedtls/rsa.h", "RSA"),
    ("mbedtls/ecdsa.h", "ECDSA"),
    ("mbedtls/ecdh.h", "ECDH"),
    ("mbedtls/ecp.h", "EC"),
    ("mbedtls/dhm.h", "DH"),
    ("wolfssl/wolfcrypt/rsa.h", "RSA"),
    ("wolfssl/wolfcrypt/ecc.h", "EC"),
    ("wolfssl/wolfcrypt/ed25519.h", "Ed25519"),
    ("wolfssl/wolfcrypt/curve25519.h", "X25519"),
    ("wolfssl/wolfcrypt/dh.h", "DH"),
];
// libgcrypt has one header (gcrypt.h) for everything, so no header rule.

const GROUP_LISTS: &[&str] = &[
    "SSL_CTX_set1_groups_list",
    "SSL_set1_groups_list",
    "SSL_CTX_set1_curves_list",
    "SSL_set1_curves_list",
];

/// Function name -> (algorithm, verb). "encrypt"/"exchange" make it P1.
fn func(name: &str) -> Option<(&'static str, &'static str)> {
    let lower = name.to_ascii_lowercase();
    let enc = |alg| {
        Some((
            alg,
            if lower.contains("encrypt") || lower.contains("decrypt") || lower.contains("rsaes") {
                "encrypt"
            } else {
                "call"
            },
        ))
    };
    if let Some(rest) = lower.strip_prefix("crypto_") {
        // libsodium
        return if rest.starts_with("box")
            || rest.starts_with("kx")
            || rest.starts_with("scalarmult")
        {
            Some(("X25519", "key exchange"))
        } else if rest.starts_with("sign") {
            Some(("Ed25519", "sign"))
        } else {
            None // secretbox, aead, hash, kdf, pwhash: symmetric
        };
    }
    if let Some(rest) = lower.strip_prefix("mbedtls_") {
        return match rest.split('_').next()? {
            "rsa" => enc("RSA"),
            "ecdsa" => Some(("ECDSA", "sign")),
            "ecdh" => Some(("ECDH", "key exchange")),
            "ecp" => Some(("EC", "call")),
            "dhm" => Some(("DH", "key exchange")),
            _ => None,
        };
    }
    if let Some(rest) = name.strip_prefix("wc_") {
        let r = rest.to_ascii_lowercase();
        return if r.contains("rsa") {
            enc("RSA")
        } else if r.starts_with("ecc_shared_secret") {
            Some(("ECDH", "key exchange"))
        } else if r.starts_with("ecc") {
            Some(("EC", "call"))
        } else if r.starts_with("ed25519") {
            Some(("Ed25519", "sign"))
        } else if r.starts_with("curve25519") {
            Some(("X25519", "key exchange"))
        } else if r.starts_with("dh") {
            Some(("DH", "key exchange"))
        } else {
            None
        };
    }
    // OpenSSL / BoringSSL: an underscore-separated token names the algorithm
    // (RSA_new, PEM_read_bio_RSAPrivateKey, EC_KEY_new_by_curve_name, SSL_CTX_set_tmp_dh).
    let tokens: Vec<&str> = name.split('_').collect();
    // Exact tokens only: a prefix match would hit NGX_ECONNRESET, OSSL_ECHSTORE.
    let has = |list: &[&str]| tokens.iter().any(|t| list.contains(t));
    if has(&["ECDH"]) {
        Some(("ECDH", "key exchange"))
    } else if has(&["ECDSA"]) {
        Some(("ECDSA", "sign"))
    } else if has(&["RSA", "RSAPrivateKey", "RSAPublicKey", "RSAPSS"]) {
        enc("RSA")
    } else if has(&[
        "EC",
        "ECC",
        "ECPrivateKey",
        "ECPublicKey",
        "ECParameters",
        "ECPKParameters",
    ]) {
        Some(("EC", "call"))
    } else if has(&["DSA", "DSAPrivateKey", "DSAPublicKey", "DSAparams"]) {
        Some(("DSA", "sign"))
    } else if has(&["DH", "DHparams", "DHxparams"])
        || (name.starts_with("SSL_") && tokens.contains(&"dh"))
    {
        // lowercase `dh` only in OpenSSL's SSL_* API (SSL_CTX_set_tmp_dh), not
        // in a project's own ssh_dh_* / tls_ctx_load_dh_params wrappers
        Some(("DH", "key exchange"))
    } else {
        None
    }
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let lang = match path.extension().and_then(|e| e.to_str()) {
        Some("c" | "h") => tree_sitter_c::LANGUAGE,
        Some("cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx") => tree_sitter_cpp::LANGUAGE,
        _ => return Vec::new(),
    };
    let mut parser = Parser::new();
    parser.set_language(&lang.into()).expect("grammar ABI");
    let Some(tree) = parser.parse(src, None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut headers = Vec::new();
    walk(tree.root_node(), src, path, &mut out, &mut headers);
    crate::source::merge_lines(&mut out);
    if out.is_empty() { headers } else { out }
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

fn first_string(args: Option<Node>, src: &[u8]) -> Vec<String> {
    let Some(a) = args else { return Vec::new() };
    (0..a.named_child_count())
        .filter_map(|i| a.named_child(i as u32))
        .filter(|c| c.kind() == "string_literal")
        .map(|c| text(c, src).trim_matches('"').to_owned())
        .collect()
}

fn walk(n: Node, src: &[u8], path: &Path, out: &mut Vec<Finding>, headers: &mut Vec<Finding>) {
    match n.kind() {
        "call_expression" => {
            let callee = n
                .child_by_field_name("function")
                .map_or("", |f| text(f, src));
            let name = callee.rsplit(['.', '>', ':']).next().unwrap_or(callee);
            let args = n.child_by_field_name("arguments");
            if GROUP_LISTS.contains(&name) {
                if let Some(list) = first_string(args, src).into_iter().next()
                    && !list.contains("X25519MLKEM768")
                {
                    out.push(finding(
                        path,
                        n,
                        "TLS ECDHE (no X25519MLKEM768)",
                        format!("{name}(\"{list}\") excludes hybrid PQ key exchange"),
                    ));
                }
            } else if let Some(alg) = name
                .starts_with("gcry_sexp_")
                .then(|| {
                    first_string(args, src)
                        .iter()
                        .find_map(|s| gcry_sexp_alg(s))
                })
                .flatten()
            {
                out.push(finding(path, n, alg, format!("call: {name}")));
            } else if let Some(alg) = name
                .starts_with("EVP_PKEY")
                .then(|| {
                    first_string(args, src)
                        .iter()
                        .find_map(|s| crate::java::jca_alg(s))
                })
                .flatten()
            {
                // EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048), EVP_PKEY_CTX_new_from_name(.., "EC", ..)
                out.push(finding(path, n, alg, format!("call: {name}")));
            } else if let Some((alg, verb)) = func(name) {
                out.push(finding(path, n, alg, format!("{verb}: {name}")));
            }
        }
        "identifier" => {
            let id = text(n, src);
            let hit = IDENTS
                .iter()
                .find(|(i, _, _)| *i == id)
                .map(|(_, a, v)| (*a, *v))
                .or_else(|| {
                    id.strip_prefix("MBEDTLS_ECP_DP_")
                        .filter(|c| *c != "NONE")
                        .map(|c| {
                            if c.starts_with("CURVE25519") {
                                ("X25519", "key exchange")
                            } else {
                                ("EC", "curve")
                            }
                        })
                });
            if let Some((alg, verb)) = hit {
                out.push(finding(path, n, alg, format!("{verb}: {id}")));
            }
        }
        "preproc_include" => {
            let p = n.child_by_field_name("path").map_or("", |p| text(p, src));
            let p = p.trim_matches(|c| c == '"' || c == '<' || c == '>');
            if let Some((_, alg)) = HEADERS.iter().find(|(h, _)| *h == p) {
                headers.push(finding(path, n, alg, format!("include {p}")));
            }
            return;
        }
        "preproc_def" | "preproc_function_def" => return, // #define RSA_xxx: not a use
        _ => {}
    }
    for i in 0..n.child_count() {
        if let Some(c) = n.child(i) {
            walk(c, src, path, out, headers);
        }
    }
}
