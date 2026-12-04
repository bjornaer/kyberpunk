//! Size impact of migrating a finding: post-quantum keys, ciphertexts and
//! signatures are larger, and that breaks things with fixed limits.
//!
//! Sizes after migration are Kyberpunk's (docs/FORMAT.md): KEM ciphertext
//! overhead 1,140 bytes, public key 1,220; composite signature 3,377,
//! verifying key 1,988. TLS X25519MLKEM768 client key share: 1,184 + 32 bytes.
//! ML-DSA-65 (FIPS 204): public key 1,952 bytes, signature 3,309.

use serde::Serialize;

use crate::Finding;

#[derive(Debug, Serialize, PartialEq)]
pub struct SizeImpact {
    /// What grows: "ciphertext", "signature", "tls key share", ...
    pub what: &'static str,
    /// Size today, when the algorithm says (RSA modulus, curve).
    pub before_bytes: Option<u32>,
    pub after_bytes: u32,
    pub note: &'static str,
}

/// Bytes of an RSA modulus / EC signature or point, from the algorithm name.
fn classical(alg: &str, signature: bool) -> Option<u32> {
    if let Some(bits) = alg
        .split(['-', ' '])
        .find_map(|t| t.parse::<u32>().ok())
        .filter(|_| alg.starts_with("RSA"))
    {
        return Some(bits / 8);
    }
    let a = alg.to_ascii_uppercase();
    let (sig, point) = if a.contains("P-256") {
        (72, 65) // DER ECDSA signature (max), uncompressed point
    } else if a.contains("P-384") {
        (104, 97)
    } else if a.contains("P-521") {
        (139, 133)
    } else if a.contains("ED25519") || a.contains("X25519") {
        (64, 32)
    } else if a.contains("ED448") || a.contains("X448") {
        (114, 56)
    } else {
        return None;
    };
    Some(if signature { sig } else { point })
}

pub fn impact(f: &Finding) -> Option<SizeImpact> {
    if !f.vulnerable {
        return None;
    }
    let alg = f.algorithm.as_str();
    Some(match f.rule().id {
        "KP001" => SizeImpact {
            what: "ciphertext",
            before_bytes: classical(alg, false),
            after_bytes: 1140,
            note: "Each kem.seal ciphertext is 1,140 bytes longer than the plaintext. Check database columns, \
                   message size limits and anything that stores ciphertexts in fixed-size fields.",
        },
        "KP002" => SizeImpact {
            what: "signature",
            before_bytes: classical(alg, true),
            after_bytes: 3377,
            note: "Composite signatures are 3,377 bytes (verifying key 1,988). Signed tokens in HTTP headers or \
                   cookies can exceed common limits (8 KB headers, 4 KB cookies).",
        },
        "KP003" | "KP004" => SizeImpact {
            what: "TLS client key share",
            before_bytes: Some(32),
            after_bytes: 1216,
            note: "X25519MLKEM768 adds about 1.2 KB to the ClientHello, which then no longer fits in one \
                   1,500-byte packet. Some middleboxes and old TLS stacks mishandle a split ClientHello; test \
                   behind your load balancers and firewalls.",
        },
        "KP005" => SizeImpact {
            what: "secret key",
            before_bytes: None,
            after_bytes: 2436,
            note: "A kem secret key is 2,436 bytes, a sig signing key 68 bytes. Check key stores and HSM slots.",
        },
        "KP006" => SizeImpact {
            what: "certificate key + signature",
            // Same measure before and after: public key plus signature.
            before_bytes: classical(alg, true)
                .zip(classical(alg, false))
                .map(|(s, k)| s + k),
            after_bytes: 1952 + 3309,
            note: "An ML-DSA-65 certificate carries a 1,952-byte public key and a 3,309-byte signature, about \
                   5.2 KB more than RSA or ECDSA. A three-certificate chain can exceed TCP's initial congestion \
                   window (about 14.6 KB) and cost an extra round trip.",
        },
        "KP007" => SizeImpact {
            what: "public key",
            before_bytes: classical(alg, false),
            after_bytes: 1220,
            note: "A kem public key is 1,220 bytes and a sig verifying key 1,988 bytes. Check where public keys \
                   are stored, embedded or sent.",
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(kind: &'static str, alg: &str, detail: &str) -> Finding {
        Finding {
            location: "x".into(),
            line: Some(1),
            kind,
            algorithm: alg.into(),
            vulnerable: true,
            detail: detail.into(),
            baseline: false,
        }
    }

    #[test]
    fn sizes_by_rule() {
        let cert = impact(&finding("certificate", "RSA-2048", "")).unwrap();
        assert_eq!(
            (cert.what, cert.before_bytes, cert.after_bytes),
            ("certificate key + signature", Some(512), 5261)
        );
        let sig = impact(&finding("code", "ECDSA", "sign: x")).unwrap();
        assert_eq!((sig.before_bytes, sig.after_bytes), (None, 3377));
        let enc = impact(&finding("code", "RSA", "encrypt: x")).unwrap();
        assert_eq!(enc.after_bytes, 1140);
        let tls = impact(&finding("endpoint", "TLS key exchange X25519", "")).unwrap();
        assert_eq!(tls.what, "TLS client key share");
        assert_eq!(classical("EC P-384", true), Some(104));
        assert_eq!(classical("X25519", false), Some(32));
        let mut ok = finding("code", "ML-DSA-65", "");
        ok.vulnerable = false;
        assert!(impact(&ok).is_none());
    }
}
