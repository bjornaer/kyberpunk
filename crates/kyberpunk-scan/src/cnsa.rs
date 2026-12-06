//! CNSA 2.0 parameter-set check (`--policy cnsa-2.0`): post-quantum assets
//! that are fine under NIST but below what CNSA 2.0 requires (ML-KEM-1024,
//! ML-DSA-87). Under other policies they stay informational (KP000).

use std::path::Path;

use crate::Finding;

/// Post-quantum algorithm names below the CNSA 2.0 parameter sets.
const BELOW: &[&str] = &[
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-DSA-44",
    "ML-DSA-65",
    "TLS key exchange X25519MLKEM768",
];

pub fn below(algorithm: &str) -> bool {
    BELOW.iter().any(|b| algorithm.starts_with(b))
}

/// Kyberpunk default-suite key generation (X25519 + ML-KEM-768, ML-DSA-65 +
/// Ed25519) per language: (extensions, call text, algorithm).
const DEFAULT_SUITE: &[(&[&str], &str, &str)] = &[
    (&["py"], "kem.generate_keypair()", KEM),
    (&["py"], "sig.generate_keypair()", SIG),
    (
        &["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"],
        "kem.generateKeypair()",
        KEM,
    ),
    (
        &["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"],
        "sig.generateKeypair()",
        SIG,
    ),
    (&["go"], "kem.GenerateKeypair()", KEM),
    (&["go"], "sig.GenerateKeypair()", SIG),
    (&["rs"], "kem::generate_keypair()", KEM),
    (&["rs"], "sig::generate_keypair()", SIG),
    (
        &["c", "h", "cc", "cpp", "cxx", "hpp"],
        "kp_kem_generate_keypair(",
        KEM,
    ),
    (
        &["c", "h", "cc", "cpp", "cxx", "hpp"],
        "kp_sig_generate_keypair(",
        SIG,
    ),
    (&["java", "kt"], "\"X25519MLKEM768\"", KEM),
    (&["java", "kt"], "\"MLDSA65-Ed25519\"", SIG),
];
const KEM: &str = "ML-KEM-768 (kyberpunk default suite, X25519 hybrid)";
const SIG: &str = "ML-DSA-65 (kyberpunk default suite, Ed25519 composite)";

/// Inventory findings (not vulnerable) for Kyberpunk default-suite key
/// generation; `apply` turns them into KP008 under CNSA 2.0.
// ponytail: line substring match in files that mention kyberpunk, so a call
// in a comment counts too; parse per language if that proves noisy.
pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let Ok(text) = std::str::from_utf8(src) else {
        return Vec::new();
    };
    if !text.to_ascii_lowercase().contains("kyberpunk") {
        return Vec::new();
    }
    let rules: Vec<_> = DEFAULT_SUITE
        .iter()
        .filter(|(exts, _, _)| exts.contains(&ext))
        .collect();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for (_, call, alg) in &rules {
            if line.contains(call) {
                out.push(Finding {
                    location: path.display().to_string(),
                    line: Some(i + 1),
                    kind: "code",
                    algorithm: (*alg).into(),
                    vulnerable: false,
                    detail: format!("call {}", call.trim_end_matches('(')),
                    baseline: false,
                });
            }
        }
    }
    out
}

/// Under CNSA 2.0, post-quantum assets below its parameter sets must go too.
pub fn apply(findings: &mut [Finding]) {
    for f in findings.iter_mut().filter(|f| below(&f.algorithm)) {
        f.vulnerable = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_suite_calls() {
        let py = "from kyberpunk import kem\npk, sk = kem.generate_keypair()\nkem.generate_keypair(suite=\"mlkem1024\")\n";
        let f = scan(Path::new("a.py"), py.as_bytes());
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].line, f[0].algorithm.as_str()), (Some(2), KEM));
        let c = "#include \"kyberpunk.h\"\nkp_kem_generate_keypair_mlkem1024(pk, sk);\nkp_sig_generate_keypair(vk, sk);\n";
        let f = scan(Path::new("a.c"), c.as_bytes());
        assert_eq!((f.len(), f[0].algorithm.as_str()), (1, SIG));
        assert!(scan(Path::new("a.py"), b"x = kem.generate_keypair()").is_empty());

        let mut f = scan(Path::new("a.py"), py.as_bytes());
        assert!(!f[0].vulnerable && f[0].rule().id == "KP000");
        apply(&mut f);
        assert!(f[0].vulnerable && f[0].rule().id == "KP008");
        assert!(below("ML-KEM-768") && below("TLS key exchange X25519MLKEM768"));
        assert!(!below("ML-KEM-1024") && !below("ML-DSA-87") && !below("RSA-2048"));
    }
}
