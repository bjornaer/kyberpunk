use std::process::Command;

#[test]
fn fixtures() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    for (file, alg, vuln) in [
        ("ed25519.pem", "Ed25519", true),
        ("mldsa65.pem", "ML-DSA-65", false),
        ("p256.pub.pem", "EC P-256", true),
        ("p256.sec1.pem", "EC P-256", true),
        ("rsa.cer", "RSA-2048", true),
        ("rsa.crt.pem", "RSA-2048", true),
        ("rsa2048.pkcs1.pem", "RSA-2048", true),
        ("rsa2048.pkcs8.pem", "RSA-2048", true),
        ("ssh_ed25519", "Ed25519 (OpenSSH)", true),
    ] {
        let line = s
            .lines()
            .find(|l| l.contains(&format!("/{file}")))
            .unwrap_or_else(|| panic!("{file} not found in:\n{s}"));
        assert!(line.contains(alg), "{line}");
        assert_eq!(line.starts_with("VULNERABLE"), vuln, "{line}");
    }
    assert!(!s.contains("readme"));
    assert!(s.contains("8 quantum-vulnerable of 9"));
}

#[test]
fn cbom() {
    let file = std::env::temp_dir().join(format!("kyberpunk-cbom-{}.json", std::process::id()));
    let ok = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args(["scan", "--cbom", file.to_str().unwrap()])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rsa.cer"
        ))
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(v["bomFormat"], "CycloneDX");
    assert_eq!(v["specVersion"], "1.6");
    let c = &v["components"][0];
    assert_eq!(c["type"], "cryptographic-asset");
    assert_eq!(c["name"], "RSA-2048");
    assert_eq!(c["cryptoProperties"]["assetType"], "certificate");
    assert!(
        c["evidence"]["occurrences"][0]["location"]
            .as_str()
            .unwrap()
            .ends_with("rsa.cer")
    );
}
