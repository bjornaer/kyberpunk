use std::process::Command;

#[test]
fn fixtures() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keys"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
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
        assert_eq!(line.starts_with('P'), vuln, "{line}");
    }
    assert!(!s.contains("readme"));
    assert!(
        s.contains("8 quantum-vulnerable of 9 crypto assets found (P1 5, P2 0, P3 3)"),
        "{s}"
    );
}

#[test]
fn cbom() {
    let file = std::env::temp_dir().join(format!("kyberpunk-cbom-{}.json", std::process::id()));
    let ok = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args(["scan", "--cbom", file.to_str().unwrap()])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/keys/rsa.cer"
        ))
        .status()
        .unwrap()
        .code()
        == Some(1);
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

#[test]
fn source() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/src"),
        ])
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    let mut got: Vec<String> = s
        .lines()
        .filter(|l| l.starts_with('P') && l.contains("/src/"))
        .map(|l| {
            let loc = l.split_whitespace().find(|w| w.contains("/src/")).unwrap();
            let file_line = loc.rsplit('/').next().unwrap();
            let alg = l[15..l.find(loc).unwrap()].trim();
            format!("{file_line} {alg}")
        })
        .collect();
    got.sort();
    let mut want = vec![
        "app.py:6 X25519",
        "app.py:9 RSA",
        "app.py:10 RSA",
        "app.py:11 EC",
        "app.py:12 RSA",
        "app.py:13 Ed25519",
        "app.py:23 RSA",
        "app.py:25 RSA",
        "app.py:26 RSA/ECC",
        "main.go:10 Ed25519",
        "main.go:14 RSA",
        "main.go:15 RSA",
        "main.go:16 ECDSA/EC",
        "main.go:19 TLS ECDHE (no X25519MLKEM768)",
        "more.go:11 EC",
        "more.go:13 ECDSA",
        "more.go:14 EC",
        "more.go:6 RSA",
    ];
    want.sort();
    assert_eq!(got, want, "{s}");
}

/// The migration guide's "after" code must scan clean; "before" must not.
#[test]
fn migration_examples() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args(["scan", dir])
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    for f in [
        "rsa_oaep_after.py",
        "ecdsa_after.py",
        "ecdh_after.py",
        "server.go",
    ] {
        assert!(!s.contains(f), "{f} should scan clean:\n{s}");
    }
    for f in ["rsa_oaep_before.py", "ecdsa_before.py", "ecdh_before.py"] {
        assert!(s.contains(f), "{f} should be flagged:\n{s}");
    }
}

#[test]
fn java() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            "--json",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/java"),
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut got: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let file = f["location"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            format!("{file}:{} {}", f["line"], f["algorithm"].as_str().unwrap())
        })
        .collect();
    got.sort();
    let mut want = vec![
        "Crypto.java:11 RSA",
        "Crypto.java:12 RSA",
        "Crypto.java:13 ECDSA",
        "Crypto.java:14 X25519",
        "Crypto.java:15 EC",
        "Crypto.java:16 EC",
        "Crypto.java:17 Ed25519",
        "Crypto.java:23 DSA",
        "TypesOnly.java:1 RSA",
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn javascript_typescript() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            "--json",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/js"),
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut got: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let file = f["location"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            format!("{file}:{} {}", f["line"], f["algorithm"].as_str().unwrap())
        })
        .collect();
    got.sort();
    let mut want = vec![
        "node.js:7 RSA",
        "node.js:8 RSA",
        "node.js:9 ECDH",
        "node.js:10 X25519",
        "node.js:11 EC",
        "node.js:12 RSA",
        "node.js:13 TLS ECDHE (no X25519MLKEM768)",
        "typesonly.ts:1 X25519/Ed25519",
        "web.ts:5 ECDSA",
        "web.ts:9 RSA",
        "web.ts:10 X25519",
        "web.ts:11 EC P-256",
        "web.ts:12 RSA",
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn c_cpp() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            "--json",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/c"),
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut got: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let file = f["location"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            format!("{file}:{} {}", f["line"], f["algorithm"].as_str().unwrap())
        })
        .collect();
    got.sort();
    let mut want = vec![
        "tls.c:9 RSA",
        "tls.c:10 RSA",
        "tls.c:11 EC/EC P-256",
        "tls.c:12 X25519",
        "tls.c:13 RSA",
        "tls.c:14 TLS ECDHE (no X25519MLKEM768)",
        "tls.c:16 X25519",
        "tls.c:17 Ed25519",
        "types_only.h:1 ECDSA",
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn rust() {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args([
            "scan",
            "--json",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rust"),
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut got: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let file = f["location"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            format!("{file}:{} {}", f["line"], f["algorithm"].as_str().unwrap())
        })
        .collect();
    got.sort();
    let mut want = vec![
        "crypto.rs:9 RSA",
        "crypto.rs:10 RSA",
        "crypto.rs:11 ECDSA",
        "crypto.rs:12 X25519",
        "crypto.rs:13 RSA",
        "crypto.rs:14 X25519",
        "crypto.rs:15 EC",
        "crypto.rs:16 TLS ECDHE (no X25519MLKEM768)",
        "types_only.rs:1 Ed25519",
        "mls_tls.rs:4 X25519",
        "mls_tls.rs:5 ECDH",
        "mls_tls.rs:8 TLS ECDHE (no X25519MLKEM768)",
        "mls_tls.rs:14 TLS ECDHE (no X25519MLKEM768)",
    ];
    want.sort();
    assert_eq!(got, want);
}

/// KP008: under CNSA 2.0, post-quantum keys and Kyberpunk default-suite key
/// generation below ML-KEM-1024 / ML-DSA-87 are findings; elsewhere they are not.
#[test]
fn cnsa_parameter_sets() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cnsa");
    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
            .args(["scan", dir, "--json"])
            .args(extra)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut got: Vec<String> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let loc = f["location"].as_str().unwrap().rsplit('/').next().unwrap();
                format!("{} {loc}:{}", f["rule"].as_str().unwrap(), f["line"])
            })
            .collect();
        got.sort();
        (out.status.code(), got)
    };
    assert_eq!(
        run(&["--policy", "cnsa-2.0"]),
        (
            Some(1),
            vec![
                "KP000 mldsa87.pem:null".to_owned(),
                "KP008 app.py:3".into(),
                "KP008 app.py:4".into(),
                "KP008 main.go:9".into(),
                "KP008 mldsa65.pem:null".into(),
            ]
        )
    );
    assert_eq!(
        run(&[]),
        (
            Some(0),
            vec![
                "KP000 mldsa65.pem:null".to_owned(),
                "KP000 mldsa87.pem:null".into(),
            ]
        )
    );
}
