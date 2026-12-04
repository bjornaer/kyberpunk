//! Probes a local rustls server; no internet needed.

use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const KEYS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keys");

/// Serves TLS forever on a random port; returns "127.0.0.1:port".
fn server(hybrid: bool) -> String {
    let mut provider = aws_lc_rs::default_provider();
    if !hybrid {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    }
    let certs = CertificateDer::pem_file_iter(format!("{KEYS}/rsa.crt.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{KEYS}/rsa2048.pkcs8.pem")).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut sock in l.incoming().flatten() {
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    break;
                }
            }
        }
    });
    addr
}

fn probe(addr: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args(["scan", "--tls", addr])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "vulnerable cert => exit 1");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn hybrid_server() {
    let s = probe(&server(true));
    assert!(
        s.contains("ok endpoint    TLS key exchange X25519MLKEM768"),
        "{s}"
    );
    assert!(s.contains("certificate RSA-2048"), "{s}");
}

#[test]
fn classical_server() {
    let s = probe(&server(false));
    assert!(s.contains("P1 endpoint    TLS key exchange X25519 "), "{s}");
    assert!(s.contains("X25519MLKEM768 not offered"), "{s}");
}
