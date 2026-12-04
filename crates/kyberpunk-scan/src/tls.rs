//! TLS endpoint probe. Only runs against hosts the user names on the command line.
//!
//! Handshake 1 offers only X25519MLKEM768: success means the server supports
//! hybrid PQ key exchange. Otherwise handshake 2 offers rustls' classical
//! groups to learn what it does use. The certificate chain is reported from
//! whichever handshake succeeds. Certificates are NOT validated: this is an
//! inventory, and no application data is sent.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::{Finding, files};

const TIMEOUT: Duration = Duration::from_secs(5);

pub fn probe(target: &str) -> Vec<Finding> {
    let addr = if target.contains(':') {
        target.to_owned()
    } else {
        format!("{target}:443")
    };
    let host = addr.rsplit_once(':').map_or(target, |(h, _)| h);

    let hybrid = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let classical = aws_lc_rs::default_provider()
        .kx_groups
        .into_iter()
        .filter(|g| g.name() != rustls::NamedGroup::X25519MLKEM768)
        .collect();
    let (group, certs) = match handshake(&addr, host, hybrid) {
        Ok(r) => r,
        Err(_) => match handshake(&addr, host, classical) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("warning: TLS probe of {addr} failed: {e}");
                return Vec::new();
            }
        },
    };

    let pq = group == "X25519MLKEM768";
    let mut out = vec![Finding {
        location: addr.clone(),
        line: None,
        kind: "endpoint",
        algorithm: format!("TLS key exchange {group}"),
        vulnerable: !pq,
        detail: if pq {
            String::new()
        } else {
            "X25519MLKEM768 not offered".into()
        },
        baseline: false,
    }];
    for (i, c) in certs.iter().enumerate() {
        out.extend(files::object(
            &format!("{addr} chain[{i}]"),
            "CERTIFICATE",
            c,
        ));
    }
    out
}

fn handshake(
    addr: &str,
    host: &str,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Result<(String, Vec<Vec<u8>>), String> {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;

    let sa = addr
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    let mut sock = TcpStream::connect_timeout(&sa, TIMEOUT).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    let group = conn
        .negotiated_key_exchange_group()
        .map_or("unknown".into(), |g| format!("{:?}", g.name()));
    let certs = conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|c| c.to_vec())
        .collect();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok((group, certs))
}

/// Accepts any certificate: we inventory the chain, we don't trust it.
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
