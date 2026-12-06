//! `kyberpunk scan`: offline inventory of quantum-vulnerable public-key crypto.
//! Never touches the network except for an explicit endpoint probe.

pub mod c;
pub mod cbom;
pub mod cnsa;
pub mod files;
pub mod fix;
pub mod java;
pub mod js;
pub mod org;
pub mod policy;
pub mod report;
pub mod risk;
pub mod rules;
pub mod rust;
pub mod size;
pub mod source;
pub mod tls;

pub struct Finding {
    /// File path, or host:port for endpoints.
    pub location: String,
    pub line: Option<usize>,
    /// certificate | private-key | public-key | code | endpoint
    pub kind: &'static str,
    pub algorithm: String,
    pub vulnerable: bool,
    pub detail: String,
    /// Present in the `--baseline` file: reported, but doesn't fail the scan.
    pub baseline: bool,
}

impl Finding {
    /// Fixed triage order until the policy engine (Milestone 3) exists.
    /// 1: harvest-now-decrypt-later exposure (key exchange, encryption,
    ///    private keys, endpoints without hybrid TLS); 2: other code use
    ///    (signatures, key generation); 3: certificates and public keys,
    ///    replaced at renewal. 0: not quantum-vulnerable.
    pub fn priority(&self) -> u8 {
        const P1: &[&str] = &[
            "ecdh", "x25519", "x448", "oaep", "encrypt", "decrypt", "exchange", "tls",
        ];
        if !self.vulnerable {
            return 0;
        }
        match self.kind {
            "private-key" | "endpoint" => 1,
            "certificate" | "public-key" => 3,
            _ => {
                let text = format!("{} {}", self.algorithm, self.detail).to_lowercase();
                if self.algorithm == "DH" || P1.iter().any(|k| text.contains(k)) {
                    1
                } else {
                    2
                }
            }
        }
    }
}
