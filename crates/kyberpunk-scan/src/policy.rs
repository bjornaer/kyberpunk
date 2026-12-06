//! Policy profiles: when each kind of quantum-vulnerable use must be gone.
//!
//! Built-in profiles quote their source; dates were read from the documents
//! themselves (see `source`). Custom profiles use the same schema in YAML.

use serde::Deserialize;

use crate::Finding;

/// A deadline: migrate by `migrate_by`; `disallowed_after` is the hard stop.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Deadline {
    pub migrate_by: String,
    #[serde(default)]
    pub disallowed_after: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Override {
    /// Applies when the finding's algorithm starts with this (case-insensitive), e.g. "DSA".
    pub algorithm: String,
    #[serde(flatten)]
    pub deadline: Deadline,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub name: String,
    pub source: String,
    /// Key exchange and public-key encryption (KP001, KP003, KP004).
    pub key_establishment: Deadline,
    /// Signatures, certificates (KP002, KP006).
    pub signature: Deadline,
    #[serde(default)]
    pub overrides: Vec<Override>,
    /// Also require the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87): weaker
    /// post-quantum assets become findings (KP008).
    #[serde(default)]
    pub cnsa_parameter_sets: bool,
}

pub const BUILT_IN: &[&str] = &[
    "nist-ir-8547",
    "nist-ir-8547-federal",
    "bsi-tr-02102-1",
    "cnsa-2.0",
];

fn d(migrate_by: &str, disallowed_after: Option<&str>) -> Deadline {
    Deadline {
        migrate_by: migrate_by.into(),
        disallowed_after: disallowed_after.map(Into::into),
    }
}

impl Policy {
    /// A built-in profile by name, or a YAML file path.
    pub fn load(name_or_path: &str) -> Result<Policy, String> {
        match name_or_path {
            // NIST IR 8547 (final, Oct 2026), Tables 2 and 4: ECDSA, EdDSA, RSA,
            // finite-field and elliptic-curve DH/MQV "Deprecated after 2030,
            // Disallowed after 2035".
            "nist-ir-8547" => Ok(Policy {
                name: "NIST IR 8547".into(),
                source: "NIST IR 8547 (final, October 2026), Tables 2 and 4, https://doi.org/10.6028/NIST.IR.8547".into(),
                key_establishment: d("2030-12-31", Some("2035-12-31")),
                signature: d("2030-12-31", Some("2035-12-31")),
                overrides: Vec::new(),
                cnsa_parameter_sets: false,
            }),
            // NIST IR 8547 Sec. 4 citing EO 14412 / OMB M-26-15: high value
            // assets and high impact systems adopt PQC for key establishment by
            // Dec 31 2030 and for digital signatures by Dec 31 2031.
            "nist-ir-8547-federal" => Ok(Policy {
                name: "NIST IR 8547 + OMB M-26-15 (federal high-value systems)".into(),
                source: "NIST IR 8547 (final, October 2026), Sec. 4, citing EO 14412 and OMB M-26-15".into(),
                key_establishment: d("2030-12-31", Some("2035-12-31")),
                signature: d("2031-12-31", Some("2035-12-31")),
                overrides: Vec::new(),
                cnsa_parameter_sets: false,
            }),
            // BSI TR-02102-1 version 2026-01: classic key agreement alone "only
            // recommended until the end of 2031"; classic signatures "only
            // recommended until the end of 2035"; DSA "only recommended until 2029".
            "bsi-tr-02102-1" => Ok(Policy {
                name: "BSI TR-02102-1".into(),
                source: "BSI TR-02102-1, version 2026-01, Sec. 2.1 and 5.3".into(),
                key_establishment: d("2031-12-31", None),
                signature: d("2035-12-31", None),
                overrides: vec![Override { algorithm: "DSA".into(), deadline: d("2029-12-31", None) }],
                cnsa_parameter_sets: false,
            }),
            // NSA CNSA 2.0 FAQ v2.2 (October 2026), "Timeframe", citing CNSSP 15:
            // "By December 31, 2030, all NSS equipment and services that cannot
            // support CNSA 2.0 must be phased out" (and encryption QR by default);
            // "By December 31, 2031, CNSA 2.0 algorithms are mandated for use".
            "cnsa-2.0" => Ok(Policy {
                name: "CNSA 2.0".into(),
                source: "NSA CNSA 2.0 and Quantum Computing FAQ, version 2.2 (October 2026), Timeframe, citing CNSSP 15".into(),
                key_establishment: d("2030-12-31", Some("2031-12-31")),
                signature: d("2031-12-31", Some("2031-12-31")),
                overrides: Vec::new(),
                cnsa_parameter_sets: true,
            }),
            path => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    format!(
                        "unknown policy `{path}`: not a built-in ({}) and not a readable file ({e})",
                        BUILT_IN.join(", ")
                    )
                })?;
                let p: Policy = serde_yaml_ng::from_str(&text)
                    .map_err(|e| format!("policy file `{path}` is not valid: {e}"))?;
                for date in [&p.key_establishment, &p.signature]
                    .into_iter()
                    .chain(p.overrides.iter().map(|o| &o.deadline))
                    .flat_map(|d| std::iter::once(&d.migrate_by).chain(d.disallowed_after.as_ref()))
                {
                    if !is_date(date) {
                        return Err(format!("policy file `{path}`: `{date}` is not a YYYY-MM-DD date"));
                    }
                }
                Ok(p)
            }
        }
    }

    /// Deadline for one finding; None if it is not quantum-vulnerable.
    pub fn deadline(&self, f: &Finding) -> Option<Deadline> {
        if !f.vulnerable {
            return None;
        }
        let alg = f.algorithm.to_ascii_uppercase();
        if let Some(o) = self
            .overrides
            .iter()
            .find(|o| alg.starts_with(&o.algorithm.to_ascii_uppercase()))
        {
            return Some(o.deadline.clone());
        }
        Some(match f.rule().id {
            "KP001" | "KP003" | "KP004" => self.key_establishment.clone(),
            "KP002" | "KP006" => self.signature.clone(),
            "KP008" if f.algorithm.contains("KEM") => self.key_establishment.clone(),
            "KP008" => self.signature.clone(),
            // Private and public keys can be used for either: take the earlier date.
            _ => std::cmp::min_by(
                self.key_establishment.clone(),
                self.signature.clone(),
                |a, b| a.migrate_by.cmp(&b.migrate_by),
            ),
        })
    }
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(kind: &'static str, algorithm: &str, detail: &str) -> Finding {
        Finding {
            location: "x".into(),
            line: Some(1),
            kind,
            algorithm: algorithm.into(),
            vulnerable: true,
            detail: detail.into(),
            baseline: false,
        }
    }

    #[test]
    fn built_ins_assign_deadlines_by_use() {
        let bsi = Policy::load("bsi-tr-02102-1").unwrap();
        let ke = finding("code", "RSA", "encrypt: x");
        let sig = finding("code", "ECDSA", "sign: x");
        let dsa = finding("code", "DSA", "sign: x");
        let key = finding("private-key", "RSA-2048", "");
        assert_eq!(bsi.deadline(&ke).unwrap().migrate_by, "2031-12-31");
        assert_eq!(bsi.deadline(&sig).unwrap().migrate_by, "2035-12-31");
        assert_eq!(bsi.deadline(&dsa).unwrap().migrate_by, "2029-12-31");
        assert_eq!(bsi.deadline(&key).unwrap().migrate_by, "2031-12-31");
        let cnsa = Policy::load("cnsa-2.0").unwrap();
        assert_eq!(cnsa.deadline(&ke).unwrap().migrate_by, "2030-12-31");
        assert_eq!(cnsa.deadline(&sig).unwrap().migrate_by, "2031-12-31");
        let fed = Policy::load("nist-ir-8547-federal").unwrap();
        assert_eq!(fed.deadline(&sig).unwrap().migrate_by, "2031-12-31");
        let mut ok = finding("code", "ECDSA", "sign: x");
        ok.vulnerable = false;
        assert!(fed.deadline(&ok).is_none());
    }

    #[test]
    fn custom_yaml() {
        let dir = std::env::temp_dir().join(format!("kp-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("p.yaml");
        std::fs::write(
            &good,
            "name: Acme\nsource: internal\nkey_establishment: {migrate_by: 2028-06-30}\n\
             signature: {migrate_by: 2029-12-31, disallowed_after: 2031-12-31}\n\
             overrides:\n  - {algorithm: Ed25519, migrate_by: 2030-12-31}\n",
        )
        .unwrap();
        let p = Policy::load(good.to_str().unwrap()).unwrap();
        assert_eq!(
            p.deadline(&finding("code", "Ed25519", "sign: x"))
                .unwrap()
                .migrate_by,
            "2030-12-31"
        );
        let bad = dir.join("bad.yaml");
        std::fs::write(&bad, "name: A\nsource: b\nkey_establishment: {migrate_by: \"2028-6-30\"}\nsignature: {migrate_by: 2029-12-31}\n").unwrap();
        assert!(
            Policy::load(bad.to_str().unwrap())
                .unwrap_err()
                .contains("YYYY-MM-DD")
        );
        assert!(Policy::load("nope").unwrap_err().contains("nist-ir-8547"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
