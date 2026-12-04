//! Risk scoring: rank findings by how long the data must stay secret and how
//! exposed it is. Inputs come from a project config file (kyberpunk.yaml);
//! with no config, lifetime and exposure are unknown and add nothing.
//!
//! score = base(priority: P1 60, P2 35, P3 15)
//!       + 25 if harvest-now-decrypt-later applies (key exchange, encryption or a
//!            private key protecting data that must stay secret past `threat_year`)
//!       + 10 internet / 5 internal exposure
//!       + 5  if the policy deadline is 3 years away or less
//! capped at 100.

use serde::{Deserialize, Serialize};

use crate::Finding;
use crate::policy::Policy;

/// Default assumed year a quantum computer can break today's public keys.
/// No authority publishes one; 2030 is NIST IR 8547's deprecation year. Set your own.
pub const DEFAULT_THREAT_YEAR: i32 = 2030;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Internet,
    Internal,
    Offline,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub threat_year: Option<i32>,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub paths: Vec<String>,
    #[serde(default)]
    pub data_lifetime_years: Option<u32>,
    #[serde(default)]
    pub exposure: Option<Exposure>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Risk {
    pub score: u8,
    pub data_lifetime_years: Option<u32>,
    pub exposure: Option<Exposure>,
    /// Harvest now, decrypt later applies.
    pub hndl: bool,
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config `{path}`: {e}"))?;
        serde_yaml_ng::from_str(&text).map_err(|e| {
            format!("config `{path}` is not valid: {e}. See docs/risk.md for the format.")
        })
    }

    fn asset(&self, location: &str) -> Option<&Asset> {
        let loc = location.strip_prefix("./").unwrap_or(location);
        self.assets
            .iter()
            .find(|a| a.paths.iter().any(|p| glob(p, loc)))
    }

    /// Risk of one finding; None if it is not quantum-vulnerable.
    pub fn assess(&self, policy: &Policy, f: &Finding, this_year: i32) -> Option<Risk> {
        let deadline = policy.deadline(f)?;
        let asset = self.asset(&f.location);
        let lifetime = asset.and_then(|a| a.data_lifetime_years);
        let exposure = asset.and_then(|a| a.exposure);
        let threat_year = self.threat_year.unwrap_or(DEFAULT_THREAT_YEAR);
        let confidentiality = matches!(f.rule().id, "KP001" | "KP003" | "KP004" | "KP005");
        let hndl = confidentiality && lifetime.is_some_and(|l| this_year + l as i32 >= threat_year);
        let deadline_year: i32 = deadline.migrate_by[..4].parse().unwrap_or(i32::MAX);
        let score = match f.priority() {
            1 => 60,
            2 => 35,
            _ => 15,
        } + if hndl { 25 } else { 0 }
            + match exposure {
                Some(Exposure::Internet) => 10,
                Some(Exposure::Internal) => 5,
                _ => 0,
            }
            + if deadline_year - this_year <= 3 { 5 } else { 0 };
        Some(Risk {
            score: score.min(100),
            data_lifetime_years: lifetime,
            exposure,
            hndl,
        })
    }
}

/// Current year from the system clock (UTC).
pub fn this_year() -> i32 {
    today().0
}

/// Today's date (UTC) as (year, month, day).
pub fn today() -> (i32, u32, u32) {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400) as i64;
    civil(days)
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((yoe + era * 400 + i64::from(m <= 2)) as i32, m, d)
}

/// `*` matches within one path segment, `**` across segments, `?` one character.
fn glob(pattern: &str, path: &str) -> bool {
    fn m(p: &[u8], s: &[u8]) -> bool {
        match p {
            [] => s.is_empty(),
            [b'*', b'*', rest @ ..] => {
                let rest = rest.strip_prefix(b"/").unwrap_or(rest);
                (0..=s.len()).any(|i| m(rest, &s[i..]))
            }
            [b'*', rest @ ..] => (0..=s.len())
                .take_while(|&i| i == 0 || s[i - 1] != b'/')
                .any(|i| m(rest, &s[i..])),
            [b'?', rest @ ..] => s.first().is_some_and(|&c| c != b'/') && m(rest, &s[1..]),
            [c, rest @ ..] => s.first() == Some(c) && m(rest, &s[1..]),
        }
    }
    m(pattern.as_bytes(), path.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(location: &str, kind: &'static str, alg: &str, detail: &str) -> Finding {
        Finding {
            location: location.into(),
            line: Some(1),
            kind,
            algorithm: alg.into(),
            vulnerable: true,
            detail: detail.into(),
            baseline: false,
        }
    }

    #[test]
    fn globbing() {
        assert!(glob(
            "services/payments/**",
            "services/payments/api/crypto.py"
        ));
        assert!(glob("**/billing/*.go", "a/b/billing/x.go"));
        assert!(!glob("**/billing/*.go", "a/billing/sub/x.go"));
        assert!(glob("*.example.com:443", "api.example.com:443"));
        assert!(!glob("services/*", "services/a/b"));
    }

    #[test]
    fn scoring() {
        let cfg: Config = serde_yaml_ng::from_str(
            "threat_year: 2032\nassets:\n  - paths: [\"pay/**\"]\n    data_lifetime_years: 10\n    exposure: internet\n",
        )
        .unwrap();
        let nist = Policy::load("nist-ir-8547").unwrap();
        let enc = finding("./pay/crypto.py", "code", "RSA", "encrypt: x");
        let r = cfg.assess(&nist, &enc, 2026).unwrap();
        // 2026: P1 60 + HNDL 25 + internet 10; deadline 2030 is 4 years away, no bonus.
        assert_eq!(
            r,
            Risk {
                score: 95,
                data_lifetime_years: Some(10),
                exposure: Some(Exposure::Internet),
                hndl: true
            }
        );
        // Signatures don't get the HNDL bonus; deadline 3 years away adds 5.
        let sig = finding("pay/sign.py", "code", "ECDSA", "sign: x");
        assert_eq!(cfg.assess(&nist, &sig, 2027).unwrap().score, 35 + 10 + 5);
        // Unknown asset: nothing added.
        let other = finding("other/x.py", "code", "RSA", "encrypt: x");
        assert_eq!(cfg.assess(&nist, &other, 2026).unwrap().score, 60);
        // Short-lived data: no HNDL.
        let short: Config = serde_yaml_ng::from_str(
            "threat_year: 2032\nassets:\n  - paths: [\"**\"]\n    data_lifetime_years: 1\n",
        )
        .unwrap();
        assert!(!short.assess(&nist, &enc, 2026).unwrap().hndl);
        assert!(Config::load("/no/such.yaml").is_err());
        assert!(serde_yaml_ng::from_str::<Config>("assets: []\nbogus: 1\n").is_err());
        assert!(this_year() >= 2026);
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_788), (2026, 12, 1));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }
}
