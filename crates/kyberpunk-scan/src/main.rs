//! `kyberpunk scan`: offline inventory of quantum-vulnerable public-key crypto.
//! Never touches the network except for an explicit endpoint probe.

mod cbom;
mod files;
mod source;
mod tls;

use std::path::Path;
use std::process::ExitCode;

pub struct Finding {
    /// File path, or host:port for endpoints.
    pub location: String,
    pub line: Option<usize>,
    /// certificate | private-key | public-key | code | endpoint
    pub kind: &'static str,
    pub algorithm: String,
    pub vulnerable: bool,
    pub detail: String,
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

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", "venv", "vendor"];
const MAX_FILE: u64 = 4 << 20;

const USAGE: &str = "usage: kyberpunk scan [--cbom FILE] [--tls HOST[:PORT]]... [PATH]...";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("scan") {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let (mut cbom_out, mut hosts, mut paths) = (None, Vec::new(), Vec::new());
    while let Some(a) = args.next() {
        match (
            a.as_str(),
            a.starts_with("--").then(|| args.next()).flatten(),
        ) {
            ("--cbom", Some(v)) => cbom_out = Some(v),
            ("--tls", Some(v)) => hosts.push(v),
            (_, None) if !a.starts_with("--") => paths.push(a),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if paths.is_empty() && hosts.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let mut findings = Vec::new();
    for p in &paths {
        walk(Path::new(p), &mut findings);
    }
    for h in &hosts {
        findings.extend(tls::probe(h));
    }
    // Stable sort: P1, P2, P3, then not vulnerable; scan order within each.
    findings.sort_by_key(|f| (f.priority() == 0, f.priority()));
    summary(&findings);
    if let Some(file) = cbom_out {
        let json = serde_json::to_string_pretty(&cbom::render(&findings)).expect("json");
        if let Err(e) = std::fs::write(&file, json + "\n") {
            eprintln!("error: writing {file}: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn walk(path: &Path, out: &mut Vec<Finding>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        eprintln!("warning: cannot read {}", path.display());
        return;
    };
    if meta.is_dir() {
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| SKIP_DIRS.contains(&n))
        {
            return;
        }
        let Ok(rd) = std::fs::read_dir(path) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        entries.iter().for_each(|e| walk(e, out));
    } else if meta.is_file()
        && meta.len() <= MAX_FILE
        && let Ok(data) = std::fs::read(path)
    {
        out.extend(files::scan(path, &data));
        out.extend(source::scan(path, &data));
    }
}

fn summary(findings: &[Finding]) {
    for f in findings {
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.location),
            None => f.location.clone(),
        };
        let mark = match f.priority() {
            0 => "ok".to_string(),
            p => format!("P{p}"),
        };
        let detail = if f.detail.is_empty() {
            String::new()
        } else {
            format!(" ({})", f.detail)
        };
        println!("{mark:2} {:11} {:24} {loc}{detail}", f.kind, f.algorithm);
    }
    let count = |p| findings.iter().filter(|f| f.priority() == p).count();
    let n = findings.iter().filter(|f| f.vulnerable).count();
    println!(
        "\n{n} quantum-vulnerable of {} crypto assets found (P1 {}, P2 {}, P3 {})",
        findings.len(),
        count(1),
        count(2),
        count(3)
    );
    if n > 0 {
        println!(
            "P1 key exchange, encryption, private keys (harvest now, decrypt later); \
             P2 signatures and other code; P3 certificates and public keys"
        );
    }
}
