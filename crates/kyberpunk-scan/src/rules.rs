//! Stable rule IDs. Every finding maps to exactly one rule; `kyberpunk
//! explain <id>` prints it. IDs never change meaning; retire, don't reuse.

use crate::Finding;

pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    pub fix: &'static str,
}

const GUIDE: &str = "https://bjornaer.github.io/kyberpunk/migration-guide.html";

pub const RULES: &[Rule] = &[
    Rule {
        id: "KP000",
        name: "not-quantum-vulnerable",
        title: "Post-quantum or hybrid cryptography (informational)",
        why: "Listed for inventory only. ML-KEM, ML-DSA and hybrid X25519MLKEM768 are not broken by Shor's algorithm.",
        fix: "Nothing to do.",
    },
    Rule {
        id: "KP001",
        name: "code-key-exchange-or-encryption",
        title: "Quantum-vulnerable key exchange or public-key encryption in code",
        why: "RSA encryption, ECDH and X25519 protect data in transit or at rest. Anyone recording it today can decrypt it once a large quantum computer exists (harvest now, decrypt later). NIST IR 8547 deprecates these after 2030.",
        fix: "Replace with hybrid X25519 + ML-KEM-768: kyberpunk kem.seal / kem.open. Recipe: migration guide, section 1.",
    },
    Rule {
        id: "KP002",
        name: "code-signature",
        title: "Quantum-vulnerable signature or key generation in code",
        why: "RSA, ECDSA and EdDSA signatures can be forged once a large quantum computer exists. Unlike encryption, past signatures are not at risk until then, but keys and verifiers take years to roll out. NIST IR 8547 deprecates these after 2030.",
        fix: "Replace with composite ML-DSA-65 + Ed25519: kyberpunk sig.sign / sig.verify. Ship the new verifier before the new signer. Recipe: migration guide, section 2.",
    },
    Rule {
        id: "KP003",
        name: "tls-config-without-hybrid",
        title: "TLS configuration disables hybrid post-quantum key exchange",
        why: "An explicit curve list (or a TLS provider) without X25519MLKEM768 turns off the hybrid key exchange modern TLS stacks negotiate by default, so recorded traffic can be decrypted later.",
        fix: "Put X25519MLKEM768 first in the curve list, or remove the list to keep the default. With rustls, use the aws-lc-rs provider: the ring provider has no ML-KEM. Recipe: migration guide, section 3.",
    },
    Rule {
        id: "KP004",
        name: "endpoint-without-hybrid",
        title: "TLS endpoint does not offer hybrid post-quantum key exchange",
        why: "The server does not negotiate X25519MLKEM768, so traffic recorded today can be decrypted later.",
        fix: "Upgrade the TLS library (OpenSSL 3.5+, Go 1.24+, rustls with aws-lc-rs) and do not pin a classical-only curve list.",
    },
    Rule {
        id: "KP005",
        name: "private-key",
        title: "Quantum-vulnerable private key material",
        why: "A stored RSA or elliptic-curve private key decrypts or signs with an algorithm NIST IR 8547 deprecates after 2030. Keys in repos are also a leak risk on their own.",
        fix: "Find what uses the key, migrate that code (KP001 or KP002), then retire the key. Move keys out of the repository into a secret store.",
    },
    Rule {
        id: "KP006",
        name: "certificate",
        title: "Certificate with a quantum-vulnerable key or signature",
        why: "The certificate's key and its issuer's signature use RSA or elliptic curves. Certificates are replaced at renewal, so this is the lowest priority, but the chain must move before 2030.",
        fix: "Track expiry; reissue with post-quantum or composite certificates when your CA supports them (roadmap Milestone 5).",
    },
    Rule {
        id: "KP007",
        name: "public-key",
        title: "Quantum-vulnerable public key",
        why: "Whoever holds the matching private key uses a deprecated algorithm.",
        fix: "Find the owner of the key pair and migrate it (KP001 or KP002).",
    },
    Rule {
        id: "KP008",
        name: "below-cnsa-2.0",
        title: "Post-quantum, but below the CNSA 2.0 parameter sets (--policy cnsa-2.0 only)",
        why: "CNSA 2.0 requires ML-KEM-1024 for key establishment and ML-DSA-87 for signatures in National Security Systems. ML-KEM-512/768, ML-DSA-44/65 and the hybrid X25519MLKEM768 resist quantum attacks but are not CNSA 2.0 algorithms. Under other policies these are informational (KP000).",
        fix: "Use the CNSA 2.0 suites: kem.generate_keypair(suite=\"mlkem1024\") and sig.generate_keypair(suite=\"mldsa87\") (names per language in docs/FORMAT.md). Keys and certificates: reissue with ML-KEM-1024 / ML-DSA-87. TLS: ask your vendor for ML-KEM-1024 key exchange.",
    },
];

pub fn get(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

pub fn explain(r: &Rule) -> String {
    format!(
        "{} {}\n\n{}\n\nWhy it matters: {}\n\nFix: {}\n\nGuide: {GUIDE}\n",
        r.id, r.name, r.title, r.why, r.fix
    )
}

impl Finding {
    pub fn rule(&self) -> &'static Rule {
        let id = match (self.priority(), self.kind) {
            (0, _) => "KP000",
            _ if crate::cnsa::below(&self.algorithm) => "KP008",
            (_, "endpoint") => "KP004",
            (_, "private-key") => "KP005",
            (_, "certificate") => "KP006",
            (_, "public-key") => "KP007",
            _ if self.algorithm.starts_with("TLS ") => "KP003",
            (1, _) => "KP001",
            _ => "KP002",
        };
        get(id).expect("rule table covers every id")
    }

    /// Identity for `--baseline` matching: ignores the line number so moving
    /// code around doesn't make an old finding look new.
    pub fn baseline_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.rule().id,
            self.location,
            self.algorithm,
            self.detail
        )
    }

    /// `RULE:location[:line]`, stable across runs on the same tree.
    pub fn id(&self) -> String {
        match self.line {
            Some(l) => format!("{}:{}:{l}", self.rule().id, self.location),
            None => format!("{}:{}", self.rule().id, self.location),
        }
    }
}
