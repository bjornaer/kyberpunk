//! Python and Go source: resolve imports of quantum-vulnerable crypto modules
//! (including aliases), then report every call through those names. A module
//! imported but never called (type-only use) is reported at its import line.

use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::Finding;

const PY_MODULES: &[(&str, &str)] = &[
    ("cryptography.hazmat.primitives.asymmetric.rsa", "RSA"),
    ("cryptography.hazmat.primitives.asymmetric.ec", "EC"),
    (
        "cryptography.hazmat.primitives.asymmetric.ed25519",
        "Ed25519",
    ),
    ("cryptography.hazmat.primitives.asymmetric.ed448", "Ed448"),
    ("cryptography.hazmat.primitives.asymmetric.x25519", "X25519"),
    ("cryptography.hazmat.primitives.asymmetric.x448", "X448"),
    ("cryptography.hazmat.primitives.asymmetric.dsa", "DSA"),
    ("cryptography.hazmat.primitives.asymmetric.dh", "DH"),
    ("cryptography.hazmat.primitives.asymmetric.padding", "RSA"),
    ("Crypto.PublicKey.RSA", "RSA"),
    ("Crypto.PublicKey.ECC", "EC"),
    ("Crypto.PublicKey.DSA", "DSA"),
    ("Crypto.Cipher.PKCS1_OAEP", "RSA"),
    ("Crypto.Cipher.PKCS1_v1_5", "RSA"),
    ("Crypto.Signature.pkcs1_15", "RSA"),
    ("Crypto.Signature.pss", "RSA"),
    ("Crypto.Signature.DSS", "ECDSA/DSA"),
    ("Crypto.Signature.eddsa", "EdDSA"),
    // PyPI `rsa` (pure-Python RSA, used by google-auth and python-jose).
    ("rsa", "RSA"),
    ("rsa.pem", "RSA"),
];

const GO_PACKAGES: &[(&str, &str)] = &[
    ("crypto/rsa", "RSA"),
    ("crypto/ecdsa", "ECDSA"),
    ("crypto/ecdh", "ECDH"),
    ("crypto/ed25519", "Ed25519"),
    ("crypto/elliptic", "EC"),
    ("crypto/dsa", "DSA"),
    ("golang.org/x/crypto/curve25519", "X25519"),
    ("golang.org/x/crypto/ed25519", "Ed25519"),
];

/// RSA/EC-specific helpers in Go's otherwise generic crypto/x509.
const GO_X509: &[(&str, &str)] = &[
    ("ParsePKCS1PrivateKey", "RSA"),
    ("ParsePKCS1PublicKey", "RSA"),
    ("MarshalPKCS1PrivateKey", "RSA"),
    ("MarshalPKCS1PublicKey", "RSA"),
    ("ParseECPrivateKey", "EC"),
    ("MarshalECPrivateKey", "EC"),
];

/// A local name bound to a vulnerable module, and where it was imported.
struct Binding {
    name: String,
    module: &'static str,
    alg: &'static str,
    line: usize,
    used: bool,
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let (lang, python) = match path.extension().and_then(|e| e.to_str()) {
        Some("py") => (tree_sitter_python::LANGUAGE, true),
        Some("go") => (tree_sitter_go::LANGUAGE, false),
        Some("java") => return crate::java::scan(path, src),
        Some("rs") => return crate::rust::scan(path, src),
        Some("c" | "h" | "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx") => {
            return crate::c::scan(path, src);
        }
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx") => {
            return crate::js::scan(path, src);
        }
        _ => return Vec::new(),
    };
    let mut parser = Parser::new();
    parser.set_language(&lang.into()).expect("grammar ABI");
    let Some(tree) = parser.parse(src, None) else {
        return Vec::new();
    };

    let mut s = Scan {
        path,
        src,
        python,
        binds: Vec::new(),
        tls: Vec::new(),
        x509: Vec::new(),
        in_key_literal: false,
        out: Vec::new(),
    };
    s.imports(tree.root_node());
    s.uses(tree.root_node());
    // Type-only: report the import when no name from that module is used.
    let used: Vec<&str> = s
        .binds
        .iter()
        .filter(|b| b.used)
        .map(|b| b.module)
        .collect();
    for b in s.binds.iter().filter(|b| !used.contains(&b.module)) {
        s.out
            .push(finding(path, b.line, b.alg, format!("import {}", b.name)));
    }
    merge_lines(&mut s.out);
    s.out
}

/// One finding per line: `padding.OAEP(mgf=padding.MGF1(...))` is one use.
pub(crate) fn merge_lines(out: &mut Vec<Finding>) {
    out.sort_by_key(|f| f.line);
    out.dedup_by(|next, prev| {
        if next.line != prev.line {
            return false;
        }
        // A concrete call beats the heuristic's "RSA/ECC" guess.
        if prev.algorithm == "RSA/ECC" {
            prev.algorithm = next.algorithm.clone();
        } else if next.algorithm != "RSA/ECC"
            && !prev.algorithm.split('/').any(|a| a == next.algorithm)
        {
            prev.algorithm = format!("{}/{}", prev.algorithm, next.algorithm);
        }
        prev.detail = format!("{}, {}", prev.detail, next.detail);
        true
    });
}

fn finding(path: &Path, line: usize, alg: &str, detail: String) -> Finding {
    Finding {
        location: path.display().to_string(),
        line: Some(line),
        kind: "code",
        algorithm: alg.to_owned(),
        vulnerable: true,
        detail,
        baseline: false,
    }
}

struct Scan<'a> {
    path: &'a Path,
    src: &'a [u8],
    python: bool,
    binds: Vec<Binding>,
    /// Local names of Go's crypto/tls.
    tls: Vec<String>,
    /// Local names of Go's crypto/x509.
    x509: Vec<String>,
    /// Inside a Go key-struct literal: nested key literals are the same key.
    in_key_literal: bool,
    out: Vec<Finding>,
}

impl Scan<'_> {
    fn text(&self, n: Node) -> String {
        n.utf8_text(self.src)
            .unwrap_or("")
            .split_whitespace()
            .collect()
    }

    fn bind(&mut self, name: String, module: &str, line: usize) {
        let table = if self.python { PY_MODULES } else { GO_PACKAGES };
        let module = module.replacen("Cryptodome.", "Crypto.", 1);
        if let Some((module, alg)) = table.iter().find(|(m, _)| *m == module) {
            self.binds.push(Binding {
                name,
                module,
                alg,
                line,
                used: false,
            });
        }
    }

    fn imports(&mut self, n: Node) {
        let line = n.start_position().row + 1;
        match n.kind() {
            // import a.b.c [as x]
            "import_statement" => {
                for c in children(n) {
                    if c.kind() == "aliased_import" {
                        let module = self.text(c.child_by_field_name("name").unwrap());
                        let alias = self.text(c.child_by_field_name("alias").unwrap());
                        self.bind(alias, &module, line);
                    } else if c.kind() == "dotted_name" {
                        let module = self.text(c);
                        self.bind(module.clone(), &module, line);
                    }
                }
            }
            // from a.b import c [as x]   (c may be a module or a member of one)
            "import_from_statement" => {
                let module = self.text(n.child_by_field_name("module_name").unwrap());
                for c in children_by_field(n, "name") {
                    let (name, local) = match c.kind() {
                        "aliased_import" => (
                            self.text(c.child_by_field_name("name").unwrap()),
                            self.text(c.child_by_field_name("alias").unwrap()),
                        ),
                        _ => (self.text(c), self.text(c)),
                    };
                    self.bind(local.clone(), &format!("{module}.{name}"), line);
                    self.bind(local, &module, line);
                }
            }
            "import_spec" => {
                let path = self.text(n.child_by_field_name("path").unwrap());
                let path = path.trim_matches(['"', '`']);
                let local = match n.child_by_field_name("name") {
                    Some(a) => self.text(a),
                    None => path.rsplit('/').next().unwrap_or(path).to_owned(),
                };
                match path {
                    "crypto/tls" => self.tls.push(local.clone()),
                    "crypto/x509" => self.x509.push(local.clone()),
                    _ => {}
                }
                self.bind(local, path, line);
            }
            _ => children(n).for_each(|c| self.imports(c)),
        }
    }

    fn uses(&mut self, n: Node) {
        let line = n.start_position().row + 1;
        match n.kind() {
            "call" | "call_expression" => {
                let callee = self.text(n.child_by_field_name("function").unwrap());
                if let Some(alg) = self.resolve(&callee) {
                    self.out
                        .push(finding(self.path, line, alg, format!("call {callee}")));
                } else if let Some((pkg, f)) = callee.split_once('.')
                    && self.x509.iter().any(|x| x == pkg)
                    && let Some((_, alg)) = GO_X509.iter().find(|(name, _)| *name == f)
                {
                    self.out
                        .push(finding(self.path, line, alg, format!("call {callee}")));
                } else if let Some(alg) = self.key_method(&callee) {
                    let d = format!("key method {callee} (heuristic)");
                    self.out.push(finding(self.path, line, alg, d));
                }
            }
            "composite_literal" => {
                self.tls_config(n, line);
                let ty = n.child_by_field_name("type").unwrap();
                if ty.kind() == "qualified_type" {
                    let ty = self.text(ty);
                    if let Some(alg) = self.resolve(&ty) {
                        let nested = std::mem::replace(&mut self.in_key_literal, true);
                        if !nested {
                            self.out
                                .push(finding(self.path, line, alg, format!("literal {ty}")));
                        }
                        children(n).for_each(|c| self.uses(c));
                        self.in_key_literal = nested;
                        return;
                    }
                }
            }
            _ => {}
        }
        children(n).for_each(|c| self.uses(c));
    }

    /// `<something named *key*>.sign(...)` etc. in a file that imports a
    /// vulnerable module.
    /// ponytail: name heuristic, no type inference; misses `rk.encrypt`,
    /// `signer.Sign` and flags PQ keys that happen to share the file.
    fn key_method(&self, callee: &str) -> Option<&'static str> {
        const METHODS: &[&str] = &[
            "sign", "verify", "encrypt", "decrypt", "exchange", "Sign", "SignASN1", "Decrypt",
            "ECDH",
        ];
        let (recv, method) = callee.rsplit_once('.')?;
        // Plain `a.b.key` receivers only: a chained call's text holds its
        // arguments, which may mention "key" (`builder.add(key_usage).sign`).
        if !recv
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
        {
            return None;
        }
        let last = recv.rsplit('.').next()?;
        if !METHODS.contains(&method) || !last.to_ascii_lowercase().contains("key") {
            return None;
        }
        let first = self.binds.first()?.alg;
        Some(if self.binds.iter().all(|b| b.alg == first) {
            first
        } else {
            "RSA/ECC"
        })
    }

    /// Algorithm of `name.member...` if `name` is bound to a vulnerable module.
    /// Go qualified names are exactly `pkg.Ident`; anything longer is a local
    /// variable shadowing the package (`rsa.D.Bytes()`).
    fn resolve(&mut self, callee: &str) -> Option<&'static str> {
        let python = self.python;
        let b = self.binds.iter_mut().find(|b| {
            callee == b.name
                || callee
                    .strip_prefix(&b.name)
                    .is_some_and(|r| r.starts_with('.') && (python || !r[1..].contains('.')))
        })?;
        b.used = true;
        Some(b.alg)
    }

    /// Go 1.24+ offers X25519MLKEM768 by default; an explicit CurvePreferences
    /// list without it turns hybrid key exchange off.
    fn tls_config(&mut self, n: Node, line: usize) {
        let ty = self.text(n.child_by_field_name("type").unwrap());
        if !self.tls.iter().any(|t| ty == format!("{t}.Config")) {
            return;
        }
        let body = self.text(n.child_by_field_name("body").unwrap());
        if body.contains("CurvePreferences:") && !body.contains("X25519MLKEM768") {
            self.out.push(finding(
                self.path,
                line,
                "TLS ECDHE (no X25519MLKEM768)",
                "tls.Config CurvePreferences excludes hybrid PQ key exchange".into(),
            ));
        }
    }
}

fn children(n: Node) -> impl Iterator<Item = Node> {
    (0..n.child_count()).filter_map(move |i| n.child(i))
}

fn children_by_field<'t>(n: Node<'t>, field: &'static str) -> Vec<Node<'t>> {
    let mut c = n.walk();
    n.children_by_field_name(field, &mut c).collect()
}
