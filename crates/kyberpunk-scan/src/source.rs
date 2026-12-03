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

/// A local name bound to a vulnerable module, and where it was imported.
struct Binding {
    name: String,
    alg: &'static str,
    line: usize,
    used: bool,
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let (lang, python) = match path.extension().and_then(|e| e.to_str()) {
        Some("py") => (tree_sitter_python::LANGUAGE, true),
        Some("go") => (tree_sitter_go::LANGUAGE, false),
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
        out: Vec::new(),
    };
    s.imports(tree.root_node());
    s.uses(tree.root_node());
    for b in s.binds.iter().filter(|b| !b.used) {
        s.out
            .push(finding(path, b.line, b.alg, format!("import {}", b.name)));
    }
    s.out.sort_by_key(|f| f.line);
    s.out
}

fn finding(path: &Path, line: usize, alg: &str, detail: String) -> Finding {
    Finding {
        location: path.display().to_string(),
        line: Some(line),
        kind: "code",
        algorithm: alg.to_owned(),
        vulnerable: true,
        detail,
    }
}

struct Scan<'a> {
    path: &'a Path,
    src: &'a [u8],
    python: bool,
    binds: Vec<Binding>,
    /// Local names of Go's crypto/tls.
    tls: Vec<String>,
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
        if let Some((_, alg)) = table.iter().find(|(m, _)| *m == module) {
            self.binds.push(Binding {
                name,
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
                if path == "crypto/tls" {
                    self.tls.push(local.clone());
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
                let hit = self.binds.iter_mut().find(|b| {
                    callee == b.name
                        || callee
                            .strip_prefix(&b.name)
                            .is_some_and(|r| r.starts_with('.'))
                });
                if let Some(b) = hit {
                    b.used = true;
                    let alg = b.alg;
                    self.out
                        .push(finding(self.path, line, alg, format!("call {callee}")));
                }
            }
            "composite_literal" => self.tls_config(n, line),
            _ => {}
        }
        children(n).for_each(|c| self.uses(c));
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
