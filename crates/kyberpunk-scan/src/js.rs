//! JavaScript and TypeScript: Node `crypto` (algorithm as a string argument),
//! WebCrypto (`subtle.*` with algorithm names), algorithm-specific npm
//! packages resolved through `import` / `require`, and TLS `ecdhCurve`.

use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::Finding;

const NODE_CRYPTO: &[&str] = &["crypto", "node:crypto"];

/// npm packages that are RSA/EC/EdDSA/X25519-only. (module, default alg).
const ALG_MODULES: &[(&str, &str)] = &[
    ("tweetnacl", "X25519/Ed25519"),
    ("tweetnacl-util", ""),
    ("@noble/ed25519", "Ed25519"),
    ("@noble/secp256k1", "EC secp256k1"),
    ("@noble/curves/ed25519", "Ed25519"),
    ("@noble/curves/ed448", "Ed448"),
    ("@noble/curves/secp256k1", "EC secp256k1"),
    ("@noble/curves/p256", "EC P-256"),
    ("@noble/curves/p384", "EC P-384"),
    ("@noble/curves/p521", "EC P-521"),
    ("@noble/curves/nist", "EC"),
    ("elliptic", "EC"),
    ("node-rsa", "RSA"),
    ("node-forge", ""),
];

const WEBCRYPTO_METHODS: &[&str] = &[
    "generateKey",
    "importKey",
    "exportKey",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "deriveKey",
    "deriveBits",
    "wrapKey",
    "unwrapKey",
];

/// WebCrypto algorithm names -> (alg, verb). "encrypt"/"exchange" make it P1.
const WEBCRYPTO_ALGS: &[(&str, &str, &str)] = &[
    ("RSA-OAEP", "RSA", "encrypt"),
    ("RSA-PSS", "RSA", "sign"),
    ("RSASSA-PKCS1-v1_5", "RSA", "sign"),
    ("ECDSA", "ECDSA", "sign"),
    ("ECDH", "ECDH", "key exchange"),
    ("Ed25519", "Ed25519", "sign"),
    ("Ed448", "Ed448", "sign"),
    ("X25519", "X25519", "key exchange"),
    ("X448", "X448", "key exchange"),
];

/// A local name bound to a module, or to one export of it.
struct Binding {
    name: String,
    module: &'static str,
    member: Option<String>,
    line: usize,
    used: bool,
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let lang = match path.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs" | "cjs" | "jsx") => tree_sitter_javascript::LANGUAGE,
        Some("ts" | "mts" | "cts") => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        Some("tsx") => tree_sitter_typescript::LANGUAGE_TSX,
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
        binds: Vec::new(),
        out: Vec::new(),
    };
    s.imports(tree.root_node());
    s.uses(tree.root_node());
    let used: Vec<&str> = s
        .binds
        .iter()
        .filter(|b| b.used)
        .map(|b| b.module)
        .collect();
    for b in s.binds.iter().filter(|b| !used.contains(&b.module)) {
        if let Some((_, alg)) = ALG_MODULES
            .iter()
            .find(|(m, a)| *m == b.module && !a.is_empty())
        {
            s.out
                .push(finding(path, b.line, alg, format!("import {}", b.module)));
        }
    }
    crate::source::merge_lines(&mut s.out);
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
        baseline: false,
    }
}

fn unquote(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'' || c == '`')
}

struct Scan<'a> {
    path: &'a Path,
    src: &'a [u8],
    binds: Vec<Binding>,
    out: Vec<Finding>,
}

impl Scan<'_> {
    fn text(&self, n: Node) -> String {
        n.utf8_text(self.src)
            .unwrap_or("")
            .split_whitespace()
            .collect()
    }

    fn module(spec: &str) -> Option<&'static str> {
        NODE_CRYPTO
            .iter()
            .copied()
            .chain(ALG_MODULES.iter().map(|(m, _)| *m))
            .find(|m| *m == spec)
    }

    fn bind(&mut self, name: String, module: &'static str, member: Option<String>, line: usize) {
        self.binds.push(Binding {
            name,
            module,
            member,
            line,
            used: false,
        });
    }

    /// `import ... from 'm'` and `require('m')` (plain, destructured, `.member`).
    fn imports(&mut self, n: Node) {
        let line = n.start_position().row + 1;
        match n.kind() {
            "import_statement" => {
                let spec = n
                    .child_by_field_name("source")
                    .map(|s| self.text(s))
                    .unwrap_or_default();
                let Some(module) = Self::module(unquote(&spec)) else {
                    return;
                };
                let mut stack = vec![n];
                while let Some(c) = stack.pop() {
                    match c.kind() {
                        "import_specifier" => {
                            let name = c
                                .child_by_field_name("name")
                                .map(|x| self.text(x))
                                .unwrap_or_default();
                            let local = c
                                .child_by_field_name("alias")
                                .map_or(name.clone(), |a| self.text(a));
                            self.bind(local, module, Some(unquote(&name).to_owned()), line);
                        }
                        "namespace_import" => {
                            if let Some(id) = c.named_child(0) {
                                let id = self.text(id);
                                self.bind(id, module, None, line);
                            }
                        }
                        "import_clause" => {
                            for i in 0..c.named_child_count() {
                                let k = c.named_child(i as u32).unwrap();
                                if k.kind() == "identifier" {
                                    let id = self.text(k);
                                    self.bind(id, module, None, line);
                                } else {
                                    stack.push(k);
                                }
                            }
                        }
                        _ => (0..c.named_child_count())
                            .filter_map(|i| c.named_child(i as u32))
                            .for_each(|k| stack.push(k)),
                    }
                }
                return;
            }
            "variable_declarator" => {
                if let (Some(name), Some(value)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) {
                    // require('m') or require('m').member
                    let v = self.text(value);
                    if let Some(rest) = v.strip_prefix("require(") {
                        let (spec, after) = rest.split_once(')').unwrap_or((rest, ""));
                        if let Some(module) = Self::module(unquote(spec)) {
                            let member = after.strip_prefix('.').map(str::to_owned);
                            if name.kind() == "object_pattern" {
                                for i in 0..name.named_child_count() {
                                    let p = name.named_child(i as u32).unwrap();
                                    let (key, local) = match p.kind() {
                                        "pair_pattern" => (
                                            p.child_by_field_name("key")
                                                .map(|k| self.text(k))
                                                .unwrap_or_default(),
                                            p.child_by_field_name("value")
                                                .map(|k| self.text(k))
                                                .unwrap_or_default(),
                                        ),
                                        _ => (self.text(p), self.text(p)),
                                    };
                                    self.bind(local, module, Some(key), line);
                                }
                            } else {
                                let local = self.text(name);
                                self.bind(local, module, member, line);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for i in 0..n.child_count() {
            if let Some(c) = n.child(i) {
                self.imports(c);
            }
        }
    }

    /// Module and full member path for `a.b.c` if `a` is bound.
    fn resolve(&mut self, callee: &str) -> Option<(&'static str, Vec<String>)> {
        let mut parts = callee.split('.');
        let root = parts.next()?;
        let b = self.binds.iter_mut().find(|b| b.name == root)?;
        b.used = true;
        let path = b
            .member
            .iter()
            .cloned()
            .chain(parts.map(str::to_owned))
            .collect();
        Some((b.module, path))
    }

    fn uses(&mut self, n: Node) {
        let line = n.start_position().row + 1;
        match n.kind() {
            "call_expression" | "new_expression" => {
                let field = if n.kind() == "call_expression" {
                    "function"
                } else {
                    "constructor"
                };
                let callee = n
                    .child_by_field_name(field)
                    .map(|c| self.text(c))
                    .unwrap_or_default();
                let args = n.child_by_field_name("arguments");
                let first = args
                    .and_then(|a| a.named_child(0))
                    .filter(|a| a.kind() == "string")
                    .map(|a| unquote(&self.text(a)).to_owned());
                if let Some(f) = self.classify(&callee, first.as_deref(), args) {
                    self.out.push(finding(self.path, line, &f.0, f.1));
                }
            }
            "pair" => {
                let key = n
                    .child_by_field_name("key")
                    .map(|k| unquote(&self.text(k)).to_owned())
                    .unwrap_or_default();
                let value = n.child_by_field_name("value");
                let lit = value
                    .filter(|v| v.kind() == "string")
                    .map(|v| unquote(&self.text(v)).to_owned());
                if let Some(v) = lit {
                    if key == "name" {
                        if let Some((_, alg, verb)) = WEBCRYPTO_ALGS
                            .iter()
                            .find(|(w, _, _)| w.eq_ignore_ascii_case(&v))
                        {
                            self.out.push(finding(
                                self.path,
                                line,
                                alg,
                                format!("{verb}: WebCrypto {{ name: '{v}' }}"),
                            ));
                        }
                    } else if key == "ecdhCurve" && !v.contains("X25519MLKEM768") {
                        self.out.push(finding(
                            self.path,
                            line,
                            "TLS ECDHE (no X25519MLKEM768)",
                            format!("ecdhCurve '{v}' excludes hybrid PQ key exchange"),
                        ));
                    }
                }
            }
            _ => {}
        }
        for i in 0..n.child_count() {
            if let Some(c) = n.child(i) {
                self.uses(c);
            }
        }
    }

    fn classify(
        &mut self,
        callee: &str,
        first: Option<&str>,
        args: Option<Node>,
    ) -> Option<(String, String)> {
        // WebCrypto: global `crypto.subtle`, `window.crypto.subtle`, or a bound `subtle`.
        let segs: Vec<&str> = callee.split('.').collect();
        if segs.len() >= 2
            && segs[segs.len() - 2] == "subtle"
            && WEBCRYPTO_METHODS.contains(&segs[segs.len() - 1])
        {
            let a = args.map(|a| self.text(a)).unwrap_or_default();
            for (w, alg, verb) in WEBCRYPTO_ALGS {
                if a.contains(&format!("'{w}'")) || a.contains(&format!("\"{w}\"")) {
                    return Some((alg.to_string(), format!("{verb}: {callee}('{w}')")));
                }
            }
            return None;
        }
        let (module, path) = self.resolve(callee)?;
        let func = path.first().map(String::as_str).unwrap_or("");
        let detail = |v: &str| format!("{v}: {callee}");
        if NODE_CRYPTO.contains(&module) {
            return match func {
                "generateKeyPair" | "generateKeyPairSync" => {
                    let (alg, verb) = match first? {
                        "rsa" | "rsa-pss" => ("RSA", "keygen"),
                        "dsa" => ("DSA", "keygen"),
                        "ec" => ("EC", "keygen"),
                        "ed25519" => ("Ed25519", "keygen"),
                        "ed448" => ("Ed448", "keygen"),
                        "x25519" => ("X25519", "key exchange"),
                        "x448" => ("X448", "key exchange"),
                        "dh" => ("DH", "key exchange"),
                        _ => return None,
                    };
                    Some((alg.into(), format!("{verb}: {callee}('{}')", first?)))
                }
                "publicEncrypt" | "privateDecrypt" => Some(("RSA".into(), detail("encrypt"))),
                "privateEncrypt" | "publicDecrypt" => Some(("RSA".into(), detail("sign"))),
                "createECDH" => Some(("ECDH".into(), detail("key exchange"))),
                "createDiffieHellman" | "getDiffieHellman" | "createDiffieHellmanGroup" => {
                    Some(("DH".into(), detail("key exchange")))
                }
                "diffieHellman" => Some(("ECDH/DH".into(), detail("key exchange"))),
                "createSign" | "createVerify" => {
                    let alg = crate::java::jca_alg(first?)?;
                    Some((alg.into(), format!("sign: {callee}('{}')", first?)))
                }
                _ => None,
            };
        }
        if module == "node-forge" {
            let p = path.join(".").to_ascii_lowercase();
            let alg = if p.contains("rsa") || p.contains("keyfrompem") || p.contains("keytopem") {
                "RSA"
            } else if p.contains("ed25519") {
                "Ed25519"
            } else {
                return None;
            };
            return Some((alg.into(), detail("call")));
        }
        let (_, default) = ALG_MODULES.iter().find(|(m, _)| *m == module)?;
        if default.is_empty() {
            return None;
        }
        let p = path.join(".").to_ascii_lowercase();
        let exchange = p.starts_with("box")
            || p.contains("scalarmult")
            || p.contains("getsharedsecret")
            || p.ends_with("derive");
        let (alg, verb) = if p.contains("x25519") {
            ("X25519", "key exchange")
        } else if p.contains("x448") {
            ("X448", "key exchange")
        } else if exchange {
            (
                if default.starts_with("EC") {
                    "ECDH"
                } else {
                    "X25519"
                },
                "key exchange",
            )
        } else if module == "tweetnacl" && p.starts_with("sign") {
            ("Ed25519", "sign")
        } else if module == "tweetnacl" {
            return None; // secretbox, hash, randomBytes: symmetric
        } else {
            (*default, "call")
        };
        Some((alg.into(), detail(verb)))
    }
}
