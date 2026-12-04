//! Rust: resolve `use` paths, then classify the full path of every call and
//! every constant (ALL_CAPS) path by crate: RustCrypto, ring / aws-lc-rs,
//! openssl, sodiumoxide. Type positions are not uses; a `use` of a vulnerable
//! item that the file never calls is reported at the `use` line.

use std::path::Path;

use tree_sitter::{Node, Parser};

use crate::Finding;

/// Full path -> (algorithm, verb). "encrypt"/"exchange" make it P1.
fn classify(path: &str) -> Option<(&'static str, &'static str)> {
    let segs: Vec<&str> = path.split("::").collect();
    let any = |f: &dyn Fn(&str) -> bool| segs.iter().any(|s| f(s));
    if any(&|s| {
        let u = s.to_ascii_uppercase();
        u.contains("ML_KEM") || u.contains("MLKEM") || u.contains("ML_DSA") || u.contains("MLDSA")
    }) {
        return None;
    }
    let encrypt = any(&|s| {
        let l = s.to_ascii_lowercase();
        l.contains("oaep") || l.contains("encrypt") || l.contains("decrypt")
    });
    let rsa = |_| Some(("RSA", if encrypt { "encrypt" } else { "call" }));
    match segs[0] {
        "rsa" => rsa(()),
        "p256" | "p384" | "p521" | "p224" | "k256" | "sm2" | "bign256" => {
            let curve = match segs[0] {
                "p256" => "EC P-256",
                "p384" => "EC P-384",
                "p521" => "EC P-521",
                "k256" => "EC secp256k1",
                _ => "EC",
            };
            Some(if segs.contains(&"ecdh") {
                ("ECDH", "key exchange")
            } else if segs.contains(&"ecdsa") {
                ("ECDSA", "sign")
            } else {
                (curve, "call")
            })
        }
        "ecdsa" => Some(("ECDSA", "sign")),
        "ed25519_dalek" | "ed25519" | "ed25519_compact" => Some(("Ed25519", "sign")),
        "ed448_goldilocks" => Some(("Ed448", "sign")),
        "x25519_dalek" => Some(("X25519", "key exchange")),
        "curve25519_dalek" => Some(("Curve25519", "call")),
        "dsa" => Some(("DSA", "sign")),
        "ring" | "aws_lc_rs" => {
            let last = *segs.last()?;
            let u = last.to_ascii_uppercase();
            if u.starts_with("RSA") || last.starts_with("Rsa") || u.starts_with("OAEP") {
                rsa(())
            } else if u.starts_with("ECDSA") || last.starts_with("Ecdsa") {
                Some(("ECDSA", "sign"))
            } else if u.starts_with("ECDH") {
                Some(("ECDH", "key exchange"))
            } else if u == "X25519" {
                Some(("X25519", "key exchange"))
            } else if u.starts_with("ED25519") {
                Some(("Ed25519", "sign"))
            } else {
                None
            }
        }
        "openssl" => match segs.get(1).copied()? {
            "rsa" => rsa(()),
            "ec" => Some(("EC", "call")),
            "ecdsa" => Some(("ECDSA", "sign")),
            "dh" => Some(("DH", "key exchange")),
            "dsa" => Some(("DSA", "sign")),
            "pkey" => match *segs.last()? {
                "RSA" | "RSA_PSS" => rsa(()),
                "EC" => Some(("EC", "call")),
                "ED25519" | "ED448" => Some(("EdDSA", "sign")),
                "X25519" | "X448" => Some(("X25519", "key exchange")),
                "DH" => Some(("DH", "key exchange")),
                "DSA" => Some(("DSA", "sign")),
                _ => None,
            },
            _ => None,
        },
        "sodiumoxide" | "dryoc" => {
            if any(&|s| matches!(s, "box_" | "kx" | "scalarmult" | "sealedbox" | "dryocbox")) {
                Some(("X25519", "key exchange"))
            } else if segs.contains(&"sign") {
                Some(("Ed25519", "sign"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `a::{b, c::d as e, f::*}` -> [(local name, full path)]; globs map "*".
fn expand(prefix: &str, n: Node, src: &[u8], out: &mut Vec<(String, String)>) {
    let text = |n: Node| n.utf8_text(src).unwrap_or("").to_owned();
    let join = |p: &str, s: &str| {
        if p.is_empty() {
            s.to_owned()
        } else {
            format!("{p}::{s}")
        }
    };
    match n.kind() {
        "scoped_use_list" => {
            let p = n.child_by_field_name("path").map(text).unwrap_or_default();
            if let Some(list) = n.child_by_field_name("list") {
                expand(&join(prefix, &p), list, src, out);
            }
        }
        "use_list" => {
            for i in 0..n.named_child_count() {
                expand(prefix, n.named_child(i as u32).unwrap(), src, out);
            }
        }
        "use_as_clause" => {
            let p = n.child_by_field_name("path").map(text).unwrap_or_default();
            let a = n.child_by_field_name("alias").map(text).unwrap_or_default();
            out.push((a, join(prefix, &p)));
        }
        "use_wildcard" => {
            let p = text(n);
            out.push(("*".into(), join(prefix, p.trim_end_matches("::*"))));
        }
        _ => {
            let p = text(n);
            let local = p.rsplit("::").next().unwrap_or(&p).to_owned();
            let full = join(prefix, &p);
            // `use rsa::{self}` binds `rsa`
            let full = full
                .strip_suffix("::self")
                .map(str::to_owned)
                .unwrap_or(full);
            let local = if local == "self" {
                full.rsplit("::").next().unwrap_or("").to_owned()
            } else {
                local
            };
            out.push((local, full));
        }
    }
}

struct Use {
    local: String,
    full: String,
    line: usize,
    used: bool,
}

pub fn scan(path: &Path, src: &[u8]) -> Vec<Finding> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("grammar ABI");
    let Some(tree) = parser.parse(src, None) else {
        return Vec::new();
    };
    let mut s = Scan {
        path,
        src,
        uses: Vec::new(),
        out: Vec::new(),
    };
    s.collect_uses(tree.root_node());
    s.walk(tree.root_node());
    let used: Vec<String> = s
        .uses
        .iter()
        .filter(|u| u.used)
        .map(|u| crate_of(&u.full))
        .collect();
    for u in s.uses.iter().filter(|u| !used.contains(&crate_of(&u.full))) {
        if let Some((alg, _)) = classify(&u.full) {
            s.out
                .push(finding(path, u.line, alg, format!("use {}", u.full)));
        }
    }
    crate::source::merge_lines(&mut s.out);
    s.out
}

fn crate_of(path: &str) -> String {
    path.split("::").next().unwrap_or("").to_owned()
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
    uses: Vec<Use>,
    out: Vec<Finding>,
}

impl Scan<'_> {
    fn text(&self, n: Node) -> String {
        n.utf8_text(self.src)
            .unwrap_or("")
            .split_whitespace()
            .collect()
    }

    fn collect_uses(&mut self, n: Node) {
        if n.kind() == "use_declaration" {
            if let Some(arg) = n.child_by_field_name("argument") {
                let mut pairs = Vec::new();
                expand("", arg, self.src, &mut pairs);
                let line = n.start_position().row + 1;
                for (local, full) in pairs {
                    if classify(&full).is_some()
                        || ["rsa", "ring", "aws_lc_rs", "openssl", "sodiumoxide"]
                            .contains(&crate_of(&full).as_str())
                    {
                        self.uses.push(Use {
                            local,
                            full,
                            line,
                            used: false,
                        });
                    }
                }
            }
            return;
        }
        for i in 0..n.child_count() {
            if let Some(c) = n.child(i) {
                self.collect_uses(c);
            }
        }
    }

    /// Full path for `a::b::c` after expanding `a` through `use`, without turbofish.
    fn resolve(&mut self, path: &str) -> String {
        let path: String = path.split("::<").next().unwrap_or(path).to_owned();
        let path = path.trim_start_matches("::");
        let (first, rest) = path.split_once("::").map_or((path, ""), |(a, b)| (a, b));
        let join = |base: &str| {
            if rest.is_empty() {
                base.to_owned()
            } else {
                format!("{base}::{rest}")
            }
        };
        if let Some(u) = self.uses.iter_mut().find(|u| u.local == first) {
            u.used = true;
            return join(&u.full);
        }
        path.to_owned()
    }

    fn walk(&mut self, n: Node) {
        let line = n.start_position().row + 1;
        match n.kind() {
            "use_declaration" | "attribute_item" => return,
            "call_expression" => {
                let f = n.child_by_field_name("function");
                let f = f.map(|f| {
                    if f.kind() == "generic_function" {
                        f.child_by_field_name("function").unwrap_or(f)
                    } else {
                        f
                    }
                });
                if let Some(f) = f {
                    match f.kind() {
                        "identifier" | "scoped_identifier" => {
                            let full = self.resolve(&self.text(f));
                            if let Some((alg, verb)) = classify(&full) {
                                self.out.push(finding(
                                    self.path,
                                    line,
                                    alg,
                                    format!("{verb}: {full}"),
                                ));
                            }
                        }
                        "field_expression" => {
                            let method = f
                                .child_by_field_name("field")
                                .map(|m| self.text(m))
                                .unwrap_or_default();
                            if method == "set_groups_list" || method == "set_curves_list" {
                                let args = n
                                    .child_by_field_name("arguments")
                                    .map(|a| self.text(a))
                                    .unwrap_or_default();
                                if args.contains('"') && !args.contains("X25519MLKEM768") {
                                    self.out.push(finding(
                                        self.path,
                                        line,
                                        "TLS ECDHE (no X25519MLKEM768)",
                                        format!("{method}{args} excludes hybrid PQ key exchange"),
                                    ));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Constants in value position: &signature::RSA_PKCS1_SHA256, agreement::X25519
            "scoped_identifier" | "identifier" if !is_call_function(n) => {
                let t = self.text(n);
                let last = t.rsplit("::").next().unwrap_or(&t);
                if last.len() > 1
                    && last
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    let full = self.resolve(&t);
                    if full.contains("::")
                        && let Some((alg, verb)) = classify(&full)
                    {
                        self.out
                            .push(finding(self.path, line, alg, format!("{verb}: {full}")));
                    }
                }
                return; // don't re-visit the path's own segments
            }
            _ => {}
        }
        for i in 0..n.child_count() {
            if let Some(c) = n.child(i) {
                self.walk(c);
            }
        }
    }
}

fn is_call_function(n: Node) -> bool {
    let p = n.parent();
    p.is_some_and(|p| {
        (p.kind() == "call_expression" && p.child_by_field_name("function") == Some(n))
            || p.kind() == "generic_function"
            || p.kind() == "scoped_identifier"
    })
}
