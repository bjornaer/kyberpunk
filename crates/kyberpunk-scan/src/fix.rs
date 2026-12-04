//! `kyberpunk fix`: behaviour-preserving rewrites. Only TLS curve / group
//! lists are edited: X25519MLKEM768 goes first, the existing curves stay as
//! fallback, so peers without post-quantum support still connect. Everything
//! else (RSA/ECC library code) changes key and data formats, so it is never
//! rewritten; `fix` prints the matching recipe instead.

use std::path::Path;

use tree_sitter::{Node, Parser};

pub const HYBRID: &str = "X25519MLKEM768";

/// One insertion at a byte offset.
#[derive(Debug, PartialEq)]
pub struct Edit {
    pub at: usize,
    pub insert: String,
}

/// Edits for one file; empty if nothing to rewrite.
pub fn edits(path: &Path, src: &[u8]) -> Vec<Edit> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let lang: tree_sitter::Language = match ext {
        "go" => tree_sitter_go::LANGUAGE.into(),
        "js" | "mjs" | "cjs" | "jsx" => tree_sitter_javascript::LANGUAGE.into(),
        "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "c" | "h" => tree_sitter_c::LANGUAGE.into(),
        "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" => tree_sitter_cpp::LANGUAGE.into(),
        "rs" => tree_sitter_rust::LANGUAGE.into(),
        _ => return Vec::new(),
    };
    if !src
        .windows(5)
        .any(|w| w.eq_ignore_ascii_case(b"curve") || w.eq_ignore_ascii_case(b"group"))
    {
        return Vec::new(); // cheap pre-filter
    }
    let mut parser = Parser::new();
    parser.set_language(&lang).expect("grammar ABI");
    let Some(tree) = parser.parse(src, None) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk(tree.root_node(), src, ext, &mut out);
    out.sort_by_key(|e| e.at);
    out
}

fn text<'a>(n: Node, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// Insert just after the opening quote of a string literal that lacks the hybrid group.
fn string_edit(n: Node, src: &[u8]) -> Option<Edit> {
    let t = text(n, src);
    let q = t.find(['"', '\''])?;
    let inner = t[q + 1..].trim_end_matches(['"', '\'']);
    if inner.is_empty() || inner.contains(HYBRID) {
        return None;
    }
    Some(Edit {
        at: n.start_byte() + q + 1,
        insert: format!("{HYBRID}:"),
    })
}

fn walk(n: Node, src: &[u8], ext: &str, out: &mut Vec<Edit>) {
    match (ext, n.kind()) {
        // Go: CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}
        ("go", "keyed_element") => {
            let key = n.named_child(0).map_or("", |k| text(k, src));
            if key == "CurvePreferences"
                && let Some(value) = n.named_child(1)
            {
                let lit = if value.kind() == "composite_literal" {
                    Some(value)
                } else {
                    value.named_child(0)
                };
                if let Some(lit) = lit.filter(|l| l.kind() == "composite_literal")
                    && let (Some(ty), Some(body)) = (
                        lit.child_by_field_name("type"),
                        lit.child_by_field_name("body"),
                    )
                    && !text(body, src).contains(HYBRID)
                    && let Some(pkg) = text(ty, src)
                        .trim_start_matches("[]")
                        .strip_suffix(".CurveID")
                {
                    out.push(Edit {
                        at: body.start_byte() + 1,
                        insert: format!("{pkg}.{HYBRID}, "),
                    });
                }
            }
        }
        // Node: { ecdhCurve: 'X25519:P-256' }
        ("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx", "pair") => {
            let key = n.child_by_field_name("key").map_or("", |k| text(k, src));
            if key.trim_matches(['"', '\'']) == "ecdhCurve"
                && let Some(v) = n
                    .child_by_field_name("value")
                    .filter(|v| v.kind() == "string")
            {
                out.extend(string_edit(v, src));
            }
        }
        // OpenSSL: SSL_CTX_set1_groups_list(ctx, "X25519:P-256") and friends
        ("c" | "h" | "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx", "call_expression") => {
            let f = n
                .child_by_field_name("function")
                .map_or("", |f| text(f, src));
            if [
                "SSL_CTX_set1_groups_list",
                "SSL_set1_groups_list",
                "SSL_CTX_set1_curves_list",
                "SSL_set1_curves_list",
            ]
            .contains(&f)
                && let Some(args) = n.child_by_field_name("arguments")
            {
                let s = (0..args.named_child_count())
                    .filter_map(|i| args.named_child(i as u32))
                    .find(|a| a.kind() == "string_literal");
                out.extend(s.and_then(|s| string_edit(s, src)));
            }
        }
        // Rust openssl crate: builder.set_groups_list("X25519:P-256")
        ("rs", "call_expression") => {
            let f = n.child_by_field_name("function");
            let method = f
                .filter(|f| f.kind() == "field_expression")
                .and_then(|f| f.child_by_field_name("field"))
                .map_or("", |m| text(m, src));
            if (method == "set_groups_list" || method == "set_curves_list")
                && let Some(args) = n.child_by_field_name("arguments")
            {
                let s = (0..args.named_child_count())
                    .filter_map(|i| args.named_child(i as u32))
                    .find(|a| a.kind() == "string_literal");
                out.extend(s.and_then(|s| string_edit(s, src)));
            }
        }
        _ => {}
    }
    for i in 0..n.child_count() {
        if let Some(c) = n.child(i) {
            walk(c, src, ext, out);
        }
    }
}

/// For a Go file: the minor version of the nearest go.mod's `go` directive,
/// if it is below 24. Go then applies GODEBUG=tlsmlkem=0, which removes
/// X25519MLKEM768 from the default list that CurvePreferences filters
/// (crypto/tls `curvePreferences`), so the rewrite has no effect on its own.
pub fn go_mod_too_old(file: &Path) -> Option<(std::path::PathBuf, u32)> {
    let mut dir = file.parent();
    while let Some(d) = dir {
        let gomod = d.join("go.mod");
        if let Ok(text) = std::fs::read_to_string(&gomod) {
            let minor = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("go "))
                .and_then(|v| v.trim().strip_prefix("1."))
                .and_then(|v| v.split('.').next()?.parse::<u32>().ok())?;
            return (minor < 24).then_some((gomod, minor));
        }
        dir = d.parent();
    }
    None
}

/// Apply edits (sorted by offset) to the source.
pub fn apply(src: &str, edits: &[Edit]) -> String {
    let mut out = String::with_capacity(src.len() + edits.len() * 20);
    let mut last = 0;
    for e in edits {
        out.push_str(&src[last..e.at]);
        out.push_str(&e.insert);
        last = e.at;
    }
    out.push_str(&src[last..]);
    out
}

/// Unified diff with 3 lines of context, as `git apply` and `patch` expect.
/// Edits only insert text within lines, so lines correspond one to one.
pub fn diff(path: &str, before: &str, after: &str) -> String {
    const CTX: usize = 3;
    let path = path.strip_prefix("./").unwrap_or(path);
    let (b, a): (Vec<&str>, Vec<&str>) = (before.lines().collect(), after.lines().collect());
    let changed: Vec<usize> = (0..b.len().min(a.len()))
        .filter(|&i| b[i] != a[i])
        .collect();
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    let mut i = 0;
    while i < changed.len() {
        // Merge changes whose context windows touch into one hunk.
        let start = changed[i].saturating_sub(CTX);
        let mut j = i;
        while j + 1 < changed.len() && changed[j + 1] <= changed[j] + 2 * CTX {
            j += 1;
        }
        let end = (changed[j] + CTX + 1).min(b.len());
        out += &format!("@@ -{s},{n} +{s},{n} @@\n", s = start + 1, n = end - start);
        for k in start..end {
            if b[k] == a[k] {
                out += &format!(" {}\n", b[k]);
            } else {
                out += &format!("-{}\n+{}\n", b[k], a[k]);
            }
        }
        i = j + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix(name: &str, src: &str) -> String {
        apply(src, &edits(Path::new(name), src.as_bytes()))
    }

    #[test]
    fn go() {
        let src = "package x\nimport t \"crypto/tls\"\nvar c = &t.Config{\n\tCurvePreferences: []t.CurveID{t.X25519, t.CurveP256},\n}\n";
        let out = fix("a.go", src);
        assert!(
            out.contains("CurvePreferences: []t.CurveID{t.X25519MLKEM768, t.X25519, t.CurveP256}"),
            "{out}"
        );
        assert_eq!(fix("a.go", &out), out, "idempotent");
    }

    #[test]
    fn node_c_rust() {
        let js = fix("a.js", "https.createServer({ ecdhCurve: 'X25519:P-256' })");
        assert!(
            js.contains("ecdhCurve: 'X25519MLKEM768:X25519:P-256'"),
            "{js}"
        );
        let c = fix(
            "a.c",
            "void f(SSL_CTX *c) { SSL_CTX_set1_groups_list(c, \"X25519:P-256\"); }",
        );
        assert!(c.contains("\"X25519MLKEM768:X25519:P-256\""), "{c}");
        let rs = fix(
            "a.rs",
            "fn f(b: &mut B) { b.set_groups_list(\"P-256\").unwrap(); }",
        );
        assert!(
            rs.contains("set_groups_list(\"X25519MLKEM768:P-256\")"),
            "{rs}"
        );
        // Already hybrid, or a variable: untouched.
        let same = "https.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' }); SSL_CTX_set1_groups_list(c, list);";
        assert_eq!(fix("a.js", same), same);
    }

    #[test]
    fn old_go_mod() {
        let dir = std::env::temp_dir().join(format!("kp-gomod-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("cmd")).unwrap();
        std::fs::write(dir.join("go.mod"), "module x\n\ngo 1.21\n").unwrap();
        assert_eq!(
            go_mod_too_old(&dir.join("cmd/main.go")).map(|(_, m)| m),
            Some(21)
        );
        std::fs::write(dir.join("go.mod"), "module x\n\ngo 1.24.2\n").unwrap();
        assert!(go_mod_too_old(&dir.join("cmd/main.go")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn diff_format() {
        let d = diff("./x.go", "a\nb\nc\n", "a\nB\nc\n");
        assert_eq!(
            d,
            "--- a/x.go\n+++ b/x.go\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"
        );
    }
}
