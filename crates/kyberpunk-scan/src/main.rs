//! `kyberpunk`: offline inventory of quantum-vulnerable public-key crypto.
//! Never touches the network except for an explicit `--tls` endpoint probe.

use std::path::Path;
use std::process::ExitCode;

use kyberpunk_scan::policy::{self, Policy};
use kyberpunk_scan::risk::{self, Config};
use kyberpunk_scan::{Finding, cbom, files, fix, org, report, rules, source, tls};

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", "venv", "vendor"];
const MAX_FILE: u64 = 4 << 20;

const HELP: &str = "\
kyberpunk finds RSA and elliptic-curve cryptography in code, keys, certificates
and TLS endpoints. Pre-audit. Runs offline; only --tls touches the network.

USAGE
    kyberpunk scan [OPTIONS] [PATH]...
    kyberpunk explain [--json] RULE-OR-FINDING-ID
    kyberpunk report [--format markdown|json] [--previous REPORT.json] [--title TEXT] SCAN.json...
    kyberpunk fix [--write] [PATH]...     put X25519MLKEM768 first in TLS curve lists;
                                          prints a patch (or applies it with --write) and
                                          the recipe for everything it does not rewrite
    kyberpunk --help | --version

SCAN OPTIONS
    --format text|json|sarif   Output format (default text)
    --json                     Same as --format json
    --cbom FILE                Also write a CycloneDX 1.6 CBOM to FILE
    --tls HOST[:PORT]          Probe a TLS endpoint (repeatable; port 443 default)
    --policy NAME|FILE         Deadlines per finding: nist-ir-8547 (default),
                               nist-ir-8547-federal, bsi-tr-02102-1, cnsa-2.0,
                               or a YAML file
    --config FILE              Project config: data lifetime and exposure per path, for
                               risk scores (default: ./kyberpunk.yaml if present)
    --baseline FILE            JSON output of an earlier scan; its findings are still
                               reported but don't fail the scan (exit code 1 only
                               for new ones). Create one: kyberpunk scan --json . > FILE

EXIT CODES
    0  no quantum-vulnerable findings
    1  quantum-vulnerable findings (with --baseline: new ones only)
    2  usage error
    3  internal error (for example, the CBOM could not be written)

EXAMPLES
    kyberpunk scan .
    kyberpunk scan --format sarif . > kyberpunk.sarif
    kyberpunk explain KP001
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("scan") => scan(&args[1..]),
        Some("explain") => explain(&args[1..]),
        Some("report") => report_cmd(&args[1..]),
        Some("fix") => fix_cmd(&args[1..]),
        Some("-h" | "--help" | "help") => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("kyberpunk {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => usage(&format!("unknown command `{other}`")),
        None => usage("missing command"),
    }
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("error: {msg}. Run `kyberpunk --help` for usage.");
    ExitCode::from(2)
}

fn scan(args: &[String]) -> ExitCode {
    let (mut format, mut cbom_out, mut hosts, mut paths) = ("text", None, Vec::new(), Vec::new());
    let mut baseline_file = None;
    let mut policy_name = None;
    let mut config_file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => format = "json",
            "--format" => match it.next().map(String::as_str) {
                Some(f @ ("text" | "json" | "sarif")) => format = f,
                _ => return usage("--format takes text, json or sarif"),
            },
            "--cbom" => match it.next() {
                Some(v) => cbom_out = Some(v.clone()),
                None => return usage("--cbom takes a file path"),
            },
            "--policy" => match it.next() {
                Some(v) => policy_name = Some(v.clone()),
                None => {
                    return usage(&format!(
                        "--policy takes a built-in ({}) or a YAML file",
                        policy::BUILT_IN.join(", ")
                    ));
                }
            },
            "--config" => match it.next() {
                Some(v) => config_file = Some(v.clone()),
                None => return usage("--config takes the path of a kyberpunk.yaml"),
            },
            "--baseline" => match it.next() {
                Some(v) => baseline_file = Some(v.clone()),
                None => {
                    return usage("--baseline takes the path of an earlier `scan --json` output");
                }
            },
            "--tls" => match it.next() {
                Some(v) => hosts.push(v.clone()),
                None => return usage("--tls takes HOST[:PORT]"),
            },
            "-h" | "--help" => {
                print!("{HELP}");
                return ExitCode::SUCCESS;
            }
            f if f.starts_with('-') => return usage(&format!("unknown option `{f}`")),
            p => paths.push(p.to_owned()),
        }
    }
    if paths.is_empty() && hosts.is_empty() {
        return usage("nothing to scan: pass a PATH (for example `.`) or --tls HOST");
    }
    if let Some(p) = paths.iter().find(|p| !Path::new(p).exists()) {
        eprintln!("error: `{p}` does not exist. Pass an existing file or directory.");
        return ExitCode::from(2);
    }

    let config_file = config_file.or_else(|| {
        Path::new("kyberpunk.yaml")
            .exists()
            .then(|| "kyberpunk.yaml".to_owned())
    });
    let config = match config_file.as_deref().map(Config::load) {
        None => Config::default(),
        Some(Ok(c)) => c,
        Some(Err(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let policy_name = policy_name
        .or_else(|| config.policy.clone())
        .unwrap_or_else(|| "nist-ir-8547".to_owned());
    let policy = match Policy::load(&policy_name) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let baseline = match baseline_file.as_deref().map(load_baseline) {
        None => Vec::new(),
        Some(Ok(keys)) => keys,
        Some(Err(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut findings = Vec::new();
    for p in &paths {
        walk(Path::new(p), policy.cnsa_parameter_sets, &mut findings);
    }
    for h in &hosts {
        findings.extend(tls::probe(h));
    }
    if policy.cnsa_parameter_sets {
        kyberpunk_scan::cnsa::apply(&mut findings);
    }
    for f in &mut findings {
        f.baseline = baseline.contains(&f.baseline_key());
    }
    let year = risk::this_year();
    let ctx = report::Context {
        policy: &policy,
        config: &config,
        year,
    };
    // P1, P2, P3, then not vulnerable; higher risk first within a priority,
    // scan order otherwise (stable sort).
    findings.sort_by_key(|f| {
        let score = config.assess(&policy, f, year).map_or(0, |r| r.score);
        (f.priority() == 0, f.priority(), std::cmp::Reverse(score))
    });
    match format {
        "json" => println!("{:#}", report::json(&findings, &ctx)),
        "sarif" => println!("{:#}", report::sarif(&findings, &ctx)),
        _ => summary(&findings, &ctx, config_file.is_some()),
    }
    if let Some(file) = cbom_out {
        let json = format!("{:#}\n", cbom::render(&findings));
        if let Err(e) = std::fs::write(&file, json) {
            eprintln!(
                "error: cannot write CBOM to `{file}`: {e}. Check the directory exists and is writable."
            );
            return ExitCode::from(3);
        }
    }
    ExitCode::from(u8::from(
        findings.iter().any(|f| f.vulnerable && !f.baseline),
    ))
}

/// Baseline keys from an earlier `scan --json` output.
fn load_baseline(file: &str) -> Result<Vec<String>, String> {
    let bad = |why: String| {
        format!(
            "cannot use baseline `{file}`: {why}. Create one with `kyberpunk scan --json . > {file}`."
        )
    };
    let text = std::fs::read_to_string(file).map_err(|e| bad(e.to_string()))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| bad(e.to_string()))?;
    if v["schema"] != report::JSON_SCHEMA {
        return Err(bad(format!("expected schema {}", report::JSON_SCHEMA)));
    }
    let s = |f: &serde_json::Value, k: &str| f[k].as_str().unwrap_or_default().to_owned();
    Ok(v["findings"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    format!(
                        "{}|{}|{}|{}",
                        s(f, "rule"),
                        s(f, "location"),
                        s(f, "algorithm"),
                        s(f, "detail")
                    )
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Organisation status report from `scan --json` files (one per repository).
fn report_cmd(args: &[String]) -> ExitCode {
    let (mut format, mut previous, mut title, mut files) = ("markdown", None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--format" => match it.next().map(String::as_str) {
                Some(f @ ("markdown" | "json")) => format = f,
                _ => return usage("--format takes markdown or json"),
            },
            "--previous" => match it.next() {
                Some(v) => previous = Some(v.clone()),
                None => {
                    return usage(
                        "--previous takes an earlier `kyberpunk report --format json` output",
                    );
                }
            },
            "--title" => match it.next() {
                Some(v) => title = Some(v.clone()),
                None => return usage("--title takes a text"),
            },
            f if f.starts_with('-') => return usage(&format!("unknown option `{f}`")),
            f => files.push(f.to_owned()),
        }
    }
    if files.is_empty() {
        return usage(
            "report takes one or more `kyberpunk scan --json` files, for example scans/*.json",
        );
    }
    let repos = match files
        .iter()
        .map(|f| org::Repo::load(f))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let previous = match previous.map(|p| {
        std::fs::read_to_string(&p)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).map_err(|e| e.to_string()))
            .and_then(|v| {
                if v["schema"] == org::REPORT_SCHEMA {
                    Ok(v)
                } else {
                    Err(format!("expected schema {}", org::REPORT_SCHEMA))
                }
            })
            .map_err(|e| format!("cannot use previous report `{p}`: {e}. Pass an earlier `kyberpunk report --format json` output."))
    }) {
        None => None,
        Some(Ok(v)) => Some(v),
        Some(Err(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let (y, m, d) = kyberpunk_scan::risk::today();
    let r = org::build(&repos, previous.as_ref(), &format!("{y:04}-{m:02}-{d:02}"));
    match format {
        "json" => println!("{r:#}"),
        _ => {
            let title = title.unwrap_or_else(|| "Post-quantum migration status".to_owned());
            print!("{}", org::markdown(&r, &title));
        }
    }
    ExitCode::SUCCESS
}

/// Files under `path`, skipping the same directories as `scan`.
fn files_under(path: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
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
        entries.iter().for_each(|e| files_under(e, out));
    } else if meta.is_file() && meta.len() <= MAX_FILE {
        out.push(path.to_owned());
    }
}

/// Rewrites TLS curve lists; prints the recipe for everything else.
fn fix_cmd(args: &[String]) -> ExitCode {
    let write = args.iter().any(|a| a == "--write");
    if let Some(f) = args.iter().find(|a| a.starts_with('-') && *a != "--write") {
        return usage(&format!("unknown option `{f}`"));
    }
    let mut paths: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    if paths.is_empty() {
        paths.push(".");
    }
    if let Some(p) = paths.iter().find(|p| !Path::new(p).exists()) {
        eprintln!("error: `{p}` does not exist. Pass an existing file or directory.");
        return ExitCode::from(2);
    }
    let mut files = Vec::new();
    paths
        .iter()
        .for_each(|p| files_under(Path::new(p), &mut files));

    let (mut changed, mut manual, mut warnings) = (0, Vec::new(), Vec::<String>::new());
    for path in &files {
        let Ok(src) = std::fs::read_to_string(path) else {
            continue;
        };
        let edits = fix::edits(path, src.as_bytes());
        if !edits.is_empty() {
            let after = fix::apply(&src, &edits);
            changed += 1;
            if let Some((gomod, minor)) = fix::go_mod_too_old(path) {
                warnings.push(format!(
                    "{}: {} says `go 1.{minor}`, so Go runs with GODEBUG=tlsmlkem=0 and ignores \
                     X25519MLKEM768. Raise the go directive to 1.24 or later, or add \
                     `//go:debug tlsmlkem=1` to the main package.",
                    path.display(),
                    gomod.display()
                ));
            }
            if write {
                if let Err(e) = std::fs::write(path, &after) {
                    eprintln!(
                        "error: cannot write `{}`: {e}. Check file permissions.",
                        path.display()
                    );
                    return ExitCode::from(3);
                }
                eprintln!("fixed {} ({} TLS list(s))", path.display(), edits.len());
            } else {
                print!("{}", fix::diff(&path.display().to_string(), &src, &after));
            }
        }
        for f in files::scan(path, src.as_bytes())
            .into_iter()
            .chain(source::scan(path, src.as_bytes()))
        {
            if f.vulnerable && f.rule().id != "KP003" {
                let loc = f
                    .line
                    .map_or(f.location.clone(), |l| format!("{}:{l}", f.location));
                manual.push(format!(
                    "{loc} {} ({}): {}",
                    f.rule().id,
                    f.algorithm,
                    f.rule().fix
                ));
            }
        }
    }
    for w in &warnings {
        eprintln!("warning: {w}");
    }
    if !manual.is_empty() {
        eprintln!(
            "\nNot rewritten automatically ({}): replacing RSA/ECC changes key and data formats. Follow the recipe for each:",
            manual.len()
        );
        manual.iter().for_each(|m| eprintln!("  {m}"));
        eprintln!("Recipes: https://bjornaer.github.io/kyberpunk/recipes/");
    }
    if changed == 0 {
        eprintln!("No TLS curve lists to rewrite.");
    } else if !write {
        eprintln!(
            "\n{changed} file(s) can be fixed: apply with `kyberpunk fix --write` or pipe this patch to `git apply`."
        );
    }
    // Like scan: 1 means there is something to do.
    ExitCode::from(u8::from(changed > 0 && !write))
}

fn explain(args: &[String]) -> ExitCode {
    let json = args.iter().any(|a| a == "--json");
    let Some(id) = args.iter().find(|a| !a.starts_with("--")) else {
        return usage(
            "explain takes a rule ID such as KP001, or a finding ID from `--format json`",
        );
    };
    let rule_id = id.split(':').next().unwrap_or(id);
    match rules::get(rule_id) {
        Some(r) if json => {
            let v = serde_json::json!({
                "schema": "kyberpunk.explain/1",
                "id": r.id,
                "name": r.name,
                "title": r.title,
                "why": r.why,
                "fix": r.fix,
                "guide": "https://bjornaer.github.io/kyberpunk/migration-guide.html",
            });
            println!("{v:#}");
            ExitCode::SUCCESS
        }
        Some(r) => {
            print!("{}", rules::explain(r));
            ExitCode::SUCCESS
        }
        None => {
            let known: Vec<&str> = rules::RULES.iter().map(|r| r.id).collect();
            eprintln!(
                "error: unknown rule `{rule_id}`. Known rules: {}.",
                known.join(", ")
            );
            ExitCode::from(2)
        }
    }
}

/// `cnsa`: also inventory Kyberpunk default-suite key generation (KP008).
fn walk(path: &Path, cnsa: bool, out: &mut Vec<Finding>) {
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
        entries.iter().for_each(|e| walk(e, cnsa, out));
    } else if meta.is_file()
        && meta.len() <= MAX_FILE
        && let Ok(data) = std::fs::read(path)
    {
        out.extend(files::scan(path, &data));
        out.extend(source::scan(path, &data));
        if cnsa {
            out.extend(kyberpunk_scan::cnsa::scan(path, &data));
        }
    }
}

fn summary(findings: &[Finding], ctx: &report::Context, show_risk: bool) {
    let policy = ctx.policy;
    for f in findings {
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.location),
            None => f.location.clone(),
        };
        let mark = match f.priority() {
            0 => "ok".to_string(),
            p => format!("P{p}"),
        };
        let mut detail = if f.detail.is_empty() {
            String::new()
        } else {
            format!(" ({})", f.detail)
        };
        if f.baseline {
            detail.push_str(" [baseline]");
        }
        if show_risk && let Some(r) = ctx.config.assess(policy, f, ctx.year) {
            detail.push_str(&format!(
                " [risk {}{}]",
                r.score,
                if r.hndl {
                    ", harvest now decrypt later"
                } else {
                    ""
                }
            ));
        }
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
        // Distinct deadlines under the policy, earliest first.
        let mut by_date: Vec<(String, usize)> = Vec::new();
        for d in findings.iter().filter_map(|f| policy.deadline(f)) {
            match by_date.iter_mut().find(|(m, _)| *m == d.migrate_by) {
                Some((_, n)) => *n += 1,
                None => by_date.push((d.migrate_by, 1)),
            }
        }
        by_date.sort();
        let dates: Vec<String> = by_date.iter().map(|(d, n)| format!("{n} by {d}")).collect();
        println!("Deadlines ({}): migrate {}", policy.name, dates.join(", "));
        println!("Why and how to fix: kyberpunk explain KP001 (rule IDs in --format json)");
    }
}
