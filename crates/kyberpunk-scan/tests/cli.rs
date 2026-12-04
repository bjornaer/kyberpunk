//! CLI contract: formats, exit codes, explain, actionable errors.

use std::process::{Command, Output};

const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/src");
const PY_AFTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/python/rsa_oaep_after.py"
);

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kyberpunk"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout_json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn exit_codes() {
    assert_eq!(run(&["scan", SRC]).status.code(), Some(1), "findings");
    assert_eq!(run(&["scan", PY_AFTER]).status.code(), Some(0), "clean");
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["scan"]).status.code(), Some(2));
    assert_eq!(run(&["scan", "--bogus", "."]).status.code(), Some(2));
    assert_eq!(
        run(&["scan", "--format", "xml", "."]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["scan", "/no/such/path"]).status.code(), Some(2));
    assert_eq!(
        run(&["scan", "--cbom", "/no/such/dir/x.json", PY_AFTER])
            .status
            .code(),
        Some(3)
    );
}

#[test]
fn errors_say_what_to_do() {
    for args in [
        &["scan"][..],
        &["scan", "--bogus"],
        &["scan", "/no/such/path"],
        &["explain", "KP999"],
    ] {
        let err = String::from_utf8(run(args).stderr).unwrap();
        assert!(err.starts_with("error: "), "{args:?}: {err}");
        assert!(
            err.contains("Run `kyberpunk --help`")
                || err.contains("Pass an")
                || err.contains("Known rules"),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn json_output() {
    let v = stdout_json(&run(&["scan", "--json", SRC]));
    assert_eq!(v["schema"], "kyberpunk.scan/1");
    let f = &v["findings"][0];
    for key in [
        "id",
        "rule",
        "priority",
        "vulnerable",
        "kind",
        "algorithm",
        "location",
        "line",
        "detail",
    ] {
        assert!(f.get(key).is_some(), "missing {key}");
    }
    assert!(
        f["id"]
            .as_str()
            .unwrap()
            .starts_with(f["rule"].as_str().unwrap())
    );
    assert_eq!(
        v["summary"]["vulnerable"],
        v["findings"].as_array().unwrap().len()
    );
}

#[test]
fn sarif_output() {
    let v = stdout_json(&run(&["scan", "--format", "sarif", SRC]));
    assert_eq!(v["version"], "2.1.0");
    let run0 = &v["runs"][0];
    let rules: Vec<&str> = run0["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for r in run0["results"].as_array().unwrap() {
        assert!(rules.contains(&r["ruleId"].as_str().unwrap()));
        let loc = &r["locations"][0]["physicalLocation"];
        assert!(loc["region"]["startLine"].as_u64().unwrap() > 0);
        assert!(["error", "warning", "note"].contains(&r["level"].as_str().unwrap()));
    }
}

#[test]
fn explain_rule_and_finding_id() {
    let o = run(&["explain", "KP001"]);
    assert_eq!(o.status.code(), Some(0));
    let s = String::from_utf8(o.stdout).unwrap();
    assert!(s.contains("Why it matters:") && s.contains("Fix:") && s.contains("kem.seal"));
    let id = stdout_json(&run(&["scan", "--json", SRC]))["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(run(&["explain", &id]).status.code(), Some(0), "{id}");
}

#[test]
fn baseline() {
    let app = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/src/app.py");
    let file = std::env::temp_dir().join(format!("kp-baseline-{}.json", std::process::id()));
    std::fs::write(&file, run(&["scan", "--json", app]).stdout).unwrap();
    let b = file.to_str().unwrap();

    let same = run(&["scan", "--baseline", b, app]);
    assert_eq!(same.status.code(), Some(0), "unchanged tree passes");
    assert!(
        String::from_utf8(same.stdout)
            .unwrap()
            .contains("[baseline]")
    );

    let more = run(&["scan", "--json", "--baseline", b, SRC]);
    assert_eq!(more.status.code(), Some(1), "main.go findings are new");
    let v = stdout_json(&more);
    let f = v["findings"].as_array().unwrap();
    assert!(f.iter().any(|f| f["baseline"] == true) && f.iter().any(|f| f["baseline"] == false));

    std::fs::write(&file, "not json").unwrap();
    let bad = run(&["scan", "--baseline", b, app]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8(bad.stderr)
            .unwrap()
            .contains("Create one with")
    );
    std::fs::remove_file(&file).unwrap();
}

#[test]
fn explain_json() {
    let o = run(&["explain", "--json", "KP002"]);
    assert_eq!(o.status.code(), Some(0));
    let v = stdout_json(&o);
    assert_eq!(v["schema"], "kyberpunk.explain/1");
    assert_eq!(v["id"], "KP002");
    assert!(v["fix"].as_str().unwrap().contains("sig.sign"));
}

#[test]
fn policy_deadlines() {
    // Default NIST IR 8547: every vulnerable finding has a deadline and a fix.
    let v = stdout_json(&run(&["scan", "--json", SRC]));
    assert_eq!(v["policy"]["name"], "NIST IR 8547");
    for f in v["findings"].as_array().unwrap() {
        assert_eq!(f["deadline"], "2030-12-31", "{f}");
        assert_eq!(f["disallowed_after"], "2035-12-31");
        assert!(f["fix"].as_str().unwrap().len() > 10);
    }
    // BSI: key establishment 2031, signatures 2035.
    let v = stdout_json(&run(&["scan", "--json", "--policy", "bsi-tr-02102-1", SRC]));
    let dates: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule"].as_str().unwrap(), f["deadline"].as_str().unwrap()))
        .collect();
    assert!(
        dates.contains(&("KP001", "2031-12-31")) && dates.contains(&("KP002", "2035-12-31")),
        "{dates:?}"
    );
    let text = String::from_utf8(run(&["scan", "--policy", "bsi-tr-02102-1", SRC]).stdout).unwrap();
    assert!(
        text.contains("Deadlines (BSI TR-02102-1): migrate"),
        "{text}"
    );

    let bad = run(&["scan", "--policy", "nope", SRC]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8(bad.stderr)
            .unwrap()
            .contains("nist-ir-8547")
    );
}

#[test]
fn risk_config() {
    let dir = std::env::temp_dir().join(format!("kp-risk-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("pay")).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/src/app.py"),
        dir.join("pay/app.py"),
    )
    .unwrap();
    std::fs::write(
        dir.join("kyberpunk.yaml"),
        "policy: bsi-tr-02102-1\nthreat_year: 2030\nassets:\n  - paths: [\"pay/**\"]\n    data_lifetime_years: 10\n    exposure: internet\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_kyberpunk");
    // Picked up from the working directory; policy from the config.
    let o = Command::new(bin)
        .args(["scan", "--json", "pay"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let v = stdout_json(&o);
    assert_eq!(v["policy"]["name"], "BSI TR-02102-1");
    let f = &v["findings"][0];
    assert_eq!(f["risk"]["exposure"], "internet");
    assert_eq!(f["risk"]["hndl"], true, "{f}");
    assert!(f["risk"]["score"].as_u64().unwrap() >= 95);
    // --policy on the command line wins over the config.
    let o = Command::new(bin)
        .args(["scan", "--json", "--policy", "nist-ir-8547", "pay"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(stdout_json(&o)["policy"]["name"], "NIST IR 8547");
    // Text shows scores when a config is in use; SARIF carries rank.
    let text = String::from_utf8(
        Command::new(bin)
            .args(["scan", "pay"])
            .current_dir(&dir)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        text.contains("[risk ") && text.contains("harvest now decrypt later"),
        "{text}"
    );
    let sarif = stdout_json(
        &Command::new(bin)
            .args(["scan", "--format", "sarif", "pay"])
            .current_dir(&dir)
            .output()
            .unwrap(),
    );
    assert!(sarif["runs"][0]["results"][0]["rank"].as_f64().unwrap() >= 95.0);
    // A broken config is a usage error that points at the docs.
    std::fs::write(dir.join("kyberpunk.yaml"), "assets: 5\n").unwrap();
    let o = Command::new(bin)
        .args(["scan", "pay"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8(o.stderr)
            .unwrap()
            .contains("docs/risk.md")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn org_report() {
    let dir = std::env::temp_dir().join(format!("kp-report-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let scan = |name: &str, path: &str| {
        let f = dir.join(format!("{name}.json"));
        std::fs::write(&f, run(&["scan", "--json", path]).stdout).unwrap();
        f.to_str().unwrap().to_owned()
    };
    let a = scan("app-one", SRC);
    let b = scan("app-two", PY_AFTER);

    let md = String::from_utf8(run(&["report", "--title", "Acme", &a, &b]).stdout).unwrap();
    for part in [
        "# Acme",
        "## Repositories",
        "| app-one |",
        "| app-two | 0 |",
        "## By deadline",
        "## Most urgent",
        "kyberpunk explain",
    ] {
        assert!(md.contains(part), "missing {part}:\n{md}");
    }

    let o = run(&["report", "--format", "json", &a, &b]);
    assert_eq!(o.status.code(), Some(0));
    let r = stdout_json(&o);
    assert_eq!(r["schema"], "kyberpunk.report/1");
    let total = r["total_vulnerable"].as_u64().unwrap();
    assert!(total > 0);
    let prev = dir.join("prev.json");
    std::fs::write(&prev, &o.stdout).unwrap();

    // app-one fixed everything: scan a clean file under the same name.
    let a2 = scan("app-one", PY_AFTER);
    let r2 = stdout_json(&run(&[
        "report",
        "--format",
        "json",
        "--previous",
        prev.to_str().unwrap(),
        &a2,
        &b,
    ]));
    assert_eq!(
        r2["repos"][0]["fixed_since_previous"].as_u64().unwrap(),
        total
    );
    assert_eq!(r2["repos"][0]["new_since_previous"], 0);

    assert_eq!(run(&["report"]).status.code(), Some(2));
    let bad = run(&["report", "--previous", &a, &b]); // a scan is not a report
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8(bad.stderr)
            .unwrap()
            .contains("kyberpunk.report/1")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn fix_command() {
    let dir = std::env::temp_dir().join(format!("kp-fix-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("go.mod"), "module x\n\ngo 1.25\n").unwrap();
    std::fs::write(
        dir.join("main.go"),
        "package main\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{\n\tCurvePreferences: []tls.CurveID{tls.X25519},\n}\n",
    )
    .unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/src/app.py"),
        dir.join("app.py"),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_kyberpunk");

    let dry = Command::new(bin)
        .args(["fix", "."])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(1), "dry run with changes exits 1");
    let patch = String::from_utf8(dry.stdout).unwrap();
    assert!(
        patch.contains("+\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},"),
        "{patch}"
    );
    let err = String::from_utf8(dry.stderr).unwrap();
    assert!(
        err.contains("Not rewritten automatically") && err.contains("app.py:10 KP001"),
        "{err}"
    );
    assert!(!err.contains("tlsmlkem"), "go 1.25 needs no warning");

    let w = Command::new(bin)
        .args(["fix", "--write", "."])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(w.status.code(), Some(0));
    assert!(
        std::fs::read_to_string(dir.join("main.go"))
            .unwrap()
            .contains("tls.X25519MLKEM768")
    );
    let again = Command::new(bin)
        .args(["fix", "."])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(0), "idempotent");
    assert!(again.stdout.is_empty());

    // Old go directive: the rewrite alone is not enough, and fix says so.
    std::fs::write(dir.join("go.mod"), "module x\n\ngo 1.22\n").unwrap();
    std::fs::write(dir.join("main.go"), "package main\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n").unwrap();
    let old = Command::new(bin)
        .args(["fix", "."])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        String::from_utf8(old.stderr)
            .unwrap()
            .contains("tlsmlkem=1")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
