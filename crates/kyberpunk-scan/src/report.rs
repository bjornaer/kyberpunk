//! Machine-readable scan output: versioned JSON (docs/reference/json-output.md)
//! and SARIF 2.1.0 for code scanning.

use serde_json::{Value, json};

use crate::policy::Policy;
use crate::risk::Config;
use crate::{Finding, rules};

pub const JSON_SCHEMA: &str = "kyberpunk.scan/1";

/// What the reports need besides the findings.
pub struct Context<'a> {
    pub policy: &'a Policy,
    pub config: &'a Config,
    pub year: i32,
}

pub fn json(findings: &[Finding], ctx: &Context) -> Value {
    let policy = ctx.policy;
    let count = |p| findings.iter().filter(|f| f.priority() == p).count();
    json!({
        "schema": JSON_SCHEMA,
        "tool": {"name": "kyberpunk", "version": env!("CARGO_PKG_VERSION")},
        "policy": {"name": policy.name, "source": policy.source},
        "summary": {
            "total": findings.len(),
            "vulnerable": findings.iter().filter(|f| f.vulnerable).count(),
            "p1": count(1), "p2": count(2), "p3": count(3),
        },
        "findings": findings.iter().map(|f| json!({
            "id": f.id(),
            "rule": f.rule().id,
            "priority": f.priority(),
            "vulnerable": f.vulnerable,
            "kind": f.kind,
            "algorithm": f.algorithm,
            "location": f.location,
            "line": f.line,
            "detail": f.detail,
            "baseline": f.baseline,
            "deadline": policy.deadline(f).map(|d| d.migrate_by),
            "disallowed_after": policy.deadline(f).and_then(|d| d.disallowed_after),
            "fix": f.vulnerable.then(|| f.rule().fix),
            "risk": ctx.config.assess(policy, f, ctx.year),
            "size_impact": crate::size::impact(f),
        })).collect::<Vec<_>>(),
    })
}

pub fn sarif(findings: &[Finding], ctx: &Context) -> Value {
    let policy = ctx.policy;
    let vulnerable: Vec<&Finding> = findings.iter().filter(|f| f.vulnerable).collect();
    let rules: Vec<Value> = rules::RULES
        .iter()
        .filter(|r| r.id != "KP000")
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.why},
                "help": {"text": r.fix},
                "helpUri": "https://bjornaer.github.io/kyberpunk/migration-guide.html",
            })
        })
        .collect();
    let results: Vec<Value> = vulnerable
        .iter()
        .map(|f| {
            let level = match f.priority() {
                1 => "error",
                2 => "warning",
                _ => "note",
            };
            let text = if f.detail.is_empty() {
                format!("{} ({})", f.algorithm, f.rule().title)
            } else {
                format!("{}: {} ({})", f.algorithm, f.detail, f.rule().title)
            };
            let location = if f.kind == "endpoint" || f.location.contains(" chain[") {
                json!({"logicalLocations": [{"name": f.location, "kind": "resource"}]})
            } else {
                let uri = f.location.strip_prefix("./").unwrap_or(&f.location);
                let mut loc = json!({"artifactLocation": {"uri": uri}});
                // SARIF forbids an empty region; key/cert files have no line.
                if let Some(l) = f.line {
                    loc["region"] = json!({"startLine": l});
                }
                json!({"physicalLocation": loc})
            };
            let risk = ctx.config.assess(policy, f, ctx.year);
            json!({
                "ruleId": f.rule().id,
                "rank": risk.as_ref().map_or(-1.0, |r| f64::from(r.score)),
                "level": level,
                "message": {"text": text},
                "locations": [location],
                "partialFingerprints": {"kyberpunk/v1": f.id()},
                "baselineState": if f.baseline { "unchanged" } else { "new" },
                "properties": {
                    "priority": f.priority(),
                    "deadline": policy.deadline(f).map(|d| d.migrate_by),
                    "policy": policy.name,
                    "size_impact": crate::size::impact(f).map(|s| s.note),
                },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "kyberpunk",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/bjornaer/kyberpunk",
                "rules": rules,
            }},
            "results": results,
        }],
    })
}
