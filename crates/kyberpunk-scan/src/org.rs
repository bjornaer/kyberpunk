//! `kyberpunk report`: one status report from many `scan --json` outputs (one
//! per repository), for a security lead or an auditor. Markdown or JSON
//! (`kyberpunk.report/1`). With `--previous`, shows progress since an earlier
//! JSON report: findings fixed and new, per repository.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::report::JSON_SCHEMA;

pub const REPORT_SCHEMA: &str = "kyberpunk.report/1";
const TOP: usize = 20;

pub struct Repo {
    pub name: String,
    pub scan: Value,
}

impl Repo {
    /// Reads one `scan --json` file; the repository name is the file stem.
    pub fn load(path: &str) -> Result<Repo, String> {
        let bad = |why: String| {
            format!("cannot use `{path}`: {why}. Pass files written by `kyberpunk scan --json`.")
        };
        let text = std::fs::read_to_string(path).map_err(|e| bad(e.to_string()))?;
        let scan: Value = serde_json::from_str(&text).map_err(|e| bad(e.to_string()))?;
        if scan["schema"] != JSON_SCHEMA {
            return Err(bad(format!("expected schema {JSON_SCHEMA}")));
        }
        let name = std::path::Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(path)
            .to_owned();
        Ok(Repo { name, scan })
    }

    fn vulnerable(&self) -> impl Iterator<Item = &Value> {
        self.scan["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["vulnerable"] == true)
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// Report as JSON; the Markdown is rendered from this.
pub fn build(repos: &[Repo], previous: Option<&Value>, generated: &str) -> Value {
    let mut by_deadline: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_algorithm: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_growth: BTreeMap<String, u64> = BTreeMap::new();
    let mut policies: BTreeSet<String> = BTreeSet::new();
    let mut top: Vec<Value> = Vec::new();
    let mut rows = Vec::new();

    for r in repos {
        policies.insert(s(&r.scan["policy"]["name"]).to_owned());
        let (mut p, mut ids, mut earliest, mut max_risk) =
            ([0u64; 4], Vec::new(), None::<String>, 0u64);
        for f in r.vulnerable() {
            let prio = f["priority"].as_u64().unwrap_or(3).min(3) as usize;
            p[prio] += 1;
            ids.push(s(&f["id"]).to_owned());
            let deadline = s(&f["deadline"]).to_owned();
            if !deadline.is_empty() {
                *by_deadline.entry(deadline.clone()).or_default() += 1;
                if earliest.as_ref().is_none_or(|e| deadline < *e) {
                    earliest = Some(deadline);
                }
            }
            *by_algorithm
                .entry(s(&f["algorithm"]).to_owned())
                .or_default() += 1;
            if let Some(what) = f["size_impact"]["what"].as_str() {
                *by_growth.entry(what.to_owned()).or_default() += 1;
            }
            let risk = f["risk"]["score"].as_u64().unwrap_or(0);
            max_risk = max_risk.max(risk);
            top.push(json!({
                "repo": r.name,
                "id": f["id"],
                "priority": f["priority"],
                "risk": risk,
                "algorithm": f["algorithm"],
                "rule": f["rule"],
                "location": f["location"],
                "line": f["line"],
                "deadline": f["deadline"],
                "fix": f["fix"],
            }));
        }
        let now: BTreeSet<String> = ids.iter().cloned().collect();
        let mut row = json!({
            "name": r.name,
            "vulnerable": ids.len(),
            "p1": p[1], "p2": p[2], "p3": p[3],
            "earliest_deadline": earliest,
            "max_risk": max_risk,
            "finding_ids": ids,
        });
        if let Some(prev) = previous {
            let before: BTreeSet<String> = prev["repos"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|x| x["name"] == r.name.as_str())
                .flat_map(|x| x["finding_ids"].as_array().into_iter().flatten())
                .map(|v| s(v).to_owned())
                .collect();
            row["fixed_since_previous"] = json!(before.difference(&now).count());
            row["new_since_previous"] = json!(now.difference(&before).count());
            row["previous_vulnerable"] = json!(before.len());
        }
        rows.push(row);
    }

    // Most urgent: priority, then risk, then deadline.
    top.sort_by(|a, b| {
        (
            a["priority"].as_u64(),
            std::cmp::Reverse(a["risk"].as_u64()),
            s(&a["deadline"]),
        )
            .cmp(&(
                b["priority"].as_u64(),
                std::cmp::Reverse(b["risk"].as_u64()),
                s(&b["deadline"]),
            ))
    });
    top.truncate(TOP);
    let total: u64 = rows
        .iter()
        .map(|r| r["vulnerable"].as_u64().unwrap_or(0))
        .sum();
    json!({
        "schema": REPORT_SCHEMA,
        "generated": generated,
        "tool": {"name": "kyberpunk", "version": env!("CARGO_PKG_VERSION")},
        "policies": policies,
        "previous_generated": previous.map(|p| p["generated"].clone()),
        "total_vulnerable": total,
        "repos": rows,
        "by_deadline": by_deadline,
        "by_algorithm": by_algorithm,
        "size_impact": by_growth,
        "most_urgent": top,
    })
}

pub fn markdown(r: &Value, title: &str) -> String {
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let mut out = format!(
        "# {title}\n\nGenerated {} by kyberpunk {} (pre-audit). Policy: {}. Findings come from static analysis of \
         code, key and certificate files, and TLS endpoints; see each repository's scan for details.\n\n",
        s(&r["generated"]),
        s(&r["tool"]["version"]),
        r["policies"]
            .as_array()
            .map(|p| p.iter().map(s).collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
    );
    let progress = !r["previous_generated"].is_null();
    out += &format!(
        "**{} quantum-vulnerable findings** across {} repositories.",
        n(&r["total_vulnerable"]),
        r["repos"].as_array().map_or(0, Vec::len)
    );
    if progress {
        let fixed: u64 = r["repos"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| n(&x["fixed_since_previous"]))
            .sum();
        let new: u64 = r["repos"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| n(&x["new_since_previous"]))
            .sum();
        out += &format!(
            " Since {}: {fixed} fixed, {new} new.",
            s(&r["previous_generated"])
        );
    }
    out += "\n\n## Repositories\n\n| Repository | Vulnerable | P1 | P2 | P3 | Earliest deadline | Highest risk |";
    out += if progress {
        " Fixed | New |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
    } else {
        "\n| --- | --- | --- | --- | --- | --- | --- |\n"
    };
    for x in r["repos"].as_array().into_iter().flatten() {
        out += &format!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            s(&x["name"]),
            n(&x["vulnerable"]),
            n(&x["p1"]),
            n(&x["p2"]),
            n(&x["p3"]),
            x["earliest_deadline"].as_str().unwrap_or("-"),
            if n(&x["max_risk"]) > 0 {
                n(&x["max_risk"]).to_string()
            } else {
                "-".into()
            },
        );
        if progress {
            out += &format!(
                " {} | {} |",
                n(&x["fixed_since_previous"]),
                n(&x["new_since_previous"])
            );
        }
        out += "\n";
    }
    let table = |title: &str, head: &str, map: &Value| {
        let mut t = format!("\n## {title}\n\n| {head} | Findings |\n| --- | --- |\n");
        for (k, v) in map.as_object().into_iter().flatten() {
            t += &format!("| {k} | {} |\n", n(v));
        }
        t
    };
    out += &table("By deadline", "Migrate by", &r["by_deadline"]);
    out += &table("By algorithm", "Algorithm", &r["by_algorithm"]);
    out += &table("What grows after migration", "Kind", &r["size_impact"]);
    out += "\n## Most urgent\n\n| # | Repository | Location | Algorithm | Rule | Priority | Risk | Deadline | Fix |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n";
    for (i, f) in r["most_urgent"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let loc = match f["line"].as_u64() {
            Some(l) => format!("{}:{l}", s(&f["location"])),
            None => s(&f["location"]).to_owned(),
        };
        out += &format!(
            "| {} | {} | `{}` | {} | {} | P{} | {} | {} | {} |\n",
            i + 1,
            s(&f["repo"]),
            loc,
            s(&f["algorithm"]),
            s(&f["rule"]),
            n(&f["priority"]),
            if n(&f["risk"]) > 0 {
                n(&f["risk"]).to_string()
            } else {
                "-".into()
            },
            s(&f["deadline"]),
            s(&f["fix"]).replace('|', "/"),
        );
    }
    out += "\nRule details: `kyberpunk explain <rule>`. Policies and risk scores: https://bjornaer.github.io/kyberpunk/\n";
    out
}
