//! CycloneDX 1.6 CBOM: one `cryptographic-asset` component per finding.

use serde_json::{Value, json};

use crate::Finding;

pub fn render(findings: &[Finding]) -> Value {
    let components: Vec<Value> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let crypto = match f.kind {
                "certificate" => json!({"assetType": "certificate"}),
                "private-key" | "public-key" => json!({
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": f.kind},
                }),
                _ => json!({"assetType": "algorithm"}),
            };
            let mut occ = json!({"location": f.location});
            if let Some(l) = f.line {
                occ["line"] = json!(l);
            }
            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("finding-{i}"),
                "name": f.algorithm,
                "description": f.detail,
                "cryptoProperties": crypto,
                "evidence": {"occurrences": [occ]},
                "properties": [
                    {"name": "kyberpunk:kind", "value": f.kind},
                    {"name": "kyberpunk:quantum-vulnerable", "value": f.vulnerable.to_string()},
                    {"name": "kyberpunk:priority", "value": f.priority().to_string()},
                ],
            })
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"tools": {"components": [{
            "type": "application",
            "name": "kyberpunk",
            "version": env!("CARGO_PKG_VERSION"),
        }]}},
        "components": components,
    })
}
