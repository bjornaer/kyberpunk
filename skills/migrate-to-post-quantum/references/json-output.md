# JSON output (`kyberpunk.scan/1`)

`kyberpunk scan --json PATH` (or `--format json`) prints one JSON object.
The `schema` field is versioned: fields may be added within `kyberpunk.scan/1`,
but never removed or changed in meaning. Breaking changes get `kyberpunk.scan/2`.

```json
{
  "schema": "kyberpunk.scan/1",
  "tool": {"name": "kyberpunk", "version": "0.3.0"},
  "policy": {"name": "NIST IR 8547", "source": "NIST IR 8547 (final, October 2026), Tables 2 and 4, ..."},
  "summary": {"total": 7, "vulnerable": 7, "p1": 3, "p2": 3, "p3": 1},
  "findings": [
    {
      "id": "KP001:./orders/crypto.py:10",
      "rule": "KP001",
      "priority": 1,
      "vulnerable": true,
      "kind": "code",
      "algorithm": "RSA",
      "location": "./orders/crypto.py",
      "line": 10,
      "detail": "call padding.OAEP, call padding.MGF1",
      "baseline": false,
      "deadline": "2030-12-31",
      "disallowed_after": "2035-12-31",
      "fix": "Replace with hybrid X25519 + ML-KEM-768: kyberpunk kem.seal / kem.open. ..."
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | `RULE:location[:line]`. Stable for the same tree; pass it to `kyberpunk explain`. |
| `rule` | Rule ID, see [rules](cli.md#rules). |
| `priority` | 1 (harvest now, decrypt later), 2 (signatures, other code), 3 (certificates, public keys), 0 (not vulnerable). |
| `vulnerable` | `false` only for post-quantum or hybrid assets, listed for inventory. |
| `kind` | `code`, `private-key`, `public-key`, `certificate`, `endpoint`. |
| `algorithm` | For example `RSA-2048`, `EC P-256`, `Ed25519`, `TLS key exchange X25519`. |
| `location` | File path as scanned, `host:port` for endpoints, `host:port chain[i]` for their certificates. |
| `line` | 1-based line for code findings, otherwise `null`. |
| `detail` | Human-readable evidence (calls on the line, certificate subject and expiry). Free text; do not parse. |
| `baseline` | `true` if the finding is in the `--baseline` file (reported, but doesn't fail the scan). |
| `deadline` | Migrate-by date (`YYYY-MM-DD`) under the selected [policy](../policies.md); `null` if not vulnerable. |
| `disallowed_after` | Hard stop date if the policy sets one, else `null`. |
| `fix` | What to do (same text as `kyberpunk explain`); `null` if not vulnerable. |
| `size_impact` | `{what, before_bytes, after_bytes, note}`: how much this grows after migration ([size impact](../size-impact.md)); `null` if not vulnerable. |
| `risk` | `{score, data_lifetime_years, exposure, hndl}` from the [risk config](../risk.md); `null` if not vulnerable. Lifetime and exposure are `null` when no config matches. |

`policy` (top level) names the profile and its source. These fields were added within `kyberpunk.scan/1` (additive).

Findings are sorted by priority (1, 2, 3, then 0).

Other formats: `--format sarif` (SARIF 2.1.0, for code scanning) and
`--cbom FILE` (CycloneDX 1.6 CBOM, written alongside any format).

## `kyberpunk report --format json` (`kyberpunk.report/1`)

`generated`, `tool`, `policies`, `previous_generated`, `total_vulnerable`, `repos` (per repository: `name`, `vulnerable`, `p1`, `p2`, `p3`, `earliest_deadline`, `max_risk`, `finding_ids`, and with `--previous` also `fixed_since_previous`, `new_since_previous`, `previous_vulnerable`), `by_deadline`, `by_algorithm`, `size_impact`, `most_urgent` (up to 20). See [report](../report.md).

## `kyberpunk explain --json RULE` (`kyberpunk.explain/1`)

```json
{
  "schema": "kyberpunk.explain/1",
  "id": "KP001",
  "name": "code-key-exchange-or-encryption",
  "title": "Quantum-vulnerable key exchange or public-key encryption in code",
  "why": "...",
  "fix": "...",
  "guide": "https://bjornaer.github.io/kyberpunk/migration-guide.html"
}
```
