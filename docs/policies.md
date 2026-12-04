# Policy profiles

A policy profile gives every quantum-vulnerable finding a deadline: the date by which it should be migrated (`deadline`) and, where the source sets one, the date after which it is no longer allowed (`disallowed_after`). Pick one with `--policy`; the default is `nist-ir-8547`.

```
kyberpunk scan --policy bsi-tr-02102-1 .
kyberpunk scan --json --policy ./acme-policy.yaml .
```

Key exchange and encryption (rules KP001, KP003, KP004) and signatures (KP002, KP006) can have different dates. Private and public key files (KP005, KP007) get the earlier of the two, because the same key can serve either purpose.

## Built-in profiles

| Profile | Key exchange / encryption | Signatures | Source |
| --- | --- | --- | --- |
| `nist-ir-8547` (default) | migrate by 2030-12-31, disallowed after 2035-12-31 | migrate by 2030-12-31, disallowed after 2035-12-31 | NIST IR 8547 (final, October 2026), Tables 2 and 4: ECDSA, EdDSA, RSA, finite-field and elliptic-curve DH/MQV "Deprecated after 2030, Disallowed after 2035" |
| `nist-ir-8547-federal` | 2030-12-31 | 2031-12-31 | NIST IR 8547 Sec. 4, citing EO 14412 and OMB M-26-15: high value assets and high impact systems adopt PQC for key establishment by December 31, 2030, and for digital signatures by December 31, 2031 |
| `bsi-tr-02102-1` | 2031-12-31 | 2035-12-31 (DSA: 2029-12-31) | BSI TR-02102-1 version 2026-01: classical key agreement alone "only recommended until the end of 2031" (end of 2030 for very high protection requirements), classical signatures "only recommended until the end of 2035", DSA "only recommended until 2029" |

Planned: CNSA 2.0. Its per-category dates will be added once checked against the NSA source.

## Custom profiles

A YAML file with the same fields:

```yaml
name: Acme internal
source: Acme security standard 4.2
key_establishment:
  migrate_by: 2028-06-30
signature:
  migrate_by: 2029-12-31
  disallowed_after: 2031-12-31
overrides:
  - algorithm: Ed25519   # applies when the finding's algorithm starts with this
    migrate_by: 2030-12-31
```

Dates must be `YYYY-MM-DD`. An invalid file is a usage error (exit code 2) that says what is wrong.

## Where deadlines appear

- Text: one line after the summary, for example `Deadlines (NIST IR 8547): migrate 7 by 2030-12-31`.
- JSON: `policy` at the top level; `deadline`, `disallowed_after` and `fix` on each finding ([schema](reference/json-output.md)).
- SARIF: `properties.deadline`, `properties.priority`, `properties.policy` on each result.
