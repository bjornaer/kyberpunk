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

| `cnsa-2.0` | migrate by 2030-12-31, disallowed after 2031-12-31 | migrate by 2031-12-31, disallowed after 2031-12-31 | NSA CNSA 2.0 and Quantum Computing FAQ, version 2.2 (October 2026), Timeframe, citing CNSSP 15: "By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out", which is also when NSA expects encryption to be "broadly QR by default"; "By December 31, 2031, CNSA 2.0 algorithms are mandated for use" |

### CNSA 2.0: deadlines, not compliance

The `cnsa-2.0` profile only attaches CNSSP 15 dates to quantum-vulnerable findings. Removing every finding does not make a system CNSA 2.0 compliant:

- CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87 at all classification levels. Kyberpunk's library uses ML-KEM-768 and ML-DSA-65, and `kyberpunk fix` adds X25519MLKEM768 to TLS; neither meets CNSA 2.0.
- NSA does not require hybrids and counts a hybrid as compliant only where it has published guidance for that protocol (the FAQ's example is IKEv2). Kyberpunk's hybrid formats are not among them.
- Before 2030, CNSSP 15 already expects P-384 or RSA with at least a 3072-bit modulus; the profile does not flag P-256 or RSA-2048 separately.
- The FAQ also says new NSS acquisitions must support CNSA 2.0 from January 1, 2027. That applies to purchasing, not to code, so it is not a finding deadline.

Planned: an option for ML-KEM-1024 and ML-DSA-87 in the library, and a check that flags parameter sets below CNSA 2.0.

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
