# CLI reference

```
kyberpunk scan [--format text|json|sarif] [--json] [--cbom FILE] [--tls HOST[:PORT]]...
               [--baseline FILE] [--policy NAME|FILE] [--config FILE] [PATH]...
kyberpunk explain [--json] RULE-OR-FINDING-ID
kyberpunk report [--format markdown|json] [--previous REPORT.json] [--title TEXT] SCAN.json...
kyberpunk --help | --version
```

The scanner runs offline. Only `--tls` opens network connections, and only to
the hosts you name.

`--policy` picks the deadlines attached to each finding: `nist-ir-8547` (default), `nist-ir-8547-federal`, `bsi-tr-02102-1`, `cnsa-2.0`, or a YAML file. See [policies](../policies.md).

`--config` reads data lifetime and exposure per path for [risk scores](../risk.md); without it, `./kyberpunk.yaml` is used if present.

`fix [--write] [PATH]...` puts X25519MLKEM768 first in literal TLS group lists ([fix](../fix.md)). Without `--write` it prints a unified diff on stdout (pipe it to `git apply`) and exits 1 if there is something to fix; with `--write` it edits the files and exits 0. Findings it does not rewrite are listed on stderr with their recipe.

`report` combines `scan --json` files into one [status report](../report.md); it exits 0 unless a file is unusable (2).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished, no quantum-vulnerable findings |
| 1 | Scan finished, quantum-vulnerable findings |
| 2 | Usage error (unknown option, missing argument, path does not exist) |
| 3 | Internal error (for example, the CBOM file could not be written) |

Every error message starts with `error:` and says what to do next.

## Rules

`kyberpunk explain KP001` prints why a rule matters and how to fix it. It also
accepts a finding ID from `--json` output.

| Rule | Priority | What |
| --- | --- | --- |
| KP000 | 0 | Post-quantum or hybrid crypto (informational) |
| KP001 | 1 | Key exchange or public-key encryption in code (RSA-OAEP, ECDH, X25519) |
| KP002 | 2 | Signature or key generation in code (RSA, ECDSA, EdDSA) |
| KP003 | 1 | TLS configuration that drops X25519MLKEM768 |
| KP004 | 1 | TLS endpoint that does not offer X25519MLKEM768 |
| KP005 | 1 | RSA or elliptic-curve private key |
| KP006 | 3 | Certificate with an RSA or elliptic-curve key |
| KP007 | 3 | RSA or elliptic-curve public key |
| KP008 | 1-3 | Post-quantum, but below ML-KEM-1024 / ML-DSA-87 (only with `--policy cnsa-2.0`) |
