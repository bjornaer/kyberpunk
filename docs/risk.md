# Risk scores

Findings already have a priority (P1, P2, P3) and a deadline from the [policy](policies.md). A risk score (0-100) ranks them further using two things only you know: how long the protected data must stay secret, and how exposed the system is. Put them in `kyberpunk.yaml`:

```yaml
policy: nist-ir-8547          # optional; --policy on the command line wins
threat_year: 2030             # the year you assume a quantum computer can break today's keys
assets:
  - paths: ["services/payments/**", "certs/**"]
    data_lifetime_years: 10   # how long the data must stay confidential
    exposure: internet        # internet | internal | offline
  - paths: ["tools/**"]
    data_lifetime_years: 1
    exposure: offline
```

`kyberpunk scan` reads `./kyberpunk.yaml` if it exists, or the file given with `--config`. Paths use `*` (within a directory), `**` (any depth) and `?`, and are matched against each finding's location as printed (a leading `./` is ignored), so write them relative to where you run the scan. Endpoints match on `host:port`. The first matching asset wins; a finding that matches none has unknown lifetime and exposure.

## The score

| Part | Points |
| --- | --- |
| Priority | P1 60, P2 35, P3 15 |
| Harvest now, decrypt later: key exchange, encryption or a private key (KP001, KP003, KP004, KP005) protecting data whose lifetime reaches `threat_year` (this year + lifetime >= threat_year) | +25 |
| Exposure | internet +10, internal +5, offline or unknown 0 |
| Policy deadline 3 years away or less | +5 |

Capped at 100. Unknown inputs add nothing; nothing is guessed.

`threat_year` defaults to 2030, the year NIST IR 8547 deprecates quantum-vulnerable algorithms. No standards body publishes a date for a cryptographically relevant quantum computer, so set your own assumption.

## Where scores appear

- JSON: `risk` on each finding: `{"score": 95, "data_lifetime_years": 10, "exposure": "internet", "hndl": true}` (`null` when not vulnerable).
- SARIF: the standard `rank` field (0-100) on each result.
- Text: findings are sorted by score within each priority; with a config file, each line ends with `[risk N]` (and "harvest now decrypt later" where it applies).

Try it on the demo: `cd examples/demo && kyberpunk scan .` (the demo has a `kyberpunk.yaml`).
