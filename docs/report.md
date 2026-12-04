# Organisation status report

`kyberpunk report` turns the `scan --json` output of many repositories into one status report: what is left, by repository, deadline and algorithm, the most urgent findings with their fixes, what will grow, and progress since the last report. It is meant for a security lead to send to management or an auditor.

## 1. Scan each repository

Name each file after its repository; the file name (without `.json`) is the repository name in the report.

```
kyberpunk scan --json . > scans/payments.json      # in each repository, or in its CI
```

Run the scan in the repository root so that its `kyberpunk.yaml` ([risk scores](risk.md)) and policy apply. In CI, upload the JSON as an artifact and collect the files in one place.

## 2. Build the report

```
kyberpunk report --title "Acme: post-quantum migration status" scans/*.json > status.md
kyberpunk report --format json scans/*.json > status-2026-12.json   # keep for next time
```

## 3. Show progress next time

```
kyberpunk report --previous status-2026-12.json scans/*.json > status.md
```

With `--previous`, each repository gets "Fixed" and "New" columns: findings that disappeared and findings that appeared since the earlier report, matched by finding ID (rule, file, line).

## What the report contains

- Totals, and per repository: vulnerable findings, P1/P2/P3, earliest deadline, highest risk score.
- Findings by deadline (from each scan's policy) and by algorithm.
- What grows after migration ([size impact](size-impact.md)).
- The 20 most urgent findings (priority, then risk, then deadline) with location and fix.

JSON output (`kyberpunk.report/1`) has the same content plus every finding ID per repository, which is what `--previous` compares against.

Example (from the demo service and a second test repository):

```markdown
**25 quantum-vulnerable findings** across 2 repositories.

| Repository | Vulnerable | P1 | P2 | P3 | Earliest deadline | Highest risk |
| --- | --- | --- | --- | --- | --- | --- |
| orders-service | 7 | 3 | 3 | 1 | 2030-12-31 | 95 |
| legacy-gateway | 18 | 3 | 15 | 0 | 2030-12-31 | 60 |
```
