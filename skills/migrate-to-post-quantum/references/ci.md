# Block new RSA and ECC in CI

The scanner exits 1 when it finds quantum-vulnerable crypto. With a baseline,
only findings that are not in the baseline count, so existing code doesn't fail
every build while you migrate it.

```
kyberpunk scan --json . > .kyberpunk-baseline.json   # once; commit it
kyberpunk scan --baseline .kyberpunk-baseline.json .  # in CI
```

Baseline matching ignores line numbers, so moving code around doesn't create
new findings. Changing the crypto call itself does.

## GitHub Actions

```yaml
name: post-quantum
on: [pull_request, push]
permissions:
  contents: read
  security-events: write   # for code scanning upload
jobs:
  kyberpunk:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: bjornaer/kyberpunk@main   # pin a commit SHA in production
        with:
          baseline: .kyberpunk-baseline.json
```

Inputs: `path` (default `.`), `baseline` (default none), `fail-on`
(`findings` or `never`), `upload-sarif` (default `true`). Outputs: `exit-code`,
`sarif`. Results appear in the repository's Security tab under code scanning,
and as text in the job summary.

Pinned to a release tag (`@v0.1.0`) or that tag's commit SHA, the action
downloads the release binary and checks it against the release's SHA256SUMS.
Pinned anywhere else (a branch, another commit), it builds the scanner with
`cargo` on first use (cached afterwards); GitHub-hosted runners have Rust.

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/bjornaer/kyberpunk/main/templates/gitlab/kyberpunk.gitlab-ci.yml
variables:
  KYBERPUNK_BASELINE: .kyberpunk-baseline.json
```

The job keeps `kyberpunk.json` and a CycloneDX CBOM (`kyberpunk-cbom.json`) as
artifacts.
