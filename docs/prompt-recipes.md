# Prompt recipes for AI coding agents

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Copy one of these into your coding agent. They assume `kyberpunk` is installed (`cargo install --locked --git https://github.com/bjornaer/kyberpunk kyberpunk-scan`). The [Agent Skill](https://github.com/bjornaer/kyberpunk/blob/main/skills/migrate-to-post-quantum/SKILL.md) and [MCP server](https://github.com/bjornaer/kyberpunk/blob/main/mcp/README.md) give agents the same workflow without the prompt.

**Inventory**

> Use kyberpunk to scan this repo for RSA and ECC and propose fixes. Run `kyberpunk scan --json .`, group the findings by priority (P1 first), and for each group explain what it is with `kyberpunk explain <rule>`. Do not change code yet.

**Fix one finding**

> Run `kyberpunk scan --json .` and take the first P1 finding. Read `kyberpunk explain` for its rule and the matching recipe in docs/recipes. Replace the code with the kyberpunk library call, keep behaviour the same, run the tests, then re-run the scan and show that the finding is gone. Do not write any cryptography yourself.

**Fix TLS**

> Find TLS configurations that disable hybrid post-quantum key exchange (`kyberpunk scan .`, rule KP003) and change them to offer X25519MLKEM768 first. Re-run the scan to confirm.

**CI guard**

> Add the kyberpunk GitHub Action to this repo with a baseline file, so CI fails on new RSA or ECC but not on existing findings. Create the baseline with `kyberpunk scan --json . > .kyberpunk-baseline.json`.

**Inventory for an audit**

> Generate a CycloneDX CBOM with `kyberpunk scan --cbom cbom.json .` and summarise it: counts by algorithm and priority, and the five most urgent items with file and line.

**Status report across repositories**

> For each repository in this list, run `kyberpunk scan --json .` from its root and save the output as `scans/<repository>.json`. Then run `kyberpunk report --title "Post-quantum migration status" scans/*.json` and summarise the result for management in five sentences.
