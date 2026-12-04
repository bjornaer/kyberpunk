# Kyberpunk

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Pre-audit. Source: [github.com/bjornaer/kyberpunk](https://github.com/bjornaer/kyberpunk).

- [Recipes](recipes/index.html): one page per problem
- [Prompt recipes for AI agents](prompt-recipes.html)
- [llms.txt](llms.txt) and [llms-full.txt](llms-full.txt)
- [Your RSA keys have an expiry date. Here is how to find them.](articles/rsa-keys-expiry-date.html) (draft)
- [Project spec and roadmap](SPEC.html)
- [Wire formats](FORMAT.html)
- [Migration guide](migration-guide.html): RSA-OAEP to kem.seal, ECDSA to sig.sign, hybrid TLS in Go
- [CLI reference](reference/cli.html): options, exit codes, rules
- [JSON output](reference/json-output.html)
- [CI integration](ci.html): GitHub Action and GitLab template
- [Policy profiles](policies.html): deadlines per finding (NIST IR 8547, BSI, custom)
- [Risk scores](risk.html): data lifetime and exposure in kyberpunk.yaml
- [Size impact](size-impact.html): how much things grow after migration
- [Status report](report.html): one report across repositories, with progress
- [Automatic fixes](fix.html): kyberpunk fix for TLS group lists
