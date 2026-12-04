# Kyberpunk

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Pre-audit. Source: [github.com/bjornaer/kyberpunk](https://github.com/bjornaer/kyberpunk).

- [Your RSA keys have an expiry date. Here is how to find them.](articles/rsa-keys-expiry-date.html) (draft)
- [Project spec and roadmap](SPEC.html)
- [Wire formats](FORMAT.html)
- [Migration guide](migration-guide.html): RSA-OAEP to kem.seal, ECDSA to sig.sign, hybrid TLS in Go
- [CLI reference](reference/cli.html): options, exit codes, rules
- [JSON output](reference/json-output.html)
- [CI integration](ci.html): GitHub Action and GitLab template
