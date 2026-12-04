# Recipes

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

One page per problem. Every code sample runs against the current API; most are also run in CI from [`examples/`](https://github.com/bjornaer/kyberpunk/tree/main/examples).

- [Find RSA usage in a codebase](find-rsa-usage-in-codebase.md)
- [Generate a CBOM (cryptography inventory)](generate-cbom-cryptography-inventory.md)
- [Replace RSA with post-quantum crypto in Python](replace-rsa-with-post-quantum-python.md)
- [Replace RSA with post-quantum crypto in Go](replace-rsa-with-post-quantum-go.md)
- [Migrate ECDH to ML-KEM](migrate-ecdh-to-ml-kem.md)
- [Migrate ECDSA to ML-DSA](migrate-ecdsa-to-ml-dsa.md)
- [Hybrid X25519 + ML-KEM example](hybrid-x25519-ml-kem-example.md)
- [NIST IR 8547 deadlines: what to do](nist-ir-8547-deadlines-what-to-do.md)

Also: [migration guide](../migration-guide.md), [prompt recipes for AI agents](../prompt-recipes.md), [CLI reference](../reference/cli.md).
