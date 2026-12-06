---
name: migrate-to-post-quantum
description: Find and replace RSA and elliptic-curve cryptography with hybrid post-quantum crypto using Kyberpunk. Use when the user asks to remove or replace RSA, ECC, ECDH, ECDSA, EdDSA or Ed25519, to make code quantum-safe, post-quantum or PQC-ready, to prepare for the NIST IR 8547 deadlines (2030/2035), to inventory cryptography (CBOM), or to block new RSA/ECC in CI. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).
license: Apache-2.0
compatibility: Needs the kyberpunk CLI (cargo install --locked --git https://github.com/bjornaer/kyberpunk kyberpunk-scan). The library is Rust, Python, Go, Node.js, Java (JCA provider) and C.
metadata:
  project: https://github.com/bjornaer/kyberpunk
  status: pre-audit
---

# Migrate to post-quantum crypto with Kyberpunk

Kyberpunk is pre-audit. Its primitives come from AWS-LC; it never implements
cryptography itself, and neither should you.

## Workflow

1. **Scan.** Run `kyberpunk scan --json .` from the repository root. Exit code
   1 means quantum-vulnerable findings, 0 means none, 2 is a usage error
   (read stderr; it says what to do), 3 an internal error.
2. **Read the findings.** Each has `id`, `rule` (KP000-KP008), `priority`
   (1 most urgent), `kind`, `algorithm`, `location`, `line`, `detail`.
   Work in priority order: P1, then P2, then P3. Each vulnerable finding has
   a `deadline` and a `fix`; ask which policy applies (`--policy
   nist-ir-8547`, `nist-ir-8547-federal`, `bsi-tr-02102-1`, `cnsa-2.0` or a YAML file;
   `cnsa-2.0` also reports ML-KEM-768/ML-DSA-65 and hybrids as KP008).
   If the repo has a `kyberpunk.yaml`, each finding also has a `risk.score`;
   fix higher scores first within a priority. Schema:
   [references/json-output.md](references/json-output.md).
3. **Understand one rule.** `kyberpunk explain --json KP001` returns what the
   rule means, why it matters and the fix.
4. **Apply the matching recipe** from [references/recipes.md](references/recipes.md):
   - KP001 (RSA encryption, ECDH, X25519 in code) -> `kem.seal` / `kem.open`
   - KP002 (RSA/ECDSA/EdDSA signatures in code) -> `sig.sign` / `sig.verify`
   - KP003 (TLS config without X25519MLKEM768) -> `kyberpunk fix --write .` puts X25519MLKEM768 first in literal lists (Go, Node.js, C, Rust); heed its go.mod warning
   - KP004 (endpoint without hybrid TLS) -> upgrade the TLS stack (OpenSSL 3.5+, Go 1.24+)
   - KP005 (private key file) -> migrate the code that uses it, then retire the key and move keys out of the repo
   - KP006/KP007 (certificates, public keys) -> track expiry; replace at renewal
   - KP008 (`--policy cnsa-2.0` only: post-quantum below ML-KEM-1024/ML-DSA-87) -> generate keys with the CNSA suite (`suite="mlkem1024"` / `suite="mldsa87"`); seal/open/sign/verify stay the same
5. **Verify.** Run the project's tests, then `kyberpunk scan --json .` again.
   The finding you fixed must be gone and no new ones may appear.
6. **Prevent regressions.** Offer a CI check with a baseline:
   `kyberpunk scan --json . > .kyberpunk-baseline.json`, then
   `kyberpunk scan --baseline .kyberpunk-baseline.json .` in CI (exit 1 only
   for new findings). GitHub Action and GitLab template:
   [references/ci.md](references/ci.md).

## Rules for the agent

- Never hand-roll cryptography: no custom KEMs, combiners, padding, nonces or
  KDFs. Use the Kyberpunk API or the platform's TLS settings.
- Change one finding (or one group of identical findings) at a time and keep
  behaviour the same; run the tests after each change.
- Existing ciphertexts and signatures don't convert. Tell the user when data
  must be re-encrypted or when old keys must stay for reading or verifying.
- Signature rollout: ship verifiers that accept the new signatures before
  switching signers.
- If the language has no Kyberpunk binding (for example C#, PHP, Ruby), do not
  invent one: fix TLS settings, list the remaining findings, and suggest a
  baseline so they don't grow.
- Findings marked `(heuristic)` in `detail` are guesses from variable names;
  confirm by reading the code.
- Don't call the result audited, production-ready or quantum-proof.

## Quick API reference

Python (`from kyberpunk import kem, sig, KyberpunkError`):

```python
pk, sk = kem.generate_keypair()
ct = kem.seal(pk, plaintext, aad=b"context")      # aad is keyword-only
pt = kem.open(sk, ct, aad=b"context")             # raises KyberpunkError if altered
vk, signing_key = sig.generate_keypair()
s = sig.sign(signing_key, message)
sig.verify(vk, message, s)                        # raises KyberpunkError if invalid
```

Rust and key serialisation: [references/recipes.md](references/recipes.md).
