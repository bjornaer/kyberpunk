# Kyberpunk

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

**Status: pre-audit.** Use the scanner freely. Treat the library as pre-production until the external audit planned before v1.0 is complete. Kyberpunk does not implement cryptographic primitives: they come from [AWS-LC](https://github.com/aws/aws-lc) through [aws-lc-rs](https://github.com/aws/aws-lc-rs). Other backends are planned.

## Quickstart

Download the scanner for Linux (x86_64, arm64; glibc 2.28+), macOS or Windows from the [latest release](https://github.com/bjornaer/kyberpunk/releases/latest), or build it:

```
cargo install --locked --git https://github.com/bjornaer/kyberpunk --tag v0.3.0 kyberpunk-scan
kyberpunk scan examples/demo
```

The library: `cargo add kyberpunk`, `pip install kyberpunk`, `npm install kyberpunk`.

Output (real, from [`examples/demo`](examples/demo)):

```
P1 private-key RSA-2048                 examples/demo/certs/server.key
P1 code        TLS ECDHE (no X25519MLKEM768) examples/demo/gateway/main.go:11 (tls.Config CurvePreferences excludes hybrid PQ key exchange)
P1 code        RSA                      examples/demo/orders/crypto.py:10 (call padding.OAEP, call padding.MGF1)
P2 code        RSA                      examples/demo/orders/crypto.py:4 (call rsa.generate_private_key)
P2 code        EC                       examples/demo/orders/crypto.py:15 (call ec.generate_private_key, call ec.SECP256R1)
P2 code        EC                       examples/demo/orders/crypto.py:16 (key method signing_key.sign (heuristic), call ec.ECDSA)
P3 certificate RSA-2048                 examples/demo/certs/server.crt (subject=CN=orders.internal; expires=Dec  1 14:45:54 2036 +00:00; signed with sha256WithRSAEncryption)

7 quantum-vulnerable of 7 crypto assets found (P1 3, P2 3, P3 1)
P1 key exchange, encryption, private keys (harvest now, decrypt later); P2 signatures and other code; P3 certificates and public keys
Deadlines (NIST IR 8547): migrate 7 by 2030-12-31
Why and how to fix: kyberpunk explain KP001 (rule IDs in --format json)
```

![kyberpunk scan and explain on the demo service](docs/assets/scan-demo.gif)

(Rendered from real CLI output by `scripts/demo-gif.py`.)

Every release file has a signed build-provenance attestation (`gh attestation verify FILE --repo bjornaer/kyberpunk`), and the release includes SHA256SUMS and CycloneDX SBOMs. `cargo install` needs Rust 1.88 or later.

## What it does

**Find.** `kyberpunk scan` inventories RSA, ECDSA, ECDH, EdDSA, DSA and DH in:

- source code: Python, Go, Java, JavaScript/TypeScript, C/C++ and Rust, through the common crypto APIs of each language;
- key and certificate files: PEM (including keys embedded in source strings), DER and OpenSSH, with algorithm, key size and expiry;
- live TLS endpoints (`--tls host:443`): whether they offer the hybrid key exchange X25519MLKEM768, and what the certificate chain uses.

Output formats: text, JSON (`--json`), SARIF 2.1.0 (`--format sarif`) and a CycloneDX 1.6 cryptography bill of materials (`--cbom FILE`). The scanner runs offline; only `--tls` opens network connections, and only to the hosts you name. Recall and precision per language are measured on a corpus of 40 real repositories, see [`corpus/RESULTS.md`](corpus/RESULTS.md).

**Judge.** Each finding has a rule ID and a priority: P1 for anything exposed to "harvest now, decrypt later" (key exchange, encryption, private keys, endpoints without hybrid TLS), P2 for signatures and other code, P3 for certificates and public keys. `kyberpunk explain KP001` prints why a rule matters and how to fix it. Each finding also gets a deadline from a policy profile (`--policy`): NIST IR 8547 (default), the federal high-value dates from OMB M-26-15, BSI TR-02102-1, CNSA 2.0 (which also reports ML-KEM-768, ML-DSA-65 and hybrids as rule KP008, since CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87), or your own YAML ([policies](docs/policies.md)). A risk score (0-100) ranks findings by how long the data must stay secret and how exposed the system is, from a `kyberpunk.yaml` you write ([risk](docs/risk.md)). Each finding also says how much it grows after migration and which limits that can hit ([size impact](docs/size-impact.md)). `kyberpunk report scans/*.json` combines the scans of many repositories into one status report for a security lead or an auditor, with progress since the previous report ([report](docs/report.md)).

**Replace.** A small library, in Rust, Python, Go, Node.js and Java (a JCA provider), plus a C ABI, whose default is hybrid: X25519 + ML-KEM-768 for encryption, ML-DSA-65 + Ed25519 for signatures. For CNSA 2.0 it also offers ML-KEM-1024 (with AES-256-GCM) and ML-DSA-87, without a classical component. Keys are typed, nonces and randomness are never caller-supplied, and every key, ciphertext and signature carries a format version and algorithm ID ([formats](docs/FORMAT.md)). `kyberpunk fix` puts the hybrid group first in TLS key-exchange lists in Go, Node.js, C and Rust, and prints the recipe for everything it does not rewrite ([fix](docs/fix.md)). Planned: rewrites of encryption and signature code.

## Before and after

RSA-OAEP with the `cryptography` package:

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(secret, oaep)
pt = key.decrypt(ct, oaep)
```

With Kyberpunk:

```python
from kyberpunk import kem

pk, sk = kem.generate_keypair()          # X25519 + ML-KEM-768
ct = kem.seal(pk, secret, aad=b"orders-v1")
pt = kem.open(sk, ct, aad=b"orders-v1")  # raises KyberpunkError if altered
```

ECDSA:

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())
signature = key.sign(body, ec.ECDSA(hashes.SHA256()))
key.public_key().verify(signature, body, ec.ECDSA(hashes.SHA256()))
```

With Kyberpunk:

```python
from kyberpunk import sig

vk, sk = sig.generate_keypair()          # ML-DSA-65 + Ed25519
signature = sig.sign(sk, body)
sig.verify(vk, body, signature)          # raises KyberpunkError if invalid
```

Both pairs run in CI from [`examples/python`](examples/python). More recipes: [`docs/recipes`](docs/recipes/index.md) and the [migration guide](docs/migration-guide.md). `pip install kyberpunk` installs prebuilt wheels for Linux (glibc 2.28+), macOS and Windows, Python 3.9 or later.

## Use it with your AI coding agent

- [Agent Skill](skills/migrate-to-post-quantum/SKILL.md): tells an agent when and how to run the scanner and apply the matching recipe.
- [MCP server](mcp/README.md): exposes `scan_repo`, `explain_finding`, `suggest_fix` and `generate_cbom` to MCP clients.
- [Prompt recipes](docs/prompt-recipes.md): copy-paste prompts, for example "Use kyberpunk to scan this repo for RSA and ECC and propose fixes."
- [llms.txt](docs/llms.txt) and [llms-full.txt](docs/llms-full.txt) for LLM-readable docs, and [Context7](https://context7.com/bjornaer/kyberpunk) for up-to-date docs in your agent.

## Status

| Area | Works now | Planned |
| --- | --- | --- |
| Scanner | Python, Go, Java, JS/TS, C/C++, Rust; PEM/DER/OpenSSH keys and certificates; TLS endpoints; text, JSON, SARIF, CBOM | More languages (C#, Kotlin, Swift, PHP, Ruby); infrastructure config (nginx, OpenSSH, Kubernetes) |
| Judge | P1/P2/P3 priority, rule IDs, `explain`, policy deadlines (NIST IR 8547, OMB M-26-15, BSI, CNSA 2.0, custom YAML), CNSA 2.0 parameter-set check, risk scores by data lifetime and exposure, size-impact warnings, organisation status report | CNSA 2.0 check for TLS configurations |
| Library | Rust (crates.io), Python (PyPI), Node.js (npm), Go, Java (JCA) and C: hybrid `seal`/`open`, `sign`/`verify` on AWS-LC, plus ML-KEM-1024 and ML-DSA-87 suites for CNSA 2.0; `kyberpunk fix` for TLS group lists | Rewrites of encryption and signature code; standard-compatible formats (X-Wing, LAMPS composite) |
| CI | GitHub Action (uses the signed release binary when pinned to a release) and GitLab template with SARIF and baseline | Marketplace listing |
| Assurance | NIST known-answer tests, OpenSSL interop, fuzzing on every PR and 1 hour daily (ClusterFuzzLite), timing-leak check in CI; FIPS mode (`--features fips`, ML-KEM-1024 and both signature suites; [FIPS](docs/fips.md)) | External audit, OSS-Fuzz |

Milestones and exit criteria: [`docs/SPEC.md`](docs/SPEC.md). Nothing here is audited or production-ready yet.

## Related projects

- [OpenSSL 3.5](https://openssl-library.org/) negotiates X25519MLKEM768 in TLS 1.3 by default; Kyberpunk's scanner checks whether your endpoints and TLS configs do.
- [AWS-LC](https://github.com/aws/aws-lc) and [aws-lc-rs](https://github.com/aws/aws-lc-rs) provide every primitive Kyberpunk uses.
- [Open Quantum Safe](https://openquantumsafe.org/) maintains liboqs and post-quantum integrations for research and prototyping.
- [PQ Code Package](https://github.com/pq-code-package) publishes formally checked ML-KEM and ML-DSA implementations (mlkem-native, mldsa-native).
- [CycloneDX](https://cyclonedx.org/capabilities/cbom/) defines the cryptography bill of materials format the scanner writes.

## Security, licence, contributing

- Security: report vulnerabilities privately, see [SECURITY.md](SECURITY.md) (90-day disclosure).
- Licence: [Apache-2.0](LICENSE).
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). AI agents: [AGENTS.md](AGENTS.md).
