---
title: "Your RSA keys have an expiry date. Here is how to find them."
description: "NIST has set 2030 as the end of the road for RSA and elliptic curves. I built a free, open-source tool that finds them in your code and replaces them with post-quantum cryptography."
author: Max Schulkin
---

# Your RSA keys have an expiry date. Here is how to find them.

*NIST has set 2030 as the end of the road for RSA and elliptic curves. I built a free, open-source tool that finds them in your code and replaces them with post-quantum cryptography.*

On 27 October 2026, NIST published the final version of IR 8547, its plan for retiring the public-key cryptography the internet runs on. Every quantum-vulnerable algorithm it approves today, RSA, ECDSA, ECDH and EdDSA included, is deprecated after 2030 and disallowed after 2035 ([NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)). The draft had let stronger parameter sets such as RSA-3072 and P-256 run until 2035; the final version removed that exception ([Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)).

If you write backend code, that is roughly one product cycle away. And most teams I talk to cannot answer a simple question: where in our systems do we actually use RSA?

## Why a physicist cares about your TLS config

I am a physicist by training, currently finishing an MSc that covers quantum computing, and I write backend code for a living. Those two worlds meet in one algorithm.

RSA is safe because factoring large numbers is hard for classical computers. Elliptic-curve cryptography is safe because the discrete logarithm problem is hard. In 1994 Peter Shor showed that a quantum computer could solve both efficiently by turning them into a period-finding problem, which the quantum Fourier transform handles well. No quantum computer today is large and stable enough to run Shor's algorithm against a real key. But that is not the deadline that matters.

The deadline that matters is "harvest now, decrypt later". Anyone recording your encrypted traffic today can store it and decrypt it once a large enough machine exists. If your data needs to stay secret for ten years, you are already late.

## The replacements exist. The hard part is finding what to replace.

In August 2024 NIST published three post-quantum standards: ML-KEM for key exchange ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), and ML-DSA and SLH-DSA for signatures ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). The plumbing is catching up fast: since OpenSSL 3.5, TLS 1.3 connections between two up-to-date endpoints negotiate a hybrid post-quantum key exchange, X25519MLKEM768, without any configuration ([OpenSSL 3.5 coverage](https://postquantum.com/security-pqc/openssl-3-5-pqc-default/)).

So TLS will mostly take care of itself as you upgrade. Your own code will not. RSA and elliptic curves hide in places no upgrade touches:

- application code that encrypts a field with RSA-OAEP or signs a token with ECDSA,
- certificates and private keys sitting in repos, containers and secret stores,
- internal services pinned to old TLS libraries,
- JWTs, webhooks and licence keys signed years ago by someone who has left.

You cannot migrate what you cannot see. That is the problem I set out to solve.

## Meet Kyberpunk

Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA). (Kyber was ML-KEM's name before standardisation; the pun was too good to pass up.)

It does three things.

**Find.** One command scans source code, key and certificate files, and live TLS endpoints:

```
$ kyberpunk scan examples/demo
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

That is real output from a small demo service in the repository ([`examples/demo`](https://github.com/bjornaer/kyberpunk/tree/main/examples/demo)): RSA-OAEP and ECDSA in Python, a Go TLS config that turns off hybrid key exchange, and an RSA key and certificate.

The output is also available as a CycloneDX Cryptography Bill of Materials (CBOM), the open standard for crypto inventories that shipped in CycloneDX 1.6 ([OWASP](https://cyclonedx.org/capabilities/cbom/)), so it plugs into tools you may already use.

**Judge.** Each finding comes with a priority and a rule, and `kyberpunk explain` says what it is, why it matters and what to do next. P1 is anything exposed to "harvest now, decrypt later": key exchange, encryption, private keys, and TLS endpoints without hybrid key exchange. P2 is signatures and other code. P3 is certificates, which you replace at renewal. Each finding also carries a deadline from a policy profile: NIST IR 8547 by default, the earlier federal dates from OMB M-26-15, Germany's BSI TR-02102-1, the NSA's CNSA 2.0 for national security systems, or your own YAML. CNSA 2.0 is stricter than NIST about which post-quantum parameter sets count, so under that profile ML-KEM-768, ML-DSA-65 and hybrids are findings too. A small config file that says how long each system's data must stay secret and how exposed it is turns that into a risk score, so the payments service with ten-year data on the internet comes before the internal tool.

**Replace.** A small library with an API that is hard to get wrong. Here is RSA-OAEP in Python with the `cryptography` package:

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
ct = key.public_key().encrypt(
    secret,
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
pt = key.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
```

And the same job with Kyberpunk:

```python
from kyberpunk import kem

pk, sk = kem.generate_keypair()          # X25519 + ML-KEM-768
ct = kem.seal(pk, secret, aad=b"orders-v1")
pt = kem.open(sk, ct, aad=b"orders-v1")
```

No padding modes, no key sizes, no nonces to manage. Every key, ciphertext and signature starts with a format version and an algorithm identifier, so a new algorithm can be added while existing data stays readable. The CNSA 2.0 parameter sets were added that way: `kem.generate_keypair(suite="mlkem1024")` gives ML-KEM-1024 with AES-256-GCM, `sig.generate_keypair(suite="mldsa87")` gives ML-DSA-87, and the rest of the code stays the same.

## What I deliberately did not do

I did not write any cryptographic primitives. The maths comes from AWS-LC, a widely deployed library whose ML-KEM is backed by formally verified code from the Linux Foundation's PQ Code Package. Kyberpunk is a thin, typed layer on top.

It is hybrid by default. Each key exchange combines classical X25519 with ML-KEM, and each signature combines Ed25519 with ML-DSA. An attacker has to break both. Post-quantum schemes are young, and hybrid is the cautious choice. The CNSA 2.0 suites are the exception: the NSA does not require hybrids, and CNSA 2.0 lists no classical public-key algorithm, so they are post-quantum only.

It is not audited yet. Use the scanner freely; treat the library as pre-production until the external audit planned before v1.0 is done. I would rather say that up front than have you find out later.

## What works today, and what is next

The scanner reads Python, Go, Java, JavaScript/TypeScript, C/C++ and Rust code, PEM, DER and OpenSSH keys and certificates, and live TLS endpoints. It writes text, JSON, SARIF for code scanning, and a CycloneDX CBOM. A GitHub Action fails a build when new RSA sneaks in, and a baseline keeps existing findings from blocking every build; a GitLab template does the same, though it has not been run on GitLab itself yet. The library is on crates.io, PyPI and npm for Rust, Python and Node.js, and Go, Java (a JCA provider) and C build from the repository. It is checked against NIST's known-answer tests, against OpenSSL for interoperability, and by fuzzing in CI. How well the scanner finds things is measured, not claimed: recall and precision per language on 40 real open-source repositories are published in the repository ([corpus results](https://github.com/bjornaer/kyberpunk/blob/main/corpus/RESULTS.md)).

Each finding also says how much the replacement grows, a 3.4 KB signature instead of 256 bytes, say, and which limits that can hit: header sizes, database columns, a ClientHello that no longer fits one packet.

For the person who has to answer the auditor, `kyberpunk report` combines the scans of every repository into one status report: what is left, by deadline and algorithm, the most urgent items, and what was fixed since last time.

For TLS settings, `kyberpunk fix` does the edit itself: it puts X25519MLKEM768 first in Go, Node.js, C and Rust curve lists and keeps the old ones as fallback. It was tested on five public Go projects, building and running their tests before and after. Encryption and signature code it leaves to you, with the recipe, because those changes alter data formats.

Next up is v1.0: continuous fuzzing, timing-leak checks, a FIPS mode on a validated backend, and an external audit. Formats compatible with the emerging standards (X-Wing for key exchange, the IETF LAMPS composite signatures) follow once they are RFCs, as new options next to the current ones. After that, infrastructure: web servers, Kubernetes, cloud KMS and HSMs, private CAs. See the [roadmap](https://github.com/bjornaer/kyberpunk/blob/main/docs/SPEC.md#milestones-2-to-5).

It also works with AI coding agents. Kyberpunk ships an [Agent Skill](https://github.com/bjornaer/kyberpunk/blob/main/skills/migrate-to-post-quantum/SKILL.md) and an [MCP server](https://github.com/bjornaer/kyberpunk/blob/main/mcp/README.md), so you can ask your agent to "find and replace RSA in this repo" and it will run the scanner and walk through the fixes using the migration recipes.

## Try it

Version 0.2.0 is out. Download the scanner for Linux, macOS or Windows from the [release page](https://github.com/bjornaer/kyberpunk/releases/tag/v0.2.0), and get the library with `pip install kyberpunk`, `npm install kyberpunk` or `cargo add kyberpunk`. Every release file has a signed build-provenance attestation, so `gh attestation verify` can tell you it was built from this repository.

## How you can help

- Run `kyberpunk scan` on a repo you know well and tell me what it missed or got wrong. False positives are the fastest way to make it better.
- If you know the crypto APIs of a language we do not cover yet, the detection rules are short and readable.
- If you are a cryptographer, please tear the [design doc](https://github.com/bjornaer/kyberpunk/blob/main/docs/FORMAT.md) apart. That is what it is for.

The code is free and open source under Apache 2.0: [github.com/bjornaer/kyberpunk](https://github.com/bjornaer/kyberpunk). 2030 is closer than it looks. Let's not leave this to the last sprint.

---

*Max Schulkin is a physicist and backend engineer based in Madrid. Kyberpunk is a personal open-source project and is not affiliated with his employer.*
