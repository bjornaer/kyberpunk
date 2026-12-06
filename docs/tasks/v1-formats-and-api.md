# v1.0: formats and API freeze

Status: review done and both decisions taken by Max, 6 December 2026.

Milestone 4 lists "byte-compatible X-Wing and LAMPS composite formats" and "v1.0 API freeze" as deliverables, and the audit should cover whatever 1.0 ships. This document checks whether the standard formats are ready to adopt, and lists what 1.0 freezes.

## Where the standards are

| Standard | What it would replace | State on 6 Dec 2026 |
| --- | --- | --- |
| [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), draft-connolly-cfrg-xwing-kem-11 (23 Sep 2026) | our X25519 + ML-KEM-768 KEM (ids 0x01-0x03) | Independent Submission, Informational, "not endorsed by the IETF". Not an RFC. Our combiner is already X-Wing's; only key derivation from a 32-byte seed (SHAKE256) and the label differ. |
| [HPKE PQ](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), draft-ietf-hpke-pq-05 (6 Jul 2026) | our whole `seal` envelope | HPKE WG document, Standards Track intended, not in last call. Defines ML-KEM-512/768/1024 (0x0040-0x0042) and MLKEM768-X25519 (0x647a). The text does not say 0x647a is byte-identical to X-Wing (it derives keys with a labelled SHAKE256 call, X-Wing does not). Depends on draft-ietf-hpke-hpke, also unfinished. |
| [Composite ML-DSA](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/), draft-ietf-lamps-pq-composite-sigs-19 (Apr 2026) | our ML-DSA-65 + Ed25519 composite (ids 0x11-0x13) | LAMPS WG, Proposed Standard intended. Not an RFC. |
| FIPS 203, FIPS 204 | the ML-KEM-1024 and ML-DSA-87 suites (0x04-0x06, 0x14-0x16) | Final. ML-DSA-87 signatures are already plain FIPS 204 and verify in OpenSSL. |

None of the three hybrid formats is final, and the HPKE draft may not match X-Wing byte for byte. A format adopted now could still change before its RFC.

## What the backend offers

aws-lc-rs 1.19.0 (still the latest release) exposes none of the three things the standard formats need: seeded ML-KEM key generation, SHAKE256, and ML-DSA context strings. The AWS-LC C library underneath has all three (`EVP_PKEY_keygen_deterministic`, marked experimental; `EVP_shake256`; `EVP_PKEY_CTX_set1_signature_context_string`), reachable through aws-lc-sys 0.47 on every platform we ship. So the standard formats need no new crypto library, but they do need `unsafe` FFI code in `crates/kyberpunk`, which today has none.

## Decision 1: when to adopt the standard formats

- **Recommended: after their RFCs, as new suites.** 1.0 ships the current v1 formats, frozen and audited. When X-Wing, HPKE-PQ or composite ML-DSA becomes an RFC, it is added as a new suite with new format IDs, exactly as the CNSA 2.0 suites were added in 0.2.0; existing data stays readable and the API does not change (the suite enums are `#[non_exhaustive]` from now on). The audit can start as soon as the remaining Milestone 4 work is done, and it audits formats that will not move.
- Alternative: implement X-Wing draft-11 and composite ML-DSA draft-19 now through aws-lc-sys FFI. Interoperable today with other draft implementations, but adds `unsafe` code to the audited core and may need a second format change when the RFCs land.

**Decision (6 Dec 2026):** after their RFCs, as new suites. The Milestone 4 row of the SPEC is updated accordingly.

## Decision 2: the aws-lc-rs version pin

`crates/kyberpunk` pins `aws-lc-rs = "=1.19.0"`. For a published library an exact pin makes Cargo refuse any project that needs another 1.x aws-lc-rs, which rustls users often do. Recommended for 1.0: a caret requirement (`"1.19"`), keep `Cargo.lock` for our own builds and releases, and test against the newest 1.x in CI. The known-answer, interop and format-vector tests already pin the behaviour we depend on.

**Decision (6 Dec 2026):** caret requirement. Done: `aws-lc-rs = "1.19"`, and the CI `rust` job also runs the library tests after `cargo update -p aws-lc-rs`.

## API freeze

What 1.0 promises not to break before 2.0. Anything not listed is not covered.

| Surface | Frozen in 1.0 |
| --- | --- |
| Wire formats | Every format ID's meaning (docs/FORMAT.md); the frozen vectors in `crates/kyberpunk/tests/vectors/kyberpunk-v1*.json` |
| Rust `kyberpunk` | `kem`, `sig`: `generate_keypair`, `generate_keypair_with`, `seal`, `open`, `sign`, `verify`, the key types and their `to_bytes`/`from_bytes`/`suite`/`public_key`/`verifying_key`, `Suite` (non-exhaustive) with `ALL`/`name`/`from_name`, `Error` |
| Suite names | `x25519-mlkem768`, `mlkem1024`, `mldsa65-ed25519`, `mldsa87` |
| Python, Node.js, Go, Java, C | The functions, classes, constants and algorithm names in each binding's README |
| Scanner | CLI flags and subcommands, exit codes, rule IDs (never reused), JSON schema `kyberpunk.scan/1` and `kyberpunk.report/1`, SARIF properties. Not the `kyberpunk-scan` Rust crate, which is not published. |

Changes made in this review (0.x, so allowed):

- `kem::Suite` and `sig::Suite` are `#[non_exhaustive]`, so a new suite is not a breaking change.
- `Suite::ALL` is a slice (`&'static [Suite]`), not `[Suite; 2]`, whose type would change with every new suite. Order is fixed; new suites are appended (the Java binding indexes into it).
- `kyberpunk-scan` is marked `publish = false`.

Checked and left as is:

- `Error` stays a unit struct: by design it never says why something failed, so it never needs fields.
- Public keys have no `Clone`/`Debug`/`PartialEq` in Rust; adding them later is not breaking.
- Messages are handled in one piece (no streaming `seal`); a streaming API can be added later.
