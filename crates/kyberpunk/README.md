# kyberpunk

PRE-AUDIT, NOT FOR PRODUCTION USE. Wire formats are experimental and will change.

Hybrid post-quantum `seal`/`open` (X25519 + ML-KEM-768) and `sign`/`verify`
(ML-DSA-65 + Ed25519), plus the CNSA 2.0 parameter sets ML-KEM-1024 and ML-DSA-87
(`kem::generate_keypair_with(kem::Suite::MlKem1024)`,
`sig::generate_keypair_with(sig::Suite::MlDsa87)`). All primitives come from AWS-LC via `aws-lc-rs`; this crate
only composes and encodes them.

Source and status: https://github.com/bjornaer/kyberpunk
