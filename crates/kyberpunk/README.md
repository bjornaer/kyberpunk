# kyberpunk

PRE-AUDIT, NOT FOR PRODUCTION USE. Wire formats are experimental and will change.

Hybrid post-quantum `seal`/`open` (X25519 + ML-KEM-768) and `sign`/`verify`
(ML-DSA-65 + Ed25519). All primitives come from AWS-LC via `aws-lc-rs`; this crate
only composes and encodes them.

Source and status: https://github.com/bjornaer/kyberpunk
