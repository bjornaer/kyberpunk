# Wire formats (EXPERIMENTAL, v1)

Not standardised. Every object starts with a 4-byte header: `"KP" || version (0x01) || id`.
The id names both the object type and the algorithm suite, so a new suite is a new id,
not a data migration. Lengths are fixed per id; no length prefixes.

| id | object | body |
| --- | --- | --- |
| 0x01 | KEM public key | X25519 pk (32) · ML-KEM-768 ek (1184) |
| 0x02 | KEM secret key | X25519 sk (32) · ML-KEM-768 dk (2400, FIPS 203 expanded form) |
| 0x03 | KEM ciphertext | X25519 ephemeral pk (32) · ML-KEM-768 ct (1088) · ChaCha20-Poly1305 ct+tag |
| 0x11 | Sig verifying key | ML-DSA-65 pk (1952) · Ed25519 pk (32) |
| 0x12 | Sig signing key | ML-DSA-65 seed (32) · Ed25519 seed (32) |
| 0x13 | Signature | ML-DSA-65 sig (3309) · Ed25519 sig (64) |

## KEM (ids 0x01-0x03)

```
ss  = SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || "kyberpunk/v1/x25519-mlkem768")
ct  = ChaCha20-Poly1305(key = ss, nonce = 0^12, aad = header || user_aad, plaintext)
```

The combiner is X-Wing's (draft-connolly-cfrg-xwing-kem) with our own label. Keys are
not derived from an X-Wing seed because aws-lc-rs cannot do seeded ML-KEM keygen, so this
is not X-Wing wire compatible. The zero nonce is safe because every `seal` uses fresh
encapsulations, so each AEAD key encrypts exactly one message.

The secret key stores the expanded ML-KEM dk, not the 64-byte seed that LAMPS prefers,
for the same backend reason. On load we check `H(ek)` inside dk (FIPS 203 section 7.3).

## Signatures (ids 0x11-0x13)

```
M'  = "kyberpunk/v1/mldsa65-ed25519" || message
sig = ML-DSA-65.Sign(M', ctx = empty) || Ed25519.Sign(M')
```

Verification requires both. Component order follows the LAMPS composite draft (PQ first),
but the message construction is ours, not the draft's (no prehash, no OID prefix), so it is
not interoperable with draft-ietf-lamps-pq-composite-sigs. Signing keys are stored as seeds.
