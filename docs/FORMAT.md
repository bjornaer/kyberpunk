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
| 0x04 | KEM public key, CNSA 2.0 | ML-KEM-1024 ek (1568) |
| 0x05 | KEM secret key, CNSA 2.0 | ML-KEM-1024 dk (3168, FIPS 203 expanded form) |
| 0x06 | KEM ciphertext, CNSA 2.0, zero nonce (written by 0.2.0; still read) | ML-KEM-1024 ct (1568) · AES-256-GCM ct+tag |
| 0x07 | KEM ciphertext, CNSA 2.0 | ML-KEM-1024 ct (1568) · AES-256-GCM nonce (12) · ct+tag |
| 0x14 | Sig verifying key, CNSA 2.0 | ML-DSA-87 pk (2592) |
| 0x15 | Sig signing key, CNSA 2.0 | ML-DSA-87 seed (32) |
| 0x16 | Signature, CNSA 2.0 | ML-DSA-87 sig (4627) |

Ids 0x01-0x03 and 0x11-0x13 are the default suites. Ids 0x04-0x06 and 0x14-0x16 use only
algorithms from NSA's CNSA 2.0 list (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384); pick them
at key generation (suite names `mlkem1024` and `mldsa87`). Using CNSA 2.0 algorithms does not
by itself make a system CNSA 2.0 compliant: NSA requires validated products for that.
`seal`, `open`, `sign` and `verify` read the suite from the key, and fail on an object
of another suite.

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

## CNSA 2.0 KEM (ids 0x04-0x06)

```
key = SHA-384(0x00000001 || ss_mlkem || "kyberpunk/v1/mlkem1024")[0..32]
nonce = 12 random bytes generated inside the crypto module     (id 0x07)
ct  = AES-256-GCM(key, nonce, aad = header || user_aad, plaintext)
```

The zero nonce of id 0x06 is just as safe (single-use key), but FIPS 140-3 approves
AES-GCM encryption only with a nonce generated inside the module, so `seal` writes id
0x07 in every build and `open` reads both. The header is part of the AAD, so a 0x07
ciphertext relabelled as 0x06 does not open.

ML-KEM-1024 alone, no classical component: CNSA 2.0 does not require hybrids and lists
neither X25519, ChaCha20 nor SHA-3 for this use. The key derivation is the one-step KDF of
NIST SP 800-56C with SHA-384. The zero nonce is safe for the same reason as above. The
secret key is stored and checked as for ML-KEM-768.

## CNSA 2.0 signatures (ids 0x14-0x16)

```
sig = ML-DSA-87.Sign(message, ctx = empty)
```

Plain FIPS 204, no label and no second algorithm. After the 4-byte header, the verifying
key and signature are the standard ML-DSA-87 encodings, so any FIPS 204 implementation
verifies them (tested against OpenSSL). Do not reuse an ML-DSA-87 key outside Kyberpunk
for other purposes: without a label, signatures are not bound to this format.
