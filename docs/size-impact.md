# Size impact

Post-quantum keys, ciphertexts and signatures are larger than RSA and elliptic-curve ones. Most systems absorb that, but fixed limits do not: database columns, message size caps, HTTP header limits, packet sizes. Every vulnerable finding in `kyberpunk scan --json` carries a `size_impact`:

```json
"size_impact": {
  "what": "signature",
  "before_bytes": 256,
  "after_bytes": 3377,
  "note": "Composite signatures are 3,377 bytes (verifying key 1,988). Signed tokens in HTTP headers or cookies can exceed common limits (8 KB headers, 4 KB cookies)."
}
```

`before_bytes` is filled when the algorithm says (`RSA-2048`, `EC P-256`, `Ed25519`); a code finding such as a call to `rsa.generate_private_key` does not carry a key size, so it is `null`. In SARIF the note is `properties.size_impact`.

| Rule | What grows | After migration | Watch out for |
| --- | --- | --- | --- |
| KP001 | ciphertext | +1,140 bytes per message (`kem.seal`) | fixed-size columns, message size limits |
| KP002 | signature | 3,377 bytes (verifying key 1,988) | JWTs in headers (8 KB), cookies (4 KB) |
| KP003, KP004 | TLS client key share | 1,216 bytes instead of 32 (X25519MLKEM768) | ClientHello no longer fits one 1,500-byte packet; some middleboxes mishandle it |
| KP005 | secret key | 2,436 bytes (kem) or 68 bytes (sig seeds) | key stores, HSM slots |
| KP006 | certificate key + signature | about 5.2 KB (ML-DSA-65: 1,952-byte key, 3,309-byte signature) | chains above TCP's initial congestion window (about 14.6 KB) cost a round trip |
| KP007 | public key | 1,220 bytes (kem) or 1,988 bytes (sig) | where keys are embedded or sent |

Sources: Kyberpunk's formats ([FORMAT.md](FORMAT.md)); ML-KEM-768 and ML-DSA-65 sizes from FIPS 203 and FIPS 204.
