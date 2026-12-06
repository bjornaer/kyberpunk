# NIST IR 8547 deadlines: what to do

NIST IR 8547 (final, 27 October 2026) deprecates every quantum-vulnerable public-key algorithm after 2030 and disallows them after 2035, at every key size: RSA, ECDSA, ECDH, EdDSA, DSA and DH ([doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547)). The replacements are ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.

## What to do, in order

1. **Inventory.** `kyberpunk scan --cbom cbom.json .` lists every use in code, keys and certificates, and `--tls host:443` checks endpoints. See [find RSA usage](find-rsa-usage-in-codebase.md).
2. **Fix P1 first.** Key exchange and encryption (P1) protect data that can be recorded today and decrypted later. Move TLS to X25519MLKEM768 ([Go](replace-rsa-with-post-quantum-go.md); OpenSSL 3.5+ does it by default) and application encryption to `kem.seal` ([Python](replace-rsa-with-post-quantum-python.md)).
3. **Then signatures (P2).** Ship verifiers that accept hybrid signatures, then switch signers ([ECDSA to ML-DSA](migrate-ecdsa-to-ml-dsa.md)).
4. **Certificates (P3)** move at renewal once your CA issues post-quantum or composite certificates.
5. **Stop regressions.** Run the scan in CI with a baseline so no new RSA or ECC lands ([CI](../ci.md)).

Every finding already carries its NIST IR 8547 deadline (`deadline` in `--json` output). Federal high-value systems: `--policy nist-ir-8547-federal` (key establishment by 2030-12-31, signatures by 2031-12-31). Germany: `--policy bsi-tr-02102-1`. US national security systems: `--policy cnsa-2.0` (also reports ML-KEM-768, ML-DSA-65 and hybrids as KP008, because CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87; see [policies](../policies.md)). Your own dates: a YAML [policy](../policies.md).

## Next steps

- [Recipes](index.md)
- [Project roadmap](../SPEC.md)
