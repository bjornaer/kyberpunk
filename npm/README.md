# kyberpunk

PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

This package is the Node.js library: `kem` (hybrid X25519 + ML-KEM-768 encryption, replaces `crypto.publicEncrypt` and ECDH) and `sig` (ML-DSA-65 + Ed25519 signatures, replaces RSA/ECDSA/Ed25519 `crypto.sign`). All primitives come from AWS-LC. The scanner is a separate binary: https://github.com/bjornaer/kyberpunk#quickstart

```
npm install kyberpunk
```

```js
const { kem, sig } = require('kyberpunk');

const { publicKey, secretKey } = kem.generateKeypair();
const ct = kem.seal(publicKey, Buffer.from('card 4111'), { aad: Buffer.from('orders-v1') });
const pt = kem.open(secretKey, ct, { aad: Buffer.from('orders-v1') }); // throws if altered

const { verifyingKey, signingKey } = sig.generateKeypair();
const s = sig.sign(signingKey, body);
sig.verify(verifyingKey, body, s); // throws if invalid
```

CNSA 2.0 (US national security systems): `kem.generateKeypair({ suite: 'mlkem1024' })` (ML-KEM-1024, AES-256-GCM) and `sig.generateKeypair({ suite: 'mldsa87' })` (plain ML-DSA-87). `seal`, `open`, `sign` and `verify` read the suite from the key; `publicKey.suite` names it.

Keys are classes (`kem.PublicKey`, `kem.SecretKey`, `sig.VerifyingKey`, `sig.SigningKey`) with `toBytes()` / `fromBytes()`. TypeScript types included.

Prebuilt for linux-x64 and linux-arm64 (glibc 2.28 or later), darwin-x64, darwin-arm64 and win32-x64, Node.js 20 or later. Formats: https://github.com/bjornaer/kyberpunk/blob/main/docs/FORMAT.md. Licence: Apache-2.0.
