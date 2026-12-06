# kyberpunk for Node.js

PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

A native addon (napi-rs) over the kyberpunk library: `kem` (hybrid X25519 + ML-KEM-768 encryption, replaces `crypto.publicEncrypt` and ECDH) and `sig` (ML-DSA-65 + Ed25519 signatures, replaces RSA/ECDSA/Ed25519 `crypto.sign`). All primitives come from AWS-LC.

```js
const { kem, sig } = require('kyberpunk') // or './bindings/node' in a clone;

const { publicKey, secretKey } = kem.generateKeypair();
const ct = kem.seal(publicKey, Buffer.from('card 4111'), { aad: Buffer.from('orders-v1') });
const pt = kem.open(secretKey, ct, { aad: Buffer.from('orders-v1') }); // throws if altered

const { verifyingKey, signingKey } = sig.generateKeypair();
const s = sig.sign(signingKey, body);
sig.verify(verifyingKey, body, s); // throws if invalid
```

CNSA 2.0 (US national security systems): `kem.generateKeypair({ suite: 'mlkem1024' })` (ML-KEM-1024, AES-256-GCM) and `sig.generateKeypair({ suite: 'mldsa87' })` (plain ML-DSA-87). `seal`, `open`, `sign` and `verify` read the suite from the key; `publicKey.suite` names it.

Keys are classes (`kem.PublicKey`, `kem.SecretKey`, `sig.VerifyingKey`, `sig.SigningKey`) with `toBytes()` / `fromBytes()`; passing the wrong kind of key throws. TypeScript types: `index.d.ts`.

## Build

Published as [`kyberpunk`](https://www.npmjs.com/package/kyberpunk) on npm with prebuilt binaries (`npm/` holds the published manifest; the release workflow adds `prebuilds/`). From a clone:

```
cd bindings/node
npm test            # builds the addon with cargo and runs the tests
node build.js --release
```

Needs Node 20+ and Rust 1.88.
