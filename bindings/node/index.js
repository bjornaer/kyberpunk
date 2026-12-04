'use strict';
// Kyberpunk for Node.js. PRE-AUDIT. Hybrid X25519 + ML-KEM-768 encryption
// (kem) and ML-DSA-65 + Ed25519 signatures (sig); primitives from AWS-LC.
const native = require('./kyberpunk.node');

const bytes = (x, what) => {
  if (Buffer.isBuffer(x)) return x;
  if (x instanceof Uint8Array) return Buffer.from(x.buffer, x.byteOffset, x.byteLength);
  throw new TypeError(`${what} must be a Buffer or Uint8Array`);
};

const kem = {
  PublicKey: native.KemPublicKey,
  SecretKey: native.KemSecretKey,
  /** @returns {{ publicKey: KemPublicKey, secretKey: KemSecretKey }} */
  generateKeypair() {
    const secretKey = native.KemSecretKey.generate();
    return { publicKey: secretKey.publicKey(), secretKey };
  },
  /** Encrypt to publicKey. `aad` is authenticated, not encrypted. */
  seal(publicKey, plaintext, { aad = Buffer.alloc(0) } = {}) {
    return native.kemSeal(publicKey, bytes(plaintext, 'plaintext'), bytes(aad, 'aad'));
  },
  /** Decrypt; throws if the ciphertext or aad was altered. */
  open(secretKey, ciphertext, { aad = Buffer.alloc(0) } = {}) {
    return native.kemOpen(secretKey, bytes(ciphertext, 'ciphertext'), bytes(aad, 'aad'));
  },
};

const sig = {
  VerifyingKey: native.SigVerifyingKey,
  SigningKey: native.SigSigningKey,
  /** @returns {{ verifyingKey: SigVerifyingKey, signingKey: SigSigningKey }} */
  generateKeypair() {
    const signingKey = native.SigSigningKey.generate();
    return { verifyingKey: signingKey.verifyingKey(), signingKey };
  },
  sign(signingKey, message) {
    return native.sigSign(signingKey, bytes(message, 'message'));
  },
  /** Returns undefined if valid; throws otherwise (no boolean to forget). */
  verify(verifyingKey, message, signature) {
    native.sigVerify(verifyingKey, bytes(message, 'message'), bytes(signature, 'signature'));
  },
};

module.exports = { kem, sig };
