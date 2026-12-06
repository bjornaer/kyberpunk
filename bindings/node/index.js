'use strict';
// Kyberpunk for Node.js. PRE-AUDIT. Hybrid X25519 + ML-KEM-768 encryption
// (kem) and ML-DSA-65 + Ed25519 signatures (sig) by default, ML-KEM-1024 and
// ML-DSA-87 for CNSA 2.0; primitives from AWS-LC.
// Published package: prebuilt addon per platform. Repository checkout: ./kyberpunk.node from build.js.
const native = (() => {
  try {
    return require(`./prebuilds/${process.platform}-${process.arch}/kyberpunk.node`);
  } catch (e) {
    if (e.code !== 'MODULE_NOT_FOUND') throw e;
  }
  try {
    return require('./kyberpunk.node');
  } catch (e) {
    if (e.code !== 'MODULE_NOT_FOUND') throw e;
    throw new Error(
      `kyberpunk: no prebuilt binary for ${process.platform}-${process.arch}. ` +
        'Supported: linux-x64, linux-arm64 (glibc 2.28+), darwin-x64, darwin-arm64, win32-x64. ' +
        'Build from source: https://github.com/bjornaer/kyberpunk/tree/main/bindings/node',
    );
  }
})();

const bytes = (x, what) => {
  if (Buffer.isBuffer(x)) return x;
  if (x instanceof Uint8Array) return Buffer.from(x.buffer, x.byteOffset, x.byteLength);
  throw new TypeError(`${what} must be a Buffer or Uint8Array`);
};

const kem = {
  PublicKey: native.KemPublicKey,
  SecretKey: native.KemSecretKey,
  /** suite: 'x25519-mlkem768' (default) or 'mlkem1024' (CNSA 2.0). */
  generateKeypair({ suite = 'x25519-mlkem768' } = {}) {
    const secretKey = native.KemSecretKey.generate(suite);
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
  /** suite: 'mldsa65-ed25519' (default) or 'mldsa87' (CNSA 2.0). */
  generateKeypair({ suite = 'mldsa65-ed25519' } = {}) {
    const signingKey = native.SigSigningKey.generate(suite);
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
