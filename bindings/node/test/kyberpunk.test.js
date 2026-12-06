'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { kem, sig } = require('..');

test('kem round trip, aad and tampering', () => {
  const { publicKey, secretKey } = kem.generateKeypair();
  const aad = Buffer.from('orders-v1');
  const ct = kem.seal(publicKey, Buffer.from('card 4111'), { aad });
  assert.strictEqual(ct.length, 'card 4111'.length + 1140);
  assert.strictEqual(kem.open(secretKey, ct, { aad }).toString(), 'card 4111');
  assert.throws(() => kem.open(secretKey, ct, { aad: Buffer.from('orders-v2') }), /operation failed/);
  ct[ct.length - 1] ^= 1;
  assert.throws(() => kem.open(secretKey, ct, { aad }), /operation failed/);
});

test('kem keys serialize; Uint8Array accepted', () => {
  const { publicKey, secretKey } = kem.generateKeypair();
  const pk = kem.PublicKey.fromBytes(publicKey.toBytes());
  const sk = kem.SecretKey.fromBytes(new Uint8Array(secretKey.toBytes()));
  assert.deepStrictEqual(sk.publicKey().toBytes(), publicKey.toBytes());
  assert.strictEqual(kem.open(sk, kem.seal(pk, new Uint8Array([1, 2]))).length, 2);
});

test('sig sign and verify; verify throws on failure', () => {
  const { verifyingKey, signingKey } = sig.generateKeypair();
  const s = sig.sign(signingKey, Buffer.from('webhook body'));
  assert.strictEqual(s.length, 3377);
  assert.strictEqual(sig.verify(verifyingKey, Buffer.from('webhook body'), s), undefined);
  assert.throws(() => sig.verify(verifyingKey, Buffer.from('other'), s), /operation failed/);
  const vk = sig.VerifyingKey.fromBytes(signingKey.verifyingKey().toBytes());
  sig.verify(vk, Buffer.from('webhook body'), s);
});

test('keys are typed', () => {
  const { publicKey } = kem.generateKeypair();
  const { signingKey } = sig.generateKeypair();
  assert.throws(() => sig.sign(publicKey, Buffer.from('x')));
  assert.throws(() => kem.seal(signingKey, Buffer.from('x')));
  assert.throws(() => sig.VerifyingKey.fromBytes(publicKey.toBytes()), /operation failed/);
  assert.throws(() => kem.seal(publicKey, 'a string'), TypeError);
});

test('CNSA 2.0 suites: ML-KEM-1024 and ML-DSA-87', () => {
  const { publicKey, secretKey } = kem.generateKeypair({ suite: 'mlkem1024' });
  assert.strictEqual(publicKey.suite, 'mlkem1024');
  assert.strictEqual(kem.generateKeypair().publicKey.suite, 'x25519-mlkem768');
  const ct = kem.seal(publicKey, Buffer.from('x'));
  assert.strictEqual(ct.length, 1 + 4 + 1568 + 12 + 16);
  assert.strictEqual(kem.open(secretKey, ct).toString(), 'x');
  assert.strictEqual(kem.PublicKey.fromBytes(publicKey.toBytes()).suite, 'mlkem1024');
  assert.throws(() => kem.generateKeypair({ suite: 'rsa' }), /unknown suite/);

  const { verifyingKey, signingKey } = sig.generateKeypair({ suite: 'mldsa87' });
  assert.strictEqual(verifyingKey.suite, 'mldsa87');
  const s = sig.sign(signingKey, Buffer.from('m'));
  assert.strictEqual(s.length, 4 + 4627);
  sig.verify(verifyingKey, Buffer.from('m'), s);
  assert.throws(() => sig.verify(sig.generateKeypair().verifyingKey, Buffer.from('m'), s), /operation failed/);
});
