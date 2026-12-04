import { x25519 } from '@noble/curves/ed25519';
import { p256 } from '@noble/curves/p256';
import * as forge from 'node-forge';

const alg: EcKeyGenParams = { name: 'ECDSA', namedCurve: 'P-256' };

export async function run(data: Uint8Array) {
  const kp = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
  const k = await window.crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 3072 }, true, ['encrypt']);
  const shared = x25519.getSharedSecret(new Uint8Array(32), new Uint8Array(32));
  const sig = p256.sign(data, new Uint8Array(32));
  const rsa = forge.pki.rsa.generateKeyPair(2048);
  // Not vulnerable:
  const aes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const md = forge.md.sha256.create();
}
