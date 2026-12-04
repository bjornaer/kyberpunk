const crypto = require('crypto');
const { publicEncrypt, createECDH } = require('node:crypto');
const nacl = require('tweetnacl');
const EC = require('elliptic').ec;
const https = require('https');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ct = publicEncrypt(publicKey, Buffer.from('x'));
const ecdh = createECDH('prime256v1');
const pair = nacl.box.keyPair();
const ec = new EC('secp256k1');
const signer = crypto.createSign('RSA-SHA256');
https.createServer({ ecdhCurve: 'X25519:P-256' });
// Not vulnerable:
const h = crypto.createHash('sha256');
const r = crypto.randomBytes(16);
const ok = crypto.generateKeyPairSync('ml-kem-768');
const sealed = nacl.secretbox(Buffer.alloc(1), Buffer.alloc(24), Buffer.alloc(32));
const doc = "crypto.generateKeyPairSync('rsa')";
https.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' });
