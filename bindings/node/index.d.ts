// Kyberpunk for Node.js. PRE-AUDIT.
type Bytes = Buffer | Uint8Array;
export type KemSuite = 'x25519-mlkem768' | 'mlkem1024';
export type SigSuite = 'mldsa65-ed25519' | 'mldsa87';

export declare class KemPublicKey { readonly suite: KemSuite; toBytes(): Buffer; static fromBytes(bytes: Bytes): KemPublicKey }
export declare class KemSecretKey { toBytes(): Buffer; publicKey(): KemPublicKey; static fromBytes(bytes: Bytes): KemSecretKey }
export declare class SigVerifyingKey { readonly suite: SigSuite; toBytes(): Buffer; static fromBytes(bytes: Bytes): SigVerifyingKey }
export declare class SigSigningKey { toBytes(): Buffer; verifyingKey(): SigVerifyingKey; static fromBytes(bytes: Bytes): SigSigningKey }

export declare const kem: {
  PublicKey: typeof KemPublicKey;
  SecretKey: typeof KemSecretKey;
  generateKeypair(options?: { suite?: KemSuite }): { publicKey: KemPublicKey; secretKey: KemSecretKey };
  seal(publicKey: KemPublicKey, plaintext: Bytes, options?: { aad?: Bytes }): Buffer;
  open(secretKey: KemSecretKey, ciphertext: Bytes, options?: { aad?: Bytes }): Buffer;
};

export declare const sig: {
  VerifyingKey: typeof SigVerifyingKey;
  SigningKey: typeof SigSigningKey;
  generateKeypair(options?: { suite?: SigSuite }): { verifyingKey: SigVerifyingKey; signingKey: SigSigningKey };
  sign(signingKey: SigSigningKey, message: Bytes): Buffer;
  verify(verifyingKey: SigVerifyingKey, message: Bytes, signature: Bytes): void;
};
