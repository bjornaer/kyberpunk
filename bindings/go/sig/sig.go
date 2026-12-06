// Package sig is signing, a replacement for RSA-PSS, ECDSA and Ed25519:
// composite ML-DSA-65 + Ed25519 by default (both must verify), plain
// ML-DSA-87 (CNSA 2.0) with GenerateKeypairMLDSA87. Sign and Verify read the
// suite from the key. PRE-AUDIT. All
// primitives come from AWS-LC via the kyberpunk library.
package sig

import "github.com/bjornaer/kyberpunk/bindings/go/internal/ffi"

// ErrFailed: invalid signature or bad key. Nothing more is said.
var ErrFailed = ffi.ErrFailed

// SignatureSize is the signature length of the default suite.
const SignatureSize = ffi.SigSignatureLen

// SignatureSizeMLDSA87 is the signature length of the CNSA 2.0 suite.
const SignatureSizeMLDSA87 = ffi.MLDSA87SignatureLen

// VerifyingKey checks signatures. Its bytes are the library's versioned format.
type VerifyingKey struct{ b []byte }

// SigningKey makes signatures. Call Wipe when you no longer need it.
type SigningKey struct{ b []byte }

// GenerateKeypair makes a new composite key pair.
func GenerateKeypair() (*VerifyingKey, *SigningKey, error) {
	return pair(ffi.SigGenerate())
}

// GenerateKeypairMLDSA87 makes a CNSA 2.0 key pair: plain ML-DSA-87.
func GenerateKeypairMLDSA87() (*VerifyingKey, *SigningKey, error) {
	return pair(ffi.SigGenerateMLDSA87())
}

func pair(vk, sk []byte, err error) (*VerifyingKey, *SigningKey, error) {
	if err != nil {
		return nil, nil, err
	}
	return &VerifyingKey{vk}, &SigningKey{sk}, nil
}

// ParseVerifyingKey wraps stored verifying-key bytes; validated on use.
func ParseVerifyingKey(b []byte) (*VerifyingKey, error) {
	if len(b) != ffi.SigVerifyingKeyLen && len(b) != ffi.MLDSA87VerifyingKeyLen {
		return nil, ErrFailed
	}
	return &VerifyingKey{append([]byte(nil), b...)}, nil
}

// ParseSigningKey wraps stored signing-key bytes; validated on use.
func ParseSigningKey(b []byte) (*SigningKey, error) {
	if len(b) != ffi.SigSigningKeyLen && len(b) != ffi.MLDSA87SigningKeyLen {
		return nil, ErrFailed
	}
	return &SigningKey{append([]byte(nil), b...)}, nil
}

func (k *VerifyingKey) Bytes() []byte { return append([]byte(nil), k.b...) }
func (k *SigningKey) Bytes() []byte   { return append([]byte(nil), k.b...) }

// Wipe overwrites the signing key in memory.
func (k *SigningKey) Wipe() { clear(k.b) }

// Sign signs msg.
func Sign(sk *SigningKey, msg []byte) ([]byte, error) { return ffi.SigSign(sk.b, msg) }

// Verify returns nil only if sig is a valid signature of msg under vk.
func Verify(vk *VerifyingKey, msg, sig []byte) error { return ffi.SigVerify(vk.b, msg, sig) }
