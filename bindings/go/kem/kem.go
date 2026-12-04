// Package kem is hybrid X25519 + ML-KEM-768 public-key encryption: a
// replacement for RSA-OAEP and ECIES. PRE-AUDIT. All primitives come from
// AWS-LC via the kyberpunk library.
package kem

import "github.com/bjornaer/kyberpunk/bindings/go/internal/ffi"

// ErrFailed: bad key, tampered ciphertext or wrong aad. Nothing more is said.
var ErrFailed = ffi.ErrFailed

// Overhead is the ciphertext length minus the plaintext length.
const Overhead = ffi.KemOverhead

// PublicKey encrypts. Its bytes are the library's versioned format.
type PublicKey struct{ b []byte }

// SecretKey decrypts. Call Wipe when you no longer need it.
type SecretKey struct{ b []byte }

// GenerateKeypair makes a new hybrid key pair.
func GenerateKeypair() (*PublicKey, *SecretKey, error) {
	pk, sk, err := ffi.KemGenerate()
	if err != nil {
		return nil, nil, err
	}
	return &PublicKey{pk}, &SecretKey{sk}, nil
}

// ParsePublicKey wraps stored public-key bytes. Full validation (including
// the FIPS 203 key check) happens on first use in Seal.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != ffi.KemPublicKeyLen {
		return nil, ErrFailed
	}
	return &PublicKey{append([]byte(nil), b...)}, nil
}

// ParseSecretKey wraps stored secret-key bytes; validated on first use in Open.
func ParseSecretKey(b []byte) (*SecretKey, error) {
	if len(b) != ffi.KemSecretKeyLen {
		return nil, ErrFailed
	}
	return &SecretKey{append([]byte(nil), b...)}, nil
}

// Bytes returns the public key in the versioned format.
func (k *PublicKey) Bytes() []byte { return append([]byte(nil), k.b...) }

// Bytes returns the secret key. Keep the copy short-lived.
func (k *SecretKey) Bytes() []byte { return append([]byte(nil), k.b...) }

// Wipe overwrites the secret key in memory.
func (k *SecretKey) Wipe() { clear(k.b) }

// Seal encrypts plaintext to pk. aad is authenticated, not encrypted, and
// must be passed to Open unchanged.
func Seal(pk *PublicKey, plaintext, aad []byte) ([]byte, error) {
	return ffi.KemSeal(pk.b, plaintext, aad)
}

// Open decrypts a Seal output, or returns ErrFailed if anything was altered.
func Open(sk *SecretKey, ciphertext, aad []byte) ([]byte, error) {
	return ffi.KemOpen(sk.b, ciphertext, aad)
}
