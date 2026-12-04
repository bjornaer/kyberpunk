// Package ffi wraps the kyberpunk C ABI (crates/kyberpunk-ffi). Build the
// static library first: cargo build --release -p kyberpunk-ffi
package ffi

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../crates/kyberpunk-ffi/include
#cgo LDFLAGS: ${SRCDIR}/../../../../target/release/libkyberpunk_ffi.a
#cgo linux LDFLAGS: -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
#cgo darwin LDFLAGS: -lSystem -lc -lm
#include "kyberpunk.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

// ErrFailed is the only error: bad key, tampered ciphertext or invalid
// signature. It deliberately says nothing more.
var ErrFailed = errors.New("kyberpunk: operation failed")

const (
	KemPublicKeyLen    = C.KP_KEM_PUBLIC_KEY_LEN
	KemSecretKeyLen    = C.KP_KEM_SECRET_KEY_LEN
	KemOverhead        = C.KP_KEM_OVERHEAD
	SigVerifyingKeyLen = C.KP_SIG_VERIFYING_KEY_LEN
	SigSigningKeyLen   = C.KP_SIG_SIGNING_KEY_LEN
	SigSignatureLen    = C.KP_SIG_SIGNATURE_LEN
)

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func check(rc C.int) error {
	if rc != C.KP_OK {
		return ErrFailed
	}
	return nil
}

func KemGenerate() (pk, sk []byte, err error) {
	pk, sk = make([]byte, KemPublicKeyLen), make([]byte, KemSecretKeyLen)
	return pk, sk, check(C.kp_kem_generate_keypair(ptr(pk), ptr(sk)))
}

func KemSeal(pk, pt, aad []byte) ([]byte, error) {
	out := make([]byte, len(pt)+KemOverhead)
	var n C.size_t
	rc := C.kp_kem_seal(ptr(pk), C.size_t(len(pk)), ptr(pt), C.size_t(len(pt)),
		ptr(aad), C.size_t(len(aad)), ptr(out), C.size_t(len(out)), &n)
	return out[:n], check(rc)
}

func KemOpen(sk, ct, aad []byte) ([]byte, error) {
	if len(ct) < KemOverhead {
		return nil, ErrFailed
	}
	out := make([]byte, len(ct)-KemOverhead)
	var n C.size_t
	rc := C.kp_kem_open(ptr(sk), C.size_t(len(sk)), ptr(ct), C.size_t(len(ct)),
		ptr(aad), C.size_t(len(aad)), ptr(out), C.size_t(len(out)), &n)
	if err := check(rc); err != nil {
		return nil, err
	}
	return out[:n], nil
}

func SigGenerate() (vk, sk []byte, err error) {
	vk, sk = make([]byte, SigVerifyingKeyLen), make([]byte, SigSigningKeyLen)
	return vk, sk, check(C.kp_sig_generate_keypair(ptr(vk), ptr(sk)))
}

func SigSign(sk, msg []byte) ([]byte, error) {
	out := make([]byte, SigSignatureLen)
	var n C.size_t
	rc := C.kp_sig_sign(ptr(sk), C.size_t(len(sk)), ptr(msg), C.size_t(len(msg)),
		ptr(out), C.size_t(len(out)), &n)
	return out[:n], check(rc)
}

func SigVerify(vk, msg, sig []byte) error {
	return check(C.kp_sig_verify(ptr(vk), C.size_t(len(vk)), ptr(msg), C.size_t(len(msg)),
		ptr(sig), C.size_t(len(sig))))
}
