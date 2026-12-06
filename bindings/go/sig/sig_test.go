package sig_test

import (
	"errors"
	"testing"

	"github.com/bjornaer/kyberpunk/bindings/go/kem"
	"github.com/bjornaer/kyberpunk/bindings/go/sig"
)

func TestSignVerify(t *testing.T) {
	vk, sk, err := sig.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Wipe()
	s, err := sig.Sign(sk, []byte("webhook body"))
	if err != nil || len(s) != sig.SignatureSize {
		t.Fatalf("sign: %d %v", len(s), err)
	}
	if err := sig.Verify(vk, []byte("webhook body"), s); err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(vk, []byte("other body"), s); !errors.Is(err, sig.ErrFailed) {
		t.Fatalf("wrong message: %v", err)
	}
	vk2, _ := sig.ParseVerifyingKey(vk.Bytes())
	if err := sig.Verify(vk2, []byte("webhook body"), s); err != nil {
		t.Fatal(err)
	}
}

func TestKemKeyIsNotASigningKey(t *testing.T) {
	pk, _, _ := kem.GenerateKeypair()
	if _, err := sig.ParseVerifyingKey(pk.Bytes()); err == nil {
		t.Fatal("kem public key accepted as verifying key")
	}
}

func TestMLDSA87(t *testing.T) {
	vk, sk, err := sig.GenerateKeypairMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Wipe()
	s, err := sig.Sign(sk, []byte("m"))
	if err != nil || len(s) != sig.SignatureSizeMLDSA87 {
		t.Fatalf("sign: %d %v", len(s), err)
	}
	if err := sig.Verify(vk, []byte("m"), s); err != nil {
		t.Fatal(err)
	}
	other, _, _ := sig.GenerateKeypair()
	if err := sig.Verify(other, []byte("m"), s); err == nil {
		t.Fatal("verified under a key of another suite")
	}
}
