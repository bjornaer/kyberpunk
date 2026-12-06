package kem_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bjornaer/kyberpunk/bindings/go/kem"
)

func TestSealOpen(t *testing.T) {
	pk, sk, err := kem.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Wipe()
	ct, err := kem.Seal(pk, []byte("card 4111"), []byte("orders-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != len("card 4111")+kem.Overhead {
		t.Fatalf("ciphertext length %d", len(ct))
	}
	pt, err := kem.Open(sk, ct, []byte("orders-v1"))
	if err != nil || !bytes.Equal(pt, []byte("card 4111")) {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := kem.Open(sk, ct, []byte("orders-v2")); !errors.Is(err, kem.ErrFailed) {
		t.Fatalf("wrong aad: %v", err)
	}
	ct[len(ct)-1] ^= 1
	if _, err := kem.Open(sk, ct, []byte("orders-v1")); !errors.Is(err, kem.ErrFailed) {
		t.Fatalf("tampered: %v", err)
	}
}

func TestKeysRoundTrip(t *testing.T) {
	pk, sk, _ := kem.GenerateKeypair()
	pk2, err := kem.ParsePublicKey(pk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := kem.ParseSecretKey(sk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := kem.Seal(pk2, nil, nil)
	if pt, err := kem.Open(sk2, ct, nil); err != nil || len(pt) != 0 {
		t.Fatalf("empty round trip: %v", err)
	}
	if _, err := kem.ParsePublicKey([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestMLKEM1024(t *testing.T) {
	pk, sk, err := kem.GenerateKeypairMLKEM1024()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Wipe()
	ct, err := kem.Seal(pk, []byte("x"), nil)
	if err != nil || len(ct) != 1+kem.OverheadMLKEM1024 {
		t.Fatalf("seal: %d %v", len(ct), err)
	}
	if pt, err := kem.Open(sk, ct, nil); err != nil || string(pt) != "x" {
		t.Fatalf("open: %q %v", pt, err)
	}
	pk2, err := kem.ParsePublicKey(pk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kem.Seal(pk2, nil, nil); err != nil {
		t.Fatal(err)
	}
	_, other, _ := kem.GenerateKeypair()
	if _, err := kem.Open(other, ct, nil); !errors.Is(err, kem.ErrFailed) {
		t.Fatalf("wrong suite: %v", err)
	}
}
