package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	myrsa "crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/ed25519"
)

func main() {
	k, _ := myrsa.GenerateKey(rand.Reader, 2048)
	_, _ = myrsa.SignPSS(rand.Reader, k, 0, nil, nil)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = e
	_ = sha256.Sum256(nil)
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}

func verify(pub ed25519.PublicKey) {}
