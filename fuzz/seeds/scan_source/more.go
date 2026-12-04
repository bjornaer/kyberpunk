package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
)

func more() {
	_, _ = x509.ParseECPrivateKey(nil)
	_, _ = x509.ParsePKCS8PrivateKey(nil)
	_ = &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()},
	}
	_ = []*ecdsa.PrivateKey{}
}

func shadow(k *rsa.PrivateKey) { rsa := k; _ = rsa.D.Bytes() }
