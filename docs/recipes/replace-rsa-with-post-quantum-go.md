# Replace RSA with post-quantum crypto in Go

Your Go service uses `crypto/rsa`, `crypto/ecdsa` or `crypto/ecdh`, or configures TLS. Go's standard library already speaks hybrid post-quantum TLS; for application-level encryption and signatures, Kyberpunk's `kem` and `sig` packages replace RSA and ECDSA.

Kyberpunk's Go packages (`kem`, `sig`) are built on its C ABI and need a clone of the repository to build (prebuilt libraries are planned) ([bindings/go](https://github.com/bjornaer/kyberpunk/tree/main/bindings/go)).

## Find it

```
kyberpunk scan .
```

Example finding:

```
P2 code        RSA                      ./main.go:14 (call myrsa.GenerateKey)
P1 code        TLS ECDHE (no X25519MLKEM768) ./main.go:19 (tls.Config CurvePreferences excludes hybrid PQ key exchange)
```

Import aliases (`myrsa "crypto/rsa"`), key-struct literals (`&rsa.PublicKey{...}`) and `x509.ParsePKCS1PrivateKey` are found too.

## Replace RSA-OAEP

Before:

```go
key, _ := rsa.GenerateKey(rand.Reader, 3072)
ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, secret, []byte("orders-v1"))
pt, _ := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ct, []byte("orders-v1"))
```

After (tested in [`bindings/go/kem`](https://github.com/bjornaer/kyberpunk/tree/main/bindings/go/kem)):

```go
pk, sk, err := kem.GenerateKeypair()           // X25519 + ML-KEM-768
ct, err := kem.Seal(pk, secret, []byte("orders-v1"))
pt, err := kem.Open(sk, ct, []byte("orders-v1")) // kem.ErrFailed if altered
sk.Wipe()
```

Signatures: `sig.GenerateKeypair`, `sig.Sign`, `sig.Verify` replace `ecdsa.SignASN1` / `rsa.SignPSS`.

## Fix TLS

Before:

```go
cfg := &tls.Config{
    CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
}
```

After:

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768, // hybrid: X25519 + ML-KEM-768
        tls.X25519,
    },
}
```

Or remove `CurvePreferences`: Go 1.24 and later offer X25519MLKEM768 by default. A test that a default client negotiates it runs in CI: [`examples/go-hybrid-tls`](https://github.com/bjornaer/kyberpunk/tree/main/examples/go-hybrid-tls).

## Expected result

```
kyberpunk scan --tls your-host:443
ok endpoint    TLS key exchange X25519MLKEM768 your-host:443
```

## Next steps

- Track remaining findings in CI with a [baseline](../ci.md) so no new uses appear.
- [Migration guide, section 3](../migration-guide.md)
