# Replace RSA with post-quantum crypto in Go

Your Go service uses `crypto/rsa`, `crypto/ecdsa` or `crypto/ecdh`, or configures TLS. Go's standard library already speaks hybrid post-quantum TLS; the application-level library is a different story.

**Status:** Kyberpunk's Go bindings are planned (Milestone 2), not available yet. Today you can find every use in Go and fix TLS.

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

## Fix TLS now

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

- Application-level RSA/ECDSA in Go: until the bindings exist, keep a list with `kyberpunk scan --json` and track it in CI with a [baseline](../ci.md) so no new uses appear.
- [Migration guide, section 3](../migration-guide.md)
