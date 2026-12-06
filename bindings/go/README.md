# kyberpunk for Go

PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

Go packages over the kyberpunk C ABI (cgo): `kem` (hybrid X25519 + ML-KEM-768 encryption, replaces RSA-OAEP and ECIES) and `sig` (ML-DSA-65 + Ed25519 signatures, replaces RSA-PSS, ECDSA, Ed25519). All primitives come from AWS-LC.

```go
import (
    "github.com/bjornaer/kyberpunk/bindings/go/kem"
    "github.com/bjornaer/kyberpunk/bindings/go/sig"
)

pk, sk, err := kem.GenerateKeypair()
ct, err := kem.Seal(pk, []byte("card 4111"), []byte("orders-v1"))
pt, err := kem.Open(sk, ct, []byte("orders-v1")) // kem.ErrFailed if altered
sk.Wipe()

vk, ssk, err := sig.GenerateKeypair()
s, err := sig.Sign(ssk, body)
err = sig.Verify(vk, body, s) // nil only if valid
```

CNSA 2.0 (US national security systems): `kem.GenerateKeypairMLKEM1024()` (ML-KEM-1024, AES-256-GCM) and `sig.GenerateKeypairMLDSA87()` (plain ML-DSA-87). `Seal`, `Open`, `Sign` and `Verify` read the suite from the key.

Keys: `Bytes()` and `ParsePublicKey` / `ParseSecretKey` / `ParseVerifyingKey` / `ParseSigningKey`; the bytes are the library's versioned format, shared with Rust and Python.

## Build

The package links the static library from a clone of the repository (prebuilt static libraries are planned):

```
git clone https://github.com/bjornaer/kyberpunk && cd kyberpunk
cargo build --release -p kyberpunk-ffi
cd bindings/go && go test ./...
```

Use it from your module with a `replace` directive pointing at the clone. Needs Go 1.25, Rust 1.88 and a C compiler.
