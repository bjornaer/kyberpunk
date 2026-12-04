# Find RSA usage in a codebase

You need to know where RSA and elliptic-curve crypto live before you can replace them: in code, in key and certificate files checked into the repo, and on the endpoints you run. Grepping for "RSA" misses aliased imports and finds comments; a parser-based scan does not.

## Command

```
cargo install --locked --git https://github.com/bjornaer/kyberpunk kyberpunk-scan
kyberpunk scan .
```

## Example

Scanning [`examples/demo`](https://github.com/bjornaer/kyberpunk/tree/main/examples/demo):

```
$ kyberpunk scan examples/demo
P1 private-key RSA-2048                 examples/demo/certs/server.key
P1 code        TLS ECDHE (no X25519MLKEM768) examples/demo/gateway/main.go:11 (tls.Config CurvePreferences excludes hybrid PQ key exchange)
P1 code        RSA                      examples/demo/orders/crypto.py:10 (call padding.OAEP, call padding.MGF1)
P2 code        RSA                      examples/demo/orders/crypto.py:4 (call rsa.generate_private_key)
P2 code        EC                       examples/demo/orders/crypto.py:15 (call ec.generate_private_key, call ec.SECP256R1)
P2 code        EC                       examples/demo/orders/crypto.py:16 (key method signing_key.sign (heuristic), call ec.ECDSA)
P3 certificate RSA-2048                 examples/demo/certs/server.crt (subject=CN=orders.internal; expires=Dec  1 14:45:54 2036 +00:00; signed with sha256WithRSAEncryption)

7 quantum-vulnerable of 7 crypto assets found (P1 3, P2 3, P3 1)
```

Exit code 1 means quantum-vulnerable findings; 0 means none. Start with P1: key exchange, encryption and private keys, which "harvest now, decrypt later" makes urgent today.

Languages: Python, Go, Java, JavaScript/TypeScript, C/C++, Rust. Also PEM, DER and OpenSSH keys and certificates, and TLS endpoints with `--tls host:443`.

For scripts and agents: `kyberpunk scan --json .` ([schema](../reference/json-output.md)). For code scanning: `kyberpunk scan --format sarif . > kyberpunk.sarif`.

## Next steps

- `kyberpunk explain KP001` for why a finding matters and how to fix it.
- [Replace RSA in Python](replace-rsa-with-post-quantum-python.md), [migrate ECDSA](migrate-ecdsa-to-ml-dsa.md).
- [Block new RSA in CI](../ci.md).
