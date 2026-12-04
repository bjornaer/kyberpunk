# Automatic fixes

`kyberpunk fix` rewrites one kind of finding automatically: TLS key-exchange lists (KP003) that leave out the hybrid post-quantum group. It puts `X25519MLKEM768` first and keeps the existing groups as fallback, so peers without post-quantum support still connect.

```
kyberpunk fix .               # print a patch; exit 1 if there is something to fix
kyberpunk fix . | git apply   # same as:
kyberpunk fix --write .
```

| Language | Before | After |
| --- | --- | --- |
| Go | `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}` |
| Node.js | `ecdhCurve: 'X25519:P-256'` | `ecdhCurve: 'X25519MLKEM768:X25519:P-256'` |
| C/C++ (OpenSSL) | `SSL_CTX_set1_groups_list(ctx, "X25519:P-256")` (also `SSL_set1_groups_list`, `*_curves_list`) | `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256")` |
| Rust (`openssl` crate) | `builder.set_groups_list("X25519:P-256")` (also `set_curves_list`) | `builder.set_groups_list("X25519MLKEM768:X25519:P-256")` |

Only literal lists are rewritten. A list read from a variable or a config file is left alone. Running `fix` twice changes nothing the second time.

What else you need:

- Go: `X25519MLKEM768` exists from Go 1.24. If the module's `go.mod` says `go 1.23` or lower, Go runs with `GODEBUG=tlsmlkem=0` and drops the group even when it is listed; `fix` warns and tells you to raise the `go` directive or add `//go:debug tlsmlkem=1` to the main package.
- Node.js and C: the group needs OpenSSL 3.5 or later at run time. With an older OpenSSL, setting a list with an unknown group fails; check what your runtime links against before shipping.
- Rust: the same OpenSSL 3.5 requirement applies to the `openssl` crate.

## What is not rewritten

Everything else: RSA and elliptic-curve encryption, signatures, keys and certificates. Replacing them changes key, ciphertext and signature formats, so callers, stored data and the other side of the protocol must change together. `fix` lists each such finding with its recipe on stderr instead ([recipes](recipes/index.md)).

## Tested on real repositories

`corpus/codemods/run.py` copies pinned Go repositories that set `CurvePreferences`, runs `go build`, `go vet` and `go test`, applies `kyberpunk fix --write`, scans again, and runs the same checks. A check that passed before must pass after. CI runs it on every change. Results: [`corpus/codemods/RESULTS.md`](https://github.com/bjornaer/kyberpunk/blob/main/corpus/codemods/RESULTS.md).
