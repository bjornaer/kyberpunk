# Scanner corpus

20 real open-source repos (10 Python, 10 Go), pinned by commit in `repos.json`.
flask, cobra and gorilla/mux are negative controls (no expected findings);
requests only has test certificates. `truth/<repo>.txt` lists every expected finding; `run.py` scans the
corpus and writes `RESULTS.md` with recall, precision and every miss and false
positive.

```
python3 corpus/run.py        # clones into corpus/.cache (gitignored)
```

## What counts as a use

A finding is a `path` (key material) or `path:line` (code). A line is a use when it:

1. **Key material**: the file contains a complete PEM `PRIVATE KEY`, `PUBLIC KEY`
   or `CERTIFICATE` block with a body (a bare `-----BEGIN` marker is not one) (any file type, including docs and source strings), or
   is a DER key or certificate.
2. **Call or construction** of a quantum-vulnerable public-key API from a
   supported library: `cryptography.hazmat.primitives.asymmetric.*`,
   pycryptodome / pycryptodomex, the PyPI `rsa` package, Go `crypto/{rsa,ecdsa,ecdh,ed25519,elliptic,dsa}`,
   `golang.org/x/crypto/{curve25519,ed25519}`. Includes key-struct literals
   (`&rsa.PublicKey{...}`, outer line only), curve constructors (`SECP256R1()`,
   `elliptic.P256()`), option structs specific to RSA (`&rsa.PSSOptions{}`), and
   Go's RSA/EC-specific `x509.{Parse,Marshal}{PKCS1,EC}*` helpers.
3. **Key method**: `sign` / `verify` / `encrypt` / `decrypt` / `exchange`
   (Go: `Sign`, `Decrypt`, `ECDH`, ...) called directly on a key object of a
   vulnerable type, not on a wrapper library's API (`jwt.encode`, `algo.sign`).
4. **Type-only dependency**: the import line of a vulnerable module that has
   no rule-2 use in that file (types, `isinstance`, annotations).

Not uses: type references in a file that also calls the module, generic APIs
whose algorithm comes from the key (`load_pem_private_key`,
`x509.ParsePKCS8PrivateKey`, certificate builders), PQ algorithms (ML-DSA, ML-KEM),
symmetric crypto.

## How the truth was built

Union of (a) every scanner v0.1 finding, each checked by hand; (b) an
independent regex pass over every `.py` / `.go` file that imports a vulnerable
module, for calls, literals and key-method calls, each line checked by hand;
(c) a grep for PEM markers across all files, each hit checked for a real block. Limits: key-method calls were
only searched in files that import a vulnerable module, so recall is an upper
bound for rule 3. The x509 helpers were first missed the same way and added
after the scanner found two of them.
