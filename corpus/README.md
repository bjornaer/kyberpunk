# Scanner corpus

40 real open-source repos (10 Python, 10 Go, 5 Java, 5 JavaScript/TypeScript, 5 C, 5 Rust), pinned by commit in `repos.json`.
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

## Java

Java's JCA names the algorithm with a string, so rule 2 reads:

- `Cipher|Signature|KeyPairGenerator|KeyFactory|KeyAgreement.getInstance(X)`
  where X is a string literal or a named constant (`KeyAlgorithm.RSA`) naming
  RSA, EC, ECDSA, ECDH, DSA, DH, EdDSA or XDH. `getInstance(variable)` in
  generic plumbing is algorithm-agnostic and not a use.
- Constructors of JDK or BouncyCastle classes that fix the algorithm
  (`RSAPublicKeySpec`, `ECPoint`, `DSAPublicKeySpec`, `ECDSASigner`, ...).
  A library's own wrapper classes (`RSASigner` in fusionauth-jwt) are not.

Rule 3 doesn't apply: JCA operations run on engine objects whose algorithm is
already fixed at `getInstance`. Rule 4 covers imports of algorithm-specific
types (`java.security.interfaces.RSA*`, `java.security.spec.EC*`,
BouncyCastle `RSA*`/`EC*`/...) in files with no rule-2 use. Key material:
a complete PEM block whose body contains base64 (headers and string
concatenation allowed).

**Limit of the Java numbers.** The Java truth was built with explicit rules
(above) plus a hand review of every difference from the scanner, and the
scanner was then extended to the same rules. Java's 1.000 therefore means "the
scanner implements the stated rules on these repos", not "no Java use can be
missed": `getInstance(variable)` with a value set elsewhere, and reflection,
are out of scope by rule.

## JavaScript / TypeScript

Rule 2 for JS/TS: Node `crypto` calls that fix the algorithm
(`generateKeyPair[Sync]('rsa'|'ec'|'x25519'|...)`, `publicEncrypt`,
`privateDecrypt`, `createECDH`, Diffie-Hellman functions,
`createSign('RSA-SHA256')`); WebCrypto calls or algorithm objects naming
RSA-OAEP, RSA-PSS, RSASSA-PKCS1-v1_5, ECDSA, ECDH, Ed25519, X25519, Ed448 or
X448; calls through algorithm-specific packages (tweetnacl box/sign, @noble
curves, elliptic, node-forge `pki.rsa`, node-rsa); TLS `ecdhCurve` lists
without X25519MLKEM768. Not uses: calls where the algorithm is a variable,
wrapper-library APIs (`jws.createSign`, jose `generateKeyPair`), DOM type
declarations. Rule 4: imports of algorithm-specific packages with no call.

The JS truth is the scanner's findings, each reviewed by hand, plus an
independent grep for crypto API names (every hit reviewed; none was a use the
scanner missed) and for PEM blocks. PEM blocks were also checked by hand: one
test file holds a "certificate" whose base64 decodes to placeholder text, and
is not key material. The same limit as Java applies to the JS numbers.

## C / C++

C crypto APIs are global names. Rule 2 for C: calls to algorithm-specific
functions of OpenSSL/BoringSSL (`RSA_*`, `EC_KEY_*`, `ECDSA_*`,
`ECDH_compute_key`, `DH_*`, `PEM_read_bio_RSAPrivateKey`, `SSL_CTX_set_tmp_dh`,
...), libsodium (`crypto_box*`, `crypto_kx*`, `crypto_scalarmult*`,
`crypto_sign*`), mbedTLS (`mbedtls_rsa_*`, `mbedtls_ecdsa_*`,
`mbedtls_ecdh_*`, `mbedtls_ecp_*`, `mbedtls_dhm_*`), wolfSSL and libgcrypt
(s-expressions naming `rsa`/`ecc`/`dsa`/curves); algorithm identifiers
(`EVP_PKEY_RSA`, `NID_secp384r1`, `MBEDTLS_PK_RSA`, `GCRY_PK_ECC`) outside
`#define`; algorithm strings passed to `EVP_PKEY_*`; TLS group lists without
X25519MLKEM768. Not uses: declarations and definitions (bundled
implementations such as libssh's ed25519 ref10 code are out of scope),
a project's own wrappers (`ssh_dh_*`), log strings, `#ifdef` tests, and calls
where the algorithm or group list is a variable (for example from nginx's
`ssl_ecdh_curve` config, which is Milestone 5 territory). Rule 4: includes of
algorithm-specific headers in files with no other use.

The C truth is the scanner's findings reviewed by hand plus an independent
grep; review found and fixed two false-positive patterns before the numbers
above (`NGX_ECONNRESET` matched as "EC", libssh's own `ssh_dh_*`) and two
misses (`"DHX"` and `MBEDTLS_PK_RSA_ALT`). The Java caveat applies.

## Rust

Rule 2 for Rust: calls and ALL_CAPS constants whose path, after expanding
`use` (including `as`, nested lists, `self`, globs and a leading `::`),
starts with an algorithm crate: `rsa`, `p256`/`p384`/`p521`/`k256`, `ecdsa`,
`ed25519-dalek`, `x25519-dalek`, `curve25519-dalek`, `dsa`, `ssh-key` key
types, `ring` / `aws-lc-rs` algorithm names (also through a project's own
re-export module such as rcgen's `ring_like`), `openssl::{rsa,ec,ecdsa,dh,dsa,pkey}`,
`sodiumoxide`; `set_groups_list` without X25519MLKEM768. The same rule is
applied inside macro arguments and `macro_rules!` bodies, which tree-sitter
leaves unparsed. Not uses: type positions, patterns, function references
passed as values, a project's own constants that reuse ring's names (rcgen
defines its own `RSA_PKCS1_SHA256`), a local `mod rsa` shadowing the crate,
code in comments. Rule 4: `use` of a vulnerable item that the file never
calls.

Review of the first pass found two false-positive patterns (jsonwebtoken's own
`mod rsa`/`mod ecdsa`, russh's test helper `fn ed25519()`) and six gaps
(re-exported ring modules, types before a method call, ssh-key, macro
arguments, `::rsa` paths, glob re-exports), all fixed before the numbers
were recorded. The Java caveat applies.
