# kyberpunk for Java (JCA provider)

PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve cryptography in your code and infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).

A JCA provider named `Kyberpunk`, backed by the kyberpunk library through JNI. Use it through the standard `Cipher`, `Signature`, `KeyPairGenerator` and `KeyFactory` APIs. All primitives come from AWS-LC.

| Algorithm | Services | Replaces |
| --- | --- | --- |
| `X25519MLKEM768` | KeyPairGenerator, KeyFactory, Cipher | `RSA/ECB/OAEP...`, ECIES |
| `MLDSA65-Ed25519` | KeyPairGenerator, KeyFactory, Signature | `SHA256withRSA`, `SHA256withECDSA`, `Ed25519` |
| `MLKEM1024` | KeyPairGenerator, KeyFactory, Cipher | the same, with the CNSA 2.0 parameter set (ML-KEM-1024, AES-256-GCM) |
| `MLDSA87` | KeyPairGenerator, KeyFactory, Signature | the same, with the CNSA 2.0 parameter set (plain ML-DSA-87) |

```java
Security.addProvider(new KyberpunkProvider());

KeyPair kp = KeyPairGenerator.getInstance("X25519MLKEM768").generateKeyPair();
Cipher c = Cipher.getInstance("X25519MLKEM768");
c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
c.updateAAD("orders-v1".getBytes());
byte[] ct = c.doFinal(secret);
// DECRYPT_MODE with kp.getPrivate(); a changed ciphertext or AAD throws AEADBadTagException

KeyPair sp = KeyPairGenerator.getInstance("MLDSA65-Ed25519").generateKeyPair();
Signature s = Signature.getInstance("MLDSA65-Ed25519");
s.initSign(sp.getPrivate());
s.update(body);
byte[] sig = s.sign();
```

Keys encode to Kyberpunk's versioned format (`getFormat()` is `KYBERPUNK-V1`), shared with Rust, Python, Go and Node; decode with `KeyFactory` and `KyberpunkKeySpec`. `KpPrivateKey.destroy()` wipes a private key. Each `Cipher.doFinal` handles one message; there is no IV or nonce to manage.

## Build

From a clone (Maven Central is planned):

```
bindings/java/build.sh             # builds the JNI library and build/kyberpunk-jca.jar, runs the test
bindings/java/build.sh --release
```

Run your application with `-Dkyberpunk.library=/path/to/libkyberpunk_jni.so` (or put the library on `java.library.path`). Needs Java 17+ and Rust 1.88.

**Oracle JDK:** a provider that implements `Cipher` must be signed with a JCE code-signing certificate to load on Oracle's JDK. This jar is not signed, so `Cipher` works on OpenJDK builds (Temurin, Corretto, distribution packages) but not on Oracle JDK; `Signature`, `KeyPairGenerator` and `KeyFactory` work on both.
