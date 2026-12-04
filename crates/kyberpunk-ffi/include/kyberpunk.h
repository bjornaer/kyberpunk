/*
 * kyberpunk: hybrid post-quantum encryption and signatures (C ABI). PRE-AUDIT.
 *
 * Kyberpunk finds RSA and elliptic-curve cryptography in your code and
 * infrastructure and replaces it with hybrid post-quantum crypto (ML-KEM, ML-DSA).
 *
 * Keys, ciphertexts and signatures are opaque, versioned byte strings
 * (docs/FORMAT.md). All primitives come from AWS-LC.
 *
 * Every function returns KP_OK or a negative KP_ERR_* code. Output buffers are
 * caller-owned; *out_len receives the length written, or the length needed
 * when the function returns KP_ERR_BUFFER. Wipe secret-key buffers after use.
 *
 * Link: libkyberpunk_ffi.a (or .so / .dylib) from crates/kyberpunk-ffi.
 */
#ifndef KYBERPUNK_H
#define KYBERPUNK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KP_OK 0
#define KP_ERR (-1)        /* bad key, tampered ciphertext, invalid signature */
#define KP_ERR_BUFFER (-2) /* output buffer too small; see *out_len */
#define KP_ERR_NULL (-3)   /* NULL where data was required */

#define KP_KEM_PUBLIC_KEY_LEN 1220
#define KP_KEM_SECRET_KEY_LEN 2436
#define KP_KEM_OVERHEAD 1140 /* ciphertext length = plaintext length + this */
#define KP_SIG_VERIFYING_KEY_LEN 1988
#define KP_SIG_SIGNING_KEY_LEN 68
#define KP_SIG_SIGNATURE_LEN 3377

/* Hybrid X25519 + ML-KEM-768 public-key encryption (replaces RSA-OAEP, ECIES). */
int kp_kem_generate_keypair(uint8_t *pk, uint8_t *sk);
int kp_kem_seal(const uint8_t *pk, size_t pk_len,
                const uint8_t *pt, size_t pt_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out, size_t out_cap, size_t *out_len);
int kp_kem_open(const uint8_t *sk, size_t sk_len,
                const uint8_t *ct, size_t ct_len,
                const uint8_t *aad, size_t aad_len,
                uint8_t *out, size_t out_cap, size_t *out_len);

/* ML-DSA-65 + Ed25519 composite signatures (replaces RSA-PSS, ECDSA, Ed25519). */
int kp_sig_generate_keypair(uint8_t *vk, uint8_t *sk);
int kp_sig_sign(const uint8_t *sk, size_t sk_len,
                const uint8_t *msg, size_t msg_len,
                uint8_t *out, size_t out_cap, size_t *out_len);
int kp_sig_verify(const uint8_t *vk, size_t vk_len,
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* KYBERPUNK_H */
