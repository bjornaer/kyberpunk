/* Exercises the C ABI end to end. Built and run by CI (see README.md). */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "kyberpunk.h"

int main(void) {
    uint8_t pk[KP_KEM_PUBLIC_KEY_LEN], sk[KP_KEM_SECRET_KEY_LEN];
    assert(kp_kem_generate_keypair(pk, sk) == KP_OK);

    const uint8_t msg[] = "card 4111", aad[] = "orders-v1";
    uint8_t ct[sizeof msg + KP_KEM_OVERHEAD], pt[sizeof msg];
    size_t ct_len = 0, pt_len = 0;

    /* Too-small buffer reports the size needed. */
    assert(kp_kem_seal(pk, sizeof pk, msg, sizeof msg, aad, sizeof aad, ct, 10, &ct_len) == KP_ERR_BUFFER);
    assert(ct_len == sizeof ct);

    assert(kp_kem_seal(pk, sizeof pk, msg, sizeof msg, aad, sizeof aad, ct, sizeof ct, &ct_len) == KP_OK);
    assert(kp_kem_open(sk, sizeof sk, ct, ct_len, aad, sizeof aad, pt, sizeof pt, &pt_len) == KP_OK);
    assert(pt_len == sizeof msg && memcmp(pt, msg, pt_len) == 0);

    ct[ct_len - 1] ^= 1; /* tamper */
    assert(kp_kem_open(sk, sizeof sk, ct, ct_len, aad, sizeof aad, pt, sizeof pt, &pt_len) == KP_ERR);
    assert(kp_kem_open(NULL, sizeof sk, ct, ct_len, aad, sizeof aad, pt, sizeof pt, &pt_len) == KP_ERR_NULL);

    uint8_t vk[KP_SIG_VERIFYING_KEY_LEN], ssk[KP_SIG_SIGNING_KEY_LEN], sig[KP_SIG_SIGNATURE_LEN];
    size_t sig_len = 0;
    assert(kp_sig_generate_keypair(vk, ssk) == KP_OK);
    assert(kp_sig_sign(ssk, sizeof ssk, msg, sizeof msg, sig, sizeof sig, &sig_len) == KP_OK);
    assert(sig_len == KP_SIG_SIGNATURE_LEN);
    assert(kp_sig_verify(vk, sizeof vk, msg, sizeof msg, sig, sig_len) == KP_OK);
    assert(kp_sig_verify(vk, sizeof vk, aad, sizeof aad, sig, sig_len) == KP_ERR);
    assert(kp_sig_verify(pk, sizeof pk, msg, sizeof msg, sig, sig_len) == KP_ERR); /* wrong key type */

    /* CNSA 2.0 suites go through the same seal/open/sign/verify. */
    uint8_t pk2[KP_MLKEM1024_PUBLIC_KEY_LEN], sk2[KP_MLKEM1024_SECRET_KEY_LEN];
    uint8_t ct2[sizeof msg + KP_MLKEM1024_OVERHEAD];
    assert(kp_kem_generate_keypair_mlkem1024(pk2, sk2) == KP_OK);
    assert(kp_kem_seal(pk2, sizeof pk2, msg, sizeof msg, aad, sizeof aad, ct2, sizeof ct2, &ct_len) == KP_OK);
    assert(ct_len == sizeof ct2);
    assert(kp_kem_open(sk2, sizeof sk2, ct2, ct_len, aad, sizeof aad, pt, sizeof pt, &pt_len) == KP_OK);
    assert(pt_len == sizeof msg && memcmp(pt, msg, pt_len) == 0);
    assert(kp_kem_open(sk, sizeof sk, ct2, ct_len, aad, sizeof aad, pt, sizeof pt, &pt_len) == KP_ERR);

    uint8_t vk2[KP_MLDSA87_VERIFYING_KEY_LEN], ssk2[KP_MLDSA87_SIGNING_KEY_LEN], sig2[KP_MLDSA87_SIGNATURE_LEN];
    assert(kp_sig_generate_keypair_mldsa87(vk2, ssk2) == KP_OK);
    assert(kp_sig_sign(ssk2, sizeof ssk2, msg, sizeof msg, sig2, sizeof sig2, &sig_len) == KP_OK);
    assert(sig_len == KP_MLDSA87_SIGNATURE_LEN);
    assert(kp_sig_verify(vk2, sizeof vk2, msg, sizeof msg, sig2, sig_len) == KP_OK);
    assert(kp_sig_verify(vk, sizeof vk, msg, sizeof msg, sig2, sig_len) == KP_ERR);

    memset(sk2, 0, sizeof sk2);
    memset(ssk2, 0, sizeof ssk2);
    memset(sk, 0, sizeof sk);
    memset(ssk, 0, sizeof ssk);
    puts("c abi ok");
    return 0;
}
