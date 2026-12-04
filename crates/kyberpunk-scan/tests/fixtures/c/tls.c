#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <sodium.h>

#define RSA_KEY_BITS 2048

int run(SSL_CTX *ctx, EVP_PKEY *pkey, unsigned char *out, const unsigned char *in) {
    RSA *rsa = EVP_PKEY_get1_RSA(pkey);
    int n = RSA_public_encrypt(32, in, out, rsa, RSA_PKCS1_OAEP_PADDING);
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
    unsigned char pk[32], sk[32];
    crypto_box_keypair(pk, sk);
    crypto_sign_keypair(pk, sk);
    /* Not vulnerable: */
    EVP_PKEY *pq = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    crypto_secretbox_easy(out, in, 32, pk, sk);
    EVP_DigestSign(NULL, out, NULL, in, 32);
    return n;
}
