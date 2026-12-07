#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>

#define KEY_LEN 32
#define IV_LEN  12
#define TAG_LEN 16

/* session cookie MAC: tag = HMAC(server_key, payload) */
int cookie_mac(const unsigned char *key, size_t key_len,
               const unsigned char *payload, size_t n,
               unsigned char out[EVP_MAX_MD_SIZE], unsigned int *out_len)
{
    unsigned char *r = HMAC(EVP_sha256(), key, (int)key_len, payload, n, out, out_len);
    return r ? 0 : -1;
}

int cookie_check(const unsigned char *key, size_t key_len,
                 const unsigned char *payload, size_t n,
                 const unsigned char *tag, unsigned int tag_len)
{
    unsigned char calc[EVP_MAX_MD_SIZE];
    unsigned int calc_len = 0;
    if (cookie_mac(key, key_len, payload, n, calc, &calc_len) != 0) return 0;
    if (calc_len != tag_len) return 0;
    return CRYPTO_memcmp(calc, tag, tag_len) == 0;
}

/* seal a record for the spool directory */
int spool_seal(const unsigned char key[KEY_LEN], const unsigned char iv[IV_LEN],
               const unsigned char *plain, int plain_len,
               unsigned char *cipher, unsigned char tag[TAG_LEN])
{
    int len = 0, total = 0, ok = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto out;
    if (EVP_EncryptUpdate(ctx, cipher, &len, plain, plain_len) != 1) goto out;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, cipher + total, &len) != 1) goto out;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) goto out;
    ok = total;
out:
    EVP_CIPHER_CTX_free(ctx);
    return ok ? ok : -1;
}
