/*
 * pss_signer.c - detached signatures for the firmware update manifest.
 * Part of the "brackwater" field gateway, (c) Brackwater Fieldworks.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rsa.h>

#include "signer_cfg.h"

static void log_ssl_errors(const char *where)
{
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        fprintf(stderr, "[signer] %s: %s\n", where, ERR_error_string(e, NULL));
    }
}

/* key_pem is handed in by the caller (it comes out of the HSM proxy), we
 * never touch the filesystem here. */
int manifest_sign(const char *key_pem, const unsigned char *msg, size_t msg_len,
                  unsigned char **sig_out, size_t *sig_len)
{
    int rc = -1;
    BIO *bio = BIO_new_mem_buf(key_pem, -1);
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;

    if (!bio) return -1;
    pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    if (!pkey) { log_ssl_errors("read key"); goto done; }

    mctx = EVP_MD_CTX_new();
    if (!mctx) goto done;

    /* digest name lives in signer_cfg.h so ops can change it per product line */
    const EVP_MD *md = EVP_get_digestbyname(BRACKWATER_MANIFEST_DIGEST);
    if (!md) { fprintf(stderr, "[signer] unknown digest\n"); goto done; }

    if (EVP_DigestSignInit(mctx, &pctx, md, NULL, pkey) != 1) {
        log_ssl_errors("sign init");
        goto done;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0) {
        log_ssl_errors("pss setup");
        goto done;
    }
    if (EVP_DigestSignUpdate(mctx, msg, msg_len) != 1) goto done;

    size_t need = 0;
    if (EVP_DigestSignFinal(mctx, NULL, &need) != 1) goto done;
    *sig_out = malloc(need);
    if (!*sig_out) goto done;
    if (EVP_DigestSignFinal(mctx, *sig_out, &need) != 1) {
        free(*sig_out);
        *sig_out = NULL;
        goto done;
    }
    *sig_len = need;
    rc = 0;

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    BIO_free(bio);
    return rc;
}
