// sodium_vault.c -- tiny secrets vault for the ledgerd daemon
#include <sodium.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char key[crypto_secretbox_KEYBYTES];
} vault_t;

int vault_init(vault_t *v, const char *passphrase)
{
    if (sodium_init() < 0) {
        fputs("libsodium init failed\n", stderr);
        return -1;
    }
    randombytes_buf(v->salt, sizeof v->salt);
    if (crypto_pwhash(v->key, sizeof v->key, passphrase, strlen(passphrase), v->salt,
                      crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE,
                      crypto_pwhash_ALG_DEFAULT) != 0) {
        fputs("out of memory deriving key\n", stderr);
        return -1;
    }
    return 0;
}

int vault_put(const vault_t *v, const unsigned char *msg, size_t n, unsigned char *out)
{
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);
    memcpy(out, nonce, sizeof nonce);
    return crypto_secretbox_easy(out + sizeof nonce, msg, n, nonce, v->key);
}

int vault_get(const vault_t *v, const unsigned char *blob, size_t blob_len, unsigned char *msg)
{
    if (blob_len < crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES) return -1;
    return crypto_secretbox_open_easy(msg, blob + crypto_secretbox_NONCEBYTES,
                                      blob_len - crypto_secretbox_NONCEBYTES,
                                      blob, v->key);
}

/* the audit trail entries are signed by the node identity key */
int audit_sign(unsigned char sig[crypto_sign_BYTES], const unsigned char *entry,
               unsigned long long n, const unsigned char sk[crypto_sign_SECRETKEYBYTES])
{
    return crypto_sign_detached(sig, NULL, entry, n, sk);
}
