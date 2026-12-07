/* oqs_probe.c - lab probe for the liboqs build on the edge boxes.
 * Does one KEM round trip and one signature round trip and prints sizes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>

static int kem_roundtrip(void)
{
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) {
        fprintf(stderr, "kem not enabled in this liboqs build\n");
        return -1;
    }
    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss_a = malloc(kem->length_shared_secret);
    uint8_t *ss_b = malloc(kem->length_shared_secret);
    int rc = -1;

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) goto out;
    if (OQS_KEM_encaps(kem, ct, ss_a, pk) != OQS_SUCCESS) goto out;
    if (OQS_KEM_decaps(kem, ss_b, ct, sk) != OQS_SUCCESS) goto out;
    rc = memcmp(ss_a, ss_b, kem->length_shared_secret) == 0 ? 0 : -1;
    printf("pk=%zu ct=%zu match=%s\n", kem->length_public_key, kem->length_ciphertext,
           rc == 0 ? "yes" : "NO");
out:
    OQS_MEM_secure_free(sk, kem->length_secret_key);
    free(pk); free(ct); free(ss_a); free(ss_b);
    OQS_KEM_free(kem);
    return rc;
}

static int sig_roundtrip(void)
{
    const uint8_t msg[] = "probe message";
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return -1;
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *s = malloc(sig->length_signature);
    size_t slen = 0;
    int rc = -1;

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) goto out;
    if (OQS_SIG_sign(sig, s, &slen, msg, sizeof msg, sk) != OQS_SUCCESS) goto out;
    rc = OQS_SIG_verify(sig, msg, sizeof msg, s, slen, pk) == OQS_SUCCESS ? 0 : -1;
    printf("sig=%zu verify=%s\n", slen, rc == 0 ? "ok" : "FAIL");
out:
    OQS_MEM_secure_free(sk, sig->length_secret_key);
    free(pk); free(s);
    OQS_SIG_free(sig);
    return rc;
}

int main(void)
{
    OQS_init();
    int a = kem_roundtrip();
    int b = sig_roundtrip();
    OQS_destroy();
    return (a == 0 && b == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
