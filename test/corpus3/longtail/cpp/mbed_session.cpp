// mbed_session.cpp - TLS endpoint for the Halden meter concentrator
#include <cstdio>
#include <cstring>
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/net_sockets.h"

namespace halden {

struct Endpoint {
    mbedtls_ssl_config conf;
    mbedtls_x509_crt   cert;
    mbedtls_pk_context pkey;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

static const char *kCertPath = "certs/device.crt";
static const char *kKeyPath  = "./keys/device.key";

int endpoint_setup(Endpoint &ep)
{
    int rc;
    mbedtls_ssl_config_init(&ep.conf);
    mbedtls_x509_crt_init(&ep.cert);
    mbedtls_pk_init(&ep.pkey);
    mbedtls_entropy_init(&ep.entropy);
    mbedtls_ctr_drbg_init(&ep.drbg);

    rc = mbedtls_ctr_drbg_seed(&ep.drbg, mbedtls_entropy_func, &ep.entropy,
                               (const unsigned char *) "halden", 6);
    if (rc != 0) { std::printf("drbg seed: -0x%04x\n", -rc); return rc; }

    rc = mbedtls_x509_crt_parse_file(&ep.cert, kCertPath);
    if (rc != 0) { std::printf("cert load: -0x%04x\n", -rc); return rc; }

    rc = mbedtls_pk_parse_keyfile(&ep.pkey, kKeyPath, nullptr,
                                  mbedtls_ctr_drbg_random, &ep.drbg);
    if (rc != 0) { std::printf("key load: -0x%04x\n", -rc); return rc; }

    rc = mbedtls_ssl_config_defaults(&ep.conf, MBEDTLS_SSL_IS_SERVER,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) return rc;

    mbedtls_ssl_conf_rng(&ep.conf, mbedtls_ctr_drbg_random, &ep.drbg);
    mbedtls_ssl_conf_min_tls_version(&ep.conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_own_cert(&ep.conf, &ep.cert, &ep.pkey);
    return 0;
}

}  // namespace halden
