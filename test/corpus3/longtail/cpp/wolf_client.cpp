#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <iostream>
#include <memory>
#include <string>

namespace {

// preference order; first entry is tried in the initial ClientHello
constexpr const char *kGroups = "X25519MLKEM768:x25519:secp256r1";
constexpr const char *kTrustBundle = "/etc/pelican/trust-bundle.pem";

struct CtxDeleter {
    void operator()(WOLFSSL_CTX *c) const { wolfSSL_CTX_free(c); }
};
using CtxPtr = std::unique_ptr<WOLFSSL_CTX, CtxDeleter>;

}  // namespace

CtxPtr make_client_ctx()
{
    wolfSSL_Init();
    CtxPtr ctx(wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    if (!ctx) {
        std::cerr << "ctx alloc failed\n";
        return nullptr;
    }
    if (wolfSSL_CTX_set1_groups_list(ctx.get(), const_cast<char *>(kGroups)) != WOLFSSL_SUCCESS) {
        std::cerr << "could not apply group preferences\n";
        return nullptr;
    }
    if (wolfSSL_CTX_load_verify_locations(ctx.get(), kTrustBundle, nullptr) != WOLFSSL_SUCCESS) {
        std::cerr << "trust bundle missing: " << kTrustBundle << "\n";
        return nullptr;
    }
    wolfSSL_CTX_set_verify(ctx.get(), WOLFSSL_VERIFY_PEER, nullptr);
    return ctx;
}
