#include "../../include/crypto/openssl_signer.h"

#include <openssl/x509.h>
#include <openssl/ec.h>

#include <stdexcept>

std::vector<unsigned char> OpenSslSigner::sign_der(std::span<const unsigned char> data) const {
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) { throw std::runtime_error("Failed to create EVP_MD_CTX"); }

    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key_.get()) != 1) {
        throw std::runtime_error("Failed to initialize EVP_MD_CTX");
    }
    if (EVP_DigestSignUpdate(ctx.get(), data.data(), data.size()) != 1) {
        throw std::runtime_error("Failed to update EVP_MD_CTX");
    }

    std::size_t signature_size = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &signature_size) != 1) {
        throw std::runtime_error("Failed to determine signature size");
    }
    std::vector<unsigned char> signature(signature_size);
    if (EVP_DigestSignFinal(ctx.get(), signature.data(), &signature_size) != 1) {
        throw std::runtime_error("Failed to finalize signature");
    }

    signature.resize(signature_size);
    return signature;
}

std::array<unsigned char, 64> OpenSslSigner::der_to_dnssec(const std::span<const unsigned char> signature) {
    const unsigned char* data = signature.data();

    const std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> decoded(
        d2i_ECDSA_SIG(nullptr, &data, static_cast<long>(signature.size())),
        &ECDSA_SIG_free);
    if (!decoded) { throw std::runtime_error("Failed to create ECDSA_SIG"); }
    if (data != signature.data() + signature.size()) { throw std::runtime_error("Invalid signature"); }

    const auto* r = ECDSA_SIG_get0_r(decoded.get());
    const auto* s = ECDSA_SIG_get0_s(decoded.get());

    std::array<unsigned char, 64> dnssec{};
    if (BN_bn2binpad(r, dnssec.data(), 32) != 32 ||
        BN_bn2binpad(s, dnssec.data() + 32, 32) != 32) {
        throw std::runtime_error("Failed to parse dnssec");
    }

    return dnssec;
}

std::array<unsigned char, 64> OpenSslSigner::sign(std::span<const unsigned char> data) const {
    return der_to_dnssec(sign_der(data));
}

OpenSslSigner::OpenSslSigner(KeyPair key) : key_(std::move(key)) {
    if (!key_) { throw std::invalid_argument("kEY is null"); }
}
