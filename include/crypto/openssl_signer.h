#pragma once

#include <array>
#include <memory>
#include <span>
#include <vector>
#include <openssl/evp.h>

class OpenSslSigner {
    using KeyPair = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

    KeyPair key_;
    [[nodiscard]] std::vector<unsigned char> sign_der(std::span<const unsigned char> data) const;
    [[nodiscard]] static std::array<unsigned char, 64> der_to_dnssec(std::span<const unsigned char> signature);
public:
    explicit OpenSslSigner(KeyPair key);
    [[nodiscard]] std::array<unsigned char, 64> sign(std::span<const unsigned char> data) const;
};