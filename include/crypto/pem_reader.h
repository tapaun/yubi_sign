#pragma once

#include <memory>
#include <string>

#include <openssl/evp.h>
#include <openssl/types.h>

class PemReader {
public:
    using PublicKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    [[nodiscard]] static PublicKey read_public_key(const std::string& filename);
};
