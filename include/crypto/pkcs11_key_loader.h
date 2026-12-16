#pragma once
#include <memory>
#include <string>
#include <openssl/evp.h>
#include <openssl/types.h>

class Pkcs11KeyLoader {
public:
    using PrivateKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    [[nodiscard]] static PrivateKey load_private_key(const std::string& uri);
};
