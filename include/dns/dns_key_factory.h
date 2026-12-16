#pragma once
#include <vector>
#include <openssl/types.h>

#include "ksr/ksr_reader.h"

class DnsKeyFactory {
    static std::vector<unsigned char> extract_public_key(const EVP_PKEY& key);
    static void validate_key(const EVP_PKEY* key);
public:
    [[nodiscard]] static dns_record create_ksk(const EVP_PKEY& key,
        const std::string& owner,
        std::uint32_t ttl);
    [[nodiscard]] static dns_record create_ds(const ldns_rr& ksk);
};
