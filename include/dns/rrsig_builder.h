#pragma once

#include <cstdint>
#include <span>

#include "ksr/ksr_reader.h"

class RrsigBuilder {
    std::uint32_t inception_{};
    std::uint32_t expiration_{};

    static std::uint16_t calculate_key_tag(const ldns_rr& ksk);
    static std::uint8_t calculate_labels(const ldns_rr& ksk);
public:
    RrsigBuilder(std::uint32_t inception, std::uint32_t expiration);
    [[nodiscard]] dns_record build(const ldns_rr& ksk) const;
    static void attach_signature(ldns_rr& rr_sig, std::span<const unsigned char, 64> signature);
};
