#pragma once

#include <vector>
#include <ldns/ldns.h>

class SigningDataBuilder {
    static void write_rr_sig_rdata(ldns_buffer& buffer, const ldns_rr& rr_sig);
    static void write_rr_set(ldns_buffer& buffer, const ldns_rr_list& rr_set);
public:
    [[nodiscard]] static std::vector<unsigned char> build(const ldns_rr& rr_sig, const ldns_rr_list& rr_set);
};
