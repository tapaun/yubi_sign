#pragma once

#include <ctime>
#include <ldns/ldns.h>

class SignatureVerifier {
public:
    [[nodiscard]] static bool verify(ldns_rr_list& rr_set,
        ldns_rr& rr_sig,
        ldns_rr& ksk,
        std::time_t verification_time);
};