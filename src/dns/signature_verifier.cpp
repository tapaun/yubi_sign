#include "../../include/dns/signature_verifier.h"

bool SignatureVerifier::verify(ldns_rr_list &rr_set, ldns_rr &rr_sig, ldns_rr &ksk, const std::time_t verification_time) {
    const auto status = ldns_verify_rrsig_time(&rr_set, &rr_sig, &ksk, verification_time);

    return status == LDNS_STATUS_OK;
}
