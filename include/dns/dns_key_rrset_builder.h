#pragma once

#include <memory>
#include <openssl/ec.h>
#include <openssl/evp.h>

#include "ksr/ksr_reader.h"

class DnsKeyRrsetBuilder {
    dns_record ksk_;

    void validate_bundle(const ldns_rr_list& bundle) const;
    [[nodiscard]] static dns_record_list clone_bundle(const ldns_rr_list& bundle);
    void append_ksk(ldns_rr_list& rr_set) const;
    static void canonicalize(ldns_rr_list& rr_set);
public:
    explicit DnsKeyRrsetBuilder(const dns_record &ksk);
    [[nodiscard]] dns_record_list build(const ldns_rr_list& bundle) const;
};
