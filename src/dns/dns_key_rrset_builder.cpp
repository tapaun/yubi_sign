#include "../../include/dns/dns_key_rrset_builder.h"

namespace {
    dns_record clone_ksk(const dns_record& ksk) {
        if (!ksk) { throw std::invalid_argument("KSK is null"); }

        dns_record copy(ldns_rr_clone(ksk.get()), &ldns_rr_free);
        if (!copy) { throw std::bad_alloc{}; }

        return copy;
    }
}

void DnsKeyRrsetBuilder::validate_bundle(const ldns_rr_list& bundle) const {
    const auto count = ldns_rr_list_rr_count(&bundle);

    for (std::size_t i = 0; i < count; ++i) {
        if (const auto* rr = ldns_rr_list_rr(&bundle, i);
            ldns_dname_compare(ldns_rr_owner(rr), ldns_rr_owner(ksk_.get())) != 0 ||
            ldns_rr_ttl(rr) != ldns_rr_ttl(ksk_.get()) ||
            ldns_rr_get_type(rr) != ldns_rr_get_type(ksk_.get()) ||
            ldns_rr_get_class(rr) != ldns_rr_get_class(ksk_.get())) {
            throw std::runtime_error("Invalid bundle");
        }
    }
}

dns_record_list DnsKeyRrsetBuilder::clone_bundle(const ldns_rr_list& bundle) {
    auto cloned = ldns_rr_list_clone(&bundle);
    if (!cloned) { throw std::runtime_error("failed to clone"); }

    return { cloned, &ldns_rr_list_deep_free };
}

void DnsKeyRrsetBuilder::append_ksk(ldns_rr_list& rr_set) const {
    dns_record copy(ldns_rr_clone(ksk_.get()), &ldns_rr_free);

    if (!copy) { throw std::runtime_error("Failed to clone KSK"); }
    if (!ldns_rr_list_push_rr(&rr_set, copy.get())) { throw std::runtime_error("Failed to append KSK"); }

    copy.release();
}

void DnsKeyRrsetBuilder::canonicalize(ldns_rr_list& rr_set) {
    ldns_rr_list2canonical(&rr_set);
    ldns_rr_list_sort(&rr_set);
}

dns_record_list DnsKeyRrsetBuilder::build(const ldns_rr_list &bundle) const {
    validate_bundle(bundle);

    auto rrset = clone_bundle(bundle);
    append_ksk(*rrset);
    canonicalize(*rrset);

    return rrset;
}

DnsKeyRrsetBuilder::DnsKeyRrsetBuilder(const dns_record &ksk) : ksk_(clone_ksk(ksk)) {}