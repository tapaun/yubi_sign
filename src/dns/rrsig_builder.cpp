#include "../../include/dns/rrsig_builder.h"

namespace {
    void push_field(ldns_rr* rr, ldns_rdf* raw) {
        std::unique_ptr<ldns_rdf, decltype(&ldns_rdf_deep_free)> field(raw, &ldns_rdf_deep_free);

        if (!field || !ldns_rr_push_rdf(rr, field.get())) { throw std::bad_alloc{}; }

        field.release();
    }
}

std::uint16_t RrsigBuilder::calculate_key_tag(const ldns_rr &ksk) {
    return ldns_calc_keytag(&ksk);
}

std::uint8_t RrsigBuilder::calculate_labels(const ldns_rr &ksk) {
    return ldns_dname_label_count(ldns_rr_owner(&ksk));
}

dns_record RrsigBuilder::build(const ldns_rr &ksk) const {
    dns_record rr(ldns_rr_new(), &ldns_rr_free);

    if (!rr) throw std::bad_alloc{};

    auto* owner = ldns_rdf_clone(ldns_rr_owner(&ksk));
    if (!owner) throw std::bad_alloc{};

    ldns_dname2canonical(owner);
    ldns_rr_set_owner(rr.get(), owner);
    ldns_rr_set_type(rr.get(), LDNS_RR_TYPE_RRSIG);
    ldns_rr_set_class(rr.get(), ldns_rr_get_class(&ksk));
    ldns_rr_set_ttl(rr.get(), ldns_rr_ttl(&ksk));
    // Type covered
    push_field(rr.get(),
        ldns_native2rdf_int16(
            LDNS_RDF_TYPE_TYPE,
            ldns_rr_get_type(&ksk)));
    // Algorithm
    push_field(rr.get(),
        ldns_rdf_clone(ldns_rr_dnskey_algorithm(&ksk)));
    // Labels
    push_field(rr.get(),
        ldns_native2rdf_int8(
            LDNS_RDF_TYPE_INT8,
            calculate_labels(ksk)));
    // Original TTL
    push_field(rr.get(),
        ldns_native2rdf_int32(
            LDNS_RDF_TYPE_INT32,
            ldns_rr_ttl(&ksk)));
    // Expiration
    push_field(rr.get(),
        ldns_native2rdf_int32(
            LDNS_RDF_TYPE_TIME,
            expiration_));
    // Inception
    push_field(rr.get(),
        ldns_native2rdf_int32(
            LDNS_RDF_TYPE_TIME,
            inception_));
    // Key tag
    push_field(rr.get(),
        ldns_native2rdf_int16(
            LDNS_RDF_TYPE_INT16,
            calculate_key_tag(ksk)));
    // Signer's name
    push_field(rr.get(), ldns_rdf_clone(owner));

    return rr;
}

void RrsigBuilder::attach_signature(ldns_rr &rr_sig, std::span<const unsigned char, 64> signature) {
    if (ldns_rr_get_type(&rr_sig) != LDNS_RR_TYPE_RRSIG ||
        ldns_rr_rd_count(&rr_sig) != 8) {
        throw std::invalid_argument("Invalid RRSIG record");
    }

    push_field(&rr_sig,
        ldns_rdf_new_frm_data(
            LDNS_RDF_TYPE_B64,
            signature.size(),
            signature.data())
    );
}

RrsigBuilder::RrsigBuilder(
    const std::uint32_t inception,
    const std::uint32_t expiration)
    : inception_(inception), expiration_(expiration) {}
