#include "../../include/dns/dns_key_factory.h"

#include <array>
#include <openssl/core_names.h>

#include "crypto/utils.h"

std::vector<unsigned char> DnsKeyFactory::extract_public_key(const EVP_PKEY& key) {
    validate_key(&key);

    std::array<unsigned char, 65> point{};
    std::size_t length = 0;

    if (EVP_PKEY_get_octet_string_param(
        &key,
        OSSL_PKEY_PARAM_PUB_KEY,
        point.data(),
        point.size(),
        &length) != 1) {
        throw std::runtime_error("Failed to extract public key");
    }

    if (length != point.size() || point.front() != 0x04) {
        throw std::runtime_error("Expected uncompressed P-256 point");
    }

    return { point.begin() + 1, point.end() };
}

void DnsKeyFactory::validate_key(const EVP_PKEY* key) {
    if (!key) { throw std::runtime_error("Invalid key"); }
    if (EVP_PKEY_is_a(key, "EC") != 1) { throw std::runtime_error("Expected an EC keypair"); }

    char group[80] {};
    if (!EVP_PKEY_get_group_name(key, group, sizeof(group), nullptr)) {
        throw std::runtime_error("Expected group name");
    }

    if (const std::string_view curve{group}; curve != "prime256v1" &&
                                             curve != "P-256" &&
                                             curve != "secp256r1") {
        throw std::invalid_argument("Expected P-256");
    }
}

dns_record DnsKeyFactory::create_ksk(const EVP_PKEY &key, const std::string &owner, const std::uint32_t ttl) {
    const auto public_key = extract_public_key(key);

    dns_record rr(ldns_rr_new(), &ldns_rr_free);
    if (!rr) { throw std::bad_alloc(); }

    if (owner.empty() || owner.find('\0') != std::string::npos) { throw std::invalid_argument("Invalid owner"); }

    auto* name = ldns_dname_new_frm_str(owner.c_str());
    if (!name) { throw std::invalid_argument("invalid owner"); }

    ldns_rr_set_owner(rr.get(), name);
    ldns_rr_set_ttl(rr.get(), ttl);
    ldns_rr_set_class(rr.get(), LDNS_RR_CLASS_IN);
    ldns_rr_set_type(rr.get(), LDNS_RR_TYPE_DNSKEY);
    utils::push_field(rr.get(),
                      ldns_native2rdf_int16(LDNS_RDF_TYPE_INT16, 257));
    utils::push_field(rr.get(),
                      ldns_native2rdf_int8(LDNS_RDF_TYPE_INT8, 3));
    utils::push_field(rr.get(),
                      ldns_native2rdf_int8(LDNS_RDF_TYPE_ALG, 13));
    utils::push_field(rr.get(),
                      ldns_rdf_new_frm_data(
                          LDNS_RDF_TYPE_B64,
                          public_key.size(),
                          public_key.data()));

    return rr;
}

dns_record DnsKeyFactory::create_ds(const ldns_rr &ksk) {
    dns_record ds(ldns_key_rr2ds(&ksk, LDNS_SHA256), &ldns_rr_free);
    if (!ds) { throw std::runtime_error("failed to generate ds"); }

    return ds;
}
