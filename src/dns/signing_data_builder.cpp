#include "../../include/dns/signing_data_builder.h"

#include <memory>
#include <stdexcept>

void SigningDataBuilder::write_rr_sig_rdata(ldns_buffer &buffer, const ldns_rr &rr_sig) {
    if (const auto status = ldns_rr_rdata2buffer_wire(&buffer, &rr_sig); status != LDNS_STATUS_OK) {
        throw std::runtime_error(ldns_get_errorstr_by_id(status));
    }
}

void SigningDataBuilder::write_rr_set(ldns_buffer &buffer, const ldns_rr_list &rr_set) {
    const auto count = ldns_rr_list_rr_count(&rr_set);

    for (std::size_t i = 0; i < count; ++i) {
        const auto* rr = ldns_rr_list_rr(&rr_set, i);
        const auto status = ldns_rr2buffer_wire_canonical(
            &buffer, rr, LDNS_SECTION_ANSWER);
        if (status != LDNS_STATUS_OK) {
            throw std::runtime_error(ldns_get_errorstr_by_id(status));
        }
    }
}

std::vector<unsigned char> SigningDataBuilder::build(const ldns_rr &rr_sig, const ldns_rr_list &rr_set) {
    const std::unique_ptr<ldns_buffer, decltype(&ldns_buffer_free)>
    buffer(ldns_buffer_new(512), &ldns_buffer_free);
    if (!buffer) {
        throw std::bad_alloc();
    }

    write_rr_sig_rdata(*buffer, rr_sig);
    write_rr_set(*buffer, rr_set);

    return { ldns_buffer_begin(buffer.get()), ldns_buffer_current(buffer.get()) };
}
