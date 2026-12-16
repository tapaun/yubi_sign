#pragma once

#include <memory>
#include <ldns/ldns.h>

namespace utils {
    inline void push_field(ldns_rr* rr, ldns_rdf* raw) {
        std::unique_ptr<ldns_rdf, decltype(&ldns_rdf_deep_free)> field(raw, &ldns_rdf_deep_free);
        if (!field || !ldns_rr_push_rdf(rr, field.get())) { throw std::bad_alloc{}; }

        field.release();
    }
}
