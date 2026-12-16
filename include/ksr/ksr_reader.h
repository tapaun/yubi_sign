#pragma once

#include <chrono>
#include <cstdint>
#include <iosfwd>
#include <memory>
#include <string_view>
#include <string>
#include <vector>
#include <ldns/ldns.h>

using dns_record = std::unique_ptr<ldns_rr, decltype(&ldns_rr_free)>;
using dns_record_list = std::unique_ptr<ldns_rr_list, decltype(&ldns_rr_list_free)>;

struct KeyBundle {
    std::chrono::sys_seconds timestamp;
    dns_record_list keys;
};

struct KeySigningRequest {
    std::vector<KeyBundle> bundles;
};

class KsrReader {
    static dns_record parse_record(const std::string& line);
    static KeySigningRequest read_rr(std::istream& is);
    static std::chrono::sys_seconds parse_timestamp(std::string_view timestamp);
public:
    static KeySigningRequest read_rr_frm_file(const std::string& filename);
};
