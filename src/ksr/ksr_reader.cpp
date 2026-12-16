#include "../../include/ksr/ksr_reader.h"

#include <algorithm>
#include <fstream>
#include <istream>
#include <stdexcept>
#include <utility>

dns_record KsrReader::parse_record(const std::string &line) {
    if (line.empty()) { throw std::runtime_error("empty line"); }

    ldns_rr* raw_record = nullptr;

    if (auto const status = ldns_rr_new_frm_str(&raw_record, line.c_str(), 0, nullptr, nullptr);
        status != LDNS_STATUS_OK) { throw std::runtime_error(ldns_get_errorstr_by_id(status)); }

    dns_record record(raw_record, &ldns_rr_free);
    if (!record) { throw std::runtime_error("failed to create record"); }

    if (ldns_rr_get_type(record.get()) != LDNS_RR_TYPE_DNSKEY ||
        ldns_rr_get_class(record.get()) != LDNS_RR_CLASS_IN) {
        throw std::runtime_error("Expected IN DNSKEY");
    }

    return record;
}

std::chrono::sys_seconds KsrReader::parse_timestamp(std::string_view timestamp) {
    using namespace std::chrono;
    if (timestamp.size() != 14 ||
        !std::ranges::all_of(timestamp, [](const char c) { return c >= '0' && c <= '9'; })) {
        throw std::runtime_error("Expected a 14-digit UTC timestamp (YYYYMMDDhhmmss)");
    }

    const auto number = [timestamp](const std::size_t offset, const std::size_t width) {
        int value = 0;
        for (const char digit : timestamp.substr(offset, width)) {
            value = value * 10 + (digit - '0');
        }
        return value;
    };

    const auto date = year{number(0, 4)} / number(4, 2) / number(6, 2);
    const auto hour = number(8, 2);
    const auto minute = number(10, 2);
    const auto second = number(12, 2);
    if (!date.ok() || hour > 23 || minute > 59 || second > 59) {
        throw std::runtime_error("Invalid calendar date or time in KSR");
    }

    return sys_days{date} + hours{hour} + minutes{minute} + seconds{second};
}

KeySigningRequest KsrReader::read_rr(std::istream &is) {
    constexpr std::string_view prefix = ";; KeySigningRequest 1.0 ";
    KeySigningRequest request;
    bool finished = false;
    std::string line;

    while (std::getline(is, line)) {
        if (line.find_first_not_of(" \t\r") == std::string::npos) { continue; }
        if (line.starts_with(prefix)) {
            if (finished) throw std::runtime_error("Unexpected header after KSR footer");

            auto rest = std::string_view{line}.substr(prefix.size());
            if (rest.starts_with("generated at ")) {
                finished = true;
                continue;
            }

            const auto token = rest.substr(0, rest.find_first_of(" \t\r"));
            const auto timestamp = parse_timestamp(token);
            if (!request.bundles.empty()) {
                const auto& previous = request.bundles.back();
                if (ldns_rr_list_rr_count(previous.keys.get()) == 0) {
                    throw std::runtime_error("Empty bundle");
                }
                if (timestamp <= previous.timestamp) {
                    throw std::runtime_error("Bundle timestamps must increase");
                }
            }

            dns_record_list list{ldns_rr_list_new(), &ldns_rr_list_deep_free};
            if (!list) throw std::bad_alloc{};

            request.bundles.push_back(KeyBundle{.timestamp = timestamp, .keys = std::move(list)});
            continue;
        }
        if (line.starts_with(";; KeySigningRequest")) {
            throw std::runtime_error("Unsupported or malformed KSR header");
        }
        if (line.starts_with(";;")) { continue; }
        if (request.bundles.empty()) { throw std::runtime_error("no keys in request"); }
        if (finished) { throw std::runtime_error("unexpected data after KSR footer"); }

        auto record = parse_record(line);
        if (!ldns_rr_list_push_rr(request.bundles.back().keys.get(), record.get())) {
            throw std::runtime_error("failed to push record");
        }

        record.release();
    }
    if (is.bad() || (is.fail() && !is.eof())) {
        throw std::runtime_error("failed to read ksr");
    }
    if (!finished || request.bundles.empty() ||
        !ldns_rr_list_rr_count(request.bundles.back().keys.get())) {
        throw std::runtime_error("empty or incomplete ksr");
    }

    return request;
}

KeySigningRequest KsrReader::read_rr_frm_file(const std::string &filename) {
    std::ifstream file(filename);
    if (!file) { throw std::runtime_error("failed to open file"); }

    return read_rr(file);
}
