#include "../../include/ksr/skr_writer.h"

#include <chrono>
#include <format>
#include <fstream>
#include <ostream>

void SkrWriter::write_record(std::ostream& output, const ldns_rr& record) {
    const std::unique_ptr<char, decltype(&std::free)> text(ldns_rr2str(&record), &std::free);
    if (!text) { throw std::runtime_error("Failed to serialize record"); }
    if (!(output << text.get())) { throw std::runtime_error("Failed to write record"); }
}

void SkrWriter::write_bundle(std::ostream& output, const SignedBundle& bundle) {
    if (!bundle.rrset || !bundle.rrsig) { throw std::invalid_argument("Invalid bundle"); }

    if (bundle.publication) {
        output << std::format(";; SignedKeyResponse 1.0 {0:%Y%m%d%H%M%S} ({0:%a %b %e %T %Y} UTC)\n",
        *bundle.publication);
    }

    const auto count = ldns_rr_list_rr_count(bundle.rrset.get());
    for (std::size_t i = 0; i < count; ++i) {
        const auto* rr = ldns_rr_list_rr(bundle.rrset.get(), i);
        if (!rr) { throw std::runtime_error("Invalid record"); }

        write_record(output, *rr);
    }

    write_record(output, *bundle.rrsig);
}

void SkrWriter::write(
    std::ostream& output, const SignedKeyResponse& response) {

    for (const auto& bundle : response.bundles) {
        write_bundle(output, bundle);
    }
    if (!response.bundles.empty() && response.bundles.front().publication) {
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        output << std::format(";; SignedKeyResponse 1.0 generated at {:%a %b %e %T %Y} UTC by yubi_sign\n",
                              now);
    }
}

void SkrWriter::write_to_file(const std::string& filename, const SignedKeyResponse& response) {
    std::ofstream file(filename);
    if (!file) { throw std::runtime_error("Failed to open file"); }

    write(file, response);

    file.close();
    if (!file) {
        throw std::runtime_error("Failed to finish writing");
    }
}

