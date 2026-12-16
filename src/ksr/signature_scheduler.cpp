#include "ksr/signature_scheduler.h"

#include <limits>
#include <cstdint>
#include <stdexcept>

SignatureScheduler::SignatureScheduler(const std::chrono::seconds validity,
                                       const std::chrono::seconds refresh,
                                       const std::chrono::seconds inception_offset)
    : validity_(validity), refresh_(refresh), inception_offset_(inception_offset) {
    using namespace std::chrono;
    if (refresh <= 0s || refresh >= validity || inception_offset < 0s) {
        throw std::invalid_argument("Require 0 < refresh < validity and a nonnegative offset");
    }
    // The entire signature interval must be shorter than half the DNS serial space.
    if (constexpr auto half_range = seconds{1LL << 31}; validity >= half_range || inception_offset >= half_range - validity) {
        throw std::invalid_argument("RRSIG validity interval is too long");
    }
}

std::vector<SigningWindow> SignatureScheduler::generate_windows(
    const std::chrono::sys_seconds start, const std::chrono::sys_seconds end) const {
    using namespace std::chrono;
    if (end <= start) throw std::invalid_argument("Empty signing interval");

    // Support Unix seconds that fit directly into DNS time fields.
    constexpr auto last = sys_seconds{seconds{std::numeric_limits<std::uint32_t>::max()}};
    if (start < sys_seconds{} + inception_offset_ || end > last) {
        throw std::out_of_range("Signing interval outside the supported DNS time range");
    }

    std::vector<SigningWindow> windows;
    // A refresh of 5 days means renew 5 days before expiration.
    const auto step = validity_ - refresh_;
    for (auto publication = start; publication < end; publication += step) {
        if (publication > last - validity_) {
            throw std::out_of_range("Signature expiration exceeds the supported DNS time range");
        }
        windows.push_back({publication, publication - inception_offset_, publication + validity_});
    }
    return windows;
}
