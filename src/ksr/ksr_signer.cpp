#include "ksr/ksr_signer.h"

#include <algorithm>
#include <numeric>
#include <stdexcept>
#include <utility>

#include "dns/rrsig_builder.h"
#include "dns/signature_verifier.h"
#include "dns/signing_data_builder.h"

#if defined(_WIN32)
#  ifdef min
#    undef min
#  endif
#  ifdef max
#    undef max
#  endif
#endif

KsrSigner::KsrSigner(dns_record public_ksk, OpenSslSigner signer)
    : ksk_(std::move(public_ksk)), rr_set_builder_(ksk_), openssl_signer_(std::move(signer)) {}

SignedBundle KsrSigner::sign_bundle(const ldns_rr_list& bundle, const SigningWindow& window) const {
    if (ldns_rr_list_rr_count(&bundle) == 0) throw std::invalid_argument("Empty DNSKEY list");

    // Times are either checked by SignatureScheduler or supplied as uint32_t.
    const RrsigBuilder builder{
        static_cast<std::uint32_t>(window.inception.time_since_epoch().count()),
        static_cast<std::uint32_t>(window.expiration.time_since_epoch().count())
    };
    auto rr_set = rr_set_builder_.build(bundle);
    auto rr_sig = builder.build(*ksk_);
    const auto data = SigningDataBuilder::build(*rr_sig, *rr_set);
    RrsigBuilder::attach_signature(*rr_sig, openssl_signer_.sign(data));

    const auto check_time = std::chrono::system_clock::to_time_t(window.publication);
    if (!SignatureVerifier::verify(*rr_set, *rr_sig, *ksk_, check_time)) {
        throw std::runtime_error("Signature verification failed");
    }
    return {std::move(rr_set), std::move(rr_sig), window.publication};
}

SignedKeyResponse KsrSigner::sign_key(const KeySigningRequest& request,
                                      const std::uint32_t inception, const std::uint32_t expiration) const {
    using namespace std::chrono;
    if (request.bundles.empty()) throw std::invalid_argument("Empty KSR");
    if (expiration <= inception || expiration - inception >= 0x80000000u) {
        throw std::invalid_argument("Invalid signature interval");
    }

    // In fixed mode keep the original midpoint check and records-only output.
    const SigningWindow window{.publication = sys_seconds{seconds{std::midpoint(inception, expiration)}},
                               .inception = sys_seconds{seconds{inception}},
                               .expiration = sys_seconds{seconds{expiration}}};
    SignedKeyResponse response;
    for (const auto& bundle : request.bundles) {
        if (!bundle.keys) throw std::invalid_argument("Missing DNSKEY list");
        auto result = sign_bundle(*bundle.keys, window);
        result.publication.reset();
        response.bundles.push_back(std::move(result));
    }
    return response;
}

SignedKeyResponse KsrSigner::sign_scheduled(const KeySigningRequest& request,
                                            const SignatureScheduler& schedule,
                                            const std::chrono::sys_seconds end) const {
    if (request.bundles.empty() || end <= request.bundles.front().timestamp) {
        throw std::invalid_argument("End must follow the first KSR publication");
    }

    SignedKeyResponse response;
    for (std::size_t i = 0; i < request.bundles.size(); ++i) {
        const auto& bundle = request.bundles[i];
        if (bundle.timestamp >= end) break;
        if (!bundle.keys) throw std::invalid_argument("Missing DNSKEY list");

        // Each new KSR bundle immediately replaces the previous published key set.
        auto stop = end;
        if (i + 1 < request.bundles.size()) {
            stop = std::min(end, request.bundles[i + 1].timestamp);
        }
        for (const auto& window : schedule.generate_windows(bundle.timestamp, stop)) {
            response.bundles.push_back(sign_bundle(*bundle.keys, window));
        }
    }
    return response;
}
