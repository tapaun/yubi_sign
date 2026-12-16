#pragma once

#include <cstdint>
#include <optional>
#include "crypto/openssl_signer.h"
#include "ksr/signature_scheduler.h"
#include "dns/dns_key_rrset_builder.h"

struct SignedBundle {
    dns_record_list rrset;
    dns_record rrsig;
    // Only scheduled responses carry publication headers.
    std::optional<std::chrono::sys_seconds> publication;
};

struct SignedKeyResponse {
    std::vector<SignedBundle> bundles;
};

class KsrSigner {
    dns_record ksk_;
    DnsKeyRrsetBuilder rr_set_builder_;
    OpenSslSigner openssl_signer_;

    [[nodiscard]] SignedBundle sign_bundle(const ldns_rr_list& bundle, const SigningWindow& window) const;
public:
    KsrSigner(dns_record public_ksk, OpenSslSigner signer);

    [[nodiscard]] SignedKeyResponse sign_key(const KeySigningRequest& request,
                                             std::uint32_t inception, std::uint32_t expiration) const;
    [[nodiscard]] SignedKeyResponse sign_scheduled(const KeySigningRequest& request,
                                                   const SignatureScheduler& schedule,
                                                   std::chrono::sys_seconds end) const;
};
