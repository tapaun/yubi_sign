#include <gtest/gtest.h>

#include <chrono>
#include <sstream>
#include <limits>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>

// Include ldns after the C++ headers to avoid its boolean macros.
#include "../include/ksr/ksr_reader.h"
#include "ksr/ksr_signer.h"
#include "ksr/skr_writer.h"
#include "dns/dns_key_factory.h"
#include "dns/signature_verifier.h"

namespace {
    // Public ZSKs from the BIND request for offlineksk.example.
    const std::string first = ";; KeySigningRequest 1.0 20261212155649 (Sat Dec 12 16:56:49 2026)\n";
    const std::string overlap = ";; KeySigningRequest 1.0 20270616135140 (Wed Jun 16 15:51:40 2027)\n";
    const std::string last = ";; KeySigningRequest 1.0 20270626170140 (Sat Jun 26 19:01:40 2027)\n";
    const std::string footer = ";; KeySigningRequest 1.0 generated at Sat Dec 12 16:56:49 2026 by 9.20.31\n";
    const std::string oldKey =
        "offlineksk.example. 3600 IN DNSKEY 256 3 13 "
        "jY10oDV5IXmsQP8dOa4T5JcezhFqdcVbJMGuUG2SEGmMHEm6Dc2cspxN gBPR+R3viYGHnyk2kPlkUSOZfGh3LA==\n";
    const std::string newKey =
        "offlineksk.example. 3600 IN DNSKEY 256 3 13 "
        "UQOQfMugSyU5QCW+Qrviztob8vox6VYgnJ6ehnCen7TevPv/98F2XeKf hNzSeo/Jv2QLB1hawzXRI+kJjb0EFQ==\n";

    class KSRReaderTest : public ::testing::Test {
    protected:
        std::filesystem::path path;

        void SetUp() override {
            // Each test gets its own file, even under parallel CTest runs.
            auto name = (std::filesystem::temp_directory_path() / "ksr-XXXXXX").string();
            const int fd = ::mkstemp(name.data());
            ASSERT_NE(fd, -1);
            path = name;
            ASSERT_EQ(::close(fd), 0);
        }

        void TearDown() override {
            if (!path.empty()) std::filesystem::remove(path);
        }

        KeySigningRequest read(std::string_view input) const {
            std::ofstream file;
            file.exceptions(std::ios::failbit | std::ios::badbit);
            file.open(path);
            file << input;
            file.close();
            return KsrReader::read_rr_frm_file(path.string());
        }
    };

    TEST_F(KSRReaderTest, PreservesBothKeysDuringRollover) {
        const auto request = read(first + oldKey + overlap + oldKey + newKey + last + newKey + footer);

        ASSERT_EQ(request.bundles.size(), 3u);
        const auto* before = request.bundles[0].keys.get();
        const auto* during = request.bundles[1].keys.get();
        const auto* after = request.bundles[2].keys.get();
        ASSERT_EQ(ldns_rr_list_rr_count(before), 1u);
        ASSERT_EQ(ldns_rr_list_rr_count(during), 2u);
        ASSERT_EQ(ldns_rr_list_rr_count(after), 1u);

        const auto* oldZsk = ldns_rr_list_rr(before, 0);
        const auto* newZsk = ldns_rr_list_rr(after, 0);
        EXPECT_EQ(ldns_calc_keytag(oldZsk), 3998);
        EXPECT_EQ(ldns_calc_keytag(newZsk), 26125);
        EXPECT_EQ(ldns_rr_compare(oldZsk, ldns_rr_list_rr(during, 0)), 0);
        EXPECT_EQ(ldns_rr_compare(newZsk, ldns_rr_list_rr(during, 1)), 0);
    }

    TEST_F(KSRReaderTest, ParsesDnskeyFields) {
        const auto request = read(first + oldKey + footer);
        ASSERT_EQ(request.bundles.size(), 1u);
        ASSERT_EQ(ldns_rr_list_rr_count(request.bundles.front().keys.get()), 1u);
        const auto* rr = ldns_rr_list_rr(request.bundles.front().keys.get(), 0);

        const std::unique_ptr<ldns_rdf, decltype(&ldns_rdf_deep_free)> owner(
            ldns_dname_new_frm_str("offlineksk.example."), &ldns_rdf_deep_free);
        ASSERT_NE(owner, nullptr);
        EXPECT_EQ(ldns_dname_compare(ldns_rr_owner(rr), owner.get()), 0);
        EXPECT_EQ(ldns_rr_ttl(rr), 3600u);
        EXPECT_EQ(ldns_rr_get_class(rr), LDNS_RR_CLASS_IN);
        EXPECT_EQ(ldns_rr_get_type(rr), LDNS_RR_TYPE_DNSKEY);
        ASSERT_EQ(ldns_rr_rd_count(rr), 4u);
        EXPECT_EQ(ldns_rdf2native_int16(ldns_rr_rdf(rr, 0)), 256);
        EXPECT_EQ(ldns_rdf2native_int8(ldns_rr_rdf(rr, 1)), 3);
        EXPECT_EQ(ldns_rdf2native_int8(ldns_rr_rdf(rr, 2)), 13);
        EXPECT_EQ(ldns_rdf_size(ldns_rr_rdf(rr, 3)), 64u);
    }

    TEST_F(KSRReaderTest, IgnoresBlankLinesAndComments) {
        const auto request = read(first + " \t\r\n;; comment\n" + oldKey + "\n" + footer);
        ASSERT_EQ(request.bundles.size(), 1u);
    }

    using namespace std::chrono;

    TEST_F(KSRReaderTest, ReadsUtcTokensAndIgnoresLocalDisplayTimes) {
        const auto request = read(first + oldKey + overlap + oldKey + newKey + last + newKey + footer);
        ASSERT_EQ(request.bundles.size(), 3u);
        EXPECT_EQ(request.bundles[0].timestamp, sys_days{2026y/December/12} + 15h + 56min + 49s);
        EXPECT_EQ(request.bundles[1].timestamp, sys_days{2027y/June/16} + 13h + 51min + 40s);
        EXPECT_EQ(request.bundles[2].timestamp, sys_days{2027y/June/26} + 17h + 1min + 40s);
    }

    TEST_F(KSRReaderTest, AcceptsLeapDayAndCrLf) {
        const auto request = read(";; KeySigningRequest 1.0 20280229000000\r\n" + oldKey + footer);
        EXPECT_EQ(request.bundles.front().timestamp, sys_days{2028y/February/29});
    }

    TEST_F(KSRReaderTest, RejectsMalformedTimestamps) {
        for (const auto* bad : {"", "2026121215564", "202612121556490", "20261212x55649",
                                "20270229000000", "20261301000000", "20261212240000",
                                "20261212006000", "20261212000060"}) {
            SCOPED_TRACE(bad);
            const auto header = std::string{";; KeySigningRequest 1.0 "} + bad + "\n";
            EXPECT_THROW(read(header + oldKey + footer), std::runtime_error);
        }
    }

    TEST_F(KSRReaderTest, RejectsDuplicateAndOutOfOrderHeaders) {
        EXPECT_THROW(read(first + oldKey + first + newKey + footer), std::runtime_error);
        EXPECT_THROW(read(last + newKey + first + oldKey + footer), std::runtime_error);
        EXPECT_THROW(read(first + oldKey + footer + last + newKey), std::runtime_error);
    }

    TEST(SignatureSchedulerTest, RefreshesBeforeExpirationAndExcludesEnd) {
        const auto start = sys_days{2026y/December/12} + 15h + 56min + 49s;
        const SignatureScheduler schedule{days{14}, days{5}, 1h};
        const auto windows = schedule.generate_windows(start, start + days{18});
        ASSERT_EQ(windows.size(), 2u);
        EXPECT_EQ(windows[0].publication, start);
        EXPECT_EQ(windows[0].inception, start - 1h);
        EXPECT_EQ(windows[0].expiration, start + days{14});
        EXPECT_EQ(windows[1].publication, start + days{9});
        EXPECT_EQ(windows[1].expiration, start + days{23});
    }

    TEST(SignatureSchedulerTest, RejectsInvalidIntervals) {
        EXPECT_THROW(SignatureScheduler(14h, 14h, 1h), std::invalid_argument);
        EXPECT_THROW(SignatureScheduler(14h, 15h, 1h), std::invalid_argument);
        EXPECT_THROW(SignatureScheduler(14h, 5h, -1h), std::invalid_argument);
        const SignatureScheduler schedule{days{14}, days{5}, 1h};
        const sys_seconds start = sys_days{2026y/December/12};
        EXPECT_THROW((void)schedule.generate_windows(start, start), std::invalid_argument);
        EXPECT_THROW((void)schedule.generate_windows(sys_seconds{}, start), std::out_of_range);
    }

    TEST_F(KSRReaderTest, SignsAtRefreshAndAtEachRollover) {
        const auto request = read(first + oldKey + overlap + oldKey + newKey + last + newKey + footer);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
            EVP_EC_gen("prime256v1"), &EVP_PKEY_free
        };
        ASSERT_NE(key, nullptr);
        auto ksk = DnsKeyFactory::create_ksk(*key, "offlineksk.example.", 3600);
        auto verifier = DnsKeyFactory::create_ksk(*key, "offlineksk.example.", 3600);

        const SignatureScheduler schedule{days{14}, days{5}, 1h};
        const KsrSigner signer{std::move(ksk), OpenSslSigner{std::move(key)}};
        const auto end = sys_days{2027y/July/12} + 15h + 56min + 49s;
        const auto response = signer.sign_scheduled(request, schedule, end);

        ASSERT_EQ(response.bundles.size(), 25u);
        EXPECT_EQ(response.bundles[20].publication, sys_days{2027y/June/10} + 15h + 56min + 49s);
        EXPECT_EQ(response.bundles[22].publication, sys_days{2027y/June/25} + 13h + 51min + 40s);
        EXPECT_EQ(response.bundles[24].publication, sys_days{2027y/July/5} + 17h + 1min + 40s);
        std::size_t records = 0;
        EXPECT_EQ(response.bundles[21].publication, request.bundles[1].timestamp);
        EXPECT_EQ(response.bundles[23].publication, request.bundles[2].timestamp);
        for (std::size_t i = 0; i < response.bundles.size(); ++i) {
            SCOPED_TRACE(i);
            const auto& result = response.bundles[i];
            const auto expected_count = (i == 21 || i == 22) ? 3u : 2u;
            EXPECT_EQ(ldns_rr_list_rr_count(result.rrset.get()), expected_count);
            records += ldns_rr_list_rr_count(result.rrset.get()) + 1;
            ASSERT_TRUE(result.publication.has_value());
            EXPECT_LT(*result.publication, end);
            const auto t = system_clock::to_time_t(*result.publication);
            EXPECT_EQ(ldns_rdf2native_int32(ldns_rr_rrsig_inception(result.rrsig.get())), t - 3600);
            EXPECT_EQ(ldns_rdf2native_int32(ldns_rr_rrsig_expiration(result.rrsig.get())), t + 14 * 86400);
            EXPECT_TRUE(SignatureVerifier::verify(*result.rrset, *result.rrsig, *verifier, t));
        }
        EXPECT_EQ(records, 77u);

        std::ostringstream out;
        SkrWriter::write(out, response);
        EXPECT_TRUE(out.str().starts_with(";; SignedKeyResponse 1.0 20261212155649 "));
        EXPECT_TRUE(out.str().contains(";; SignedKeyResponse 1.0 20270616135140 "));
        EXPECT_TRUE(out.str().contains(";; SignedKeyResponse 1.0 generated at "));
    }

    TEST_F(KSRReaderTest, KeepsFixedModeAndStopsBeforeTheNextBundle) {
        const auto request = read(first + oldKey + overlap + oldKey + newKey + footer);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
            EVP_EC_gen("prime256v1"), &EVP_PKEY_free
        };
        ASSERT_NE(key, nullptr);
        auto ksk = DnsKeyFactory::create_ksk(*key, "offlineksk.example.", 3600);
        const KsrSigner signer{std::move(ksk), OpenSslSigner{std::move(key)}};
        const SignatureScheduler schedule{days{14}, days{5}, 1h};
        const auto result = signer.sign_scheduled(request, schedule, request.bundles[1].timestamp);
        EXPECT_EQ(result.bundles.size(), 21u);
        EXPECT_THROW((void)signer.sign_scheduled(request, schedule, request.bundles[0].timestamp),
                     std::invalid_argument);

        const auto fixed = signer.sign_key(request, 1800000000, 1800086400);
        ASSERT_EQ(fixed.bundles.size(), 2u);
        std::ostringstream out;
        SkrWriter::write(out, fixed);
        EXPECT_FALSE(out.str().contains(";; SignedKeyResponse"));
        EXPECT_TRUE(out.str().contains("20270116080000 20270115080000"));
    }

    TEST(SignatureSchedulerTest, RejectsExpirationBeyondUint32) {
        const SignatureScheduler schedule{days{14}, days{5}, 1h};
        const sys_seconds limit{seconds{std::numeric_limits<std::uint32_t>::max()}};
        EXPECT_THROW((void)schedule.generate_windows(limit - 1h, limit), std::out_of_range);
    }
}
