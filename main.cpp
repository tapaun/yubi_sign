#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include "crypto/openssl_signer.h"
#include "crypto/pem_reader.h"
#include "crypto/pkcs11_key_loader.h"
#include "dns/dns_key_factory.h"
#include "ksr/ksr_reader.h"
#include "ksr/ksr_signer.h"
#include "ksr/skr_writer.h"

#if defined(_WIN32)
#  ifdef min
#    undef min
#  endif
#  ifdef max
#    undef max
#  endif
#endif

namespace {
    constexpr std::string_view usage =
        "Usage:\n"
        "  yubi_sign public PUBLIC.pem ZONE. TTL\n"
        "  yubi_sign demo INPUT.ksr OUTPUT.txt (INCEPTION EXPIRATION | --until END)\n"
        "  yubi_sign sign INPUT.ksr OUTPUT.skr PUBLIC.pem PKCS11_URI TIMES\n"
        "  yubi_sign sign INPUT.ksr OUTPUT.skr PUBLIC.pem --module PATH --slot ID [--key-id HEX] TIMES\n\n"
        "TIMES is INCEPTION EXPIRATION or --until END.\n"
        "Use a trusted, absolute PKCS#11 driver path and the slot ID (decimal or 0x hex).\n"
        "Key ID is a string of hex byte pairs, e.g. 02. Enter the PIN at the provider prompt.\n"
        "public  Print the P-256 KSK DNSKEY and SHA-256 DS. TTL is in seconds.\n"
        "demo    Sign with a disposable P-256 key.\n"
        "sign    Use the matching token key. Keep the PIN out of the URI.\n"
        "Times are Unix seconds. Choose a new output file.\n"
        "INCEPTION EXPIRATION signs each input bundle once and writes only records.\n"
        "--until END schedules from KSR timestamps up to END (exclusive).\n"
        "Policy: 14 days validity, refresh 5 days early, backdate by 1 hour.\n";

    std::uint32_t parse_uint32(const std::string_view text, const std::string_view field) {
        std::uint32_t value{};
        const auto* end = text.data() + text.size();
        if (const auto [ptr, error] = std::from_chars(text.data(), end, value);
            error != std::errc{} || ptr != end) {
            throw std::invalid_argument(std::string{field} + " must be an unsigned 32-bit integer");
        }
        return value;
    }

    struct SigningTimes {
        std::optional<std::uint32_t> inception;
        std::uint32_t end;
    };

    SigningTimes parse_times(const std::string_view first, const std::string_view second) {
        if (first == "--until") return {std::nullopt, parse_uint32(second, "End")};
        return {.inception = parse_uint32(first, "Inception"), .end = parse_uint32(second, "Expiration")};
    }

    // The strings returned by ldns_rr2str and ldns_rdf2str belong to the caller.
    std::string take_text(char* raw) {
        const std::unique_ptr<char, decltype(&std::free)> text{raw, &std::free};
        if (!text) throw std::runtime_error("Could not format DNS data");
        return std::string{text.get()};
    }

    void run_public(const std::string& pem_path, const std::string& zone, const std::uint32_t ttl) {
        if (!zone.ends_with('.')) { throw std::invalid_argument("Use a fully qualified zone name ending in a dot"); }
        if (ttl > 0x7fffffffU) throw std::invalid_argument("TTL exceeds 2147483647 seconds");

        const auto key = PemReader::read_public_key(pem_path);
        const auto ksk = DnsKeyFactory::create_ksk(*key, zone, ttl);
        ldns_dname2canonical(ldns_rr_owner(ksk.get()));
        const auto ds = DnsKeyFactory::create_ds(*ksk);

        const auto dnskey_text = take_text(ldns_rr2str(ksk.get()));
        const auto ds_text = take_text(ldns_rr2str(ds.get()));
        std::cout << dnskey_text << ds_text << std::flush;
        if (!std::cout) throw std::runtime_error("Could not write DNS records");
    }

    void sign_and_write(const KeySigningRequest& request, const std::string& output_path,
                        const EVP_PKEY& public_key, Pkcs11KeyLoader::PrivateKey key,
                        SigningTimes times) {
        // KsrReader guarantees that the first bundle contains a DNSKEY.
        const auto* first = ldns_rr_list_rr(request.bundles.front().keys.get(), 0);
        const auto owner = take_text(ldns_rdf2str(ldns_rr_owner(first)));
        auto ksk = DnsKeyFactory::create_ksk(public_key, owner, ldns_rr_ttl(first));
        OpenSslSigner signer{std::move(key)};
        const KsrSigner ksr_signer{std::move(ksk), std::move(signer)};
        using namespace std::chrono;
        const auto response = times.inception
            ? ksr_signer.sign_key(request, *times.inception, times.end)
            : ksr_signer.sign_scheduled(request, SignatureScheduler{days{14}, days{5}, 1h},
                                        sys_seconds{seconds{times.end}});

        // Create the file only after all bundles verify. Preserve any existing file.
        std::ofstream output(output_path, std::ios::noreplace);
        if (!output) throw std::runtime_error("Choose a new writable output path: " + output_path);
        SkrWriter::write(output, response);
        output.close();
        if (!output) throw std::runtime_error("Could not finish writing " + output_path);

        std::cout << "Signed and verified " << response.bundles.size()
                  << " bundle(s) for " << owner << "\n"
                  << "Wrote DNSKEY and RRSIG records to " << output_path << '\n';
    }

    void run_demo(const std::string& input_path, const std::string& output_path,
                  const SigningTimes times) {
        const auto request = KsrReader::read_rr_frm_file(input_path);
        Pkcs11KeyLoader::PrivateKey key{EVP_EC_gen("prime256v1"), &EVP_PKEY_free};
        if (!key) throw std::runtime_error("Could not generate the demo key");
        const auto& public_key = *key;
        sign_and_write(request, output_path, public_key, std::move(key), times);
    }

    void run_sign(const std::string& input_path, const std::string& output_path,
                  const std::string& pem_path, const std::string& uri,
                  const SigningTimes times) {
        if (uri.find("pin-value=") != std::string::npos) {
            throw std::invalid_argument("Keep the PIN out of the command line");
        }
        // Avoid unnecessary PIN or touch prompts. noreplace also guards against races.
        if (std::filesystem::exists(output_path)) {
            throw std::runtime_error("Choose a new output path. File already exists: " + output_path);
        }
        const auto request = KsrReader::read_rr_frm_file(input_path);
        const auto public_key = PemReader::read_public_key(pem_path);
        auto key = Pkcs11KeyLoader::load_private_key(uri);
        if (EVP_PKEY_eq(public_key.get(), key.get()) != 1) {
            throw std::runtime_error("Could not match the token key to the public PEM");
        }
        sign_and_write(request, output_path, *public_key, std::move(key), times);
    }

    // CK_SLOT_ID is an unsigned long. The URI always uses a decimal slot ID.
    unsigned long parse_slot(std::string_view value) {
        int base = 10;
        if (value.starts_with("0x") || value.starts_with("0X")) {
            value.remove_prefix(2);
            base = 16;
        }
        unsigned long id{};
        const auto* end = value.data() + value.size();
        if (const auto [ptr, ec] = std::from_chars(value.data(), end, id, base);
            ec != std::errc{} || ptr != end || id == std::numeric_limits<unsigned long>::max()) {
            throw std::invalid_argument("Invalid PKCS#11 slot ID");
        }
        return id;
    }

    // CKA_ID contains bytes. A two-byte ID 0102 becomes %01%02, including leading zeros.
    std::string encode_key_id(const std::string_view hex) {
        if (hex.empty() || hex.size() % 2 != 0 ||
            hex.find_first_not_of("0123456789abcdefABCDEF") != std::string_view::npos) {
            throw std::invalid_argument("--key-id expects hex byte pairs, e.g. 02 or 0102");
        }
        std::string encoded;
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            encoded += '%';
            encoded += hex.substr(i, 2);
        }
        return encoded;
    }

    struct TokenOptions {
        std::string module;
        std::string uri;
    };

    TokenOptions parse_token_options(int argc, char* argv[]) {
        std::optional<std::string> module;
        std::optional<unsigned long> slot;
        std::optional<std::string> key_id;
        // The last two arguments always describe the signing interval.
        for (int i = 5; i < argc - 2; i += 2) {
            if (i + 1 >= argc - 2) throw std::invalid_argument("Missing token option value");
            const std::string_view flag = argv[i];
            const char* value = argv[i + 1];
            if (flag == "--module" && !module) module = value;
            else if (flag == "--slot" && !slot) slot = parse_slot(value);
            else if (flag == "--key-id" && !key_id) key_id = encode_key_id(value);
            else if (flag == "--pin") {
                throw std::invalid_argument("Enter the PIN at the provider prompt");
            } else {
                throw std::invalid_argument("Unknown or duplicate token option. Use --help");
            }
        }
        if (!module || !slot) throw std::invalid_argument("Provide both --module and --slot");
        const std::filesystem::path path{*module};
        if (!path.is_absolute() || !std::filesystem::is_regular_file(path)) {
            throw std::invalid_argument("--module must be an absolute path to a PKCS#11 library");
        }

        std::string uri = "pkcs11:slot-id=" + std::to_string(*slot);
        if (key_id) uri += ";id=" + *key_id;
        uri += ";type=private";
        return {*module, std::move(uri)};
    }

    void run_token_sign(const int argc, char* argv[]) {
        const auto token = parse_token_options(argc, argv);
        const auto times = parse_times(argv[argc - 2], argv[argc - 1]);

        // The pkcs11-provider reads this during initialization. Set it before
        // reading even the public PEM. This CLI runs one operation per process.
#ifdef _WIN32
        const int status = _putenv_s("PKCS11_PROVIDER_MODULE", token.module.c_str());
#else
        const int status = ::setenv("PKCS11_PROVIDER_MODULE", token.module.c_str(), 1);
#endif
        if (status != 0) throw std::runtime_error("Could not select the PKCS#11 module");

        // Keep both providers active until run_sign has destroyed its key handles.
        using OSSLProvider = std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)>;
        const OSSLProvider defaults(OSSL_PROVIDER_load(nullptr, "default"), &OSSL_PROVIDER_unload);
        if (!defaults) {
            throw std::runtime_error("Could not load the default OpenSSL provider");
        }

        const OSSLProvider pkcs11(OSSL_PROVIDER_load(nullptr, "pkcs11prov"), &OSSL_PROVIDER_unload);
        if (!pkcs11) {
	    ERR_print_errors_fp(stdout);
            throw std::runtime_error("Could not load OpenSSL pkcs11-provider. Check OPENSSL_MODULES");
        }

        run_sign(argv[2], argv[3], argv[4], token.uri, times);
    }
}

int main(const int argc, char* argv[]) try {
    if (const std::string_view command = argc > 1 ? argv[1] : "";
        argc == 2 && (command == "--help" || command == "-h")) {
        std::cout << usage;
    } else if (command == "public" && argc == 5) {
        run_public(argv[2], argv[3], parse_uint32(argv[4], "TTL"));
    } else if (command == "demo" && argc == 6) {
        run_demo(argv[2], argv[3], parse_times(argv[4], argv[5]));
    } else if (command == "sign" && argc >= 8 && std::string_view(argv[5]).starts_with("--")) {
        run_token_sign(argc, argv);
    } else if (command == "sign" && argc == 8) {
        run_sign(argv[2], argv[3], argv[4], argv[5], parse_times(argv[6], argv[7]));
    } else {
        std::cerr << usage;
        return 2;
    }
    return 0;
} catch (const std::exception& error) {
    std::cerr << "yubi_sign: " << error.what() << '\n';
    return 1;
}
