#include "../../include/crypto/pkcs11_key_loader.h"

#include <stdexcept>
#include <openssl/err.h>
#include <openssl/store.h>

#include <iostream>

Pkcs11KeyLoader::PrivateKey Pkcs11KeyLoader::load_private_key(const std::string& uri) {
    if (!uri.starts_with("pkcs11:") || uri.find('\0') != std::string::npos) {
        throw std::invalid_argument("Expected a PKCS#11 URI");
    }

    using OSSLStore = std::unique_ptr<OSSL_STORE_CTX, decltype(&OSSL_STORE_close)>;
    using OSSLInfo = std::unique_ptr<OSSL_STORE_INFO, decltype(&OSSL_STORE_INFO_free)>;
    std::string tmp = "pkcs11:object=Private key for Key Management;type=private";
    const OSSLStore store(OSSL_STORE_open(tmp.c_str(),
        nullptr, nullptr, nullptr, nullptr),
                &OSSL_STORE_close);
    if (!store) { throw std::runtime_error("Cannot open PKCS#11 store. Check the provider configuration and URI"); }

    PrivateKey key(nullptr, &EVP_PKEY_free);
    while (!OSSL_STORE_eof(store.get())) {
        ERR_clear_error();
        OSSLInfo info(OSSL_STORE_load(store.get()), &OSSL_STORE_INFO_free);

	std::cout << "ITER" << std::endl;
        if (!info) {
            // OpenSSL 3.0 can also flag a clean EOF as an error with an empty error queue.
            if (!OSSL_STORE_eof(store.get()) ||
                (OSSL_STORE_error(store.get()) && ERR_peek_error() != 0)) {
	    	ERR_print_errors_fp(stdout);
                throw std::runtime_error("Failed to read the PKCS#11 store");
            }
            break;
        }

        if (OSSL_STORE_INFO_get_type(info.get()) != OSSL_STORE_INFO_PKEY) { continue; }
        if (key) { throw std::runtime_error("PKCS#11 URI matches multiple private keys"); }

        // get1 gives us a reference that survives destruction of info and store.
        key.reset(OSSL_STORE_INFO_get1_PKEY(info.get()));
        if (!key) { throw std::runtime_error("Failed to obtain a private key reference"); }
    }

    if (!key) { throw std::runtime_error("No private key matched the PKCS#11 URI"); }
    return key;
}
