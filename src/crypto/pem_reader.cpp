#include "../../include/crypto/pem_reader.h"

#include <openssl/bio.h>
#include <openssl/pem.h>

#include <stdexcept>

PemReader::PublicKey PemReader::read_public_key(const std::string &filename) {
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio (BIO_new_file(filename.c_str(), "r"),
        &BIO_free);
    if (!bio) { throw std::runtime_error("failed to open public key"); }

    PublicKey key(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
        &EVP_PKEY_free);
    if (!key) { throw std::runtime_error("failed to read public key"); }

    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
        &EVP_PKEY_CTX_free);
    if (!ctx) { throw std::runtime_error("failed to create EVP_PKEY_CTX"); }
    if (EVP_PKEY_public_check(ctx.get()) != 1) { throw std::runtime_error("EVP_PKEY_public_check failed"); }

    return key;
}
