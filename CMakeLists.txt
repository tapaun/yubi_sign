cmake_minimum_required(VERSION 4.1)
project(yubi_sign LANGUAGES C CXX)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

add_subdirectory(external/ldns EXCLUDE_FROM_ALL)
target_include_directories(ldns_static PUBLIC
        "${CMAKE_CURRENT_BINARY_DIR}/external/ldns"
        "${CMAKE_CURRENT_SOURCE_DIR}/external/ldns"
)

add_library(yubi_sign_core
        src/crypto/openssl_signer.cpp
        src/crypto/pem_reader.cpp
        src/crypto/pkcs11_key_loader.cpp

        src/dns/dns_key_factory.cpp
        src/dns/dns_key_rrset_builder.cpp
        src/dns/rrsig_builder.cpp
        src/dns/signature_verifier.cpp
        src/dns/signing_data_builder.cpp

        src/ksr/ksr_reader.cpp
        src/ksr/ksr_signer.cpp
        src/ksr/signature_scheduler.cpp
        src/ksr/skr_writer.cpp
)

target_compile_features(yubi_sign_core PUBLIC cxx_std_23)

target_include_directories(yubi_sign_core PUBLIC include)

target_link_libraries(yubi_sign_core PUBLIC
        ldns_static
        OpenSSL::Crypto
)

add_executable(yubi_sign main.cpp)

target_link_libraries(yubi_sign PRIVATE
        yubi_sign_core
)

include(CTest)

if(BUILD_TESTING)
    find_package(GTest REQUIRED)

    add_executable(ksr_reader_tests
            tests/ksr_reader_test.cpp
    )

    target_link_libraries(ksr_reader_tests PRIVATE
            yubi_sign_core
            GTest::gtest_main
    )

    include(GoogleTest)
    gtest_discover_tests(ksr_reader_tests)
endif()
