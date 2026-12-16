#pragma once

#include "ksr_signer.h"

class SkrWriter {
    static void write_record(std::ostream& output, const ldns_rr& record);
    static void write_bundle(std::ostream& output, const SignedBundle& bundle);
public:
    static void write(std::ostream& output, const SignedKeyResponse& response);
    static void write_to_file(const std::string& filename, const SignedKeyResponse& response);
};