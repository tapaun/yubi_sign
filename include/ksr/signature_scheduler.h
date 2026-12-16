#pragma once

#include <chrono>
#include <vector>

struct SigningWindow {
    std::chrono::sys_seconds publication;
    std::chrono::sys_seconds inception;
    std::chrono::sys_seconds expiration;
};

class SignatureScheduler {
    std::chrono::seconds validity_;
    std::chrono::seconds refresh_;
    std::chrono::seconds inception_offset_;

public:
    SignatureScheduler(std::chrono::seconds validity, std::chrono::seconds refresh,
                       std::chrono::seconds inception_offset);

    // Publish at start, then renew while publication is strictly before end.
    [[nodiscard]] std::vector<SigningWindow> generate_windows(
        std::chrono::sys_seconds start, std::chrono::sys_seconds end) const;
};
