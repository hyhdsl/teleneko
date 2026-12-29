/**
 * @file auth_rate_limiter.hpp
 * @brief Bounded sliding-window authentication rate limiter to mitigate credential stuffing and Argon2id DoS.
 */
#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace teleneko::server::network {

/**
 * @brief Thresholds for sliding-window authentication rate limiting.
 */
struct AuthRateLimitConfig {
  uint32_t max_failures = 10;          ///< Failed attempts allowed within `window_ms` before lockout.
  int64_t window_ms = 60'000;          ///< Sliding failure counting window in milliseconds.
  int64_t lockout_ms = 60'000;         ///< Lockout duration once `max_failures` is reached.
  size_t max_tracked_keys = 10'000;    ///< Hard memory bound on tracked IP/username buckets.
};

/**
 * @brief Thread-safe, memory-bounded sliding-window rate limiter for login and TOTP endpoints.
 */
class AuthRateLimiter {
 public:
  explicit AuthRateLimiter(AuthRateLimitConfig cfg = {});

  /**
   * @brief Returns `true` if @p key is currently locked out at @p now_ms.
   */
  bool is_blocked(std::string_view key, int64_t now_ms);

  /**
   * @brief Records a failed authentication attempt for @p key, triggering lockout if threshold is reached.
   */
  void record_failure(std::string_view key, int64_t now_ms);

  /**
   * @brief Clears failure history for @p key after a successful authentication.
   */
  void record_success(std::string_view key);

 private:
  struct Bucket {
    int64_t window_start_ms = 0;
    uint32_t failures = 0;
    int64_t blocked_until_ms = 0;
  };

  void evict_expired_unlocked(int64_t now_ms);

  AuthRateLimitConfig cfg_;
  std::mutex mu_;
  std::unordered_map<std::string, Bucket> buckets_;
};

}  // namespace teleneko::server::network
