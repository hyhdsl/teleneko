/**
 * @file auth_rate_limiter.hpp
 * @brief Bounded sliding-window authentication rate limiter to mitigate credential stuffing and Argon2id DoS.
 *
 * Architectural role:
 *   Sits on the network ingress path (`TlsFrameGateway` / `TrackIsolationRouter`)
 *   ahead of expensive Argon2id password verification, TOTP confirmation, and
 *   registration/invite flows. Tracks per-key (client IP and/or username) failure
 *   counts within a sliding window and enforces temporary lockouts while bounding
 *   RAM usage to `max_tracked_keys` so distributed spray attacks cannot exhaust memory.
 *
 * Thread-safety:
 *   Internally synchronized with `std::mutex mu_`; all public methods are safe to
 *   call concurrently from multiple Asio I/O and authentication worker threads.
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
 *
 * Each tracked key owns a `Bucket` recording the current window start timestamp,
 * failure count, and optional active lockout deadline. Expired entries are lazily
 * pruned whenever the map approaches `max_tracked_keys`.
 */
class AuthRateLimiter {
 public:
  /**
   * @brief Constructs a rate limiter with the specified sliding-window thresholds.
   *
   * @param cfg Window duration, failure limit, lockout duration, and key-table cap.
   */
  explicit AuthRateLimiter(AuthRateLimitConfig cfg = {});

  /**
   * @brief Returns `true` if @p key is currently locked out at @p now_ms.
   *
   * @param key    Rate-limit partition key (e.g., remote IP address or username).
   * @param now_ms Current monotonic or UTC millisecond timestamp.
   * @return `true` while `now_ms < blocked_until_ms`; `false` otherwise.
   */
  bool is_blocked(std::string_view key, int64_t now_ms);

  /**
   * @brief Records a failed authentication attempt for @p key, triggering lockout if threshold is reached.
   *
   * Resets the window if `now_ms - window_start_ms >= window_ms`. Once `failures >= max_failures`,
   * sets `blocked_until_ms = now_ms + lockout_ms`.
   *
   * @param key    Rate-limit partition key.
   * @param now_ms Current timestamp in milliseconds.
   */
  void record_failure(std::string_view key, int64_t now_ms);

  /**
   * @brief Clears failure history for @p key after a successful authentication.
   *
   * @param key Rate-limit partition key to reset.
   */
  void record_success(std::string_view key);

 private:
  /// Per-key sliding window and active lockout state.
  struct Bucket {
    int64_t window_start_ms = 0;   ///< Start timestamp (ms) of the active counting window.
    uint32_t failures = 0;         ///< Accumulated failure count within the current window.
    int64_t blocked_until_ms = 0;  ///< Lockout expiration timestamp (ms); `0` when not locked out.
  };

  /// Reclaims expired buckets (and oldest entries if still full) while `mu_` is held.
  void evict_expired_unlocked(int64_t now_ms);

  AuthRateLimitConfig cfg_;                         ///< Immutable threshold configuration.
  std::mutex mu_;                                   ///< Guards `buckets_`.
  std::unordered_map<std::string, Bucket> buckets_; ///< Bounded map of active rate-limit buckets.
};

}  // namespace teleneko::server::network
