/**
 * @file auth_rate_limiter.cpp
 * @brief Implementation of the bounded sliding-window authentication rate limiter.
 *
 * Architectural role:
 *   Protects authentication entry points (password login, device handshake, guest
 *   lease redemption) against brute-force and credential-stuffing bursts by tracking
 *   per-key failure counts inside a fixed sliding window and enforcing temporary
 *   lockouts once the configured failure threshold is reached.
 *
 * Concurrency and locking:
 *   All state in `buckets_` is guarded by a single internal mutex (`mu_`). No
 *   external callbacks or I/O are invoked while holding `mu_`, so there are no
 *   cross-component lock-ordering dependencies.
 *
 * Security invariants:
 *   - Memory usage is strictly bounded by `cfg_.max_tracked_keys` to prevent
 *     unbounded-map OOM exhaustion under distributed source-IP floods.
 *   - Active lockouts are preserved during expired-bucket sweeps; forced eviction
 *     occurs only when the table remains full after purging stale entries.
 *   - Setting `cfg_.max_failures == 0` explicitly disables rate limiting (used in
 *     controlled test configurations).
 */
#include "teleneko/server/network/auth_rate_limiter.hpp"

namespace teleneko::server::network {

AuthRateLimiter::AuthRateLimiter(AuthRateLimitConfig cfg) : cfg_(cfg) {}

// Returns true if `key` is currently inside an active lockout period.
// Performs lazy cleanup of expired, unlocked buckets on lookup.
bool AuthRateLimiter::is_blocked(std::string_view key, int64_t now_ms) {
  if (key.empty() || cfg_.max_failures == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  auto it = buckets_.find(std::string(key));
  if (it == buckets_.end()) {
    return false;
  }
  // Enforce active lockout before inspecting the failure-counting window.
  if (it->second.blocked_until_ms > now_ms) {
    return true;
  }
  // Lazily reclaim buckets whose observation window has elapsed and whose
  // lockout (if any) has already expired.
  if (now_ms - it->second.window_start_ms > cfg_.window_ms) {
    buckets_.erase(it);
  }
  return false;
}

// Records a failed authentication attempt for `key`, rolling over the sliding
// window when expired and activating a lockout once `max_failures` is reached.
void AuthRateLimiter::record_failure(std::string_view key, int64_t now_ms) {
  if (key.empty() || cfg_.max_failures == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mu_);
  // Enforce hard upper bound on tracked keys before inserting a potentially new key.
  // First sweep expired entries; if still at capacity under an active flood, evict
  // one arbitrary entry from the hash map to keep memory strictly bounded.
  if (buckets_.size() >= cfg_.max_tracked_keys) {
    evict_expired_unlocked(now_ms);
    if (buckets_.size() >= cfg_.max_tracked_keys) {
      buckets_.erase(buckets_.begin());
    }
  }
  auto& b = buckets_[std::string(key)];
  // Start a fresh counting window on first failure or after the previous window expires.
  if (b.window_start_ms == 0 || (now_ms - b.window_start_ms) > cfg_.window_ms) {
    b.window_start_ms = now_ms;
    b.failures = 0;
    b.blocked_until_ms = 0;
  }
  ++b.failures;
  // Trigger (or extend) the lockout once the failure threshold is met or exceeded.
  if (b.failures >= cfg_.max_failures) {
    b.blocked_until_ms = now_ms + cfg_.lockout_ms;
  }
}

// Clears accumulated failure state upon a valid authentication so legitimate
// principals are not penalized by older transient errors.
void AuthRateLimiter::record_success(std::string_view key) {
  if (key.empty()) return;
  std::lock_guard<std::mutex> lock(mu_);
  buckets_.erase(std::string(key));
}

// Purges buckets whose lockout AND sliding window have both expired.
// Caller must hold `mu_`.
void AuthRateLimiter::evict_expired_unlocked(int64_t now_ms) {
  for (auto it = buckets_.begin(); it != buckets_.end();) {
    const bool expired_block = (it->second.blocked_until_ms <= now_ms);
    const bool expired_window = (now_ms - it->second.window_start_ms) > cfg_.window_ms;
    if (expired_block && expired_window) {
      it = buckets_.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace teleneko::server::network
