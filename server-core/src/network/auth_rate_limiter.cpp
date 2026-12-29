/**
 * @file auth_rate_limiter.cpp
 * @brief Implementation of bounded sliding-window authentication rate limiter.
 */
#include "teleneko/server/network/auth_rate_limiter.hpp"

namespace teleneko::server::network {

AuthRateLimiter::AuthRateLimiter(AuthRateLimitConfig cfg) : cfg_(cfg) {}

bool AuthRateLimiter::is_blocked(std::string_view key, int64_t now_ms) {
  if (key.empty() || cfg_.max_failures == 0) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  auto it = buckets_.find(std::string(key));
  if (it == buckets_.end()) {
    return false;
  }
  if (it->second.blocked_until_ms > now_ms) {
    return true;
  }
  if (now_ms - it->second.window_start_ms > cfg_.window_ms) {
    buckets_.erase(it);
  }
  return false;
}

void AuthRateLimiter::record_failure(std::string_view key, int64_t now_ms) {
  if (key.empty() || cfg_.max_failures == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (buckets_.size() >= cfg_.max_tracked_keys) {
    evict_expired_unlocked(now_ms);
    if (buckets_.size() >= cfg_.max_tracked_keys) {
      buckets_.erase(buckets_.begin());
    }
  }
  auto& b = buckets_[std::string(key)];
  if (b.window_start_ms == 0 || (now_ms - b.window_start_ms) > cfg_.window_ms) {
    b.window_start_ms = now_ms;
    b.failures = 0;
    b.blocked_until_ms = 0;
  }
  ++b.failures;
  if (b.failures >= cfg_.max_failures) {
    b.blocked_until_ms = now_ms + cfg_.lockout_ms;
  }
}

void AuthRateLimiter::record_success(std::string_view key) {
  if (key.empty()) return;
  std::lock_guard<std::mutex> lock(mu_);
  buckets_.erase(std::string(key));
}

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
