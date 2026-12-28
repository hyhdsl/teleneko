#pragma once

#include <cstdint>
#include <optional>

namespace teleneko::server::policy {

struct RetentionPolicyConfig {
  uint32_t default_retention_days = 90;
  uint32_t max_retention_days = 365;
};

// Computes effective retention window and cutoff timestamp (UTC Unix epoch ms)
// for a Track A chat, clamping chat-level overrides by global max_retention_days.
class RetentionPolicyEngine {
 public:
  static constexpr int64_t kMillisPerDay = 86'400'000LL;

  static uint32_t compute_effective_retention_days(
      const RetentionPolicyConfig& global_cfg,
      std::optional<uint32_t> chat_retention_days_override) noexcept;

  static int64_t compute_effective_cutoff_ms(
      int64_t now_ms,
      const RetentionPolicyConfig& global_cfg,
      std::optional<uint32_t> chat_retention_days_override) noexcept;

  // Returns true if timestamp_ms is strictly older than effective_cutoff_ms (HTTP 410 Gone).
  static bool is_expired(int64_t timestamp_ms, int64_t effective_cutoff_ms) noexcept;
};

}  // namespace teleneko::server::policy
