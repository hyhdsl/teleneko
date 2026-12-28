/**
 * @file retention_policy_engine.cpp
 * @brief Implementation of Track A retention window clamping and UTC cutoff calculation.
 */
#include "teleneko/server/policy/retention_policy_engine.hpp"

#include <algorithm>

namespace teleneko::server::policy {

uint32_t RetentionPolicyEngine::compute_effective_retention_days(
    const RetentionPolicyConfig& global_cfg,
    std::optional<uint32_t> chat_retention_days_override) noexcept {
  // Guarantee at least 1 day and clamp both default and per-chat override to global max.
  const uint32_t safe_max = std::max<uint32_t>(1U, global_cfg.max_retention_days);
  const uint32_t safe_default = std::clamp<uint32_t>(global_cfg.default_retention_days, 1U, safe_max);
  if (!chat_retention_days_override.has_value()) {
    return safe_default;
  }
  return std::clamp<uint32_t>(*chat_retention_days_override, 1U, safe_max);
}

int64_t RetentionPolicyEngine::compute_effective_cutoff_ms(
    int64_t now_ms,
    const RetentionPolicyConfig& global_cfg,
    std::optional<uint32_t> chat_retention_days_override) noexcept {
  // Subtract retention window in ms, saturating at 0 to avoid underflow on small timestamps.
  const uint32_t days = compute_effective_retention_days(global_cfg, chat_retention_days_override);
  const int64_t window_ms = static_cast<int64_t>(days) * kMillisPerDay;
  return (now_ms > window_ms) ? (now_ms - window_ms) : 0LL;
}

bool RetentionPolicyEngine::is_expired(int64_t timestamp_ms,
                                       int64_t effective_cutoff_ms) noexcept {
  return timestamp_ms < effective_cutoff_ms;
}

}  // namespace teleneko::server::policy
