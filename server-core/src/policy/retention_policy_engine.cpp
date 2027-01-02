/**
 * @file retention_policy_engine.cpp
 * @brief Implementation of Track A L1/L2 retention window clamping and UTC cutoff calculation.
 *
 * Enforces the two-level retention hierarchy:
 * - L1 (global tenant policy): `default_retention_days` and hard ceiling `max_retention_days`.
 * - L2 (per-chat override): optional chat-specific duration, strictly clamped to `[1, safe_max]`
 *   so a chat admin can shorten retention below the tenant default or extend up to the L1
 *   ceiling, but can never bypass the tenant-wide upper bound or set a zero-day window.
 */
#include "teleneko/server/policy/retention_policy_engine.hpp"

#include <algorithm>

namespace teleneko::server::policy {

uint32_t RetentionPolicyEngine::compute_effective_retention_days(
    const RetentionPolicyConfig& global_cfg,
    std::optional<uint32_t> chat_retention_days_override) noexcept {
  // Enforce a minimum floor of 1 day on the L1 ceiling, then clamp the L1 default
  // into [1, safe_max] so misconfigured TOML/DB values cannot produce 0 or out-of-range days.
  const uint32_t safe_max = std::max<uint32_t>(1U, global_cfg.max_retention_days);
  const uint32_t safe_default = std::clamp<uint32_t>(global_cfg.default_retention_days, 1U, safe_max);
  if (!chat_retention_days_override.has_value()) {
    return safe_default;
  }
  // Clamp L2 per-chat override strictly into [1, safe_max] (L1 ceiling always wins).
  return std::clamp<uint32_t>(*chat_retention_days_override, 1U, safe_max);
}

int64_t RetentionPolicyEngine::compute_effective_cutoff_ms(
    int64_t now_ms,
    const RetentionPolicyConfig& global_cfg,
    std::optional<uint32_t> chat_retention_days_override) noexcept {
  // Convert effective retention days into milliseconds and subtract from `now_ms`.
  // Saturate at 0 rather than returning negative epoch values when `now_ms <= window_ms`
  // (e.g., synthetic early-epoch clocks in unit tests).
  const uint32_t days = compute_effective_retention_days(global_cfg, chat_retention_days_override);
  const int64_t window_ms = static_cast<int64_t>(days) * kMillisPerDay;
  return (now_ms > window_ms) ? (now_ms - window_ms) : 0LL;
}

bool RetentionPolicyEngine::is_expired(int64_t timestamp_ms,
                                       int64_t effective_cutoff_ms) noexcept {
  // Strict `<` comparison: records created exactly at the cutoff boundary remain valid.
  return timestamp_ms < effective_cutoff_ms;
}

}  // namespace teleneko::server::policy
