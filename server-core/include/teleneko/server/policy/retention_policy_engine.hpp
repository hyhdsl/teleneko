/**
 * @file retention_policy_engine.hpp
 * @brief Track A message and media retention window calculation and expiry enforcement.
 *
 * Architectural role:
 *   Computes per-chat effective retention windows clamped against tenant-wide
 *   (L1 global) maximum bounds when resolving chat-level (L2 override) policies,
 *   producing UTC cutoff timestamps used by sync pagination, media download
 *   authorization (HTTP 410 Gone), and background retention pruning. Track B
 *   is never subject to this engine because Track B has zero persistence.
 *
 * Thread-safety:
 *   Pure stateless static methods; safe to call concurrently from any thread
 *   with zero internal synchronization overhead.
 */
#pragma once

#include <cstdint>
#include <optional>

namespace teleneko::server::policy {

/**
 * @brief Global tenant-level retention bounds for Track A chats.
 */
struct RetentionPolicyConfig {
  uint32_t default_retention_days = 90;  ///< Fallback retention window (days) when a chat has no override.
  uint32_t max_retention_days = 365;     ///< Hard upper bound (days) clamping all chat-level overrides.
};

/**
 * @brief Stateless policy engine computing Track A effective retention windows and cutoffs.
 *
 * Clamps any chat-level `retention_days_override` to `[1, global_cfg.max_retention_days]`
 * (and clamps `default_retention_days` similarly) so individual chats can shorten—but never
 * exceed—the tenant maximum retention horizon.
 */
class RetentionPolicyEngine {
 public:
  static constexpr int64_t kMillisPerDay = 86'400'000LL;  ///< Milliseconds in a 24-hour UTC day.

  /**
   * @brief Computes the effective retention duration in days for a Track A chat.
   *
   * @param global_cfg                    Tenant-wide default and maximum retention limits.
   * @param chat_retention_days_override  Optional per-chat override; falls back to default when empty.
   * @return Effective retention duration in days, clamped to `global_cfg.max_retention_days`.
   */
  static uint32_t compute_effective_retention_days(
      const RetentionPolicyConfig& global_cfg,
      std::optional<uint32_t> chat_retention_days_override) noexcept;

  /**
   * @brief Computes the UTC Unix epoch millisecond cutoff below which records are expired.
   *
   * Saturates at `0` to prevent negative timestamps on small `now_ms` values.
   *
   * @param now_ms                        Current wall-clock time in milliseconds since Unix epoch.
   * @param global_cfg                    Tenant-wide default and maximum retention limits.
   * @param chat_retention_days_override  Optional per-chat retention override in days.
   * @return Effective cutoff timestamp in UTC Unix epoch milliseconds.
   */
  static int64_t compute_effective_cutoff_ms(
      int64_t now_ms,
      const RetentionPolicyConfig& global_cfg,
      std::optional<uint32_t> chat_retention_days_override) noexcept;

  /**
   * @brief Checks whether a record timestamp has fallen past the retention horizon.
   *
   * @param timestamp_ms         Record creation timestamp in UTC Unix epoch milliseconds.
   * @param effective_cutoff_ms  Cutoff timestamp returned by `compute_effective_cutoff_ms()`.
   * @return `true` if `timestamp_ms` is strictly older than `effective_cutoff_ms` (HTTP 410 Gone).
   */
  static bool is_expired(int64_t timestamp_ms, int64_t effective_cutoff_ms) noexcept;
};

}  // namespace teleneko::server::policy
