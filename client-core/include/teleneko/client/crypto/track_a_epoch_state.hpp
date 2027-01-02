/**
 * @file track_a_epoch_state.hpp
 * @brief Client-side symmetric epoch and sender-chain ratchet for Track A chats.
 *
 * Track A chats (persistent, dual-key auditable messaging) derive per-message
 * symmetric wrap keys from a monotonically advancing HKDF-SHA256 sender chain.
 * Whenever chat membership changes (e.g., kick or leave), the chat rotates to
 * `epoch + 1` with a fresh epoch chain key and immediately zeroizes the old
 * chain state in memory.
 * @note Architectural note: `TrackAEpochState` provides an optional per-sender forward-secret
 *       ratchet wrapper (Sender-Key style). Multi-device interactive clients (`ClientAppEngine`)
 *       intentionally use per-epoch symmetric keys directly with `DualKeyEnvelope` so newly
 *       synced devices can decrypt out-of-order historical messages within an epoch, while
 *       relying on membership-triggered epoch rotation for post-removal secrecy.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::crypto {

/**
 * @brief Manages a Track A chat's symmetric epoch root and sender-chain ratchet.
 *
 * Security invariants:
 * - Each call to next_message_wrap_key() derives a single-use 32-byte message
 *   wrap key and overwrites the internal chain key with the next chain step,
 *   providing forward secrecy within the epoch.
 * - On epoch rotation (`new_epoch > epoch`), the previous chain key is wiped
 *   via SecureByteBuffer::wipe() before installing the new epoch secret.
 *
 * Thread safety & zeroization boundary:
 * - Not internally synchronized; callers must serialize mutating calls
 *   (`next_message_wrap_key`, `rotate_epoch`, `seal_message`) under an external lock.
 * - `chain_key_` is held in a `SecureByteBuffer` and automatically zeroized on
 *   destruction or overwrite; callers are likewise returned a `SecureByteBuffer`
 *   wrap key that wipes itself when it leaves scope.
 */
class TrackAEpochState {
 public:
  /**
   * @brief Constructs a Track A epoch state for a specific chat and epoch.
   * @param chat_id Canonical chat identifier (e.g., `c_<uuidv7>`).
   * @param epoch Initial monotonically increasing epoch number.
   * @param epoch_chain_key Initial 32-byte symmetric epoch chain key.
   */
  TrackAEpochState(std::string chat_id,
                   uint64_t epoch,
                   shared::crypto::SecureByteBuffer epoch_chain_key);

  /**
   * @brief Advances the sender chain by one step and returns a 32-byte message wrap key.
   *
   * Derives both the message wrap key and the successor chain key using
   * HKDF-SHA256 salted with `chat_id_`, wipes the previous chain key, and
   * increments `chain_step_`.
   *
   * @return 32-byte message wrap key on success, or `std::nullopt` if the
   *         current chain key is invalid or HKDF derivation fails.
   */
  std::optional<shared::crypto::SecureByteBuffer> next_message_wrap_key();

  /**
   * @brief Rotates the ratchet to a strictly higher epoch.
   *
   * Immediately wipes the previous chain key and resets `chain_step_` to 0.
   *
   * @param new_epoch Target epoch number (must be strictly greater than `epoch()`).
   * @param new_epoch_chain_key Fresh 32-byte chain key for `new_epoch`.
   * @return `true` if rotation succeeded; `false` if `new_epoch` is not strictly
   *         increasing or `new_epoch_chain_key` is not 32 bytes.
   */
  bool rotate_epoch(uint64_t new_epoch, shared::crypto::SecureByteBuffer new_epoch_chain_key);

  /**
   * @brief Seals a Track A plaintext message into a DualKeyEnvelope.
   *
   * Advances the sender chain to obtain a fresh message wrap key and encrypts
   * the payload for both active chat members (via the wrap key) and the offline
   * Track A Audit Key (`tak_x25519_public_key`).
   *
   * @param message_id Unique message identifier bound into the envelope AAD.
   * @param audit_key_version Version identifier of the offline audit public key.
   * @param plaintext Unencrypted message payload bytes.
   * @param tak_x25519_public_key 32-byte X25519 public key for Track A audit escrow.
   * @return Sealed DualKeyEnvelope on success, or `std::nullopt` on failure.
   */
  std::optional<shared::crypto::DualKeyEnvelope> seal_message(
      const std::string& message_id,
      uint32_t audit_key_version,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> tak_x25519_public_key);

  /**
   * @brief Seals a Track A plaintext message into a multi-auditor DualKeyEnvelope.
   *
   * Advances the sender chain to obtain a fresh message wrap key and encrypts
   * the payload for active chat members plus the configured single- or multi-auditor
   * policy (`Single`, `AnyOfN`, or `AllOfN`).
   *
   * @param message_id Unique message identifier bound into the envelope AAD.
   * @param audit_key_version Version identifier of the active audit policy.
   * @param plaintext Unencrypted message payload bytes.
   * @param audit_policy Active single- or multi-auditor policy configuration.
   * @return Sealed DualKeyEnvelope on success, or `std::nullopt` on failure.
   */
  std::optional<shared::crypto::DualKeyEnvelope> seal_message(
      const std::string& message_id,
      uint32_t audit_key_version,
      std::span<const uint8_t> plaintext,
      const shared::crypto::AuditPolicyConfig& audit_policy);

  /** @brief Returns the associated Track A chat identifier. */
  const std::string& chat_id() const noexcept { return chat_id_; }
  /** @brief Returns the active epoch number. */
  uint64_t epoch() const noexcept { return epoch_; }
  /** @brief Returns the number of sender-chain steps consumed in the current epoch. */
  uint64_t chain_step() const noexcept { return chain_step_; }

 private:
  std::string chat_id_;                         ///< Canonical Track A chat identifier.
  uint64_t epoch_ = 1;                          ///< Current strictly monotonic epoch counter.
  uint64_t chain_step_ = 0;                     ///< Number of wrap keys derived in this epoch.
  shared::crypto::SecureByteBuffer chain_key_;  ///< Active 32-byte symmetric sender chain key.
};

}  // namespace teleneko::client::crypto
