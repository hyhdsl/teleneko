#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::crypto {

// Manages a Track A chat's symmetric epoch root & Sender Chain ratchet.
// On epoch + 1 rotation (member kick/leave), previous chain keys are wiped immediately.
class TrackAEpochState {
 public:
  TrackAEpochState(std::string chat_id,
                   uint64_t epoch,
                   shared::crypto::SecureByteBuffer epoch_chain_key);

  // Advances the sender chain by one step and returns a 32-byte message wrap key.
  std::optional<shared::crypto::SecureByteBuffer> next_message_wrap_key();

  // Rotates to a higher epoch (wipes previous chain key).
  bool rotate_epoch(uint64_t new_epoch, shared::crypto::SecureByteBuffer new_epoch_chain_key);

  // Convenience helper: seals a Track A message using the next chain key + offline TAK_pub.
  std::optional<shared::crypto::DualKeyEnvelope> seal_message(
      const std::string& message_id,
      uint32_t audit_key_version,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> tak_x25519_public_key);

  const std::string& chat_id() const noexcept { return chat_id_; }
  uint64_t epoch() const noexcept { return epoch_; }
  uint64_t chain_step() const noexcept { return chain_step_; }

 private:
  std::string chat_id_;
  uint64_t epoch_ = 1;
  uint64_t chain_step_ = 0;
  shared::crypto::SecureByteBuffer chain_key_;
};

}  // namespace teleneko::client::crypto
