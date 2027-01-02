/**
 * @file track_a_epoch_state.cpp
 * @brief Implementation of TrackAEpochState HKDF-SHA256 sender-chain ratcheting
 *        and single-/multi-auditor DualKeyEnvelope message sealing.
 */

#include "teleneko/client/crypto/track_a_epoch_state.hpp"

#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace teleneko::client::crypto {

TrackAEpochState::TrackAEpochState(std::string chat_id,
                                   uint64_t epoch,
                                   shared::crypto::SecureByteBuffer epoch_chain_key)
    : chat_id_(std::move(chat_id)),
      epoch_(epoch),
      chain_step_(0),
      chain_key_(std::move(epoch_chain_key)) {}

std::optional<shared::crypto::SecureByteBuffer> TrackAEpochState::next_message_wrap_key() {
  // Enforce a full 256-bit chain key before deriving any subkeys.
  if (chain_key_.size() != 32) {
    return std::nullopt;
  }

  // Domain-separate key derivation per chat using chat_id as HKDF salt and
  // distinct info labels for the message wrap key vs. next chain key.
  const std::span<const uint8_t> salt(reinterpret_cast<const uint8_t*>(chat_id_.data()),
                                      chat_id_.size());
  static constexpr std::array<uint8_t, 3> kMsgInfo = {'m', 's', 'g'};
  static constexpr std::array<uint8_t, 5> kChainInfo = {'c', 'h', 'a', 'i', 'n'};

  auto wrap_key = shared::crypto::hkdf_sha256(chain_key_.span(), salt, kMsgInfo, 32);
  auto next_chain = shared::crypto::hkdf_sha256(chain_key_.span(), salt, kChainInfo, 32);
  if (!wrap_key.has_value() || !next_chain.has_value()) {
    return std::nullopt;
  }

  // Wipe the old chain key immediately so past wrap keys cannot be re-derived.
  chain_key_.wipe();
  chain_key_ = std::move(*next_chain);
  ++chain_step_;
  return wrap_key;
}

bool TrackAEpochState::rotate_epoch(uint64_t new_epoch,
                                    shared::crypto::SecureByteBuffer new_epoch_chain_key) {
  // Reject non-monotonic epoch transitions (rollback protection) and wrong key lengths.
  if (new_epoch <= epoch_ || new_epoch_chain_key.size() != 32) {
    return false;
  }
  // Destroy the prior epoch's chain key before installing the new epoch root.
  chain_key_.wipe();
  epoch_ = new_epoch;
  chain_step_ = 0;
  chain_key_ = std::move(new_epoch_chain_key);
  return true;
}

std::optional<shared::crypto::DualKeyEnvelope> TrackAEpochState::seal_message(
    const std::string& message_id,
    uint32_t audit_key_version,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> tak_x25519_public_key) {
  // Consume the next sender-chain wrap key for this message.
  auto wrap_key = next_message_wrap_key();
  if (!wrap_key.has_value()) {
    return std::nullopt;
  }
  // Bind chat, message, epoch, and audit key version into the DualKeyEnvelope context.
  shared::crypto::DualKeyEnvelopeContext ctx;
  ctx.chat_id = chat_id_;
  ctx.message_id = message_id;
  ctx.epoch = epoch_;
  ctx.audit_key_version = audit_key_version;
  return shared::crypto::seal_dual_key_envelope(ctx, plaintext, wrap_key->span(),
                                                tak_x25519_public_key);
}

std::optional<shared::crypto::DualKeyEnvelope> TrackAEpochState::seal_message(
    const std::string& message_id,
    uint32_t audit_key_version,
    std::span<const uint8_t> plaintext,
    const shared::crypto::AuditPolicyConfig& audit_policy) {
  // Advance the sender chain once for this message; the returned wrap_key wipes
  // itself automatically when it leaves scope after sealing.
  auto wrap_key = next_message_wrap_key();
  if (!wrap_key.has_value()) {
    return std::nullopt;
  }
  // Bind chat, message, epoch, and audit policy version into the envelope AAD
  // so neither the server nor a rogue peer can replay ciphertext across chats/epochs.
  shared::crypto::DualKeyEnvelopeContext ctx;
  ctx.chat_id = chat_id_;
  ctx.message_id = message_id;
  ctx.epoch = epoch_;
  ctx.audit_key_version = audit_key_version;
  return shared::crypto::seal_dual_key_envelope(ctx, plaintext, wrap_key->span(), audit_policy);
}

}  // namespace teleneko::client::crypto
