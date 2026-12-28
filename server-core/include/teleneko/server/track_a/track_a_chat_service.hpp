#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"

namespace teleneko::server::track_a {

// Orchestrates Track A (c_<uuidv7>) domain logic:
//   - Strict c_<uuidv7> validation (rejects s_<uuidv7> with TrackViolation)
//   - RBAC & guest restriction enforcement
//   - Member kick/leave -> epoch + 1 rotation
//   - Admin recall -> atomic messages_retained isolation + immutable audit_logs
//   - Retention policy enforcement (effective_cutoff_ms & 410 Gone)
//   - Signed segmented Merkle checkpoint generation
class TrackAChatService {
 public:
  TrackAChatService(storage::ITrackAStore& store,
                    shared::crypto::Ed25519KeyPair server_checkpoint_key);

  storage::StorageResult<uint64_t> send_message(const storage::TrackAMessageRecord& msg,
                                                int64_t now_ms);

  storage::StorageResult<storage::SyncPageResult> sync_messages(
      std::string_view chat_id,
      std::string_view requester_principal_id,
      uint64_t after_chat_seq,
      uint32_t limit,
      int64_t now_ms);

  storage::StorageResult<storage::RecallEventRecord> recall_message(
      std::string_view chat_id,
      std::string_view target_message_id,
      std::string_view actor_user_id,
      uint32_t reason_code,
      int64_t now_ms);

  storage::StorageResult<uint64_t> kick_member_and_rotate_epoch(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view target_principal_id,
      int64_t now_ms);

  // Verifies an Ed25519 signature against an active (non-revoked) registered device's signing key.
  storage::StorageStatus verify_device_signature(
      std::string_view user_id,
      std::string_view device_id,
      std::span<const uint8_t> message,
      std::span<const uint8_t> signature);

  storage::StorageResult<storage::MerkleCheckpointRecord> create_signed_checkpoint(
      std::string_view chat_id,
      uint64_t range_start_seq,
      uint64_t range_end_seq,
      const std::vector<std::array<uint8_t, 32>>& leaf_hashes,
      int64_t now_ms);

  storage::StorageStatus record_audit_event(std::string_view actor_id,
                                            std::string_view actor_kind,
                                            std::string_view action_type,
                                            std::optional<std::string> target_chat_id,
                                            std::optional<std::string> target_entity_id,
                                            std::string metadata_json,
                                            int64_t now_ms);

  const std::array<uint8_t, 32>& checkpoint_public_key() const noexcept {
    return server_checkpoint_key_.public_key;
  }

 private:
  storage::ITrackAStore& store_;
  shared::crypto::Ed25519KeyPair server_checkpoint_key_;
  std::array<uint8_t, 32> last_audit_hash_{};
};

}  // namespace teleneko::server::track_a
