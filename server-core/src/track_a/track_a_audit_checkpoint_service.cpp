/**
 * @file track_a_audit_checkpoint_service.cpp
 * @brief Track A signed Merkle checkpoints, device Ed25519 verification, checkpoint
 *        signing-key rotation, and hash-chained `audit_logs` persistence.
 *
 * Architectural role:
 *   Implements the cryptographic tamper-evidence and accountability methods of
 *   `TrackAChatService`:
 *     - Authorized retrieval and signed generation of per-chat Merkle checkpoints
 *       chained via `prev_checkpoint_hash`.
 *     - Forward-chained Ed25519 checkpoint signing-key rotation certificates.
 *     - Active-device Ed25519 signature verification for client-signed operations.
 *     - Process-wide SHA-256 hash-chained `audit_logs` recording.
 *
 * Concurrency and locking:
 *   - `record_audit_event()` holds `audit_chain_mutex_` across lazy tip hydration,
 *     canonical SHA-256 link hashing, DB insertion, and in-memory tip advancement
 *     so concurrent worker threads cannot fork the hash chain.
 *   - `rotate_checkpoint_signing_key()` writes the signed rotation certificate to
 *     storage before swapping `server_checkpoint_key_` and then calls
 *     `record_audit_event()` (acquiring `audit_chain_mutex_` after persistence).
 *
 * Security invariants:
 *   - Strict Track A prefix enforcement (`c_<uuidv7>`) on checkpoint queries.
 *   - Every signed payload and hash-chain link uses a domain-separated
 *     `CanonicalSerializer` tag (`teleneko.v1.merkle.ckpt`, `teleneko.v1.audit.log`)
 *     to prevent cross-domain signature/hash replay.
 *   - Revoked devices are immediately rejected with `DeviceRevoked`.
 *   - `last_audit_hash_` advances only after `store_.append_audit_log()` succeeds,
 *     preventing a failed DB write from poisoning subsequent chain links.
 */

#include "teleneko/server/track_a/track_a_chat_service.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <unordered_set>

#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::server::track_a {

using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::CanonicalSerializer;
using shared::protocol::ProtocolErrorCode;

// Returns the latest signed Merkle checkpoint for a Track A chat (`c_<uuidv7>`).
// Requires the requester to be an active member of the target chat.
storage::StorageResult<storage::MerkleCheckpointRecord> TrackAChatService::fetch_latest_checkpoint(
    std::string_view chat_id,
    std::string_view requester_principal_id) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        ProtocolErrorCode::TrackViolation, "Track A checkpoint fetch requires c_<uuidv7>");
  }
  const auto member = store_.find_chat_member(chat_id, requester_principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        ProtocolErrorCode::Forbidden, "requester is not an active chat member");
  }
  const auto res = store_.latest_checkpoint(chat_id);
  if (!res.ok()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        res.status.code, res.status.message);
  }
  if (!res.value->has_value()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        ProtocolErrorCode::NotFound, "no checkpoint found for chat");
  }
  return storage::StorageResult<storage::MerkleCheckpointRecord>::success(**res.value);
}

// Verifies an Ed25519 signature against the user's currently active (non-revoked)
// device registry. Distinguishes bad signatures from missing/revoked devices.
storage::StorageStatus TrackAChatService::verify_device_signature(
    std::string_view user_id,
    std::string_view device_id,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature) {
  const auto devs = store_.list_active_devices(user_id);
  if (!devs.ok()) {
    return devs.status;
  }
  for (const auto& d : *devs.value) {
    if (d.device_id == device_id) {
      if (!shared::crypto::ed25519_verify(message, signature, d.sign_ed25519_pub)) {
        return storage::StorageStatus::error(
            ProtocolErrorCode::InvalidSignature, "device Ed25519 signature verification failed");
      }
      return storage::StorageStatus::success();
    }
  }
  return storage::StorageStatus::error(
      ProtocolErrorCode::DeviceRevoked, "device is revoked or not registered");
}

// Computes a Merkle root over `leaf_hashes`, links it to the chat's previous
// checkpoint hash, signs the canonical checkpoint payload with `server_checkpoint_key_`,
// and persists the resulting checkpoint record.
storage::StorageResult<storage::MerkleCheckpointRecord> TrackAChatService::create_signed_checkpoint(
    std::string_view chat_id,
    uint64_t range_start_seq,
    uint64_t range_end_seq,
    const std::vector<std::array<uint8_t, 32>>& leaf_hashes,
    int64_t now_ms) {
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        chat.status.code, chat.status.message);
  }
  const auto prev = store_.latest_checkpoint(chat_id);
  if (!prev.ok()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        prev.status.code, prev.status.message);
  }

  storage::MerkleCheckpointRecord ckpt;
  ckpt.checkpoint_id = PrefixedUuidV7::generate(EntityPrefix::Checkpoint).str();
  ckpt.chat_id = std::string(chat_id);
  ckpt.checkpoint_seq = prev.value->has_value() ? ((*prev.value)->checkpoint_seq + 1) : 1;
  ckpt.epoch = chat.value->current_epoch;
  ckpt.range_start_seq = range_start_seq;
  ckpt.range_end_seq = range_end_seq;
  ckpt.created_at_ms = now_ms;

  // Chain to the preceding checkpoint hash (all zeros for checkpoint_seq == 1).
  if (prev.value->has_value()) {
    CanonicalSerializer prev_ser("teleneko.v1.merkle.ckpt");
    prev_ser.write_string((*prev.value)->chat_id);
    prev_ser.write_u64((*prev.value)->checkpoint_seq);
    prev_ser.write_fixed_bytes((*prev.value)->merkle_root);
    ckpt.prev_checkpoint_hash = shared::crypto::sha256_digest(prev_ser.span());
  }

  ckpt.merkle_root = shared::crypto::MerkleHashTree::compute_root(leaf_hashes);

  // Domain-separated canonical payload signed by the server's active Ed25519 checkpoint key.
  CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
  ser.write_string(ckpt.chat_id);
  ser.write_u64(ckpt.checkpoint_seq);
  ser.write_u64(ckpt.epoch);
  ser.write_u64(ckpt.range_start_seq);
  ser.write_u64(ckpt.range_end_seq);
  ser.write_fixed_bytes(ckpt.prev_checkpoint_hash);
  ser.write_fixed_bytes(ckpt.merkle_root);
  ser.write_i64(ckpt.created_at_ms);

  const auto sig = shared::crypto::ed25519_sign(ser.span(), server_checkpoint_key_.secret_key);
  if (!sig.has_value()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(
        ProtocolErrorCode::InternalError, "checkpoint signing failed");
  }
  ckpt.server_sig = *sig;

  if (auto st = store_.append_checkpoint(ckpt); !st.ok()) {
    return storage::StorageResult<storage::MerkleCheckpointRecord>::failure(st.code, st.message);
  }
  return storage::StorageResult<storage::MerkleCheckpointRecord>::success(std::move(ckpt));
}

// Rotates the server's Ed25519 checkpoint signing key by certifying the new public key
// under the outgoing key, persisting the rotation certificate first, and only then
// activating the new keypair in memory and recording an audit trail entry.
storage::StorageResult<shared::crypto::CheckpointKeyRotationCert>
TrackAChatService::rotate_checkpoint_signing_key(shared::crypto::Ed25519KeyPair new_keypair,
                                                 uint32_t new_key_version,
                                                 int64_t now_ms) {
  const auto cert = shared::crypto::sign_checkpoint_key_rotation(
      server_checkpoint_key_, new_keypair.public_key, new_key_version, now_ms);
  if (!cert.has_value()) {
    return storage::StorageResult<shared::crypto::CheckpointKeyRotationCert>::failure(
        ProtocolErrorCode::InvalidIdentifier,
        "invalid checkpoint key rotation parameters (key_version >= 2 and distinct key required)");
  }
  // Persist before swapping in-memory key so storage failures cannot leave an unanchored key active.
  if (auto st = store_.append_checkpoint_key_rotation(*cert, now_ms); !st.ok()) {
    return storage::StorageResult<shared::crypto::CheckpointKeyRotationCert>::failure(
        st.code, st.message);
  }
  server_checkpoint_key_ = std::move(new_keypair);
  (void)record_audit_event(
      "system", "system", "SERVER_CHECKPOINT_KEY_ROTATED", std::nullopt, std::nullopt,
      "{\"key_version\":" + std::to_string(new_key_version) + "}", now_ms);
  return storage::StorageResult<shared::crypto::CheckpointKeyRotationCert>::success(*cert);
}

// Appends a tamper-evident entry to `audit_logs`, linking `prev_log_hash` to the
// immediately preceding persisted entry hash under `audit_chain_mutex_`.
storage::StorageStatus TrackAChatService::record_audit_event(
    std::string_view actor_id,
    std::string_view actor_kind,
    std::string_view action_type,
    std::optional<std::string> target_chat_id,
    std::optional<std::string> target_entity_id,
    std::string metadata_json,
    int64_t now_ms) {
  // Serialize hash-chain tip calculation and persistence across concurrent threads,
  // seeding once from the persisted DB tip so cross-process CLI + server writes
  // form a single unbroken SHA-256 chain without being perturbed by non-monotonic timestamps.
  std::lock_guard<std::mutex> lock(audit_chain_mutex_);
  if (!audit_chain_tip_loaded_) {
    if (const auto tip = store_.list_audit_logs(1); tip.ok() && !tip.value->empty()) {
      last_audit_hash_ = tip.value->front().entry_hash;
    }
    audit_chain_tip_loaded_ = true;
  }
  storage::AuditLogRecord rec;
  rec.audit_id = PrefixedUuidV7::generate(EntityPrefix::AuditLog).str();
  rec.actor_id = std::string(actor_id);
  rec.actor_kind = std::string(actor_kind);
  rec.action_type = std::string(action_type);
  rec.target_chat_id = std::move(target_chat_id);
  rec.target_entity_id = std::move(target_entity_id);
  rec.metadata_json = std::move(metadata_json);
  rec.prev_log_hash = last_audit_hash_;
  rec.created_at_ms = now_ms;

  // Compute SHA-256 hash-chain link over canonical audit fields.
  CanonicalSerializer ser("teleneko.v1.audit.log");
  ser.write_string(rec.audit_id);
  ser.write_string(rec.actor_id);
  ser.write_string(rec.actor_kind);
  ser.write_string(rec.action_type);
  ser.write_string(rec.target_chat_id.value_or(""));
  ser.write_string(rec.target_entity_id.value_or(""));
  ser.write_string(rec.metadata_json);
  ser.write_fixed_bytes(rec.prev_log_hash);
  ser.write_i64(rec.created_at_ms);
  rec.entry_hash = shared::crypto::sha256_digest(ser.span());

  auto st = store_.append_audit_log(rec);
  // Advance the cached chain tip only if persistence succeeded to avoid forking on DB errors.
  if (st.ok()) {
    last_audit_hash_ = rec.entry_hash;
  }
  return st;
}

}  // namespace teleneko::server::track_a