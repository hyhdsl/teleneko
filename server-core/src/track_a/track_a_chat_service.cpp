#include "teleneko/server/track_a/track_a_chat_service.hpp"

#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::server::track_a {

using shared::identity::EntityPrefix;
using shared::identity::PermissionBit;
using shared::identity::PrefixedUuidV7;
using shared::identity::has_permission;
using shared::identity::role_to_string;
using shared::protocol::CanonicalSerializer;
using shared::protocol::ProtocolErrorCode;

TrackAChatService::TrackAChatService(storage::ITrackAStore& store,
                                     shared::crypto::Ed25519KeyPair server_checkpoint_key)
    : store_(store), server_checkpoint_key_(std::move(server_checkpoint_key)) {}

storage::StorageResult<uint64_t> TrackAChatService::send_message(
    const storage::TrackAMessageRecord& msg,
    int64_t now_ms) {
  // Hard Track A isolation: reject any non-c_<uuidv7> chat ID (e.g. s_<uuidv7>).
  const auto parsed_chat = PrefixedUuidV7::parse(msg.chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::TrackViolation, "Track A service requires c_<uuidv7> chat_id");
  }

  const auto member = store_.find_chat_member(msg.chat_id, msg.sender_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::SendMessage)) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "sender is not an active member with SendMessage permission");
  }

  auto seq_res = store_.append_message(msg);
  if (!seq_res.ok()) {
    return seq_res;
  }

  for (const auto& sha : msg.media_sha256_refs) {
    (void)store_.attach_media_ref(msg.chat_id, msg.message_id, sha, msg.epoch, now_ms);
  }
  return seq_res;
}

storage::StorageResult<storage::SyncPageResult> TrackAChatService::sync_messages(
    std::string_view chat_id,
    std::string_view requester_principal_id,
    uint64_t after_chat_seq,
    uint32_t limit,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::SyncPageResult>::failure(
        ProtocolErrorCode::TrackViolation, "Track A sync requires c_<uuidv7>");
  }

  const auto member = store_.find_chat_member(chat_id, requester_principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<storage::SyncPageResult>::failure(
        ProtocolErrorCode::Forbidden, "requester is not an active chat member");
  }

  const auto chat = store_.find_chat(chat_id);
  const auto pol = store_.get_policy();
  if (!chat.ok() || !pol.ok()) {
    return storage::StorageResult<storage::SyncPageResult>::failure(
        ProtocolErrorCode::NotFound, "chat or server policy not found");
  }

  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  const int64_t cutoff_ms = policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
      now_ms, cfg, chat.value->retention_days_override);

  return store_.fetch_sync_page(chat_id, after_chat_seq, cutoff_ms, limit);
}

storage::StorageResult<storage::RecallEventRecord> TrackAChatService::recall_message(
    std::string_view chat_id,
    std::string_view target_message_id,
    std::string_view actor_user_id,
    uint32_t reason_code,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  const auto parsed_actor = PrefixedUuidV7::parse(actor_user_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::TrackViolation, "recall requires c_<uuidv7>");
  }
  if (!parsed_actor.has_value() || !parsed_actor->is_registered_user()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::Forbidden, "guests cannot perform administrative recall");
  }

  const auto member = store_.find_chat_member(chat_id, actor_user_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::RecallAnyMessage)) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks RecallAnyMessage permission");
  }

  storage::RecallEventRecord rec;
  rec.recall_event_id = PrefixedUuidV7::generate(EntityPrefix::Recall).str();
  rec.chat_id = std::string(chat_id);
  rec.target_message_id = std::string(target_message_id);
  rec.actor_id = std::string(actor_user_id);
  rec.actor_role = std::string(role_to_string(member.value->role));
  rec.reason_code = reason_code;
  rec.recalled_at_ms = now_ms;

  CanonicalSerializer ser("teleneko.v1.track_a.recall");
  ser.write_string(rec.chat_id);
  ser.write_string(rec.recall_event_id);
  ser.write_string(rec.target_message_id);
  ser.write_string(rec.actor_id);
  ser.write_u32(rec.reason_code);
  ser.write_i64(rec.recalled_at_ms);

  const auto sig = shared::crypto::ed25519_sign(ser.span(), server_checkpoint_key_.secret_key);
  if (!sig.has_value()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::InternalError, "failed to sign recall tombstone");
  }
  rec.tombstone_sig = *sig;
  const auto digest = shared::crypto::sha256_digest(ser.span());
  rec.tombstone_leaf_hash = shared::crypto::MerkleHashTree::compute_leaf_hash(
      rec.chat_id, 0, shared::crypto::MerkleLeafKind::TrackARecallTombstone,
      rec.recall_event_id, digest, rec.tombstone_sig);

  const auto st = store_.recall_message_atomic(rec);
  if (!st.ok()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(st.code, st.message);
  }

  (void)record_audit_event(actor_user_id, "admin", "TRACK_A_MESSAGE_RECALL",
                           std::string(chat_id), std::string(target_message_id),
                           "{\"recall_event_id\":\"" + rec.recall_event_id + "\"}", now_ms);
  return storage::StorageResult<storage::RecallEventRecord>::success(std::move(rec));
}

storage::StorageResult<uint64_t> TrackAChatService::kick_member_and_rotate_epoch(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view target_principal_id,
    int64_t now_ms) {
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::KickMembers)) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks KickMembers permission");
  }

  auto target = store_.find_chat_member(chat_id, target_principal_id);
  if (!target.ok()) {
    return storage::StorageResult<uint64_t>::failure(ProtocolErrorCode::NotFound, "target not in chat");
  }
  target.value->join_state = "kicked";
  target.value->updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(*target.value); !st.ok()) {
    return storage::StorageResult<uint64_t>::failure(st.code, st.message);
  }

  auto new_epoch = store_.increment_chat_epoch(chat_id);
  if (new_epoch.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_MEMBER_KICK_EPOCH_ROTATE",
                             std::string(chat_id), std::string(target_principal_id),
                             "{\"new_epoch\":" + std::to_string(*new_epoch.value) + "}", now_ms);
  }
  return new_epoch;
}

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

  if (prev.value->has_value()) {
    CanonicalSerializer prev_ser("teleneko.v1.merkle.ckpt");
    prev_ser.write_string((*prev.value)->chat_id);
    prev_ser.write_u64((*prev.value)->checkpoint_seq);
    prev_ser.write_fixed_bytes((*prev.value)->merkle_root);
    ckpt.prev_checkpoint_hash = shared::crypto::sha256_digest(prev_ser.span());
  }

  ckpt.merkle_root = shared::crypto::MerkleHashTree::compute_root(leaf_hashes);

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

storage::StorageStatus TrackAChatService::record_audit_event(
    std::string_view actor_id,
    std::string_view actor_kind,
    std::string_view action_type,
    std::optional<std::string> target_chat_id,
    std::optional<std::string> target_entity_id,
    std::string metadata_json,
    int64_t now_ms) {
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
  last_audit_hash_ = rec.entry_hash;

  return store_.append_audit_log(rec);
}

}  // namespace teleneko::server::track_a
