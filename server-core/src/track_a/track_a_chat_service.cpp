/**
 * @file track_a_chat_service.cpp
 * @brief Implementation of Track A (`c_<uuidv7>`) messaging, sync, recall, epoch rotation, and Merkle checkpoints.
 *
 * Enforces Ed25519 sender signature verification, RBAC permission masks, per-chat
 * retention cutoffs, X25519 epoch key distribution on member kick, atomic recall
 * sealing into `messages_retained`, and hash-chained `audit_logs`.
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
using shared::identity::PermissionBit;
using shared::identity::PrefixedUuidV7;
using shared::identity::has_permission;
using shared::identity::role_to_string;
using shared::protocol::CanonicalSerializer;
using shared::protocol::ProtocolErrorCode;

TrackAChatService::TrackAChatService(storage::ITrackAStore& store,
                                     shared::crypto::Ed25519KeyPair server_checkpoint_key)
    : store_(store), server_checkpoint_key_(std::move(server_checkpoint_key)) {
  // Restore tamper-evident audit hash-chain tip from persistent storage so
  // restarts never reset prev_log_hash back to all-zeros.
  const auto latest_audit = store_.list_audit_logs(1);
  if (latest_audit.ok() && !latest_audit.value->empty()) {
    last_audit_hash_ = latest_audit.value->front().entry_hash;
  }
}

storage::StorageResult<uint64_t> TrackAChatService::send_message(
    const storage::TrackAMessageRecord& msg,
    int64_t now_ms,
    std::array<uint8_t, 32>* out_leaf_hash,
    uint64_t* out_reply_to_chat_seq) {
  if (out_reply_to_chat_seq != nullptr) {
    *out_reply_to_chat_seq = 0U;
  }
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
  if (member.value->muted_until_ms > now_ms) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "member is currently muted in this chat");
  }

  // Enforce user-block isolation on 1:1 direct chats, per-chat slow mode, and L2 media upload policy.
  std::optional<storage::ChatRecord> cached_chat_meta;
  {
    const auto chat_meta = store_.find_chat(msg.chat_id);
    if (chat_meta.ok()) {
      cached_chat_meta = *chat_meta.value;
    }
    if (cached_chat_meta.has_value() && !cached_chat_meta->allow_media_upload &&
        !msg.media_sha256_refs.empty()) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "media uploads are disabled by chat policy");
    }
    if (cached_chat_meta.has_value() && cached_chat_meta->chat_type != "direct" &&
        cached_chat_meta->slow_mode_max_msgs_per_min > 0 &&
        !has_permission(member.value->permission_mask, PermissionBit::KickMembers)) {
      const auto recent = store_.count_recent_messages_by_sender(
          msg.chat_id, msg.sender_id, now_ms - 60'000LL);
      if (!recent.ok()) {
        return storage::StorageResult<uint64_t>::failure(recent.status.code, recent.status.message);
      }
      if (*recent.value >= cached_chat_meta->slow_mode_max_msgs_per_min) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::RateLimited, "chat slow mode rate limit exceeded");
      }
    }
    if (cached_chat_meta.has_value() && cached_chat_meta->chat_type == "direct") {
      const auto members = store_.list_active_chat_members(msg.chat_id);
      if (members.ok()) {
        for (const auto& peer : *members.value) {
          if (peer.principal_id == msg.sender_id) continue;
          const auto blk1 = store_.is_user_blocked(peer.principal_id, msg.sender_id);
          const auto blk2 = store_.is_user_blocked(msg.sender_id, peer.principal_id);
          if ((blk1.ok() && *blk1.value) || (blk2.ok() && *blk2.value)) {
            return storage::StorageResult<uint64_t>::failure(
                ProtocolErrorCode::Forbidden, "cannot send direct message due to user block");
          }
        }
      }
    }
  }

  // Enforce Ed25519 sender signature verification over Canonical("teleneko.v1.track_a.msg").
  const auto parsed_sender = PrefixedUuidV7::parse(msg.sender_id);
  if (!parsed_sender.has_value()) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid sender_id format");
  }

  std::array<uint8_t, 32> signer_pub{};
  if (parsed_sender->is_registered_user()) {
    if (!msg.sender_device_id.empty()) {
      const auto devs = store_.list_active_devices(msg.sender_id);
      bool found = false;
      if (devs.ok()) {
        for (const auto& d : *devs.value) {
          if (d.device_id == msg.sender_device_id) {
            signer_pub = d.sign_ed25519_pub;
            found = true;
            break;
          }
        }
      }
      if (!found) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::DeviceRevoked, "sender device is revoked or not registered");
      }
    } else {
      const auto user = store_.find_user_by_id(msg.sender_id);
      if (!user.ok() || user.value->status != "active") {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::AuthenticationFailed, "sender user account not active");
      }
      signer_pub = user.value->identity_ed25519_pub;
    }
  } else if (parsed_sender->is_guest()) {
    const auto guest = store_.find_valid_guest(msg.sender_id, now_ms);
    if (!guest.ok()) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::GuestLeaseExpired, "guest lease expired or revoked");
    }
    signer_pub = guest.value->ephemeral_ed25519_pub;
  } else {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::InvalidIdentifier, "unsupported sender principal type");
  }

  // Verify canonical Ed25519 signature before persisting, then attach any CAS media references.
  const auto canonical_msg = shared::crypto::canonical_track_a_message_payload(
      msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
      msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
      msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version,
      msg.media_sha256_refs);
  if (!shared::crypto::ed25519_verify(canonical_msg, msg.sig_sender, signer_pub)) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::InvalidSignature, "Track A message Ed25519 sig_sender verification failed");
  }

  // Validate optional quoted/replied-to message exists in the exact same Track A chat.
  if (msg.reply_to_message_id.has_value() && !msg.reply_to_message_id->empty()) {
    const auto parsed_reply = PrefixedUuidV7::parse(*msg.reply_to_message_id);
    if (!parsed_reply.has_value() || parsed_reply->prefix() != EntityPrefix::Message) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::InvalidIdentifier, "reply_to_message_id must be a valid m_<uuidv7>");
    }
    const auto target_msg = store_.find_message_sender(msg.chat_id, *msg.reply_to_message_id);
    if (!target_msg.ok()) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::NotFound,
          "quoted reply_to_message_id not found or already recalled in this chat");
    }
    if (out_reply_to_chat_seq != nullptr) {
      *out_reply_to_chat_seq = target_msg.value->chat_seq;
    }
  }

  // Validate @mentions and @all: strictly group/channel/room only (forbidden in direct chats),
  // deduplicate mentioned principal IDs preserving order, and enforce per-user per-group
  // daily quota for @all.
  std::vector<std::string> dedup_mentions;
  if (!msg.mentioned_principal_ids.empty() || msg.mention_all) {
    const auto chat_res = store_.find_chat(msg.chat_id);
    if (!chat_res.ok()) {
      return storage::StorageResult<uint64_t>::failure(chat_res.status.code, chat_res.status.message);
    }
    if (chat_res.value->chat_type == "direct") {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "mentions and @all are only allowed in group chats");
    }
    if (msg.mentioned_principal_ids.size() > 64U) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::InvalidIdentifier, "mentioned_principal_ids exceeds maximum of 64");
    }
    std::unordered_set<std::string> seen_mentions;
    dedup_mentions.reserve(msg.mentioned_principal_ids.size());
    for (const auto& pid : msg.mentioned_principal_ids) {
      const auto parsed_pid = PrefixedUuidV7::parse(pid);
      if (!parsed_pid.has_value()) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::InvalidIdentifier, "invalid mentioned principal_id");
      }
      if (parsed_pid->is_track_b_session()) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::TrackViolation, "Track B session IDs cannot be mentioned in Track A");
      }
      if (!parsed_pid->is_registered_user() && !parsed_pid->is_guest()) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::InvalidIdentifier, "mentioned principal_id must be u_* or g_*");
      }
      if (seen_mentions.insert(pid).second) {
        dedup_mentions.push_back(pid);
      }
    }
    if (msg.mention_all) {
      if (!parsed_sender->is_registered_user()) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::Forbidden, "guests cannot use @all mentions");
      }
      const auto pol = store_.get_policy();
      const uint32_t l1_limit = pol.ok() ? pol.value->mention_all_daily_limit : 0U;
      // L2 per-chat @all override is strictly bounded by L1 ceiling (`min(L2, L1)`).
      const uint32_t daily_limit =
          (cached_chat_meta.has_value() &&
           cached_chat_meta->mention_all_daily_limit_override.has_value())
              ? std::min(*cached_chat_meta->mention_all_daily_limit_override, l1_limit)
              : l1_limit;
      if (daily_limit == 0U) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::Forbidden, "@all mentions are disabled by chat or server policy");
      }
      constexpr int64_t kMsPerDay = 86400000LL;
      const int64_t utc_day_index = now_ms / kMsPerDay;
      const auto q_st = store_.consume_mention_all_quota_atomic(
          msg.chat_id, msg.sender_id, utc_day_index, daily_limit, now_ms);
      if (!q_st.ok()) {
        return storage::StorageResult<uint64_t>::failure(q_st.code, q_st.message);
      }
    }
  }

  // Auto-populate Merkle leaf hash deterministically when caller leaves it all-zero.
  storage::TrackAMessageRecord persisted_msg = msg;
  if (!dedup_mentions.empty()) {
    persisted_msg.mentioned_principal_ids = std::move(dedup_mentions);
  }
  const bool leaf_is_zero = std::all_of(
      persisted_msg.merkle_leaf_hash.begin(), persisted_msg.merkle_leaf_hash.end(),
      [](uint8_t b) { return b == 0; });
  if (leaf_is_zero) {
    const auto canonical_digest = shared::crypto::sha256_digest(canonical_msg);
    persisted_msg.merkle_leaf_hash = shared::crypto::MerkleHashTree::compute_leaf_hash(
        persisted_msg.chat_id, 0, shared::crypto::MerkleLeafKind::TrackAMessage,
        persisted_msg.message_id, canonical_digest, persisted_msg.sig_sender);
  }

  auto seq_res = store_.append_message(persisted_msg);
  if (!seq_res.ok()) {
    return seq_res;
  }
  if (out_leaf_hash != nullptr) {
    *out_leaf_hash = persisted_msg.merkle_leaf_hash;
  }

  for (const auto& sha : persisted_msg.media_sha256_refs) {
    (void)store_.attach_media_ref(persisted_msg.chat_id, persisted_msg.message_id, sha,
                                  persisted_msg.epoch, now_ms);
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

  // Compute effective retention cutoff (clamped by global max_retention_days) so
  // expired messages are never returned during pagination (HTTP 410 Gone semantics).
  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  const int64_t cutoff_ms = policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
      now_ms, cfg, chat.value->retention_days_override);

  return store_.fetch_sync_page(chat_id, after_chat_seq, cutoff_ms, limit);
}

storage::StorageResult<int64_t> TrackAChatService::authorize_active_member_and_cutoff(
    std::string_view chat_id,
    std::string_view requester_principal_id,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::TrackViolation, "Track A media download requires c_<uuidv7>");
  }
  const auto member = store_.find_chat_member(chat_id, requester_principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::Forbidden, "requester is not an active chat member");
  }
  const auto chat = store_.find_chat(chat_id);
  const auto pol = store_.get_policy();
  if (!chat.ok() || !pol.ok()) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::NotFound, "chat or server policy not found");
  }
  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  return storage::StorageResult<int64_t>::success(
      policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
          now_ms, cfg, chat.value->retention_days_override));
}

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
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor is not an active chat member");
  }

  // Authorize either administrative RecallAnyMessage (unrestricted window)
  // OR normal member self-recall of own active message within `self_recall_window_sec`.
  const bool is_mod_recall =
      has_permission(member.value->permission_mask, PermissionBit::RecallAnyMessage);
  if (!is_mod_recall) {
    const auto msg_owner = store_.find_message_sender(chat_id, target_message_id);
    if (!msg_owner.ok()) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          msg_owner.status.code, msg_owner.status.message);
    }
    if (msg_owner.value->sender_id != actor_user_id) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          ProtocolErrorCode::Forbidden, "actor lacks RecallAnyMessage permission");
    }
    const auto pol = store_.get_policy();
    const uint32_t window_sec = pol.ok() ? pol.value->self_recall_window_sec : 120U;
    if (window_sec == 0U) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          ProtocolErrorCode::Forbidden, "member self-recall is disabled by server policy");
    }
    const int64_t age_ms = now_ms - msg_owner.value->created_at_ms;
    if (age_ms > static_cast<int64_t>(window_sec) * 1000LL) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          ProtocolErrorCode::Forbidden, "self-recall time window expired");
    }
  }

  storage::RecallEventRecord rec;
  rec.recall_event_id = PrefixedUuidV7::generate(EntityPrefix::Recall).str();
  rec.chat_id = std::string(chat_id);
  rec.target_message_id = std::string(target_message_id);
  rec.actor_id = std::string(actor_user_id);
  rec.actor_role = std::string(role_to_string(member.value->role));
  rec.reason_code = reason_code;
  rec.recalled_at_ms = now_ms;

  // Build canonical recall tombstone, sign with server checkpoint key, and compute Merkle leaf.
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

  // Atomically copy ciphertext to messages_retained, scrub live message, and insert tombstone.
  const auto st = store_.recall_message_atomic(rec);
  if (!st.ok()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(st.code, st.message);
  }

  // Record immutable audit trail entry for administrative or self-initiated recall.
  (void)record_audit_event(actor_user_id, is_mod_recall ? "admin" : "user", "TRACK_A_MESSAGE_RECALL",
                           std::string(chat_id), std::string(target_message_id),
                           "{\"recall_event_id\":\"" + rec.recall_event_id + "\"}", now_ms);
  return storage::StorageResult<storage::RecallEventRecord>::success(std::move(rec));
}

storage::StorageResult<std::vector<storage::ChatSummaryRecord>>
TrackAChatService::list_chats_for_principal(std::string_view principal_id) {
  return store_.list_chats_for_principal(principal_id);
}

storage::StorageResult<std::vector<storage::ChatMemberRecord>>
TrackAChatService::list_chat_members(std::string_view chat_id,
                                     std::string_view requester_principal_id) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<std::vector<storage::ChatMemberRecord>>::failure(
        ProtocolErrorCode::TrackViolation, "Track A member list requires c_<uuidv7>");
  }
  const auto member = store_.find_chat_member(chat_id, requester_principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<std::vector<storage::ChatMemberRecord>>::failure(
        ProtocolErrorCode::Forbidden, "requester is not an active chat member");
  }
  return store_.list_active_chat_members(chat_id);
}

storage::StorageResult<storage::ChatSummaryRecord> TrackAChatService::create_chat_online(
    std::string_view creator_user_id,
    std::string_view chat_type,
    std::string_view title,
    const std::vector<std::string>& initial_member_ids,
    int64_t now_ms,
    bool* out_already_existed) {
  if (out_already_existed != nullptr) {
    *out_already_existed = false;
  }
  const auto parsed_creator = PrefixedUuidV7::parse(creator_user_id);
  if (!parsed_creator.has_value() || !parsed_creator->is_registered_user()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::Forbidden, "only registered users can create Track A chats");
  }
  if (title.empty() ||
      (chat_type != "direct" && chat_type != "group" &&
       chat_type != "public_channel" && chat_type != "private_room")) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid chat_type or empty title");
  }

  // Deduplicate 1:1 direct chats: reuse an existing active 2-member direct chat if present.
  if (chat_type == "direct") {
    std::vector<std::string> peers;
    for (const auto& mid : initial_member_ids) {
      if (mid == creator_user_id) continue;
      if (std::find(peers.begin(), peers.end(), mid) == peers.end()) {
        peers.push_back(mid);
      }
    }
    if (peers.size() == 1U) {
      // Reject direct chat creation/reuse when either peer has blocked the other.
      const auto blk1 = store_.is_user_blocked(peers[0], creator_user_id);
      const auto blk2 = store_.is_user_blocked(creator_user_id, peers[0]);
      if ((blk1.ok() && *blk1.value) || (blk2.ok() && *blk2.value)) {
        return storage::StorageResult<storage::ChatSummaryRecord>::failure(
            ProtocolErrorCode::Forbidden, "cannot open direct chat due to user block");
      }
      const auto existing_chats = store_.list_chats_for_principal(creator_user_id);
      if (existing_chats.ok()) {
        for (const auto& summary : *existing_chats.value) {
          if (summary.chat.chat_type != "direct") continue;
          const auto members = store_.list_active_chat_members(summary.chat.chat_id);
          if (!members.ok() || members.value->size() != 2U) continue;
          bool has_creator = false;
          bool has_peer = false;
          for (const auto& m : *members.value) {
            if (m.principal_id == creator_user_id) has_creator = true;
            if (m.principal_id == peers[0]) has_peer = true;
          }
          if (has_creator && has_peer) {
            if (out_already_existed != nullptr) {
              *out_already_existed = true;
            }
            return storage::StorageResult<storage::ChatSummaryRecord>::success(summary);
          }
        }
      }
    }
  }

  storage::ChatRecord chat;
  chat.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  chat.chat_type = std::string(chat_type);
  chat.title = std::string(title);
  chat.current_epoch = 1;
  chat.created_at_ms = now_ms;
  if (auto st = store_.create_chat(chat); !st.ok()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(st.code, st.message);
  }

  // Generate epoch 1 symmetric group key and seal it to each active member's devices.
  const auto epoch_key =
      shared::crypto::SecureByteBuffer::random(shared::crypto::EpochKeyDistributor::kEpochKeyBytes);

  auto seal_for_user = [&](std::string_view uid) -> std::vector<uint8_t> {
    const auto devs = store_.list_active_devices(uid);
    if (!devs.ok() || devs.value->empty()) return {};
    std::vector<shared::crypto::DeviceWrappedEpochKey> wrapped;
    wrapped.reserve(devs.value->size());
    for (const auto& d : *devs.value) {
      const auto sealed = shared::crypto::EpochKeyDistributor::seal_for_device(
          chat.chat_id, 1, d.device_id, epoch_key.span(), d.dh_x25519_pub);
      if (sealed.has_value()) {
        wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{d.device_id, *sealed});
      }
    }
    return shared::crypto::EpochKeyDistributor::encode_device_key_bundle(wrapped);
  };

  storage::ChatMemberRecord owner;
  owner.chat_id = chat.chat_id;
  owner.principal_id = std::string(creator_user_id);
  owner.role = shared::identity::ChatRole::Owner;
  owner.permission_mask = shared::identity::default_permission_mask(owner.role);
  owner.joined_epoch = 1;
  owner.join_state = "active";
  owner.wrapped_epoch_key_for_devices = seal_for_user(creator_user_id);
  owner.updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(owner); !st.ok()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(st.code, st.message);
  }

  for (const auto& mid : initial_member_ids) {
    if (mid == creator_user_id) continue;
    const auto pm = PrefixedUuidV7::parse(mid);
    if (!pm.has_value() || (!pm->is_registered_user() && !pm->is_guest())) continue;
    storage::ChatMemberRecord m;
    m.chat_id = chat.chat_id;
    m.principal_id = mid;
    m.role = pm->is_guest() ? shared::identity::ChatRole::Guest : shared::identity::ChatRole::Member;
    m.permission_mask = shared::identity::sanitize_permissions_for_principal(
        pm->prefix(), shared::identity::default_permission_mask(m.role));
    m.joined_epoch = 1;
    m.join_state = "active";
    if (pm->is_registered_user()) {
      m.wrapped_epoch_key_for_devices = seal_for_user(mid);
    }
    m.updated_at_ms = now_ms;
    (void)store_.upsert_chat_member(m);
  }

  (void)record_audit_event(creator_user_id, "user", "TRACK_A_CHAT_CREATED",
                           chat.chat_id, chat.chat_id,
                           "{\"chat_type\":\"" + chat.chat_type + "\"}", now_ms);

  storage::ChatSummaryRecord summary;
  summary.chat = std::move(chat);
  summary.membership = std::move(owner);
  summary.latest_chat_seq = 0;
  return storage::StorageResult<storage::ChatSummaryRecord>::success(std::move(summary));
}

storage::StorageResult<storage::ChatMemberRecord> TrackAChatService::invite_member(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view target_principal_id,
    shared::identity::ChatRole role,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::TrackViolation, "Track A invite requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::NotFound, "chat not found");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  const bool has_rbac_invite =
      actor.ok() && actor.value->join_state == "active" &&
      has_permission(actor.value->permission_mask, PermissionBit::InviteMembers);
  // L2 policy `allow_member_invite` lets active regular Members invite peers as Member only.
  const bool allowed_by_member_policy =
      actor.ok() && actor.value->join_state == "active" && chat.value->allow_member_invite &&
      actor.value->role == shared::identity::ChatRole::Member &&
      role == shared::identity::ChatRole::Member;
  if (!has_rbac_invite && !allowed_by_member_policy) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks InviteMembers permission");
  }
  const auto parsed_target = PrefixedUuidV7::parse(target_principal_id);
  if (!parsed_target.has_value() ||
      !shared::identity::is_role_allowed_for_principal(parsed_target->prefix(), role)) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "invalid target principal or disallowed role for principal");
  }
  // Enforce L1 && L2 guest allowance whenever inviting a Track A guest (`g_<uuidv7>`).
  if (parsed_target->is_guest()) {
    const auto pol = store_.get_policy();
    const bool l1_guests = pol.ok() && pol.value->guest_enabled;
    const bool effective_guests = l1_guests && chat.value->allow_guests_override.value_or(true);
    if (!effective_guests) {
      return storage::StorageResult<storage::ChatMemberRecord>::failure(
          ProtocolErrorCode::Forbidden, "guests are disabled by chat or server policy");
    }
  }
  if (parsed_target->is_registered_user()) {
    const auto blk = store_.is_user_blocked(target_principal_id, actor_user_id);
    if (blk.ok() && *blk.value) {
      return storage::StorageResult<storage::ChatMemberRecord>::failure(
          ProtocolErrorCode::Forbidden, "target user has blocked the inviter");
    }
  }

  storage::ChatMemberRecord rec;
  rec.chat_id = std::string(chat_id);
  rec.principal_id = std::string(target_principal_id);
  rec.role = role;
  rec.permission_mask = shared::identity::sanitize_permissions_for_principal(
      parsed_target->prefix(), shared::identity::default_permission_mask(role));
  rec.joined_epoch = chat.value->current_epoch;
  rec.join_state = "active";
  rec.updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(rec); !st.ok()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(st.code, st.message);
  }
  (void)record_audit_event(actor_user_id, "admin", "TRACK_A_MEMBER_INVITED",
                           std::string(chat_id), std::string(target_principal_id),
                           "{\"role\":\"" + std::string(role_to_string(role)) + "\"}", now_ms);
  return storage::StorageResult<storage::ChatMemberRecord>::success(std::move(rec));
}

storage::StorageStatus TrackAChatService::set_announcement(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view announcement_id,
    const std::vector<uint8_t>& blob,
    const std::vector<uint8_t>& sig,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "announcement requires c_<uuidv7>");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::UpdateAnnouncement)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks UpdateAnnouncement permission");
  }
  const std::string ann_id = announcement_id.empty()
                                 ? PrefixedUuidV7::generate(EntityPrefix::Message).str()
                                 : std::string(announcement_id);
  const auto st = store_.set_chat_announcement(chat_id, ann_id, blob, sig);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_ANNOUNCEMENT_SET",
                             std::string(chat_id), ann_id, "{}", now_ms);
  }
  return st;
}

storage::StorageStatus TrackAChatService::toggle_pin(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view message_id,
    bool pinned,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "pin toggle requires c_<uuidv7>");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::PinMessage)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks PinMessage permission");
  }
  const auto st = store_.set_pinned_flag(chat_id, message_id, actor_user_id, pinned, now_ms);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_PIN_TOGGLED",
                             std::string(chat_id), std::string(message_id),
                             pinned ? "{\"pinned\":true}" : "{\"pinned\":false}", now_ms);
  }
  return st;
}

storage::StorageStatus TrackAChatService::update_read_cursor(
    std::string_view chat_id,
    std::string_view principal_id,
    uint64_t last_read_seq,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "read cursor requires c_<uuidv7>");
  }
  return store_.update_member_read_cursor(chat_id, principal_id, last_read_seq, now_ms);
}

storage::StorageResult<TrackAChatService::UserDeviceLookupResult>
TrackAChatService::lookup_user_devices(std::string_view user_id, std::string_view username) {
  storage::StorageResult<storage::UserRecord> user_res =
      !user_id.empty() ? store_.find_user_by_id(user_id)
                       : store_.find_user_by_username(username);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<UserDeviceLookupResult>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto devs = store_.list_active_devices(user_res.value->user_id);
  if (!devs.ok()) {
    return storage::StorageResult<UserDeviceLookupResult>::failure(
        devs.status.code, devs.status.message);
  }
  UserDeviceLookupResult out;
  out.user_id = user_res.value->user_id;
  out.username = user_res.value->username;
  out.devices = std::move(*devs.value);
  return storage::StorageResult<UserDeviceLookupResult>::success(std::move(out));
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
  target.value->wrapped_epoch_key_for_devices.clear();
  target.value->updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(*target.value); !st.ok()) {
    return storage::StorageResult<uint64_t>::failure(st.code, st.message);
  }

  auto new_epoch = store_.increment_chat_epoch(chat_id);
  if (!new_epoch.ok()) {
    return new_epoch;
  }

  // Generate fresh 256-bit epoch key and seal it via X25519 to each remaining active device.
  const auto fresh_epoch_key =
      shared::crypto::SecureByteBuffer::random(shared::crypto::EpochKeyDistributor::kEpochKeyBytes);
  size_t sealed_device_count = 0;
  const auto active_members = store_.list_active_chat_members(chat_id);
  if (active_members.ok()) {
    for (auto member : *active_members.value) {
      const auto parsed = PrefixedUuidV7::parse(member.principal_id);
      if (!parsed.has_value() || !parsed->is_registered_user()) {
        continue;
      }
      const auto devs = store_.list_active_devices(member.principal_id);
      if (!devs.ok()) {
        continue;
      }
      std::vector<shared::crypto::DeviceWrappedEpochKey> wrapped;
      wrapped.reserve(devs.value->size());
      for (const auto& dev : *devs.value) {
        const auto sealed = shared::crypto::EpochKeyDistributor::seal_for_device(
            chat_id, *new_epoch.value, dev.device_id, fresh_epoch_key.span(), dev.dh_x25519_pub);
        if (sealed.has_value()) {
          wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{dev.device_id, *sealed});
          ++sealed_device_count;
        }
      }
      member.wrapped_epoch_key_for_devices =
          shared::crypto::EpochKeyDistributor::encode_device_key_bundle(wrapped);
      member.updated_at_ms = now_ms;
      (void)store_.upsert_chat_member(member);
    }
  }

  (void)record_audit_event(
      actor_user_id, "admin", "TRACK_A_MEMBER_KICK_EPOCH_ROTATE",
      std::string(chat_id), std::string(target_principal_id),
      "{\"new_epoch\":" + std::to_string(*new_epoch.value) +
          ",\"sealed_devices\":" + std::to_string(sealed_device_count) + "}",
      now_ms);
  return new_epoch;
}

storage::StorageResult<uint64_t> TrackAChatService::leave_chat_and_rotate_epoch(
    std::string_view chat_id,
    std::string_view principal_id,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::TrackViolation, "leave chat requires c_<uuidv7>");
  }
  auto member = store_.find_chat_member(chat_id, principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "caller is not an active member of this chat");
  }

  // Prevent the sole active Owner from leaving a chat with other active members.
  const auto active_before = store_.list_active_chat_members(chat_id);
  if (member.value->role == shared::identity::ChatRole::Owner && active_before.ok()) {
    size_t other_owners = 0;
    size_t other_members = 0;
    for (const auto& m : *active_before.value) {
      if (m.principal_id == principal_id) continue;
      ++other_members;
      if (m.role == shared::identity::ChatRole::Owner) {
        ++other_owners;
      }
    }
    if (other_members > 0 && other_owners == 0) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "transfer ownership before leaving as sole owner");
    }
  }

  member.value->join_state = "left";
  member.value->wrapped_epoch_key_for_devices.clear();
  member.value->updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(*member.value); !st.ok()) {
    return storage::StorageResult<uint64_t>::failure(st.code, st.message);
  }

  auto new_epoch = store_.increment_chat_epoch(chat_id);
  if (!new_epoch.ok()) {
    return new_epoch;
  }

  // Rotate group epoch key for all remaining active registered members.
  const auto fresh_epoch_key =
      shared::crypto::SecureByteBuffer::random(shared::crypto::EpochKeyDistributor::kEpochKeyBytes);
  size_t sealed_device_count = 0;
  const auto active_after = store_.list_active_chat_members(chat_id);
  if (active_after.ok()) {
    for (auto rem : *active_after.value) {
      const auto parsed = PrefixedUuidV7::parse(rem.principal_id);
      if (!parsed.has_value() || !parsed->is_registered_user()) continue;
      const auto devs = store_.list_active_devices(rem.principal_id);
      if (!devs.ok()) continue;
      std::vector<shared::crypto::DeviceWrappedEpochKey> wrapped;
      wrapped.reserve(devs.value->size());
      for (const auto& dev : *devs.value) {
        const auto sealed = shared::crypto::EpochKeyDistributor::seal_for_device(
            chat_id, *new_epoch.value, dev.device_id, fresh_epoch_key.span(), dev.dh_x25519_pub);
        if (sealed.has_value()) {
          wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{dev.device_id, *sealed});
          ++sealed_device_count;
        }
      }
      rem.wrapped_epoch_key_for_devices =
          shared::crypto::EpochKeyDistributor::encode_device_key_bundle(wrapped);
      rem.updated_at_ms = now_ms;
      (void)store_.upsert_chat_member(rem);
    }
  }

  (void)record_audit_event(
      principal_id, "user", "TRACK_A_MEMBER_LEAVE_EPOCH_ROTATE",
      std::string(chat_id), std::string(principal_id),
      "{\"new_epoch\":" + std::to_string(*new_epoch.value) +
          ",\"sealed_devices\":" + std::to_string(sealed_device_count) + "}",
      now_ms);
  return new_epoch;
}

storage::StorageResult<storage::ChatMemberRecord> TrackAChatService::set_member_role(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view target_principal_id,
    shared::identity::ChatRole new_role,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::TrackViolation, "set_member_role requires c_<uuidv7>");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::ManageRoles)) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks ManageRoles permission");
  }
  const auto parsed_target = PrefixedUuidV7::parse(target_principal_id);
  if (!parsed_target.has_value() ||
      !shared::identity::is_role_allowed_for_principal(parsed_target->prefix(), new_role)) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "role not allowed for target principal");
  }
  auto target = store_.find_chat_member(chat_id, target_principal_id);
  if (!target.ok() || target.value->join_state != "active") {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::NotFound, "active target member not found");
  }
  if (target.value->role == shared::identity::ChatRole::Owner &&
      new_role != shared::identity::ChatRole::Owner) {
    const auto active = store_.list_active_chat_members(chat_id);
    size_t owner_count = 0;
    if (active.ok()) {
      for (const auto& m : *active.value) {
        if (m.role == shared::identity::ChatRole::Owner) ++owner_count;
      }
    }
    if (owner_count <= 1U) {
      return storage::StorageResult<storage::ChatMemberRecord>::failure(
          ProtocolErrorCode::Forbidden, "cannot demote the sole active owner");
    }
  }

  target.value->role = new_role;
  target.value->permission_mask = shared::identity::sanitize_permissions_for_principal(
      parsed_target->prefix(), shared::identity::default_permission_mask(new_role));
  target.value->updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(*target.value); !st.ok()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(st.code, st.message);
  }
  (void)record_audit_event(
      actor_user_id, "admin", "TRACK_A_MEMBER_ROLE_UPDATED",
      std::string(chat_id), std::string(target_principal_id),
      std::string("{\"role\":\"") + std::string(role_to_string(new_role)) + "\"}",
      now_ms);
  return storage::StorageResult<storage::ChatMemberRecord>::success(std::move(*target.value));
}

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
  // Serialize hash-chain tip calculation and persistence across concurrent threads,
  // updating `last_audit_hash_` only after the database commit succeeds.
  std::lock_guard<std::mutex> lock(audit_chain_mutex_);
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

  const auto st = store_.append_audit_log(rec);
  if (st.ok()) {
    last_audit_hash_ = rec.entry_hash;
  }
  return st;
}

storage::StorageStatus TrackAChatService::rename_chat(std::string_view chat_id,
                                                      std::string_view actor_user_id,
                                                      std::string_view new_title,
                                                      int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "rename_chat requires c_<uuidv7>");
  }
  if (new_title.empty() || new_title.size() > 128U) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "chat title must be 1..128 bytes");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return chat.status;
  }
  if (chat.value->chat_type == "direct") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot rename a direct chat");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::UpdateAnnouncement)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks UpdateAnnouncement permission to rename chat");
  }
  const auto st = store_.rename_chat(chat_id, new_title);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_CHAT_RENAMED",
                             std::string(chat_id), std::string(chat_id), "{}", now_ms);
  }
  return st;
}

storage::StorageStatus TrackAChatService::transfer_ownership(std::string_view chat_id,
                                                             std::string_view current_owner_id,
                                                             std::string_view new_owner_user_id,
                                                             int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "transfer_ownership requires c_<uuidv7>");
  }
  if (current_owner_id == new_owner_user_id) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "cannot transfer ownership to yourself");
  }
  const auto parsed_target = PrefixedUuidV7::parse(new_owner_user_id);
  if (!parsed_target.has_value() || !parsed_target->is_registered_user()) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "new owner must be a registered u_<uuidv7> user");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return chat.status;
  }
  if (chat.value->chat_type == "direct") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot transfer ownership of a direct chat");
  }
  const auto st = store_.transfer_chat_ownership_atomic(chat_id, current_owner_id,
                                                        new_owner_user_id, now_ms);
  if (st.ok()) {
    (void)record_audit_event(current_owner_id, "admin", "TRACK_A_OWNERSHIP_TRANSFERRED",
                             std::string(chat_id), std::string(new_owner_user_id), "{}", now_ms);
  }
  return st;
}

storage::StorageStatus TrackAChatService::mute_member(std::string_view chat_id,
                                                      std::string_view actor_user_id,
                                                      std::string_view target_principal_id,
                                                      int64_t muted_until_ms,
                                                      int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "mute_member requires c_<uuidv7>");
  }
  if (actor_user_id == target_principal_id) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot mute yourself");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::KickMembers)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks moderation permission to mute members");
  }
  const auto target = store_.find_chat_member(chat_id, target_principal_id);
  if (!target.ok() || target.value->join_state != "active") {
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound,
                                         "target active member not found");
  }
  if (static_cast<uint8_t>(actor.value->role) <= static_cast<uint8_t>(target.value->role)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot mute a member with equal or higher role");
  }
  const auto st = store_.set_member_muted_until(chat_id, target_principal_id,
                                                muted_until_ms < 0 ? 0 : muted_until_ms, now_ms);
  if (st.ok()) {
    (void)record_audit_event(
        actor_user_id, "admin",
        muted_until_ms > now_ms ? "TRACK_A_MEMBER_MUTED" : "TRACK_A_MEMBER_UNMUTED",
        std::string(chat_id), std::string(target_principal_id),
        "{\"muted_until_ms\":" + std::to_string(muted_until_ms) + "}", now_ms);
  }
  return st;
}

storage::StorageStatus TrackAChatService::set_chat_notifications_mute(
    std::string_view chat_id,
    std::string_view principal_id,
    int64_t muted_until_ms,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "chat notification mute requires c_<uuidv7>");
  }
  return store_.set_member_notifications_muted_until(
      chat_id, principal_id, muted_until_ms < 0 ? 0 : muted_until_ms, now_ms);
}

storage::StorageStatus TrackAChatService::set_chat_slow_mode(std::string_view chat_id,
                                                             std::string_view actor_user_id,
                                                             uint32_t max_msgs_per_min,
                                                             int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "set_chat_slow_mode requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return chat.status;
  }
  if (chat.value->chat_type == "direct") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "slow mode is not supported on direct chats");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::UpdateAnnouncement)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks permission to configure chat slow mode");
  }
  const auto st = store_.update_chat_slow_mode(chat_id, max_msgs_per_min);
  if (st.ok()) {
    (void)record_audit_event(
        actor_user_id, "admin", "TRACK_A_CHAT_SLOW_MODE_UPDATED",
        std::string(chat_id), std::nullopt,
        "{\"max_msgs_per_min\":" + std::to_string(max_msgs_per_min) + "}", now_ms);
  }
  return st;
}

storage::StorageResult<storage::ChatPolicyRecord> TrackAChatService::update_chat_policy(
    std::string_view chat_id,
    std::string_view actor_user_id,
    const storage::ChatPolicyPatch& patch,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::TrackViolation, "update_chat_policy requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        chat.status.code, chat.status.message);
  }
  if (chat.value->chat_type == "direct") {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden, "per-chat policies are not supported on direct chats");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::UpdateAnnouncement)) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks permission to update chat policy");
  }

  // Load L1 tenant-wide policy to enforce strict L2 <= L1 security ceilings.
  const auto l1_res = store_.get_policy();
  const storage::ServerPolicyRecord l1 =
      l1_res.ok() ? *l1_res.value : storage::ServerPolicyRecord{};

  storage::ChatPolicyRecord merged = chat.value->policy();

  if (patch.clear_retention_days_override) {
    merged.retention_days_override = std::nullopt;
  } else if (patch.retention_days_override.has_value()) {
    if (*patch.retention_days_override == 0U ||
        *patch.retention_days_override > l1.max_retention_days) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "retention_days_override must be in [1, global max_retention_days]");
    }
    merged.retention_days_override = *patch.retention_days_override;
  }

  if (patch.slow_mode_max_msgs_per_min.has_value()) {
    merged.slow_mode_max_msgs_per_min = *patch.slow_mode_max_msgs_per_min;
  }

  if (patch.clear_mention_all_daily_limit_override) {
    merged.mention_all_daily_limit_override = std::nullopt;
  } else if (patch.mention_all_daily_limit_override.has_value()) {
    if (*patch.mention_all_daily_limit_override > l1.mention_all_daily_limit) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "chat @all daily limit cannot exceed global server policy ceiling");
    }
    merged.mention_all_daily_limit_override = *patch.mention_all_daily_limit_override;
  }

  if (patch.clear_allow_guests_override) {
    merged.allow_guests_override = std::nullopt;
  } else if (patch.allow_guests_override.has_value()) {
    if (*patch.allow_guests_override && !l1.guest_enabled) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "cannot enable chat guests when global server policy disables guests");
    }
    merged.allow_guests_override = *patch.allow_guests_override;
  }

  if (patch.allow_media_upload.has_value()) {
    merged.allow_media_upload = *patch.allow_media_upload;
  }
  if (patch.allow_member_invite.has_value()) {
    merged.allow_member_invite = *patch.allow_member_invite;
  }

  if (patch.extra_policy_json.has_value()) {
    if (patch.extra_policy_json->size() > 4096U) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::BadFrameHeader, "extra_policy_json exceeds 4096 byte limit");
    }
    try {
      const auto parsed_extra = nlohmann::json::parse(*patch.extra_policy_json);
      if (!parsed_extra.is_object()) {
        return storage::StorageResult<storage::ChatPolicyRecord>::failure(
            ProtocolErrorCode::BadFrameHeader, "extra_policy_json must be a JSON object");
      }
      merged.extra_policy_json = parsed_extra.dump();
    } catch (const std::exception&) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::BadFrameHeader, "extra_policy_json is not valid JSON");
    }
  }

  const auto st = store_.update_chat_policy(chat_id, merged);
  if (!st.ok()) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(st.code, st.message);
  }

  nlohmann::json audit_meta = {
      {"slow_mode_max_msgs_per_min", merged.slow_mode_max_msgs_per_min},
      {"allow_media_upload", merged.allow_media_upload},
      {"allow_member_invite", merged.allow_member_invite},
  };
  if (merged.retention_days_override.has_value()) {
    audit_meta["retention_days_override"] = *merged.retention_days_override;
  }
  if (merged.mention_all_daily_limit_override.has_value()) {
    audit_meta["mention_all_daily_limit_override"] = *merged.mention_all_daily_limit_override;
  }
  if (merged.allow_guests_override.has_value()) {
    audit_meta["allow_guests_override"] = *merged.allow_guests_override;
  }
  (void)record_audit_event(actor_user_id, "admin", "TRACK_A_CHAT_POLICY_UPDATED",
                           std::string(chat_id), std::nullopt, audit_meta.dump(), now_ms);
  return storage::StorageResult<storage::ChatPolicyRecord>::success(std::move(merged));
}

storage::StorageStatus TrackAChatService::toggle_reaction(std::string_view chat_id,
                                                          std::string_view message_id,
                                                          std::string_view principal_id,
                                                          std::string_view emoji,
                                                          bool add,
                                                          int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "reactions require Track A c_<uuidv7>");
  }
  const auto parsed_msg = PrefixedUuidV7::parse(message_id);
  if (!parsed_msg.has_value() || parsed_msg->prefix() != EntityPrefix::Message) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "invalid message_id");
  }
  if (emoji.empty() || emoji.size() > 32U) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "emoji token must be 1..32 UTF-8 bytes");
  }
  const auto member = store_.find_chat_member(chat_id, principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "caller is not an active member of this chat");
  }
  // Verify target message exists and has not been recalled.
  const auto target_msg = store_.find_message_sender(chat_id, message_id);
  if (!target_msg.ok()) {
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound,
                                         "target message not found or already recalled");
  }
  return store_.toggle_message_reaction(chat_id, message_id, principal_id, emoji, add, now_ms);
}

storage::StorageStatus TrackAChatService::can_emit_typing(std::string_view chat_id,
                                                          std::string_view principal_id,
                                                          int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "typing indicator requires c_<uuidv7>");
  }
  const auto member = store_.find_chat_member(chat_id, principal_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::SendMessage)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "caller cannot send typing indicator in this chat");
  }
  if (member.value->muted_until_ms > now_ms) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "muted member cannot emit typing indicator");
  }
  return storage::StorageStatus::success();
}

storage::StorageResult<storage::UserRecord> TrackAChatService::update_user_profile(
    std::string_view user_id,
    std::string_view display_name,
    std::string_view avatar_sha256,
    std::string_view bio,
    std::string_view gpg_key_fingerprint,
    std::string_view gpg_public_key_armored,
    int64_t now_ms) {
  const auto parsed_user = PrefixedUuidV7::parse(user_id);
  if (!parsed_user.has_value() || !parsed_user->is_registered_user()) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::Forbidden, "profile updates require a registered u_<uuidv7> user");
  }
  if (display_name.size() > 64U) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "display_name exceeds 64 bytes");
  }
  if (bio.size() > 256U) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "bio exceeds 256 bytes");
  }
  if (!avatar_sha256.empty() && !shared::media::is_valid_sha256_hex(avatar_sha256)) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "avatar_sha256 must be empty or 64 lowercase hex chars");
  }
  std::string norm_fpr;
  if (!gpg_key_fingerprint.empty() || !gpg_public_key_armored.empty()) {
    if (gpg_key_fingerprint.empty() || gpg_public_key_armored.empty()) {
      return storage::StorageResult<storage::UserRecord>::failure(
          ProtocolErrorCode::InvalidIdentifier,
          "gpg_key_fingerprint and gpg_public_key_armored must both be set or both be empty");
    }
    if (!shared::protocol::MessageContentCodec::is_valid_gpg_fingerprint(gpg_key_fingerprint)) {
      return storage::StorageResult<storage::UserRecord>::failure(
          ProtocolErrorCode::InvalidIdentifier,
          "gpg_key_fingerprint must be 40 or 64 hex characters");
    }
    if (!shared::protocol::MessageContentCodec::is_valid_gpg_public_key_armored(
            gpg_public_key_armored)) {
      return storage::StorageResult<storage::UserRecord>::failure(
          ProtocolErrorCode::InvalidIdentifier,
          "gpg_public_key_armored must be a valid ASCII-armored PGP public key block (<= 32 KiB)");
    }
    norm_fpr = shared::protocol::MessageContentCodec::normalize_gpg_fingerprint(gpg_key_fingerprint);
  }
  const auto before = store_.find_user_by_id(user_id);
  const std::string prev_fpr = before.ok() ? before.value->gpg_key_fingerprint : std::string{};
  if (auto st = store_.update_user_profile(user_id, display_name, avatar_sha256, bio,
                                           norm_fpr, gpg_public_key_armored);
      !st.ok()) {
    return storage::StorageResult<storage::UserRecord>::failure(st.code, st.message);
  }
  if (prev_fpr != norm_fpr) {
    (void)record_audit_event(user_id, "user", "USER_GPG_KEY_UPDATED", std::nullopt,
                             std::string(user_id),
                             "{\"gpg_key_fingerprint\":\"" + norm_fpr + "\"}", now_ms);
  }
  return store_.find_user_by_id(user_id);
}

storage::StorageResult<storage::UserRecord> TrackAChatService::get_user_profile(
    std::string_view user_id,
    std::string_view username) {
  auto res = !user_id.empty() ? store_.find_user_by_id(user_id)
                              : store_.find_user_by_username(username);
  if (!res.ok() || res.value->status != "active") {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  return res;
}

storage::StorageStatus TrackAChatService::set_user_block(std::string_view blocker_user_id,
                                                         std::string_view target_user_id,
                                                         bool block,
                                                         int64_t now_ms) {
  const auto p_blocker = PrefixedUuidV7::parse(blocker_user_id);
  const auto p_target = PrefixedUuidV7::parse(target_user_id);
  if (!p_blocker.has_value() || !p_blocker->is_registered_user() ||
      !p_target.has_value() || !p_target->is_registered_user()) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "block operations require registered u_<uuidv7> users");
  }
  if (blocker_user_id == target_user_id) {
    return storage::StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                         "cannot block yourself");
  }
  return store_.set_user_block(blocker_user_id, target_user_id, block, now_ms);
}

storage::StorageResult<std::vector<std::string>> TrackAChatService::list_blocked_users(
    std::string_view blocker_user_id) {
  const auto p_blocker = PrefixedUuidV7::parse(blocker_user_id);
  if (!p_blocker.has_value() || !p_blocker->is_registered_user()) {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::Forbidden, "block list requires a registered u_<uuidv7> user");
  }
  return store_.list_blocked_users(blocker_user_id);
}

}  // namespace teleneko::server::track_a
