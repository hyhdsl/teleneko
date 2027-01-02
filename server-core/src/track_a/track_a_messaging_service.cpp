/**
 * @file track_a_messaging_service.cpp
 * @brief Track A (`c_<uuidv7>`) message ingestion, retention-filtered sync, media
 *        authorization, recall tombstone archival, pins, announcements, reactions,
 *        read cursor, and typing authorization methods of `TrackAChatService`.
 *
 * Architectural role:
 *   Enforces all server-side authorization, cryptographic verification, compliance
 *   validation, and retention/epoch isolation rules for persistent Track A chat traffic.
 *
 * Concurrency and locking:
 *   - All durable message, quota, recall, pin, and reaction mutations execute atomically
 *     inside `ITrackAStore` transactions.
 *   - Audit trail entries emitted on recall, announcement update, and pin toggle
 *     serialize through `TrackAChatService::audit_chain_mutex_`.
 *
 * Security invariants:
 *   - Strict Track A prefix isolation: every entry point rejects non-`c_<uuidv7>` IDs
 *     (including Track B `s_<uuidv7>`) with `TrackViolation`.
 *   - Archived chats (`status == "archived"`) are strictly read-only across all mutating
 *     operations (send, media upload, recall, announcement, pin, reaction, typing).
 *   - `send_message()` verifies Ed25519 `sig_sender` against an active enrolled device
 *     (forbidding legacy user-key fallback once any device exists) or a live guest lease,
 *     validates `wrapped_dek_audit` against active tenant audit policy via
 *     `validate_audit_blob_against_policy()`, enforces slow-mode and `@all` quotas
 *     (clamped by L1 ceilings), and verifies CAS media ownership before attaching refs.
 *   - `joined_epoch` isolation (`effective_member_min_epoch`): private/group/direct chats
 *     never serve pre-join messages or media; only `public_channel` with explicit L2
 *     `allow_history_for_new_members == true` relaxes the minimum epoch to 0.
 *   - 1:1 direct chats enforce bidirectional user blocks on message send.
 *   - `recall_message()` enforces the 5-level RBAC rank hierarchy (`Owner > Admin >
 *     Moderator > Member > Guest`) for moderator recalls and `self_recall_window_sec`
 *     for self-recalls, atomically archives ciphertext into `messages_retained`, scrubs
 *     the live row, unpins the message, emits a server-signed recall tombstone leaf, and
 *     subsequent pin/reaction operations freeze recalled messages.
 */

#include "teleneko/server/track_a/track_a_chat_service.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <unordered_set>

#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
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

// Validates, authenticates, compliance-checks, and persists an incoming Track A message.
// Enforces: c_<uuidv7> prefix, active SendMessage membership & mute window, archived/rotation/
// epoch state, media permission & slow-mode, 1:1 DM user blocks, Ed25519 device/guest signature,
// offline audit envelope policy, reply target existence, @mention/@all L1-capped daily quota,
// CAS media reference authorization, and atomic chat_seq + Merkle leaf binding.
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

  // Enforce archived-chat freeze (ST-8), user-block isolation on 1:1 direct chats, per-chat slow mode,
  // and L2 media upload policy.
  std::optional<storage::ChatRecord> cached_chat_meta;
  {
    const auto chat_meta = store_.find_chat(msg.chat_id);
    if (chat_meta.ok()) {
      cached_chat_meta = *chat_meta.value;
    }
    if (cached_chat_meta.has_value() && cached_chat_meta->status == "archived") {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "chat is archived and read-only");
    }
    // Reject sends while a chat is waiting for a client to upload freshly sealed epoch keys,
    // or when the client signed the message under a stale epoch.
    if (cached_chat_meta.has_value() && cached_chat_meta->needs_epoch_rotation) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden,
          "chat awaits client-sealed epoch key rotation via distribute_epoch_keys");
    }
    if (cached_chat_meta.has_value() && msg.epoch != cached_chat_meta->current_epoch) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden,
          "stale or mismatched chat epoch; refresh chat epoch key before sending");
    }
    if (!msg.media_sha256_refs.empty() &&
        !has_permission(member.value->permission_mask, PermissionBit::UploadMedia)) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "sender lacks UploadMedia permission");
    }
    if (cached_chat_meta.has_value() && !cached_chat_meta->allow_media_upload &&
        !msg.media_sha256_refs.empty()) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden, "media uploads are disabled by chat policy");
    }
    // Slow-mode rate limit applies to non-direct chats for regular members; moderators and
    // admins holding MuteMembers or KickMembers are exempt.
    if (cached_chat_meta.has_value() && cached_chat_meta->chat_type != "direct" &&
        cached_chat_meta->slow_mode_max_msgs_per_min > 0 &&
        !has_permission(member.value->permission_mask, PermissionBit::MuteMembers) &&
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
    // Bidirectional block enforcement for 1:1 direct chats: if either party blocked the other,
    // message delivery is denied.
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
    // Always verify the user account is still active (prevents disabled users from
    // continuing to send over an already-authenticated TLS connection).
    const auto user = store_.find_user_by_id(msg.sender_id);
    if (!user.ok() || user.value->status != "active") {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::AuthenticationFailed, "sender user account not active");
    }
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
      // KEY-2: Once a user has enrolled any device, forbid falling back to the legacy
      // user-level `identity_ed25519_pub` field so revoked/ghost devices cannot bypass device auth.
      const auto all_devs = store_.list_all_devices(msg.sender_id);
      if (all_devs.ok() && !all_devs.value->empty()) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::DeviceRevoked,
            "registered user with enrolled devices must sign with an active device_id");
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

  // Enforce tenant offline audit policy compliance on wrapped_dek_audit (version, mode,
  // slot count, and per-slot auditor key IDs) so modified clients cannot silently bypass audit.
  if (const auto pol_res = store_.get_policy(); pol_res.ok()) {
    shared::crypto::AuditPolicyConfig active_cfg;
    active_cfg.mode = pol_res.value->audit_policy_mode;
    active_cfg.auditors = pol_res.value->active_audit_auditors;
    const bool tak_non_zero = std::any_of(
        pol_res.value->active_tak_pub.begin(), pol_res.value->active_tak_pub.end(),
        [](uint8_t b) { return b != 0; });
    if (active_cfg.mode == shared::crypto::AuditPolicyMode::Single &&
        active_cfg.auditors.empty() && tak_non_zero) {
      active_cfg.auditors.push_back(
          shared::crypto::AuditorPublicKey{"primary", pol_res.value->active_tak_pub});
    }
    if (!active_cfg.auditors.empty()) {
      std::string audit_err;
      if (!shared::crypto::validate_audit_blob_against_policy(
              msg.wrapped_dek_audit, msg.audit_key_version,
              pol_res.value->active_audit_key_version, active_cfg, &audit_err)) {
        return storage::StorageResult<uint64_t>::failure(
            ProtocolErrorCode::InvalidSignature,
            "Track A wrapped_dek_audit violates active tenant audit policy: " + audit_err);
      }
    }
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
    if (!cached_chat_meta.has_value()) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::NotFound, "chat not found");
    }
    if (cached_chat_meta->chat_type == "direct") {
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

  // ST-7: Verify reference ownership for every attached CAS media blob BEFORE inserting
  // the message or any chat_media_refs row (prevents cross-chat SHA-256 hash claiming while
  // supporting zero-copy forwarding reuse for authorized active members).
  for (const auto& sha : msg.media_sha256_refs) {
    if (!shared::media::is_valid_sha256_hex(sha)) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::InvalidIdentifier, "invalid media sha256_hex reference");
    }
    const auto can_ref = store_.can_principal_reference_media(msg.sender_id, sha);
    if (!can_ref.ok()) {
      return storage::StorageResult<uint64_t>::failure(can_ref.status.code, can_ref.status.message);
    }
    if (!*can_ref.value) {
      return storage::StorageResult<uint64_t>::failure(
          ProtocolErrorCode::Forbidden,
          "sender is not authorized to reference this media blob");
    }
  }

  // Leave merkle_leaf_hash zeroed when not explicitly pre-supplied so store_.append_message()
  // binds the Merkle leaf atomically to the real allocated chat_seq inside its DB transaction.
  storage::TrackAMessageRecord persisted_msg = msg;
  if (!dedup_mentions.empty()) {
    persisted_msg.mentioned_principal_ids = std::move(dedup_mentions);
  }
  const bool leaf_was_zero = std::all_of(
      persisted_msg.merkle_leaf_hash.begin(), persisted_msg.merkle_leaf_hash.end(),
      [](uint8_t b) { return b == 0; });

  auto seq_res = store_.append_message(persisted_msg);
  if (!seq_res.ok()) {
    return seq_res;
  }
  if (out_leaf_hash != nullptr) {
    if (leaf_was_zero) {
      const auto canonical_digest = shared::crypto::sha256_digest(canonical_msg);
      *out_leaf_hash = shared::crypto::MerkleHashTree::compute_leaf_hash(
          persisted_msg.chat_id, *seq_res.value, shared::crypto::MerkleLeafKind::TrackAMessage,
          persisted_msg.message_id, canonical_digest, persisted_msg.sig_sender);
    } else {
      *out_leaf_hash = persisted_msg.merkle_leaf_hash;
    }
  }

  for (const auto& sha : persisted_msg.media_sha256_refs) {
    (void)store_.attach_media_ref(persisted_msg.chat_id, persisted_msg.message_id, sha,
                                  persisted_msg.epoch, now_ms);
  }
  return seq_res;
}

namespace {

// Computes the minimum Track A epoch visible to a chat member.
// Private/group/direct chats strictly enforce `epoch >= member.joined_epoch`; only a
// `public_channel` with explicit L2 `extra_policy_json.allow_history_for_new_members == true`
// permits syncing pre-join history.
uint64_t effective_member_min_epoch(const storage::ChatRecord& chat,
                                    const storage::ChatMemberRecord& member) {
  if (chat.chat_type == "public_channel" && !chat.extra_policy_json.empty() &&
      chat.extra_policy_json != "{}") {
    try {
      const auto extra = nlohmann::json::parse(chat.extra_policy_json);
      if (extra.is_object() && extra.value("allow_history_for_new_members", false)) {
        return 0;
      }
    } catch (...) {
    }
  }
  return member.joined_epoch;
}

}  // namespace

// Paginates Track A messages for an active member in forward (`after_chat_seq`) or
// backward (`before_chat_seq`) order, applying both the L1-clamped retention cutoff
// and the member's `effective_member_min_epoch` (`joined_epoch`) boundary.
storage::StorageResult<storage::SyncPageResult> TrackAChatService::sync_messages(
    std::string_view chat_id,
    std::string_view requester_principal_id,
    uint64_t after_chat_seq,
    uint32_t limit,
    int64_t now_ms,
    uint64_t before_chat_seq) {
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

  // Compute effective retention cutoff (clamped by global max_retention_days) and enforce
  // pre-join epoch cutoff (`epoch >= effective_member_min_epoch`).
  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  const int64_t cutoff_ms = policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
      now_ms, cfg, chat.value->retention_days_override);
  const uint64_t min_epoch = effective_member_min_epoch(*chat.value, *member.value);

  if (before_chat_seq > 0) {
    return store_.fetch_sync_page_before(chat_id, before_chat_seq, cutoff_ms, limit, min_epoch);
  }
  auto res = store_.fetch_sync_page(chat_id, after_chat_seq, cutoff_ms, limit, min_epoch);
  if (res.ok() && !res.value->items.empty()) {
    res.value->earliest_chat_seq = res.value->items.front().message.chat_seq;
  }
  return res;
}

// Authorizes an active member to download chat media and computes both the effective
// retention cutoff timestamp and the member's minimum readable epoch (`out_min_epoch`).
storage::StorageResult<int64_t> TrackAChatService::authorize_active_member_and_cutoff(
    std::string_view chat_id,
    std::string_view requester_principal_id,
    int64_t now_ms,
    uint64_t* out_min_epoch) {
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
  if (out_min_epoch != nullptr) {
    *out_min_epoch = effective_member_min_epoch(*chat.value, *member.value);
  }
  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  return storage::StorageResult<int64_t>::success(
      policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
          now_ms, cfg, chat.value->retention_days_override));
}

// Authorizes an active member to upload encrypted CAS media to a Track A chat.
// Enforces UploadMedia permission, non-archived chat status, and L2 `allow_media_upload`.
storage::StorageResult<int64_t> TrackAChatService::authorize_media_upload(
    std::string_view chat_id,
    std::string_view requester_principal_id,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::TrackViolation, "Track A media upload requires c_<uuidv7>");
  }
  const auto member = store_.find_chat_member(chat_id, requester_principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::Forbidden, "requester is not an active chat member");
  }
  if (!has_permission(member.value->permission_mask, PermissionBit::UploadMedia)) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::Forbidden, "requester lacks UploadMedia permission");
  }
  const auto chat = store_.find_chat(chat_id);
  const auto pol = store_.get_policy();
  if (!chat.ok() || !pol.ok()) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::NotFound, "chat or server policy not found");
  }
  if (chat.value->status == "archived") {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::Forbidden, "cannot upload media to an archived chat");
  }
  if (!chat.value->allow_media_upload) {
    return storage::StorageResult<int64_t>::failure(
        ProtocolErrorCode::Forbidden, "media uploads are disabled by chat policy");
  }
  const policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                          pol.value->max_retention_days};
  return storage::StorageResult<int64_t>::success(
      policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
          now_ms, cfg, chat.value->retention_days_override));
}

// Recalls a Track A message via either self-recall (bounded by `self_recall_window_sec`
// unless the actor also holds `RecallAnyMessage`) or moderator recall (strictly requiring
// `role_rank(actor) > role_rank(author)`). Atomically archives ciphertext into
// `messages_retained`, scrubs live content, unpins, and signs a Merkle recall tombstone.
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

  const auto chat_meta = store_.find_chat(chat_id);
  if (chat_meta.ok() && chat_meta.value->status == "archived") {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot recall messages in an archived chat");
  }

  const auto member = store_.find_chat_member(chat_id, actor_user_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor is not an active chat member");
  }

  // Resolve active message owner so both self-recall windows and strict role hierarchy
  // (`Owner > Admin > Moderator > Member > Guest`) can be enforced uniformly.
  const auto msg_owner = store_.find_message_sender(chat_id, target_message_id);
  if (!msg_owner.ok()) {
    return storage::StorageResult<storage::RecallEventRecord>::failure(
        msg_owner.status.code, msg_owner.status.message);
  }
  const bool is_self_recall = (msg_owner.value->sender_id == actor_user_id);
  const bool has_mod_recall =
      has_permission(member.value->permission_mask, PermissionBit::RecallAnyMessage);
  if (is_self_recall) {
    if (!has_mod_recall) {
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
  } else {
    if (!has_mod_recall) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          ProtocolErrorCode::Forbidden, "actor lacks RecallAnyMessage permission");
    }
    const auto sender_member = store_.find_chat_member(chat_id, msg_owner.value->sender_id);
    if (sender_member.ok() && sender_member.value->join_state == "active" &&
        shared::identity::role_rank(member.value->role) <=
            shared::identity::role_rank(sender_member.value->role)) {
      return storage::StorageResult<storage::RecallEventRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "cannot recall a message authored by a member with equal or higher role");
    }
  }
  const bool is_mod_recall = !is_self_recall;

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

// Updates a chat's signed encrypted announcement blob (requires active UpdateAnnouncement
// permission on a non-archived Track A chat) and appends an audit event.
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
  const auto chat_meta = store_.find_chat(chat_id);
  if (chat_meta.ok() && chat_meta.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot update announcement in an archived chat");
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
  auto st = store_.set_chat_announcement(chat_id, ann_id, blob, sig);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_ANNOUNCEMENT_SET",
                             std::string(chat_id), ann_id, "{}", now_ms);
  }
  return st;
}

// Pins or unpins an active (non-recalled) Track A message.
// Rejects archived chats and recalled messages (whose pin state is frozen on recall).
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
  const auto chat_meta = store_.find_chat(chat_id);
  if (chat_meta.ok() && chat_meta.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot modify pins in an archived chat");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::PinMessage)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks PinMessage permission");
  }
  // Reject pinning/unpinning recalled messages (recall atomically unpins them).
  const auto target_msg = store_.find_message_sender(chat_id, message_id);
  if (!target_msg.ok()) {
    if (store_.fetch_retained_message(chat_id, message_id).ok()) {
      return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                           "cannot pin or unpin a recalled message");
    }
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound,
                                         "target message not found");
  }
  auto st = store_.set_pinned_flag(chat_id, message_id, actor_user_id, pinned, now_ms);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_PIN_TOGGLED",
                             std::string(chat_id), std::string(message_id),
                             pinned ? "{\"pinned\":true}" : "{\"pinned\":false}", now_ms);
  }
  return st;
}

// Advances a member's per-chat `last_read_seq` cursor in persistent storage.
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

// Adds or removes a UTF-8 emoji reaction (1..32 bytes) on an active Track A message.
// Rejects archived chats and recalled messages (reactions are frozen once recalled).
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
  const auto chat_meta = store_.find_chat(chat_id);
  if (chat_meta.ok() && chat_meta.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot toggle reactions in an archived chat");
  }
  const auto member = store_.find_chat_member(chat_id, principal_id);
  if (!member.ok() || member.value->join_state != "active") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "caller is not an active member of this chat");
  }
  // Verify target message exists and has not been recalled.
  const auto target_msg = store_.find_message_sender(chat_id, message_id);
  if (!target_msg.ok()) {
    if (store_.fetch_retained_message(chat_id, message_id).ok()) {
      return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                           "cannot react to a recalled message");
    }
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound,
                                         "target message not found");
  }
  return store_.toggle_message_reaction(chat_id, message_id, principal_id, emoji, add, now_ms);
}

// Checks whether a principal may broadcast a live typing indicator in a Track A chat
// (requires non-archived chat, active SendMessage permission, and not currently muted).
storage::StorageStatus TrackAChatService::can_emit_typing(std::string_view chat_id,
                                                          std::string_view principal_id,
                                                          int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "typing indicator requires c_<uuidv7>");
  }
  const auto chat_meta = store_.find_chat(chat_id);
  if (chat_meta.ok() && chat_meta.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot emit typing indicator in an archived chat");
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

}  // namespace teleneko::server::track_a