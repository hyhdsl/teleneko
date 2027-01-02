/**
 * @file track_a_membership_policy_service.cpp
 * @brief Track A chat lifecycle, 5-level RBAC membership, epoch key sealing/rotation,
 *        unified L2 chat policy, DM privacy, user profiles, and user block list methods
 *        of `TrackAChatService`.
 *
 * Architectural role:
 *   Implements all control and membership state transitions for persistent Track A
 *   (`c_<uuidv7>`) chats, plus registered-user directory, profile, DM privacy, and
 *   blocking rules shared across Track A and Track B handshakes.
 *
 * Concurrency and locking:
 *   - Durable chat, member, policy, and ownership updates execute through `ITrackAStore`
 *     (atomic ownership transfer via `transfer_chat_ownership_atomic()`).
 *   - Audit trail writes serialize under `TrackAChatService::audit_chain_mutex_`.
 *
 * Security invariants:
 *   - 5-level RBAC rank hierarchy (`Owner > Admin > Moderator > Member > Guest`):
 *     invite, kick, role changes, and mutes strictly require `role_rank(actor) > role_rank(target)`.
 *   - Single-Owner invariant: `Owner` can never be assigned via `invite_member()` or
 *     `set_member_role()`, and the sole active Owner cannot leave a populated chat;
 *     ownership handover must occur atomically via `transfer_ownership()`.
 *   - Zero-plaintext server invariant on private chats (`direct`, `group`, `private_room`):
 *     the server never generates plaintext `K_epoch` for private chats. Create, invite,
 *     and online kick fail closed without `client_wrapped_epoch_keys`; voluntary leave,
 *     offline CLI kick, and device revocation bump `current_epoch` and raise the lazy
 *     rotation barrier (`needs_epoch_rotation = true`) until an active member supplies
 *     client-sealed bundles via `distribute_epoch_keys()`. Only `public_channel` falls
 *     back to server-assisted `seal_fresh_epoch_key_for_active_members()`.
 *   - L1 ceiling enforcement on L2 overrides (`update_chat_policy`): retention days,
 *     `@all` daily quota, and guest allowance can only tighten (never exceed) L1 global
 *     `ServerPolicyRecord` limits.
 *   - `joined_epoch` isolation: invite and public join increment `current_epoch` BEFORE
 *     writing the new membership row so `joined_epoch` prevents pre-join history access.
 *   - Bidirectional user blocks gate 1:1 DM creation/reuse and Track B offers; profile
 *     updates forbid mutating PoP-bound GPG keys outside the PoP challenge flow.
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
using shared::identity::role_rank;
using shared::identity::role_to_string;
using shared::protocol::ProtocolErrorCode;

// Server-assisted epoch key sealing (used ONLY for `public_channel` fallback where
// zero-plaintext client-side sealing is not required). Generates a fresh 256-bit `K_epoch`
// and seals it to every active member's enrolled device X25519 keys (or guest ephemeral key).
size_t TrackAChatService::seal_fresh_epoch_key_for_active_members(
    std::string_view chat_id,
    uint64_t epoch,
    int64_t now_ms,
    std::string_view capture_principal_id,
    std::vector<uint8_t>* captured_bundle) {
  const auto fresh_epoch_key = shared::crypto::SecureByteBuffer::random(
      shared::crypto::EpochKeyDistributor::kEpochKeyBytes);
  size_t sealed_device_count = 0;
  const auto active_members = store_.list_active_chat_members(chat_id);
  if (!active_members.ok()) {
    return 0;
  }
  for (auto member : *active_members.value) {
    const auto parsed = PrefixedUuidV7::parse(member.principal_id);
    if (!parsed.has_value()) {
      continue;
    }
    std::vector<shared::crypto::DeviceWrappedEpochKey> wrapped;
    if (parsed->is_registered_user()) {
      const auto devs = store_.list_active_devices(member.principal_id);
      if (!devs.ok()) {
        continue;
      }
      wrapped.reserve(devs.value->size());
      for (const auto& dev : *devs.value) {
        const auto sealed = shared::crypto::EpochKeyDistributor::seal_for_device(
            chat_id, epoch, dev.device_id, fresh_epoch_key.span(), dev.dh_x25519_pub);
        if (sealed.has_value()) {
          wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{dev.device_id, *sealed});
          ++sealed_device_count;
        }
      }
    } else if (parsed->is_guest()) {
      // Seal epoch key to the guest's ephemeral X25519 public key (keyed by guest_id slot).
      const auto guest = store_.find_valid_guest(member.principal_id, now_ms);
      if (!guest.ok() || !guest.value->ephemeral_x25519_pub.has_value()) {
        continue;
      }
      const auto sealed = shared::crypto::EpochKeyDistributor::seal_for_device(
          chat_id, epoch, member.principal_id, fresh_epoch_key.span(),
          *guest.value->ephemeral_x25519_pub);
      if (sealed.has_value()) {
        wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{member.principal_id, *sealed});
        ++sealed_device_count;
      }
    } else {
      continue;
    }
    member.wrapped_epoch_key_for_devices =
        shared::crypto::EpochKeyDistributor::encode_device_key_bundle(wrapped);
    member.updated_at_ms = now_ms;
    if (captured_bundle != nullptr && !capture_principal_id.empty() &&
        member.principal_id == capture_principal_id) {
      *captured_bundle = member.wrapped_epoch_key_for_devices;
    }
    (void)store_.upsert_chat_member(member);
  }
  return sealed_device_count;
}

// Installs client-sealed per-device `K_epoch` bundles for active members without ever
// inspecting or possessing the plaintext epoch key on the server.
size_t TrackAChatService::apply_client_wrapped_epoch_keys(
    std::string_view chat_id,
    int64_t now_ms,
    const ClientWrappedEpochKeyMap& client_wrapped_keys,
    std::string_view capture_principal_id,
    std::vector<uint8_t>* captured_bundle) {
  size_t applied_devices = 0;
  const auto active_members = store_.list_active_chat_members(chat_id);
  if (!active_members.ok()) {
    return 0;
  }
  for (auto member : *active_members.value) {
    const auto it = client_wrapped_keys.find(member.principal_id);
    if (it == client_wrapped_keys.end() || it->second.empty()) {
      continue;
    }
    const auto decoded =
        shared::crypto::EpochKeyDistributor::decode_device_key_bundle(it->second);
    if (!decoded.has_value() || decoded->empty()) {
      continue;
    }
    member.wrapped_epoch_key_for_devices = it->second;
    member.updated_at_ms = now_ms;
    if (captured_bundle != nullptr && !capture_principal_id.empty() &&
        member.principal_id == capture_principal_id) {
      *captured_bundle = member.wrapped_epoch_key_for_devices;
    }
    if (store_.upsert_chat_member(member).ok()) {
      applied_devices += decoded->size();
    }
  }
  return applied_devices;
}

// Lists all active Track A chats for `principal_id`, enriching each summary with
// pinned message IDs and retention-filtered unread @mention counts.
storage::StorageResult<std::vector<storage::ChatSummaryRecord>>
TrackAChatService::list_chats_for_principal(std::string_view principal_id, int64_t now_ms) {
  auto res = store_.list_chats_for_principal(principal_id);
  if (!res.ok()) {
    return res;
  }
  const auto pol = store_.get_policy();
  const policy::RetentionPolicyConfig rcfg =
      pol.ok() ? policy::RetentionPolicyConfig{pol.value->default_retention_days,
                                               pol.value->max_retention_days}
               : policy::RetentionPolicyConfig{};
  for (auto& summary : *res.value) {
    if (auto pins = store_.list_pinned_message_ids(summary.chat.chat_id); pins.ok()) {
      summary.pinned_message_ids = std::move(*pins.value);
    }
    const int64_t cutoff_ms =
        (now_ms > 0)
            ? policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
                  now_ms, rcfg, summary.chat.retention_days_override)
            : 0;
    if (auto mentions = store_.count_unread_mentions(
            summary.chat.chat_id, principal_id, summary.membership.last_read_seq, cutoff_ms);
        mentions.ok()) {
      summary.unread_mention_count = *mentions.value;
    }
  }
  return res;
}

// Searches active registered users by prefix/substring (query bounded to 1..64 bytes).
storage::StorageResult<std::vector<storage::UserRecord>> TrackAChatService::search_users(
    std::string_view query,
    uint32_t limit) {
  if (query.empty() || query.size() > 64) {
    return storage::StorageResult<std::vector<storage::UserRecord>>::failure(
        ProtocolErrorCode::InvalidIdentifier, "search query must be 1..64 bytes");
  }
  return store_.search_users(query, limit);
}

// Lists discoverable `public_channel` chats matching optional substring `query`.
storage::StorageResult<std::vector<storage::PublicChatSummaryRecord>>
TrackAChatService::list_public_chats(std::string_view query, uint32_t limit) {
  if (query.size() > 64) {
    return storage::StorageResult<std::vector<storage::PublicChatSummaryRecord>>::failure(
        ProtocolErrorCode::InvalidIdentifier, "query exceeds 64 bytes");
  }
  return store_.list_public_chats(query, limit);
}

// Self-service join into an active `public_channel`. Enforces L1 && L2 guest policy,
// returns idempotently if already active, and rotates epoch before persisting membership
// so `joined_epoch` accurately marks the join boundary before sealing the public epoch key.
storage::StorageResult<storage::ChatSummaryRecord> TrackAChatService::join_public_chat(
    std::string_view chat_id,
    std::string_view principal_id,
    bool is_guest,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::TrackViolation, "Track A public join requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(chat.status.code,
                                                                       chat.status.message);
  }
  if (chat.value->chat_type != "public_channel") {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::Forbidden, "only public_channel chats support self-service join");
  }
  if (chat.value->status == "archived") {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot join an archived public channel");
  }
  if (is_guest) {
    const auto pol = store_.get_policy();
    const bool l1_guest = pol.ok() && pol.value->guest_enabled;
    const bool l2_guest = chat.value->allow_guests_override.value_or(l1_guest);
    if (!l1_guest || !l2_guest) {
      return storage::StorageResult<storage::ChatSummaryRecord>::failure(
          ProtocolErrorCode::GuestDisabled, "guests are not allowed in this public channel");
    }
  }
  const auto existing = store_.find_chat_member(chat_id, principal_id);
  if (existing.ok() && existing.value->join_state == "active") {
    storage::ChatSummaryRecord summary;
    summary.chat = *chat.value;
    summary.membership = *existing.value;
    return storage::StorageResult<storage::ChatSummaryRecord>::success(std::move(summary));
  }
  const shared::identity::ChatRole assigned =
      is_guest ? shared::identity::ChatRole::Guest : shared::identity::ChatRole::Member;
  storage::ChatMemberRecord m;
  m.chat_id = std::string(chat_id);
  m.principal_id = std::string(principal_id);
  m.role = assigned;
  m.permission_mask = shared::identity::default_permission_mask(assigned);
  m.joined_epoch = chat.value->current_epoch;
  m.join_state = "active";
  m.updated_at_ms = now_ms;

  // Rotate to a fresh epoch BEFORE persisting the joiner's membership so `joined_epoch`
  // in DB accurately records the new epoch (preserving pre-join history cutoff), then seal
  // the new 256-bit epoch key for all active registered members.
  auto updated_chat = *chat.value;
  const auto new_epoch = store_.increment_chat_epoch(chat_id);
  if (new_epoch.ok()) {
    updated_chat.current_epoch = *new_epoch.value;
    m.joined_epoch = *new_epoch.value;
  }
  if (auto st = store_.upsert_chat_member(m); !st.ok()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(st.code, st.message);
  }
  if (new_epoch.ok()) {
    (void)seal_fresh_epoch_key_for_active_members(
        chat_id, *new_epoch.value, now_ms, principal_id, &m.wrapped_epoch_key_for_devices);
  }

  if (auto audit_st = record_audit_event(
          principal_id, is_guest ? "guest" : "user", "CHAT_PUBLIC_JOINED", std::string(chat_id),
          std::nullopt, "{\"new_epoch\":" + std::to_string(updated_chat.current_epoch) + "}",
          now_ms);
      !audit_st.ok()) {
    std::fprintf(stderr, "[teleneko][warn] failed to record CHAT_PUBLIC_JOINED audit event: %s\n",
                 audit_st.message.c_str());
  }
  storage::ChatSummaryRecord summary;
  summary.chat = std::move(updated_chat);
  summary.membership = std::move(m);
  return storage::StorageResult<storage::ChatSummaryRecord>::success(std::move(summary));
}

// Lists active members of a Track A chat (restricted to active members of that chat).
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

// Creates a new Track A chat online (or returns an existing 1:1 direct chat idempotently).
// Enforces registered-user creator, 1:1 DM deduplication + bidirectional user block +
// target dm_policy, group guest/block validation, and strict zero-plaintext client-sealed
// epoch keys for private chats (falling back to server sealing only on `public_channel`).
storage::StorageResult<storage::ChatSummaryRecord> TrackAChatService::create_chat_online(
    std::string_view creator_user_id,
    std::string_view chat_type,
    std::string_view title,
    const std::vector<std::string>& initial_member_ids,
    int64_t now_ms,
    bool* out_already_existed,
    std::string_view client_chat_id,
    const ClientWrappedEpochKeyMap* client_wrapped_keys) {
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

  // Deduplicate 1:1 direct chats: strictly require exactly 1 registered user peer
  // (preventing >1-peer or guest bypasses of user blocks and dm_policy).
  if (chat_type == "direct") {
    std::vector<std::string> peers;
    for (const auto& mid : initial_member_ids) {
      if (mid == creator_user_id) continue;
      if (std::find(peers.begin(), peers.end(), mid) == peers.end()) {
        peers.push_back(mid);
      }
    }
    if (peers.size() != 1U) {
      return storage::StorageResult<storage::ChatSummaryRecord>::failure(
          ProtocolErrorCode::InvalidIdentifier,
          "direct chat requires exactly one peer registered user (u_<uuidv7>)");
    }
    const auto parsed_peer = PrefixedUuidV7::parse(peers[0]);
    if (!parsed_peer.has_value() || !parsed_peer->is_registered_user()) {
      return storage::StorageResult<storage::ChatSummaryRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "direct chat peer must be a registered user (u_<uuidv7>)");
    }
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
    // Creating a brand-new 1:1 direct chat must also satisfy the target's dm_policy.
    const auto dm_st = check_direct_message_allowed(creator_user_id, peers[0]);
    if (!dm_st.ok()) {
      return storage::StorageResult<storage::ChatSummaryRecord>::failure(dm_st.code,
                                                                         dm_st.message);
    }
  } else if (!initial_member_ids.empty()) {
    // Validate initial members on group/channel/room creation against L1 guest policy and user blocks.
    const auto pol = store_.get_policy();
    const bool l1_guests = pol.ok() && pol.value->guest_enabled;
    for (const auto& mid : initial_member_ids) {
      if (mid == creator_user_id) continue;
      const auto pm = PrefixedUuidV7::parse(mid);
      if (!pm.has_value() || (!pm->is_registered_user() && !pm->is_guest())) continue;
      if (pm->is_guest() && !l1_guests) {
        return storage::StorageResult<storage::ChatSummaryRecord>::failure(
            ProtocolErrorCode::Forbidden, "guests are disabled by server policy");
      }
      if (pm->is_registered_user()) {
        const auto blk = store_.is_user_blocked(mid, creator_user_id);
        if (blk.ok() && *blk.value) {
          return storage::StorageResult<storage::ChatSummaryRecord>::failure(
              ProtocolErrorCode::Forbidden, "target user has blocked the chat creator");
        }
      }
    }
  }

  // BD-4: Private chats (direct/group/private_room) enforce strict zero-plaintext server
  // epoch key distribution. Missing client_wrapped_keys MUST fail closed rather than silently
  // generating plaintext K_epoch on the server.
  if (is_private_chat_type(chat_type) &&
      (client_wrapped_keys == nullptr || client_wrapped_keys->empty())) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(
        ProtocolErrorCode::BadFrameHeader,
        "private chats require client_wrapped_epoch_keys (server never generates plaintext K_epoch)");
  }

  storage::ChatRecord chat;
  if (!client_chat_id.empty()) {
    const auto parsed_cid = PrefixedUuidV7::parse_expecting(client_chat_id, EntityPrefix::ChatA);
    if (!parsed_cid.has_value()) {
      return storage::StorageResult<storage::ChatSummaryRecord>::failure(
          ProtocolErrorCode::InvalidIdentifier, "client_chat_id must be a valid c_<uuidv7>");
    }
    chat.chat_id = std::string(client_chat_id);
  } else {
    chat.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  }
  chat.chat_type = std::string(chat_type);
  chat.title = std::string(title);
  chat.current_epoch = 1;
  chat.created_at_ms = now_ms;
  if (auto st = store_.create_chat(chat); !st.ok()) {
    return storage::StorageResult<storage::ChatSummaryRecord>::failure(st.code, st.message);
  }

  storage::ChatMemberRecord owner;
  owner.chat_id = chat.chat_id;
  owner.principal_id = std::string(creator_user_id);
  owner.role = shared::identity::ChatRole::Owner;
  owner.permission_mask = shared::identity::default_permission_mask(owner.role);
  owner.joined_epoch = 1;
  owner.join_state = "active";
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
    m.updated_at_ms = now_ms;
    (void)store_.upsert_chat_member(m);
  }

  // BD-4: Private chats strictly install client-sealed opaque bundles; only public_channel
  // permits server-assisted epoch key sealing.
  if (client_wrapped_keys != nullptr && !client_wrapped_keys->empty()) {
    (void)apply_client_wrapped_epoch_keys(
        chat.chat_id, now_ms, *client_wrapped_keys, creator_user_id,
        &owner.wrapped_epoch_key_for_devices);
  } else if (!is_private_chat_type(chat.chat_type)) {
    (void)seal_fresh_epoch_key_for_active_members(
        chat.chat_id, 1, now_ms, creator_user_id, &owner.wrapped_epoch_key_for_devices);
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

// Invites a principal into a non-direct, non-archived Track A chat with RBAC rank
// checks (`Owner > Admin > Moderator > Member > Guest`), single-Owner guard, L2
// `allow_member_invite` delegation, L1 && L2 guest check, user-block check, and
// zero-plaintext epoch rotation on private chats (`public_channel` falls back to server seal).
storage::StorageResult<storage::ChatMemberRecord> TrackAChatService::invite_member(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view target_principal_id,
    shared::identity::ChatRole role,
    int64_t now_ms,
    const ClientWrappedEpochKeyMap* client_wrapped_keys) {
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
  if (chat.value->chat_type == "direct") {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot invite members into a 1:1 direct chat");
  }
  if (chat.value->status == "archived") {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot invite members into an archived chat");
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
  // Enforce single-Owner invariant and role-rank ceiling on invited roles.
  if (role == shared::identity::ChatRole::Owner) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "cannot invite a second Owner; ownership changes must use transfer_ownership");
  }
  if (!allowed_by_member_policy && role_rank(actor.value->role) <= role_rank(role)) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "cannot invite a member with equal or higher role than actor");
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
  if (is_private_chat_type(chat.value->chat_type) &&
      (client_wrapped_keys == nullptr || client_wrapped_keys->empty())) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::BadFrameHeader,
        "private chat invites require client_wrapped_epoch_keys (zero-plaintext server)");
  }

  // Rotate to a fresh epoch BEFORE persisting membership so DB `joined_epoch` equals the
  // new epoch (enforcing strict pre-join history/media cutoff), then install client-sealed
  // opaque bundles (zero-plaintext server) or server-seal for public_channel only.
  uint64_t active_epoch = chat.value->current_epoch;
  const auto new_epoch = store_.increment_chat_epoch(chat_id);
  if (new_epoch.ok()) {
    active_epoch = *new_epoch.value;
  }
  storage::ChatMemberRecord rec;
  rec.chat_id = std::string(chat_id);
  rec.principal_id = std::string(target_principal_id);
  rec.role = role;
  rec.permission_mask = shared::identity::sanitize_permissions_for_principal(
      parsed_target->prefix(), shared::identity::default_permission_mask(role));
  rec.joined_epoch = active_epoch;
  rec.join_state = "active";
  rec.updated_at_ms = now_ms;
  if (auto st = store_.upsert_chat_member(rec); !st.ok()) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(st.code, st.message);
  }
  if (new_epoch.ok()) {
    if (client_wrapped_keys != nullptr && !client_wrapped_keys->empty()) {
      (void)apply_client_wrapped_epoch_keys(
          chat_id, now_ms, *client_wrapped_keys, target_principal_id,
          &rec.wrapped_epoch_key_for_devices);
      if (chat.value->needs_epoch_rotation) {
        (void)store_.set_chat_needs_epoch_rotation(chat_id, false);
      }
    } else if (!is_private_chat_type(chat.value->chat_type)) {
      (void)seal_fresh_epoch_key_for_active_members(
          chat_id, active_epoch, now_ms, target_principal_id, &rec.wrapped_epoch_key_for_devices);
    }
  }
  (void)record_audit_event(actor_user_id, "admin", "TRACK_A_MEMBER_INVITED",
                           std::string(chat_id), std::string(target_principal_id),
                           "{\"role\":\"" + std::string(role_to_string(role)) +
                               "\",\"new_epoch\":" + std::to_string(active_epoch) + "}",
                           now_ms);
  return storage::StorageResult<storage::ChatMemberRecord>::success(std::move(rec));
}

// Looks up an active registered user's device keys (active-only by default, or full
// history including revoked devices when `include_revoked` is true).
storage::StorageResult<TrackAChatService::UserDeviceLookupResult>
TrackAChatService::lookup_user_devices(std::string_view user_id,
                                       std::string_view username,
                                       bool include_revoked) {
  storage::StorageResult<storage::UserRecord> user_res =
      !user_id.empty() ? store_.find_user_by_id(user_id)
                       : store_.find_user_by_username(username);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<UserDeviceLookupResult>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto devs = include_revoked ? store_.list_all_devices(user_res.value->user_id)
                                    : store_.list_active_devices(user_res.value->user_id);
  if (!devs.ok()) {
    return storage::StorageResult<UserDeviceLookupResult>::failure(
        devs.status.code, devs.status.message);
  }
  UserDeviceLookupResult out;
  out.user_id = user_res.value->user_id;
  out.username = user_res.value->username;
  out.devices = *devs.value;
  return storage::StorageResult<UserDeviceLookupResult>::success(std::move(out));
}

// Kicks an active lower-ranked member from a non-direct chat, clears their wrapped epoch
// key, increments `current_epoch`, and installs client-sealed replacement keys (or sets
// `needs_epoch_rotation = true` for offline CLI kicks on private chats; server-seals only
// for `public_channel`).
storage::StorageResult<uint64_t> TrackAChatService::kick_member_and_rotate_epoch(
    std::string_view chat_id,
    std::string_view actor_user_id,
    std::string_view target_principal_id,
    int64_t now_ms,
    const ClientWrappedEpochKeyMap* client_wrapped_keys,
    bool allow_lazy_rotation_for_offline_cli) {
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<uint64_t>::failure(ProtocolErrorCode::NotFound, "chat not found");
  }
  if (chat.value->chat_type == "direct") {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "cannot kick members from a 1:1 direct chat");
  }
  if (actor_user_id == target_principal_id) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "cannot kick self; use leave_chat instead");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::KickMembers)) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "actor lacks KickMembers permission");
  }

  auto target = store_.find_chat_member(chat_id, target_principal_id);
  if (!target.ok() || target.value->join_state != "active") {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::NotFound, "active target member not found in chat");
  }
  if (target.value->role == shared::identity::ChatRole::Owner ||
      role_rank(actor.value->role) <= role_rank(target.value->role)) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::Forbidden, "insufficient role hierarchy to kick target member");
  }

  const bool is_private = is_private_chat_type(chat.value->chat_type);
  const bool has_client_keys =
      (client_wrapped_keys != nullptr && !client_wrapped_keys->empty());
  if (is_private && !has_client_keys && !allow_lazy_rotation_for_offline_cli) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::BadFrameHeader,
        "private chat kick requires client_wrapped_epoch_keys (server never generates plaintext K_epoch)");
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

  size_t sealed_device_count = 0;
  if (has_client_keys) {
    sealed_device_count = apply_client_wrapped_epoch_keys(chat_id, now_ms, *client_wrapped_keys);
    if (chat.value->needs_epoch_rotation) {
      (void)store_.set_chat_needs_epoch_rotation(chat_id, false);
    }
  } else if (!is_private) {
    sealed_device_count = seal_fresh_epoch_key_for_active_members(chat_id, *new_epoch.value, now_ms);
  } else {
    // Offline CLI kick on private chat: enforce lazy client rotation with zero server plaintext.
    (void)store_.set_chat_needs_epoch_rotation(chat_id, true);
  }

  (void)record_audit_event(
      actor_user_id, "admin", "TRACK_A_MEMBER_KICK_EPOCH_ROTATE",
      std::string(chat_id), std::string(target_principal_id),
      "{\"new_epoch\":" + std::to_string(*new_epoch.value) +
          ",\"sealed_devices\":" + std::to_string(sealed_device_count) + "}",
      now_ms);
  return new_epoch;
}

// Persists client-sealed per-device `K_epoch` bundles for the chat's current epoch.
// Regular members may always update their own device bundle (e.g. after enrolling a new
// device); distributing for other members requires Invite/Kick permission OR an active
// `needs_epoch_rotation` barrier. Clears `needs_epoch_rotation` once every active member
// has been covered in the submitted batch.
storage::StorageResult<uint32_t> TrackAChatService::distribute_epoch_keys(
    std::string_view chat_id,
    std::string_view actor_user_id,
    uint64_t epoch,
    const ClientWrappedEpochKeyMap& member_keys,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<uint32_t>::failure(
        ProtocolErrorCode::TrackViolation, "distribute_epoch_keys requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<uint32_t>::failure(ProtocolErrorCode::NotFound, "chat not found");
  }
  if (epoch != chat.value->current_epoch) {
    return storage::StorageResult<uint32_t>::failure(
        ProtocolErrorCode::Forbidden, "epoch mismatch for distribute_epoch_keys");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active") {
    return storage::StorageResult<uint32_t>::failure(
        ProtocolErrorCode::Forbidden, "caller is not an active chat member");
  }
  // When `needs_epoch_rotation` is set on a private chat (e.g. after member leave or device revoke),
  // ANY active registered member may submit the client-sealed replacement epoch bundle for all active members.
  const bool can_distribute_others =
      chat.value->needs_epoch_rotation ||
      has_permission(actor.value->permission_mask, PermissionBit::InviteMembers) ||
      has_permission(actor.value->permission_mask, PermissionBit::KickMembers);
  if (member_keys.empty()) {
    return storage::StorageResult<uint32_t>::failure(
        ProtocolErrorCode::BadFrameHeader, "member_keys must be non-empty");
  }

  uint32_t updated = 0;
  for (const auto& [target_pid, bundle] : member_keys) {
    if (target_pid != actor_user_id && !can_distribute_others) {
      return storage::StorageResult<uint32_t>::failure(
          ProtocolErrorCode::Forbidden,
          "non-admin member may only distribute epoch keys for own devices");
    }
    const auto decoded = shared::crypto::EpochKeyDistributor::decode_device_key_bundle(bundle);
    if (!decoded.has_value() || decoded->empty()) {
      return storage::StorageResult<uint32_t>::failure(
          ProtocolErrorCode::BadFrameHeader, "invalid wrapped_epoch_key_for_devices bundle");
    }
    auto target_member = store_.find_chat_member(chat_id, target_pid);
    if (!target_member.ok() || target_member.value->join_state != "active") {
      return storage::StorageResult<uint32_t>::failure(
          ProtocolErrorCode::NotFound, "target active chat member not found");
    }
    target_member.value->wrapped_epoch_key_for_devices = bundle;
    target_member.value->updated_at_ms = now_ms;
    if (auto st = store_.upsert_chat_member(*target_member.value); !st.ok()) {
      return storage::StorageResult<uint32_t>::failure(st.code, st.message);
    }
    ++updated;
  }

  // Clear `needs_epoch_rotation` once all active registered members have received keys in this batch.
  if (chat.value->needs_epoch_rotation) {
    const auto active_members = store_.list_active_chat_members(chat_id);
    bool all_covered = active_members.ok();
    if (all_covered) {
      for (const auto& m : *active_members.value) {
        if (member_keys.find(m.principal_id) == member_keys.end()) {
          all_covered = false;
          break;
        }
      }
    }
    if (all_covered) {
      (void)store_.set_chat_needs_epoch_rotation(chat_id, false);
    }
  }
  return storage::StorageResult<uint32_t>::success(updated);
}

// Voluntarily removes the caller from a Track A chat and rotates `current_epoch`.
// Blocks the sole active Owner from abandoning a chat that still has other active members.
// Raises `needs_epoch_rotation = true` on private chats (zero server plaintext) and
// server-seals immediately only on `public_channel`.
storage::StorageResult<uint64_t> TrackAChatService::leave_chat_and_rotate_epoch(
    std::string_view chat_id,
    std::string_view principal_id,
    int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageResult<uint64_t>::failure(
        ProtocolErrorCode::TrackViolation, "leave chat requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return storage::StorageResult<uint64_t>::failure(ProtocolErrorCode::NotFound, "chat not found");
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

  // BD-4: Private chats NEVER generate plaintext K_epoch on the server; mark lazy client
  // rotation barrier (`needs_epoch_rotation = true`) until an active member submits new keys.
  size_t sealed_device_count = 0;
  if (is_private_chat_type(chat.value->chat_type)) {
    (void)store_.set_chat_needs_epoch_rotation(chat_id, true);
  } else {
    sealed_device_count =
        seal_fresh_epoch_key_for_active_members(chat_id, *new_epoch.value, now_ms);
  }

  (void)record_audit_event(
      principal_id, "user", "TRACK_A_MEMBER_LEAVE_EPOCH_ROTATE",
      std::string(chat_id), std::string(principal_id),
      "{\"new_epoch\":" + std::to_string(*new_epoch.value) +
          ",\"sealed_devices\":" + std::to_string(sealed_device_count) + "}",
      now_ms);
  return new_epoch;
}

// Immediately rotates `current_epoch` across every non-archived chat containing `user_id`
// after a device is revoked so the revoked device cannot decrypt future messages.
// Private chats wipe the stale wrapped bundle and raise `needs_epoch_rotation = true`;
// `public_channel` chats re-seal immediately excluding the revoked device.
storage::StorageResult<std::vector<std::pair<std::string, uint64_t>>>
TrackAChatService::rotate_epochs_after_device_revocation(std::string_view user_id,
                                                         std::string_view revoked_device_id,
                                                         int64_t now_ms) {
  const auto chats_res = store_.list_chats_for_principal(user_id);
  if (!chats_res.ok()) {
    return storage::StorageResult<std::vector<std::pair<std::string, uint64_t>>>::failure(
        chats_res.status.code, chats_res.status.message);
  }

  std::vector<std::pair<std::string, uint64_t>> rotated;
  for (const auto& summary : *chats_res.value) {
    if (summary.chat.status == "archived") {
      continue;
    }
    const auto new_epoch = store_.increment_chat_epoch(summary.chat.chat_id);
    if (!new_epoch.ok()) {
      continue;
    }
    if (is_private_chat_type(summary.chat.chat_type)) {
      // Clear stale wrapped epoch bundle containing revoked_device_id and enforce lazy client rotation.
      auto mem = summary.membership;
      mem.wrapped_epoch_key_for_devices.clear();
      mem.updated_at_ms = now_ms;
      (void)store_.upsert_chat_member(mem);
      (void)store_.set_chat_needs_epoch_rotation(summary.chat.chat_id, true);
    } else {
      // Public channel: re-seal immediately excluding the now-revoked device.
      (void)seal_fresh_epoch_key_for_active_members(summary.chat.chat_id, *new_epoch.value, now_ms);
    }
    (void)record_audit_event(
        user_id, "user", "TRACK_A_DEVICE_REVOKE_EPOCH_ROTATE",
        summary.chat.chat_id, std::string(revoked_device_id),
        "{\"new_epoch\":" + std::to_string(*new_epoch.value) + "}", now_ms);
    rotated.emplace_back(summary.chat.chat_id, *new_epoch.value);
  }
  return storage::StorageResult<std::vector<std::pair<std::string, uint64_t>>>::success(
      std::move(rotated));
}

// Updates an active member's RBAC role and recomputes their sanitized permission mask.
// Enforces ManageRoles permission, single-Owner invariant (cannot assign or modify Owner),
// and strict rank dominance (`role_rank(actor) > role_rank(target)`).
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
  // Enforce single-Owner invariant: Owner role cannot be granted via set_member_role().
  if (new_role == shared::identity::ChatRole::Owner) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "cannot assign Owner role via set_member_role; use transfer_ownership instead");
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
  if (target.value->role == shared::identity::ChatRole::Owner ||
      role_rank(actor.value->role) <= role_rank(target.value->role)) {
    return storage::StorageResult<storage::ChatMemberRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "cannot alter role of Owner or member with equal/higher rank");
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

// Renames a non-direct, non-archived Track A chat (1..128 bytes; requires ManageChatProfile).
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
  if (chat.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot rename an archived chat");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::ManageChatProfile)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks ManageChatProfile permission to rename chat");
  }
  auto st = store_.rename_chat(chat_id, new_title);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_CHAT_RENAMED",
                             std::string(chat_id), std::string(chat_id), "{}", now_ms);
  }
  return st;
}

// Soft-archives a Track A chat (read-only freeze; requires ArchiveChat permission).
storage::StorageStatus TrackAChatService::archive_chat(std::string_view chat_id,
                                                       std::string_view actor_user_id,
                                                       int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "archive_chat requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return chat.status;
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::ArchiveChat)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks ArchiveChat permission");
  }
  auto st = store_.set_chat_status(chat_id, "archived", now_ms);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_CHAT_ARCHIVED",
                             std::string(chat_id), std::string(chat_id), "{}", now_ms);
  }
  return st;
}

// Restores a soft-archived Track A chat back to active status (requires ArchiveChat).
storage::StorageStatus TrackAChatService::unarchive_chat(std::string_view chat_id,
                                                         std::string_view actor_user_id,
                                                         int64_t now_ms) {
  const auto parsed_chat = PrefixedUuidV7::parse(chat_id);
  if (!parsed_chat.has_value() || !parsed_chat->is_track_a_chat()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TrackViolation,
                                         "unarchive_chat requires c_<uuidv7>");
  }
  const auto chat = store_.find_chat(chat_id);
  if (!chat.ok()) {
    return chat.status;
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::ArchiveChat)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks ArchiveChat permission");
  }
  auto st = store_.set_chat_status(chat_id, "active", std::nullopt);
  if (st.ok()) {
    (void)record_audit_event(actor_user_id, "admin", "TRACK_A_CHAT_UNARCHIVED",
                             std::string(chat_id), std::string(chat_id), "{}", now_ms);
  }
  return st;
}

// Atomically transfers single-Owner control of a non-direct chat to another active
// registered user (`u_<uuidv7>`) via `store_.transfer_chat_ownership_atomic()`.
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
  auto st = store_.transfer_chat_ownership_atomic(chat_id, current_owner_id,
                                                  new_owner_user_id, now_ms);
  if (st.ok()) {
    (void)record_audit_event(current_owner_id, "admin", "TRACK_A_OWNERSHIP_TRANSFERRED",
                             std::string(chat_id), std::string(new_owner_user_id), "{}", now_ms);
  }
  return st;
}

// Mutes or unmutes a strictly lower-ranked active chat member until `muted_until_ms`.
// Enforces MuteMembers permission, no self-mute, and `role_rank(actor) > role_rank(target)`.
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
      !has_permission(actor.value->permission_mask, PermissionBit::MuteMembers)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks MuteMembers permission to mute members");
  }
  const auto target = store_.find_chat_member(chat_id, target_principal_id);
  if (!target.ok() || target.value->join_state != "active") {
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound,
                                         "target active member not found");
  }
  if (role_rank(actor.value->role) <= role_rank(target.value->role)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot mute a member with equal or higher role");
  }
  auto st = store_.set_member_muted_until(chat_id, target_principal_id,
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

// Sets the caller's personal notification-mute expiration for a Track A chat.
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

// Updates per-chat slow-mode messaging cap on a non-direct, non-archived chat
// (requires ManageChatPolicy permission).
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
  if (chat.value->status == "archived") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot modify slow mode on an archived chat");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active" ||
      !has_permission(actor.value->permission_mask, PermissionBit::ManageChatPolicy)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "actor lacks ManageChatPolicy permission to configure chat slow mode");
  }
  auto st = store_.update_chat_slow_mode(chat_id, max_msgs_per_min);
  if (st.ok()) {
    (void)record_audit_event(
        actor_user_id, "admin", "TRACK_A_CHAT_SLOW_MODE_UPDATED",
        std::string(chat_id), std::nullopt,
        "{\"max_msgs_per_min\":" + std::to_string(max_msgs_per_min) + "}", now_ms);
  }
  return st;
}

// Applies a partial L2 per-chat policy patch on a non-direct, non-archived chat.
// Separates ManageRetentionOverride from ManageChatPolicy permissions and strictly
// enforces L1 global ceilings (`retention_days_override <= l1.max_retention_days`,
// `mention_all_daily_limit_override <= l1.mention_all_daily_limit`, and guests cannot
// be enabled when `l1.guest_enabled == false`).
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
  if (chat.value->status == "archived") {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot modify policies on an archived chat");
  }
  const auto actor = store_.find_chat_member(chat_id, actor_user_id);
  if (!actor.ok() || actor.value->join_state != "active") {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden, "actor is not an active chat member");
  }
  const bool touches_retention =
      patch.retention_days_override.has_value() || patch.clear_retention_days_override;
  const bool touches_other_policy =
      patch.slow_mode_max_msgs_per_min.has_value() ||
      patch.mention_all_daily_limit_override.has_value() ||
      patch.clear_mention_all_daily_limit_override ||
      patch.allow_guests_override.has_value() || patch.clear_allow_guests_override ||
      patch.allow_media_upload.has_value() || patch.allow_member_invite.has_value() ||
      patch.extra_policy_json.has_value();
  if (touches_retention &&
      !has_permission(actor.value->permission_mask, PermissionBit::ManageRetentionOverride)) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "actor lacks ManageRetentionOverride permission to modify chat retention");
  }
  if (touches_other_policy &&
      !has_permission(actor.value->permission_mask, PermissionBit::ManageChatPolicy)) {
    return storage::StorageResult<storage::ChatPolicyRecord>::failure(
        ProtocolErrorCode::Forbidden,
        "actor lacks ManageChatPolicy permission to update chat policy");
  }
  if (!touches_retention && !touches_other_policy &&
      !has_permission(actor.value->permission_mask, PermissionBit::ManageChatPolicy) &&
      !has_permission(actor.value->permission_mask, PermissionBit::ManageRetentionOverride)) {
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
    merged.retention_days_override = patch.retention_days_override;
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
    merged.mention_all_daily_limit_override = patch.mention_all_daily_limit_override;
  }

  if (patch.clear_allow_guests_override) {
    merged.allow_guests_override = std::nullopt;
  } else if (patch.allow_guests_override.has_value()) {
    if (*patch.allow_guests_override && !l1.guest_enabled) {
      return storage::StorageResult<storage::ChatPolicyRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "cannot enable chat guests when global server policy disables guests");
    }
    merged.allow_guests_override = patch.allow_guests_override;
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

// Validates user DM privacy policy enum values ("everyone" | "shared_chat_only" | "nobody").
bool TrackAChatService::is_valid_dm_policy(std::string_view policy) noexcept {
  return policy == "everyone" || policy == "shared_chat_only" || policy == "nobody";
}

// Evaluates whether `initiator_user_id` may start a 1:1 Track A direct chat or Track B
// secret session with `target_user_id`, enforcing bidirectional user blocks and the
// target's `dm_policy` ("everyone", "nobody", or "shared_chat_only" non-direct overlap).
storage::StorageStatus TrackAChatService::check_direct_message_allowed(
    std::string_view initiator_user_id,
    std::string_view target_user_id) {
  if (initiator_user_id == target_user_id) {
    return storage::StorageStatus::success();
  }
  const auto blk1 = store_.is_user_blocked(target_user_id, initiator_user_id);
  const auto blk2 = store_.is_user_blocked(initiator_user_id, target_user_id);
  if ((blk1.ok() && *blk1.value) || (blk2.ok() && *blk2.value)) {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "cannot open direct chat due to user block");
  }
  const auto target = store_.find_user_by_id(target_user_id);
  if (!target.ok()) {
    return target.status;
  }
  const std::string& policy = target.value->dm_policy;
  if (policy.empty() || policy == "everyone") {
    return storage::StorageStatus::success();
  }
  if (policy == "nobody") {
    return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                         "target user does not accept direct messages");
  }
  if (policy == "shared_chat_only") {
    const auto init_chats = store_.list_chats_for_principal(initiator_user_id);
    const auto target_chats = store_.list_chats_for_principal(target_user_id);
    if (!init_chats.ok() || !target_chats.ok()) {
      return storage::StorageStatus::error(ProtocolErrorCode::InternalError,
                                           "failed to verify shared chat membership");
    }
    std::unordered_set<std::string> init_non_direct;
    for (const auto& s : *init_chats.value) {
      if (s.chat.chat_type != "direct") {
        init_non_direct.insert(s.chat.chat_id);
      }
    }
    for (const auto& s : *target_chats.value) {
      if (s.chat.chat_type != "direct" && init_non_direct.count(s.chat.chat_id) > 0U) {
        return storage::StorageStatus::success();
      }
    }
    return storage::StorageStatus::error(
        ProtocolErrorCode::Forbidden,
        "target user only accepts direct messages from shared chat members");
  }
  return storage::StorageStatus::error(ProtocolErrorCode::Forbidden,
                                       "target user direct-message policy denied");
}

// Updates a registered user's DM privacy policy and records an audit event.
storage::StorageResult<storage::UserRecord> TrackAChatService::set_user_dm_policy(
    std::string_view user_id,
    std::string_view dm_policy,
    std::string_view actor_id,
    std::string_view actor_kind,
    int64_t now_ms) {
  const auto parsed_user = PrefixedUuidV7::parse(user_id);
  if (!parsed_user.has_value() || !parsed_user->is_registered_user()) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "user_id must be a registered u_<uuidv7>");
  }
  if (!is_valid_dm_policy(dm_policy)) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier,
        "dm_policy must be everyone, shared_chat_only, or nobody");
  }
  if (auto st = store_.set_user_dm_policy(user_id, dm_policy); !st.ok()) {
    return storage::StorageResult<storage::UserRecord>::failure(st.code, st.message);
  }
  (void)record_audit_event(actor_id, actor_kind, "USER_DM_POLICY_UPDATED", std::nullopt,
                           std::string(user_id),
                           "{\"dm_policy\":\"" + std::string(dm_policy) + "\"}", now_ms);
  return store_.find_user_by_id(user_id);
}

// Updates a registered user's public profile fields (`display_name`, `avatar_sha256`,
// `bio`, and optional `dm_policy`). Preserves PoP-bound GPG keys and rejects any direct
// attempt to bind/rotate GPG fields outside `ControlBeginGpgBind`/`ControlCommitGpgBind`.
storage::StorageResult<storage::UserRecord> TrackAChatService::update_user_profile(
    std::string_view user_id,
    std::string_view display_name,
    std::string_view avatar_sha256,
    std::string_view bio,
    std::string_view gpg_key_fingerprint,
    std::string_view gpg_public_key_armored,
    int64_t now_ms,
    std::string_view dm_policy) {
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
  if (!dm_policy.empty() && !is_valid_dm_policy(dm_policy)) {
    return storage::StorageResult<storage::UserRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier,
        "dm_policy must be empty, everyone, shared_chat_only, or nobody");
  }
  const auto before = store_.find_user_by_id(user_id);
  const std::string prev_fpr = before.ok() ? before.value->gpg_key_fingerprint : std::string{};
  const std::string prev_pub = before.ok() ? before.value->gpg_public_key_armored : std::string{};
  const std::string prev_dm_policy = before.ok() ? before.value->dm_policy : std::string{"everyone"};

  // GPG-2: GPG public key binding, rotation, and revocation MUST go through the authenticated
  // Proof-of-Possession challenge flow (begin_gpg_key_bind / commit_gpg_key_bind / revoke_gpg_key).
  // Reject any attempt to mutate GPG key fields via plain profile updates, and preserve existing
  // PoP-bound GPG keys when updating display_name, avatar_sha256, bio, or dm_policy.
  if (!gpg_key_fingerprint.empty() || !gpg_public_key_armored.empty()) {
    const std::string req_fpr =
        shared::protocol::MessageContentCodec::is_valid_gpg_fingerprint(gpg_key_fingerprint)
            ? shared::protocol::MessageContentCodec::normalize_gpg_fingerprint(gpg_key_fingerprint)
            : std::string{};
    if (req_fpr.empty() || req_fpr != prev_fpr || gpg_public_key_armored != prev_pub) {
      return storage::StorageResult<storage::UserRecord>::failure(
          ProtocolErrorCode::Forbidden,
          "GPG key bind/rotate requires Proof-of-Possession via ControlBeginGpgBind/ControlCommitGpgBind");
    }
  }
  if (auto st = store_.update_user_profile(user_id, display_name, avatar_sha256, bio,
                                           prev_fpr, prev_pub);
      !st.ok()) {
    return storage::StorageResult<storage::UserRecord>::failure(st.code, st.message);
  }
  if (!dm_policy.empty()) {
    if (auto st = store_.set_user_dm_policy(user_id, dm_policy); !st.ok()) {
      return storage::StorageResult<storage::UserRecord>::failure(st.code, st.message);
    }
    if (prev_dm_policy != dm_policy) {
      (void)record_audit_event(user_id, "user", "USER_DM_POLICY_UPDATED", std::nullopt,
                               std::string(user_id),
                               "{\"dm_policy\":\"" + std::string(dm_policy) + "\"}", now_ms);
    }
  }
  return store_.find_user_by_id(user_id);
}

// Fetches an active registered user's public profile by `user_id` or `username`.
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

// Blocks or unblocks another registered user (`u_<uuidv7>`); forbids self-blocking.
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

// Lists all user IDs currently blocked by `blocker_user_id`.
storage::StorageResult<std::vector<std::string>> TrackAChatService::list_blocked_users(
    std::string_view blocker_user_id) {
  const auto p_blocker = PrefixedUuidV7::parse(blocker_user_id);
  if (!p_blocker.has_value() || !p_blocker->is_registered_user()) {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::Forbidden, "block list requires a registered u_<uuidv7> user");
  }
  return store_.list_blocked_users(blocker_user_id);
}

// Returns true if either `user_a` blocked `user_b` or `user_b` blocked `user_a`.
bool TrackAChatService::is_blocked_between(std::string_view user_a, std::string_view user_b) {
  if (user_a.empty() || user_b.empty() || user_a == user_b) {
    return false;
  }
  const auto blk1 = store_.is_user_blocked(user_a, user_b);
  if (blk1.ok() && *blk1.value) {
    return true;
  }
  const auto blk2 = store_.is_user_blocked(user_b, user_a);
  return blk2.ok() && *blk2.value;
}

}  // namespace teleneko::server::track_a