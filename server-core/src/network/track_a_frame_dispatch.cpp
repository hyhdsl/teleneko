/**
 * @file track_a_frame_dispatch.cpp
 * @brief Track A (`FrameTrack::TrackA`) binary frame opcode dispatcher for `TrackIsolationRouter`.
 *
 * Architectural role:
 *   Translates authenticated Track A protobuf payloads into `TrackAChatService` and
 *   `CasMediaStorage` operations, builds wire responses, and triggers real-time
 *   online push fan-out (`track_a_push_fanout_` / `same_user_push_fn_`) across active
 *   chat members and multi-device sessions.
 *
 * Concurrency and locking:
 *   `dispatch_track_a()` holds no router-level locks; state mutations are serialized
 *   inside `TrackAChatService` / `ITrackAStore` / `CasMediaStorage`, and push fan-out
 *   callbacks enqueue asynchronously onto target session strands.
 *
 * Security invariants:
 *   - Caller identity (`principal.principal_id`, `principal.device_id`) is always
 *     stamped server-side rather than trusting client-supplied sender fields.
 *   - Every `ControlError` propagates the inbound `header.request_id` for correlation;
 *     `ProtocolErrorCode::TrackViolation` (e.g., passing an `s_<uuidv7>` Track B ID
 *     into a Track A opcode) terminates the session (`disconnect = true`).
 *   - Guests are blocked from CAS media uploads, epoch key distribution, and chat
 *     archiving; all remaining RBAC/L2 checks execute inside `TrackAChatService`.
 *   - Recalled items serialized in `TrackASyncResponse` strip ciphertext and media
 *     references, emitting only the server-signed `RecallTombstoneEvent`.
 *   - Member kicks fan out `TrackAEpochRotate` to both remaining chat members AND
 *     the kicked principal's online devices so clients purge local chat caches/vaults.
 */
#include "teleneko/server/network/track_isolation_router.hpp"

#include <algorithm>

#include "media_frames.pb.h"
#include "track_a_frames.pb.h"

namespace teleneko::server::network {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

RoutedFrameResponse TrackIsolationRouter::dispatch_track_a(
    const auth::AuthenticatedPrincipal& principal,
    const BinaryFrameHeader& header,
    std::span<const uint8_t> payload,
    int64_t now_ms) {
  // Automatically propagate the inbound frame's request_id into every ControlError
  // emitted by Track A dispatch so async clients can correlate failures.
  const auto make_error = [&](ProtocolErrorCode code, std::string_view message,
                              bool disconnect = false,
                              uint16_t req_id = 0) -> RoutedFrameResponse {
    return TrackIsolationRouter::make_error(
        code, message, disconnect, req_id != 0 ? req_id : header.request_id);
  };

    // Opcode: TrackASendMessage
    // Persists a dual-key encrypted Track A message (server-stamping sender_id and
    // sender_device_id), pushes TrackAMessagePush to other online chat members/devices,
    // and replies with TrackASendMessageAck carrying allocated chat_seq and merkle_leaf_hash.
    if (header.msg_type == FrameMsgType::TrackASendMessage) {
      teleneko::proto::track_a::SendMessageRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SendMessageRequest");
      }
      storage::TrackAMessageRecord rec;
      rec.message_id = req.message_id();
      rec.chat_id = req.chat_id();
      rec.sender_id = principal.principal_id;
      rec.sender_device_id = principal.device_id;
      rec.epoch = req.epoch();
      rec.created_at_ms = (req.created_at_ms() > 0) ? req.created_at_ms() : now_ms;
      const auto& env = req.envelope();
      rec.ciphertext.assign(env.ciphertext().begin(), env.ciphertext().end());
      rec.content_nonce.assign(env.content_nonce().begin(), env.content_nonce().end());
      rec.wrapped_dek_group.assign(env.wrapped_dek_group().begin(), env.wrapped_dek_group().end());
      rec.group_wrap_nonce.assign(env.group_wrap_nonce().begin(), env.group_wrap_nonce().end());
      rec.wrapped_dek_audit.assign(env.wrapped_dek_audit().begin(), env.wrapped_dek_audit().end());
      rec.audit_key_version = env.audit_key_version();
      if (req.sig_sender().size() == 64) {
        std::copy_n(reinterpret_cast<const uint8_t*>(req.sig_sender().data()), 64,
                    rec.sig_sender.begin());
      }
      for (const auto& sha : req.media_sha256_refs()) {
        rec.media_sha256_refs.push_back(sha);
      }
      if (!req.reply_to_message_id().empty()) {
        rec.reply_to_message_id = req.reply_to_message_id();
      }
      for (const auto& pid : req.mentioned_principal_ids()) {
        rec.mentioned_principal_ids.push_back(pid);
      }
      rec.mention_all = req.mention_all();

      const auto seq_res =
          track_a_.send_message(rec, now_ms, &rec.merkle_leaf_hash, &rec.reply_to_chat_seq);
      if (!seq_res.ok()) {
        return make_error(seq_res.status.code, seq_res.status.message,
                          seq_res.status.code == ProtocolErrorCode::TrackViolation,
                          header.request_id);
      }

      // Live Track A online push fan-out to other active members/devices in the chat.
      if (track_a_push_fanout_) {
        teleneko::proto::track_a::SyncMessageItem push_item;
        push_item.set_chat_id(rec.chat_id);
        push_item.set_message_id(rec.message_id);
        push_item.set_chat_seq(*seq_res.value);
        push_item.set_sender_id(rec.sender_id);
        push_item.set_sender_device_id(rec.sender_device_id);
        push_item.set_epoch(rec.epoch);
        push_item.set_created_at_ms(rec.created_at_ms);
        push_item.set_is_recalled(false);
        auto* penv = push_item.mutable_envelope();
        penv->set_ciphertext(rec.ciphertext.data(), rec.ciphertext.size());
        penv->set_content_nonce(rec.content_nonce.data(), rec.content_nonce.size());
        penv->set_wrapped_dek_group(rec.wrapped_dek_group.data(), rec.wrapped_dek_group.size());
        penv->set_group_wrap_nonce(rec.group_wrap_nonce.data(), rec.group_wrap_nonce.size());
        penv->set_wrapped_dek_audit(rec.wrapped_dek_audit.data(), rec.wrapped_dek_audit.size());
        penv->set_audit_key_version(rec.audit_key_version);
        for (const auto& sha : rec.media_sha256_refs) {
          push_item.add_media_sha256_refs(sha);
        }
        push_item.set_sig_sender(rec.sig_sender.data(), rec.sig_sender.size());
        push_item.set_merkle_leaf_hash(rec.merkle_leaf_hash.data(), rec.merkle_leaf_hash.size());
        if (rec.reply_to_message_id.has_value()) {
          push_item.set_reply_to_message_id(*rec.reply_to_message_id);
          push_item.set_reply_to_chat_seq(rec.reply_to_chat_seq);
        }
        for (const auto& pid : rec.mentioned_principal_ids) {
          push_item.add_mentioned_principal_ids(pid);
        }
        push_item.set_mention_all(rec.mention_all);
        std::string push_wire;
        if (push_item.SerializeToString(&push_wire)) {
          track_a_push_fanout_(rec.chat_id, principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAMessagePush,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }

      teleneko::proto::track_a::SendMessageAck ack;
      ack.set_chat_id(rec.chat_id);
      ack.set_message_id(rec.message_id);
      ack.set_chat_seq(*seq_res.value);
      ack.set_merkle_leaf_hash(rec.merkle_leaf_hash.data(), rec.merkle_leaf_hash.size());
      std::string wire;
      ack.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackASendMessageAck,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackASyncRequest
    // Returns a forward (`after_chat_seq`) or backward (`before_chat_seq`) page of
    // retention- and joined_epoch-filtered messages. Recalled messages omit ciphertext
    // and media references, attaching only the signed recall_tombstone payload.
    if (header.msg_type == FrameMsgType::TrackASyncRequest) {
      teleneko::proto::track_a::SyncPageRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SyncPageRequest");
      }
      const auto res = track_a_.sync_messages(
          req.chat_id(), principal.principal_id, req.after_chat_seq(), req.limit(), now_ms,
          req.before_chat_seq());
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::SyncPageResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_next_after_chat_seq(res.value->next_after_chat_seq);
      resp.set_has_more(res.value->has_more);
      resp.set_effective_cutoff_ms(res.value->effective_cutoff_ms);
      resp.set_earliest_chat_seq(res.value->earliest_chat_seq);
      for (const auto& item : res.value->items) {
        auto* out = resp.add_items();
        out->set_chat_id(item.message.chat_id);
        out->set_message_id(item.message.message_id);
        out->set_chat_seq(item.message.chat_seq);
        out->set_sender_id(item.message.sender_id);
        out->set_sender_device_id(item.message.sender_device_id);
        out->set_epoch(item.message.epoch);
        out->set_created_at_ms(item.message.created_at_ms);
        out->set_is_recalled(item.message.is_recalled);
        out->set_sig_sender(item.message.sig_sender.data(), item.message.sig_sender.size());
        out->set_merkle_leaf_hash(item.message.merkle_leaf_hash.data(),
                                  item.message.merkle_leaf_hash.size());
        if (item.message.reply_to_message_id.has_value()) {
          out->set_reply_to_message_id(*item.message.reply_to_message_id);
        }
        for (const auto& pid : item.message.mentioned_principal_ids) {
          out->add_mentioned_principal_ids(pid);
        }
        out->set_mention_all(item.message.mention_all);
        out->set_reply_target_recalled(item.message.reply_target_recalled);
        out->set_reply_to_chat_seq(item.message.reply_to_chat_seq);
        for (const auto& rg : item.message.reactions) {
          auto* out_r = out->add_reactions();
          out_r->set_emoji(rg.emoji);
          for (const auto& rpid : rg.principal_ids) {
            out_r->add_principal_ids(rpid);
          }
        }
        if (!item.message.is_recalled) {
          for (const auto& sha : item.message.media_sha256_refs) {
            out->add_media_sha256_refs(sha);
          }
          auto* env = out->mutable_envelope();
          env->set_ciphertext(item.message.ciphertext.data(), item.message.ciphertext.size());
          env->set_content_nonce(item.message.content_nonce.data(),
                                 item.message.content_nonce.size());
          env->set_wrapped_dek_group(item.message.wrapped_dek_group.data(),
                                     item.message.wrapped_dek_group.size());
          env->set_group_wrap_nonce(item.message.group_wrap_nonce.data(),
                                    item.message.group_wrap_nonce.size());
          env->set_wrapped_dek_audit(item.message.wrapped_dek_audit.data(),
                                     item.message.wrapped_dek_audit.size());
          env->set_audit_key_version(item.message.audit_key_version);
        } else if (item.recall_tombstone.has_value()) {
          auto* t = out->mutable_recall_tombstone();
          t->set_chat_id(item.recall_tombstone->chat_id);
          t->set_recall_event_id(item.recall_tombstone->recall_event_id);
          t->set_target_message_id(item.recall_tombstone->target_message_id);
          t->set_actor_role(item.recall_tombstone->actor_role);
          t->set_reason_code(item.recall_tombstone->reason_code);
          t->set_recalled_at_ms(item.recall_tombstone->recalled_at_ms);
          t->set_tombstone_leaf_hash(item.recall_tombstone->tombstone_leaf_hash.data(),
                                     item.recall_tombstone->tombstone_leaf_hash.size());
          t->set_tombstone_sig(item.recall_tombstone->tombstone_sig.data(),
                               item.recall_tombstone->tombstone_sig.size());
        }
      }
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackASyncResponse,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackARecallRequest
    // Performs self- or moderator-initiated recall (archiving to messages_retained),
    // broadcasts TrackARecallTombstone to online chat members, and returns the tombstone.
    if (header.msg_type == FrameMsgType::TrackARecallRequest) {
      teleneko::proto::track_a::RecallMessageRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed RecallMessageRequest");
      }
      const auto rec_res = track_a_.recall_message(
          req.chat_id(), req.target_message_id(), principal.principal_id, req.reason_code(), now_ms);
      if (!rec_res.ok()) {
        return make_error(rec_res.status.code, rec_res.status.message);
      }
      teleneko::proto::track_a::RecallTombstoneEvent tomb;
      tomb.set_chat_id(rec_res.value->chat_id);
      tomb.set_recall_event_id(rec_res.value->recall_event_id);
      tomb.set_target_message_id(rec_res.value->target_message_id);
      tomb.set_actor_role(rec_res.value->actor_role);
      tomb.set_reason_code(rec_res.value->reason_code);
      tomb.set_recalled_at_ms(rec_res.value->recalled_at_ms);
      tomb.set_tombstone_leaf_hash(rec_res.value->tombstone_leaf_hash.data(),
                                   rec_res.value->tombstone_leaf_hash.size());
      tomb.set_tombstone_sig(rec_res.value->tombstone_sig.data(),
                             rec_res.value->tombstone_sig.size());
      std::string wire;
      tomb.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(rec_res.value->chat_id, principal.principal_id, principal.device_id,
                             FrameMsgType::TrackARecallTombstone,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackARecallTombstone,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAMediaUploadChunk
    // Single-chunk (`chunk_offset == 0`) encrypted CAS upload for registered users only.
    // Supports a 1 MiB avatar upload path (no chat_id) and a chat-authorized 8 MiB
    // attachment upload path.
    if (header.msg_type == FrameMsgType::TrackAMediaUploadChunk && cas_media_ != nullptr) {
      if (principal.is_guest) {
        return make_error(ProtocolErrorCode::Forbidden, "guests cannot upload Track A media");
      }
      teleneko::proto::media::MediaUploadChunkRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed MediaUploadChunkRequest");
      }
      if (req.chunk_offset() != 0) {
        return make_error(ProtocolErrorCode::InvalidIdentifier,
                          "multi-chunk CAS upload offset > 0 is not supported");
      }
      if (req.is_avatar()) {
        // Controlled avatar upload path (ST-4): no chat_id required, capped at 1 MiB.
        if (req.chunk_data().size() > track_a::CasMediaStorage::kMaxAvatarUploadBytes) {
          return make_error(ProtocolErrorCode::PayloadTooLarge,
                            "avatar media blob exceeds 1 MiB upload limit");
        }
      } else {
        // Regular chat media upload (ST-1): chat_id is mandatory (c_<uuidv7>); never bypass auth.
        if (req.chat_id().empty()) {
          return make_error(ProtocolErrorCode::InvalidIdentifier,
                            "chat_id is required for non-avatar CAS media upload");
        }
        const auto cutoff_res = track_a_.authorize_media_upload(
            req.chat_id(), principal.principal_id, now_ms);
        if (!cutoff_res.ok()) {
          return make_error(cutoff_res.status.code, cutoff_res.status.message,
                            cutoff_res.status.code == ProtocolErrorCode::TrackViolation);
        }
        constexpr size_t kMaxSingleUploadBytes = 8U * 1024U * 1024U;
        if (req.chunk_data().size() > kMaxSingleUploadBytes) {
          return make_error(ProtocolErrorCode::PayloadTooLarge,
                            "CAS media blob exceeds maximum single-upload limit");
        }
      }
      const std::span<const uint8_t> chunk(
          reinterpret_cast<const uint8_t*>(req.chunk_data().data()), req.chunk_data().size());
      const auto blob_res = cas_media_->store_encrypted_blob(
          chunk, req.mime_hint(), now_ms, principal.principal_id);
      if (!blob_res.ok()) {
        return make_error(blob_res.status.code, blob_res.status.message);
      }
      teleneko::proto::media::MediaUploadChunkAck ack;
      ack.set_sha256_hex(blob_res.value->sha256_hex);
      ack.set_accepted_offset(blob_res.value->size_bytes);
      ack.set_upload_complete(true);
      std::string wire;
      ack.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAMediaUploadAck,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAMediaDownloadRequest
    // Serves a bounded seek-based slice (default 4 MiB, max 7 MiB) of an authorized
    // avatar blob or chat-scoped CAS media blob (enforcing retention cutoff and min_epoch).
    if (header.msg_type == FrameMsgType::TrackAMediaDownloadRequest && cas_media_ != nullptr) {
      teleneko::proto::media::MediaDownloadRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed MediaDownloadRequest");
      }
      constexpr uint32_t kDefaultChunkBytes = 4U * 1024U * 1024U;
      constexpr uint32_t kMaxChunkBytes = 7U * 1024U * 1024U;
      const uint32_t requested =
          (req.max_bytes() == 0) ? kDefaultChunkBytes : std::min(req.max_bytes(), kMaxChunkBytes);

      storage::StorageResult<track_a::MediaBlobSlice> slice_res =
          storage::StorageResult<track_a::MediaBlobSlice>::failure(
              ProtocolErrorCode::InternalError, "uninitialized");
      if (req.is_avatar()) {
        // Controlled avatar download path (ST-4): serves only blobs referenced by users.avatar_sha256.
        slice_res = cas_media_->load_authorized_avatar_slice(
            req.sha256_hex(), req.offset(), requested);
      } else {
        uint64_t min_epoch = 0;
        const auto cutoff_res = track_a_.authorize_active_member_and_cutoff(
            req.chat_id(), principal.principal_id, now_ms, &min_epoch);
        if (!cutoff_res.ok()) {
          return make_error(cutoff_res.status.code, cutoff_res.status.message,
                            cutoff_res.status.code == ProtocolErrorCode::TrackViolation);
        }
        // Ranged disk seekg read (ST-3): eliminates full-file memory amplification on chunked downloads.
        slice_res = cas_media_->load_authorized_blob_slice(
            req.chat_id(), req.sha256_hex(), req.offset(), requested, *cutoff_res.value, min_epoch);
      }
      if (!slice_res.ok()) {
        return make_error(slice_res.status.code, slice_res.status.message);
      }

      teleneko::proto::media::MediaDownloadChunkResponse resp;
      resp.set_sha256_hex(req.sha256_hex());
      resp.set_offset(slice_res.value->offset);
      resp.set_total_size_bytes(slice_res.value->total_size_bytes);
      if (!slice_res.value->data.empty()) {
        resp.set_chunk_data(slice_res.value->data.data(), slice_res.value->data.size());
      }
      resp.set_is_final_chunk(slice_res.value->is_final_chunk);
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAMediaDownloadChunk,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackACheckpointFetch
    // Returns the latest server-signed MerkleCheckpointPayload for an active chat member.
    if (header.msg_type == FrameMsgType::TrackACheckpointFetch) {
      teleneko::proto::track_a::CheckpointFetchRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed CheckpointFetchRequest");
      }
      const auto ckpt_res =
          track_a_.fetch_latest_checkpoint(req.chat_id(), principal.principal_id);
      if (!ckpt_res.ok()) {
        return make_error(ckpt_res.status.code, ckpt_res.status.message,
                          ckpt_res.status.code == ProtocolErrorCode::TrackViolation);
      }
      const auto& c = *ckpt_res.value;
      teleneko::proto::track_a::MerkleCheckpointPayload resp;
      resp.set_checkpoint_id(c.checkpoint_id);
      resp.set_chat_id(c.chat_id);
      resp.set_checkpoint_seq(c.checkpoint_seq);
      resp.set_epoch(c.epoch);
      resp.set_range_start_seq(c.range_start_seq);
      resp.set_range_end_seq(c.range_end_seq);
      resp.set_prev_checkpoint_hash(c.prev_checkpoint_hash.data(), c.prev_checkpoint_hash.size());
      resp.set_merkle_root(c.merkle_root.data(), c.merkle_root.size());
      resp.set_created_at_ms(c.created_at_ms);
      resp.set_server_sig(c.server_sig.data(), c.server_sig.size());
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackACheckpointFetch,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAListChats
    // Enumerates all active Track A chats for the caller with unread counts, wrapped
    // epoch keys, announcements, mute/slow-mode/archive state, L2 policy snapshot,
    // pinned message IDs, and unread @mention counters.
    if (header.msg_type == FrameMsgType::TrackAListChats) {
      const auto chats_res = track_a_.list_chats_for_principal(principal.principal_id, now_ms);
      if (!chats_res.ok()) {
        return make_error(chats_res.status.code, chats_res.status.message);
      }
      teleneko::proto::track_a::ListChatsResponse resp;
      for (const auto& s : *chats_res.value) {
        auto* item = resp.add_chats();
        item->set_chat_id(s.chat.chat_id);
        item->set_chat_type(s.chat.chat_type);
        item->set_title(s.chat.title);
        item->set_current_epoch(s.chat.current_epoch);
        item->set_latest_chat_seq(s.latest_chat_seq);
        item->set_last_read_seq(s.membership.last_read_seq);
        item->set_unread_count(s.latest_chat_seq > s.membership.last_read_seq
                                   ? (s.latest_chat_seq - s.membership.last_read_seq)
                                   : 0);
        item->set_my_role(std::string(shared::identity::role_to_string(s.membership.role)));
        item->set_my_permission_mask(s.membership.permission_mask);
        if (!s.membership.wrapped_epoch_key_for_devices.empty()) {
          item->set_wrapped_epoch_key_for_devices(
              s.membership.wrapped_epoch_key_for_devices.data(),
              s.membership.wrapped_epoch_key_for_devices.size());
        }
        if (s.chat.announcement_id.has_value()) {
          item->set_announcement_id(*s.chat.announcement_id);
        }
        if (!s.chat.announcement_blob.empty()) {
          item->set_announcement_blob(s.chat.announcement_blob.data(),
                                      s.chat.announcement_blob.size());
        }
        if (!s.chat.announcement_sig.empty()) {
          item->set_announcement_sig(s.chat.announcement_sig.data(),
                                     s.chat.announcement_sig.size());
        }
        item->set_notifications_muted_until_ms(s.membership.notifications_muted_until_ms);
        item->set_my_muted_until_ms(s.membership.muted_until_ms);
        item->set_slow_mode_max_msgs_per_min(s.chat.slow_mode_max_msgs_per_min);
        item->set_status(s.chat.status);
        item->set_archived_at_ms(s.chat.archived_at_ms.value_or(0));
        item->set_needs_epoch_rotation(s.chat.needs_epoch_rotation);
        // Populate the unified L2 ChatPolicy snapshot for multi-device UI synchronization.
        auto* pol_pb = item->mutable_policy();
        if (s.chat.retention_days_override.has_value()) {
          pol_pb->set_retention_days_override(*s.chat.retention_days_override);
        }
        pol_pb->set_slow_mode_max_msgs_per_min(s.chat.slow_mode_max_msgs_per_min);
        if (s.chat.mention_all_daily_limit_override.has_value()) {
          pol_pb->set_mention_all_daily_limit_override(*s.chat.mention_all_daily_limit_override);
        }
        if (s.chat.allow_guests_override.has_value()) {
          pol_pb->set_allow_guests_override(*s.chat.allow_guests_override);
        }
        pol_pb->set_allow_media_upload(s.chat.allow_media_upload);
        pol_pb->set_allow_member_invite(s.chat.allow_member_invite);
        pol_pb->set_extra_policy_json(
            s.chat.extra_policy_json.empty() ? "{}" : s.chat.extra_policy_json);
        for (const auto& pid : s.pinned_message_ids) {
          item->add_pinned_message_ids(pid);
        }
        item->set_unread_mention_count(s.unread_mention_count);
      }
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAListChats,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAListMembers
    // Lists active members of a Track A chat with roles, permission masks, joined_epoch,
    // read cursors, and active mute expiration timestamps.
    if (header.msg_type == FrameMsgType::TrackAListMembers) {
      teleneko::proto::track_a::ListMembersRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ListMembersRequest");
      }
      const auto mem_res = track_a_.list_chat_members(req.chat_id(), principal.principal_id);
      if (!mem_res.ok()) {
        return make_error(mem_res.status.code, mem_res.status.message,
                          mem_res.status.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::ListMembersResponse resp;
      resp.set_chat_id(req.chat_id());
      for (const auto& m : *mem_res.value) {
        auto* out = resp.add_members();
        out->set_principal_id(m.principal_id);
        out->set_role(std::string(shared::identity::role_to_string(m.role)));
        out->set_permission_mask(m.permission_mask);
        out->set_joined_epoch(m.joined_epoch);
        out->set_last_read_seq(m.last_read_seq);
        out->set_muted_until_ms(m.muted_until_ms);
      }
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAListMembers,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Helper: converts protobuf MemberWrappedEpochKey entries into the service map
    // (principal_id -> serialized per-device wrapped K_epoch bundle).
    auto parse_client_wrapped_keys =
        [](const google::protobuf::RepeatedPtrField<teleneko::proto::track_a::MemberWrappedEpochKey>&
               items) -> track_a::TrackAChatService::ClientWrappedEpochKeyMap {
      track_a::TrackAChatService::ClientWrappedEpochKeyMap out;
      for (const auto& entry : items) {
        if (!entry.principal_id().empty() && !entry.wrapped_epoch_key_for_devices().empty()) {
          out[entry.principal_id()] = std::vector<uint8_t>(
              entry.wrapped_epoch_key_for_devices().begin(),
              entry.wrapped_epoch_key_for_devices().end());
        }
      }
      return out;
    };

    // Opcode: TrackACreateChat
    // Creates a new Track A chat (or returns an existing 1:1 direct chat idempotently
    // with `already_existed == true`), accepting optional zero-plaintext client-sealed epoch keys.
    if (header.msg_type == FrameMsgType::TrackACreateChat) {
      teleneko::proto::track_a::CreateChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed CreateChatRequest");
      }
      std::vector<std::string> init_members(req.initial_member_ids().begin(),
                                            req.initial_member_ids().end());
      const auto client_keys = parse_client_wrapped_keys(req.client_wrapped_epoch_keys());
      bool already_existed = false;
      const auto res = track_a_.create_chat_online(
          principal.principal_id, req.chat_type(), req.title(), init_members, now_ms,
          &already_existed, req.client_chat_id(),
          client_keys.empty() ? nullptr : &client_keys);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message, false, header.request_id);
      }
      teleneko::proto::track_a::CreateChatResponse resp;
      resp.set_chat_id(res.value->chat.chat_id);
      resp.set_current_epoch(res.value->chat.current_epoch);
      if (!res.value->membership.wrapped_epoch_key_for_devices.empty()) {
        resp.set_my_wrapped_epoch_key_for_devices(
            res.value->membership.wrapped_epoch_key_for_devices.data(),
            res.value->membership.wrapped_epoch_key_for_devices.size());
      }
      resp.set_already_existed(already_existed);
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackACreateChat,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Helper: maps wire role strings onto the 5-level ChatRole enum.
    auto parse_chat_role = [](std::string_view role_str,
                              bool empty_defaults_member) -> std::optional<shared::identity::ChatRole> {
      if (role_str.empty() && empty_defaults_member) return shared::identity::ChatRole::Member;
      if (role_str == "guest") return shared::identity::ChatRole::Guest;
      if (role_str == "member") return shared::identity::ChatRole::Member;
      if (role_str == "moderator") return shared::identity::ChatRole::Moderator;
      if (role_str == "admin") return shared::identity::ChatRole::Admin;
      if (role_str == "owner") return shared::identity::ChatRole::Owner;
      return std::nullopt;
    };

    // Opcode: TrackAInviteMember
    // Invites a principal with the requested role, advances chat epoch for forward
    // secrecy, and fans out TrackAEpochRotate to online members.
    if (header.msg_type == FrameMsgType::TrackAInviteMember) {
      teleneko::proto::track_a::InviteMemberRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed InviteMemberRequest");
      }
      const auto parsed_role = parse_chat_role(req.role(), true);
      if (!parsed_role.has_value()) {
        return make_error(ProtocolErrorCode::InvalidIdentifier, "unknown role name");
      }

      const auto client_keys = parse_client_wrapped_keys(req.client_wrapped_epoch_keys());
      const auto res = track_a_.invite_member(
          req.chat_id(), principal.principal_id, req.target_principal_id(), *parsed_role, now_ms,
          client_keys.empty() ? nullptr : &client_keys);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }
      if (track_a_push_fanout_) {
        teleneko::proto::track_a::EpochRotateEvent ev;
        ev.set_chat_id(res.value->chat_id);
        ev.set_new_epoch(res.value->joined_epoch);
        ev.set_rotated_at_ms(now_ms);
        std::string push_wire;
        if (ev.SerializeToString(&push_wire)) {
          track_a_push_fanout_(res.value->chat_id, principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAEpochRotate,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
      teleneko::proto::track_a::InviteMemberResponse resp;
      resp.set_chat_id(res.value->chat_id);
      resp.set_target_principal_id(res.value->principal_id);
      resp.set_assigned_role(std::string(shared::identity::role_to_string(res.value->role)));
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAInviteMember,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAKickMember
    // Removes a target member, rotates chat epoch, and pushes TrackAEpochRotate both
    // to remaining chat members and directly to the kicked user's devices.
    if (header.msg_type == FrameMsgType::TrackAKickMember) {
      teleneko::proto::track_a::KickMemberRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed KickMemberRequest");
      }
      const auto client_keys = parse_client_wrapped_keys(req.client_wrapped_epoch_keys());
      const auto epoch_res = track_a_.kick_member_and_rotate_epoch(
          req.chat_id(), principal.principal_id, req.target_principal_id(), now_ms,
          client_keys.empty() ? nullptr : &client_keys);
      if (!epoch_res.ok()) {
        return make_error(epoch_res.status.code, epoch_res.status.message,
                          epoch_res.status.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::EpochRotateEvent ev;
      ev.set_chat_id(req.chat_id());
      ev.set_new_epoch(*epoch_res.value);
      ev.set_kicked_principal_id(req.target_principal_id());
      ev.set_rotated_at_ms(now_ms);
      std::string wire;
      ev.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAEpochRotate,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      // Also push directly to the kicked user's online devices so clients can purge local cache/vault (BD-9).
      if (same_user_push_fn_) {
        same_user_push_fn_(req.target_principal_id(), "", FrameMsgType::TrackAEpochRotate,
                           std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAEpochRotate,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackADistributeEpochKeys
    // Allows registered users to upload client-sealed K_epoch bundles for themselves
    // (new device enrollment) or for all active members (completing deferred epoch rotation),
    // then notifies affected online devices via TrackAEpochRotate.
    if (header.msg_type == FrameMsgType::TrackADistributeEpochKeys) {
      if (principal.is_guest) {
        return make_error(ProtocolErrorCode::Forbidden,
                          "guests cannot distribute Track A epoch keys");
      }
      teleneko::proto::track_a::DistributeEpochKeysRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader,
                          "malformed DistributeEpochKeysRequest");
      }
      const auto member_keys = parse_client_wrapped_keys(req.member_keys());
      const auto res = track_a_.distribute_epoch_keys(
          req.chat_id(), principal.principal_id, req.epoch(), member_keys, now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }
      // Notify affected online members/other own devices so newly enrolled devices refresh keys.
      teleneko::proto::track_a::EpochRotateEvent ev;
      ev.set_chat_id(req.chat_id());
      ev.set_new_epoch(req.epoch());
      ev.set_rotated_at_ms(now_ms);
      std::string push_wire;
      if (ev.SerializeToString(&push_wire)) {
        if (same_user_push_fn_) {
          same_user_push_fn_(principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAEpochRotate,
                             std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
        if (track_a_push_fanout_ && member_keys.size() > 1U) {
          track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAEpochRotate,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
      teleneko::proto::track_a::DistributeEpochKeysResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_epoch(req.epoch());
      resp.set_updated_members(*res.value);
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackADistributeEpochKeys,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAAnnouncementSet
    // Updates the chat's signed encrypted announcement and broadcasts it to online members.
    if (header.msg_type == FrameMsgType::TrackAAnnouncementSet) {
      teleneko::proto::track_a::AnnouncementSetRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed AnnouncementSetRequest");
      }
      std::vector<uint8_t> blob(req.announcement_blob().begin(), req.announcement_blob().end());
      std::vector<uint8_t> sig(req.announcement_sig().begin(), req.announcement_sig().end());
      const auto st = track_a_.set_announcement(
          req.chat_id(), principal.principal_id, req.announcement_id(), blob, sig, now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAAnnouncementSet,
                             std::vector<uint8_t>(payload.begin(), payload.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAAnnouncementSet,
          std::vector<uint8_t>(payload.begin(), payload.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAPinToggle
    // Toggles pin state on an active (non-recalled) message and broadcasts the change.
    if (header.msg_type == FrameMsgType::TrackAPinToggle) {
      teleneko::proto::track_a::PinToggleRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed PinToggleRequest");
      }
      const auto st = track_a_.toggle_pin(
          req.chat_id(), principal.principal_id, req.message_id(), req.pinned(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAPinToggle,
                             std::vector<uint8_t>(payload.begin(), payload.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAPinToggle,
          std::vector<uint8_t>(payload.begin(), payload.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAReadCursorUpdate
    // Persists the caller's last_read_seq, mirrors the update to the caller's other
    // online devices, and replies with ControlAck.
    if (header.msg_type == FrameMsgType::TrackAReadCursorUpdate) {
      teleneko::proto::track_a::ReadCursorUpdateRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ReadCursorUpdateRequest",
                          false, header.request_id);
      }
      const auto st = track_a_.update_read_cursor(
          req.chat_id(), principal.principal_id, req.last_read_seq(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation,
                          header.request_id);
      }
      // Sync read cursor to the caller's other online devices so unread badges clear in real time.
      if (same_user_push_fn_) {
        std::string push_wire;
        req.SerializeToString(&push_wire);
        same_user_push_fn_(principal.principal_id, principal.device_id,
                           FrameMsgType::TrackAReadCursorUpdate,
                           std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    // Opcode: TrackALeaveChat
    // Removes the caller from the chat, rotates the chat epoch, and fans out
    // TrackAEpochRotate to remaining online members.
    if (header.msg_type == FrameMsgType::TrackALeaveChat) {
      teleneko::proto::track_a::LeaveChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed LeaveChatRequest",
                          false, header.request_id);
      }
      const auto epoch_res =
          track_a_.leave_chat_and_rotate_epoch(req.chat_id(), principal.principal_id, now_ms);
      if (!epoch_res.ok()) {
        return make_error(epoch_res.status.code, epoch_res.status.message,
                          epoch_res.status.code == ProtocolErrorCode::TrackViolation,
                          header.request_id);
      }
      if (track_a_push_fanout_) {
        teleneko::proto::track_a::EpochRotateEvent ev;
        ev.set_chat_id(req.chat_id());
        ev.set_new_epoch(*epoch_res.value);
        ev.set_kicked_principal_id(principal.principal_id);
        ev.set_rotated_at_ms(now_ms);
        std::string push_wire;
        if (ev.SerializeToString(&push_wire)) {
          track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAEpochRotate,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
      teleneko::proto::track_a::LeaveChatResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_new_epoch(*epoch_res.value);
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackALeaveChat,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackASetMemberRole
    // Changes a member's RBAC role and returns the resolved role and permission mask.
    if (header.msg_type == FrameMsgType::TrackASetMemberRole) {
      teleneko::proto::track_a::SetMemberRoleRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SetMemberRoleRequest",
                          false, header.request_id);
      }
      const auto parsed_role = parse_chat_role(req.new_role(), false);
      if (!parsed_role.has_value()) {
        return make_error(ProtocolErrorCode::InvalidIdentifier, "unknown role name",
                          false, header.request_id);
      }
      const auto res = track_a_.set_member_role(
          req.chat_id(), principal.principal_id, req.target_principal_id(), *parsed_role, now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation,
                          header.request_id);
      }
      teleneko::proto::track_a::SetMemberRoleResponse resp;
      resp.set_chat_id(res.value->chat_id);
      resp.set_target_principal_id(res.value->principal_id);
      resp.set_assigned_role(std::string(shared::identity::role_to_string(res.value->role)));
      resp.set_assigned_permission_mask(res.value->permission_mask);
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackASetMemberRole,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackARenameChat
    // Renames a Track A chat and broadcasts the updated title to online members.
    if (header.msg_type == FrameMsgType::TrackARenameChat) {
      teleneko::proto::track_a::RenameChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed RenameChatRequest");
      }
      const auto st = track_a_.rename_chat(req.chat_id(), principal.principal_id, req.new_title(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::RenameChatResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_new_title(req.new_title());
      std::string wire;
      resp.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackARenameChat,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackARenameChat,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackATransferOwnership
    // Atomically transfers single-Owner control to another active registered user and
    // broadcasts the ownership handover to online chat members.
    if (header.msg_type == FrameMsgType::TrackATransferOwnership) {
      teleneko::proto::track_a::TransferOwnershipRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed TransferOwnershipRequest");
      }
      const auto st = track_a_.transfer_ownership(
          req.chat_id(), principal.principal_id, req.target_user_id(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::TransferOwnershipResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_previous_owner_id(principal.principal_id);
      resp.set_new_owner_id(req.target_user_id());
      std::string wire;
      resp.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackATransferOwnership,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackATransferOwnership,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAMuteMember
    // Sets or clears a member's temporary chat mute (`muted_until_ms`).
    if (header.msg_type == FrameMsgType::TrackAMuteMember) {
      teleneko::proto::track_a::MuteMemberRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed MuteMemberRequest");
      }
      const auto st = track_a_.mute_member(
          req.chat_id(), principal.principal_id, req.target_principal_id(), req.muted_until_ms(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::MuteMemberResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_target_principal_id(req.target_principal_id());
      resp.set_muted_until_ms(req.muted_until_ms());
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAMuteMember,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAToggleReaction
    // Adds or removes an emoji reaction on an active message and pushes TrackAReactionPush.
    if (header.msg_type == FrameMsgType::TrackAToggleReaction) {
      teleneko::proto::track_a::ToggleReactionRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ToggleReactionRequest");
      }
      const auto st = track_a_.toggle_reaction(
          req.chat_id(), req.message_id(), principal.principal_id, req.emoji(), req.add(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::ReactionEventPush ev;
      ev.set_chat_id(req.chat_id());
      ev.set_message_id(req.message_id());
      ev.set_principal_id(principal.principal_id);
      ev.set_emoji(req.emoji());
      ev.set_added(req.add());
      ev.set_updated_at_ms(now_ms);
      std::string wire;
      ev.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAReactionPush,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAToggleReaction,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackATypingIndicator
    // Validates SendMessage/unmuted status, stamps authenticated sender_id, fans out
    // live typing state to online members, and suppresses any synchronous reply frame.
    if (header.msg_type == FrameMsgType::TrackATypingIndicator) {
      teleneko::proto::track_a::TypingIndicatorEvent req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed TypingIndicatorEvent");
      }
      const auto st = track_a_.can_emit_typing(req.chat_id(), principal.principal_id, now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      if (track_a_push_fanout_) {
        teleneko::proto::track_a::TypingIndicatorEvent push;
        push.set_chat_id(req.chat_id());
        push.set_sender_id(principal.principal_id);
        push.set_is_typing(req.is_typing());
        std::string push_wire;
        if (push.SerializeToString(&push_wire)) {
          track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                               FrameMsgType::TrackATypingIndicator,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackATypingIndicator,
          {},
          false,
          false,
      };
    }

    // Opcode: TrackASetChatMute
    // Updates the caller's personal notification-mute expiration for this chat.
    if (header.msg_type == FrameMsgType::TrackASetChatMute) {
      teleneko::proto::track_a::SetChatMuteRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SetChatMuteRequest");
      }
      const auto st = track_a_.set_chat_notifications_mute(
          req.chat_id(), principal.principal_id, req.muted_until_ms(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::SetChatMuteResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_muted_until_ms(req.muted_until_ms());
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackASetChatMute,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackASetSlowMode
    // Updates per-chat slow-mode messaging rate limit (`max_msgs_per_min`).
    if (header.msg_type == FrameMsgType::TrackASetSlowMode) {
      teleneko::proto::track_a::SetSlowModeRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SetSlowModeRequest");
      }
      const auto st = track_a_.set_chat_slow_mode(
          req.chat_id(), principal.principal_id, req.max_msgs_per_min(), now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::SetSlowModeResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_max_msgs_per_min(req.max_msgs_per_min());
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackASetSlowMode,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAUpdateChatPolicy
    // Applies a partial L2 chat policy patch (set or reset individual overrides bounded
    // by L1 server ceilings) and returns the effective policy snapshot.
    if (header.msg_type == FrameMsgType::TrackAUpdateChatPolicy) {
      teleneko::proto::track_a::UpdateChatPolicyRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed UpdateChatPolicyRequest");
      }
      storage::ChatPolicyPatch patch;
      if (req.has_retention_days_override()) {
        patch.retention_days_override = req.retention_days_override();
      }
      patch.clear_retention_days_override = req.reset_retention_days_override();
      if (req.has_slow_mode_max_msgs_per_min()) {
        patch.slow_mode_max_msgs_per_min = req.slow_mode_max_msgs_per_min();
      }
      if (req.has_mention_all_daily_limit_override()) {
        patch.mention_all_daily_limit_override = req.mention_all_daily_limit_override();
      }
      patch.clear_mention_all_daily_limit_override = req.reset_mention_all_daily_limit_override();
      if (req.has_allow_guests_override()) {
        patch.allow_guests_override = req.allow_guests_override();
      }
      patch.clear_allow_guests_override = req.reset_allow_guests_override();
      if (req.has_allow_media_upload()) {
        patch.allow_media_upload = req.allow_media_upload();
      }
      if (req.has_allow_member_invite()) {
        patch.allow_member_invite = req.allow_member_invite();
      }
      if (req.has_extra_policy_json()) {
        patch.extra_policy_json = req.extra_policy_json();
      }

      const auto res = track_a_.update_chat_policy(
          req.chat_id(), principal.principal_id, patch, now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }

      teleneko::proto::track_a::UpdateChatPolicyResponse resp;
      resp.set_chat_id(req.chat_id());
      auto* pol_pb = resp.mutable_policy();
      if (res.value->retention_days_override.has_value()) {
        pol_pb->set_retention_days_override(*res.value->retention_days_override);
      }
      pol_pb->set_slow_mode_max_msgs_per_min(res.value->slow_mode_max_msgs_per_min);
      if (res.value->mention_all_daily_limit_override.has_value()) {
        pol_pb->set_mention_all_daily_limit_override(*res.value->mention_all_daily_limit_override);
      }
      if (res.value->allow_guests_override.has_value()) {
        pol_pb->set_allow_guests_override(*res.value->allow_guests_override);
      }
      pol_pb->set_allow_media_upload(res.value->allow_media_upload);
      pol_pb->set_allow_member_invite(res.value->allow_member_invite);
      pol_pb->set_extra_policy_json(res.value->extra_policy_json);

      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAUpdateChatPolicy,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAListPublicChats
    // Searches discoverable public channels (default limit 50).
    if (header.msg_type == FrameMsgType::TrackAListPublicChats) {
      teleneko::proto::track_a::ListPublicChatsRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ListPublicChatsRequest");
      }
      const auto res =
          track_a_.list_public_chats(req.query(), req.limit() == 0 ? 50U : req.limit());
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message);
      }
      teleneko::proto::track_a::ListPublicChatsResponse resp;
      for (const auto& c : *res.value) {
        auto* item = resp.add_chats();
        item->set_chat_id(c.chat_id);
        item->set_title(c.title);
        item->set_member_count(c.member_count);
      }
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAListPublicChats,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAJoinPublicChat
    // Joins a discoverable public_channel, rotates its epoch, and broadcasts TrackAEpochRotate.
    if (header.msg_type == FrameMsgType::TrackAJoinPublicChat) {
      teleneko::proto::track_a::JoinPublicChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed JoinPublicChatRequest");
      }
      const auto res = track_a_.join_public_chat(
          req.chat_id(), principal.principal_id, principal.is_guest, now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }
      if (track_a_push_fanout_) {
        teleneko::proto::track_a::EpochRotateEvent ev;
        ev.set_chat_id(res.value->chat.chat_id);
        ev.set_new_epoch(res.value->chat.current_epoch);
        ev.set_rotated_at_ms(now_ms);
        std::string push_wire;
        if (ev.SerializeToString(&push_wire)) {
          track_a_push_fanout_(res.value->chat.chat_id, principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAEpochRotate,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
      teleneko::proto::track_a::JoinPublicChatResponse resp;
      resp.set_chat_id(res.value->chat.chat_id);
      resp.set_current_epoch(res.value->chat.current_epoch);
      resp.set_assigned_role(
          std::string(shared::identity::role_to_string(res.value->membership.role)));
      std::string wire;
      resp.SerializeToString(&wire);
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAJoinPublicChat,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    // Opcode: TrackAArchiveChat
    // Soft-archives (read-only freeze) or unarchives a Track A chat (registered users only)
    // and broadcasts the new status to online chat members.
    if (header.msg_type == FrameMsgType::TrackAArchiveChat) {
      if (principal.is_guest) {
        return make_error(ProtocolErrorCode::Forbidden, "guests cannot archive chats");
      }
      teleneko::proto::track_a::ArchiveChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ArchiveChatRequest");
      }
      const auto st = req.archived()
                          ? track_a_.archive_chat(req.chat_id(), principal.principal_id, now_ms)
                          : track_a_.unarchive_chat(req.chat_id(), principal.principal_id, now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message, st.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::ArchiveChatResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_status(req.archived() ? "archived" : "active");
      resp.set_archived_at_ms(req.archived() ? now_ms : 0);
      std::string wire;
      resp.SerializeToString(&wire);
      if (track_a_push_fanout_) {
        track_a_push_fanout_(req.chat_id(), principal.principal_id, principal.device_id,
                             FrameMsgType::TrackAArchiveChat,
                             std::vector<uint8_t>(wire.begin(), wire.end()));
      }
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAArchiveChat,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

    return make_error(ProtocolErrorCode::BadFrameHeader, "unhandled Track A frame type",
                      false, header.request_id);
}

}  // namespace teleneko::server::network