/**
 * @file track_isolation_router.cpp
 * @brief Implementation of the central dual-track binary frame isolation router.
 *
 * Validates track/message-type coherence on every incoming frame, enforces
 * Ed25519 device binding signatures for Track B session establishment, rejects
 * guest Track B attempts, and routes Track A chat/media operations exclusively to
 * persistent Track A services.
 */
#include "teleneko/server/network/track_isolation_router.hpp"

#include <algorithm>

#include "control_frames.pb.h"
#include "media_frames.pb.h"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace teleneko::server::network {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

TrackIsolationRouter::TrackIsolationRouter(track_a::TrackAChatService& track_a,
                                           track_b::RamOnlyFrameForwarder& track_b,
                                           track_a::CasMediaStorage* cas_media)
    : track_a_(track_a), track_b_(track_b), cas_media_(cas_media) {}

void TrackIsolationRouter::set_track_a_push_fanout(TrackAPushFanoutFn fn) {
  track_a_push_fanout_ = std::move(fn);
}

void TrackIsolationRouter::set_auth_service(auth::AuthenticationService* auth_svc) noexcept {
  auth_svc_ = auth_svc;
}

void TrackIsolationRouter::set_device_disconnect_callback(DeviceDisconnectFn fn) {
  device_disconnect_fn_ = std::move(fn);
}

void TrackIsolationRouter::set_device_online_check_callback(DeviceOnlineCheckFn fn) {
  device_online_check_fn_ = std::move(fn);
}

void TrackIsolationRouter::set_presence_callbacks(PresenceUpdateFn update_fn,
                                                  PresenceQueryFn query_fn) {
  presence_update_fn_ = std::move(update_fn);
  presence_query_fn_ = std::move(query_fn);
}

RoutedFrameResponse TrackIsolationRouter::make_error(ProtocolErrorCode code,
                                                     std::string_view message,
                                                     bool disconnect,
                                                     uint16_t request_id) {
  teleneko::proto::control::ErrorResponse err;
  err.set_error_code(static_cast<uint32_t>(code));
  err.set_message(std::string(message));
  if (request_id != 0) {
    err.set_correlation_id(std::to_string(request_id));
  }
  std::string wire;
  err.SerializeToString(&wire);
  return RoutedFrameResponse{
      FrameTrack::Control,
      FrameMsgType::ControlError,
      std::vector<uint8_t>(wire.begin(), wire.end()),
      disconnect,
      true,
  };
}

RoutedFrameResponse TrackIsolationRouter::dispatch(const auth::AuthenticatedPrincipal& principal,
                                                   const BinaryFrameHeader& header,
                                                   std::span<const uint8_t> payload,
                                                   int64_t now_ms) {
  // Automatically propagate the inbound frame's request_id into every ControlError
  // response emitted by this dispatch call so async clients can correlate failures.
  const auto make_error = [&](ProtocolErrorCode code, std::string_view message,
                              bool disconnect = false,
                              uint16_t req_id = 0) -> RoutedFrameResponse {
    return TrackIsolationRouter::make_error(
        code, message, disconnect, req_id != 0 ? req_id : header.request_id);
  };

  // First-line gate: reject any frame whose track header does not match its msg_type range.
  if (!shared::protocol::is_msg_type_valid_for_track(header.track, header.msg_type)) {
    return make_error(ProtocolErrorCode::TrackViolation, "cross-track frame violation", true);
  }

  // =========================================================================
  // Track B (RAM-only secret sessions): strictly registered user devices only.
  // =========================================================================
  // Track B hard isolation: guests and unbound devices are unconditionally rejected.
  if (header.track == FrameTrack::TrackB) {
    if (principal.is_guest || principal.device_id.empty()) {
      return make_error(ProtocolErrorCode::TrackBGuestForbidden,
                        "guests and unbound devices cannot access Track B", true);
    }

    const track_b::DeviceEndpointKey sender{principal.principal_id, principal.device_id};

    if (header.msg_type == FrameMsgType::TrackBSessionOffer) {
      teleneko::proto::track_b::SessionBindOffer offer;
      if (!offer.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B offer");
      }
      if (offer.initiator_user_id() != principal.principal_id ||
          offer.initiator_device_id() != principal.device_id) {
        return make_error(ProtocolErrorCode::Forbidden, "spoofed Track B initiator");
      }
      if (offer.ephemeral_x25519_pub().size() != 32 || offer.bind_sig().size() != 64) {
        return make_error(ProtocolErrorCode::InvalidSignature,
                          "Track B offer requires 32-byte X25519 pubkey and 64-byte Ed25519 bind_sig");
      }
      // Verify initiator's Ed25519 device signature over the canonical bind-offer preimage
      // before binding the 1:1 session in RAM (prevents device/key spoofing).
      const auto offer_preimage = shared::crypto::canonical_track_b_bind_offer_payload(
          offer.session_id(), offer.initiator_user_id(), offer.initiator_device_id(),
          offer.peer_user_id(), offer.peer_device_id(),
          std::span<const uint8_t>(
              reinterpret_cast<const uint8_t*>(offer.ephemeral_x25519_pub().data()),
              offer.ephemeral_x25519_pub().size()),
          offer.created_at_ms());
      const auto sig_st = track_a_.verify_device_signature(
          offer.initiator_user_id(), offer.initiator_device_id(), offer_preimage,
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(offer.bind_sig().data()),
                                   offer.bind_sig().size()));
      if (!sig_st.ok()) {
        return make_error(sig_st.code, sig_st.message);
      }
      const track_b::DeviceEndpointKey peer{offer.peer_user_id(), offer.peer_device_id()};
      const auto rc = track_b_.bind_session(offer.session_id(), sender, peer);
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      // Forward the offer frame to the bound peer immediately in RAM.
      (void)track_b_.forward_frame(offer.session_id(), sender, FrameMsgType::TrackBSessionOffer,
                                   std::vector<uint8_t>(payload.begin(), payload.end()));
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

    if (header.msg_type == FrameMsgType::TrackBSessionAccept) {
      teleneko::proto::track_b::SessionBindAccept accept;
      if (!accept.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B accept");
      }
      if (accept.peer_user_id() != principal.principal_id ||
          accept.peer_device_id() != principal.device_id) {
        return make_error(ProtocolErrorCode::Forbidden, "spoofed Track B accept peer");
      }
      if (accept.ephemeral_x25519_pub().size() != 32 || accept.bind_sig().size() != 64) {
        return make_error(ProtocolErrorCode::InvalidSignature,
                          "Track B accept requires 32-byte X25519 pubkey and 64-byte Ed25519 bind_sig");
      }
      // Verify peer's Ed25519 device signature over the canonical bind-accept preimage.
      const auto accept_preimage = shared::crypto::canonical_track_b_bind_accept_payload(
          accept.session_id(), accept.peer_user_id(), accept.peer_device_id(),
          std::span<const uint8_t>(
              reinterpret_cast<const uint8_t*>(accept.ephemeral_x25519_pub().data()),
              accept.ephemeral_x25519_pub().size()),
          accept.accepted_at_ms());
      const auto sig_st = track_a_.verify_device_signature(
          accept.peer_user_id(), accept.peer_device_id(), accept_preimage,
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(accept.bind_sig().data()),
                                   accept.bind_sig().size()));
      if (!sig_st.ok()) {
        return make_error(sig_st.code, sig_st.message);
      }
      const auto rc = track_b_.forward_frame(
          accept.session_id(), sender, FrameMsgType::TrackBSessionAccept,
          std::vector<uint8_t>(payload.begin(), payload.end()));
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

    if (header.msg_type == FrameMsgType::TrackBRatchetMessage) {
      teleneko::proto::track_b::RatchetMessageFrame msg;
      if (!msg.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B ratchet frame");
      }
      const auto rc = track_b_.forward_frame(
          msg.session_id(), sender, header.msg_type,
          std::vector<uint8_t>(payload.begin(), payload.end()));
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

    if (header.msg_type == FrameMsgType::TrackBEphemeralMediaChunk) {
      teleneko::proto::track_b::EphemeralMediaChunkFrame chunk;
      if (!chunk.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B media chunk");
      }
      const auto rc = track_b_.forward_frame(
          chunk.session_id(), sender, header.msg_type,
          std::vector<uint8_t>(payload.begin(), payload.end()));
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

    if (header.msg_type == FrameMsgType::TrackBBurnAck) {
      teleneko::proto::track_b::BurnAckFrame ack;
      if (!ack.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B burn ack");
      }
      const auto rc = track_b_.forward_frame(
          ack.session_id(), sender, FrameMsgType::TrackBBurnAck,
          std::vector<uint8_t>(payload.begin(), payload.end()));
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

    return make_error(ProtocolErrorCode::TrackViolation, "unsupported Track B frame type");
  }

  // =========================================================================
  // Track A (auditable persistent chats & CAS encrypted media).
  // =========================================================================
  if (header.track == FrameTrack::TrackA) {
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

    if (header.msg_type == FrameMsgType::TrackASyncRequest) {
      teleneko::proto::track_a::SyncPageRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SyncPageRequest");
      }
      const auto res = track_a_.sync_messages(
          req.chat_id(), principal.principal_id, req.after_chat_seq(), req.limit(), now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
      }
      teleneko::proto::track_a::SyncPageResponse resp;
      resp.set_chat_id(req.chat_id());
      resp.set_next_after_chat_seq(res.value->next_after_chat_seq);
      resp.set_has_more(res.value->has_more);
      resp.set_effective_cutoff_ms(res.value->effective_cutoff_ms);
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

    if (header.msg_type == FrameMsgType::TrackAMediaUploadChunk && cas_media_ != nullptr) {
      teleneko::proto::media::MediaUploadChunkRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed MediaUploadChunkRequest");
      }
      const std::span<const uint8_t> chunk(
          reinterpret_cast<const uint8_t*>(req.chunk_data().data()), req.chunk_data().size());
      const auto blob_res = cas_media_->store_encrypted_blob(chunk, req.mime_hint(), now_ms);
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

    if (header.msg_type == FrameMsgType::TrackAMediaDownloadRequest && cas_media_ != nullptr) {
      teleneko::proto::media::MediaDownloadRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed MediaDownloadRequest");
      }
      const auto cutoff_res = track_a_.authorize_active_member_and_cutoff(
          req.chat_id(), principal.principal_id, now_ms);
      if (!cutoff_res.ok()) {
        return make_error(cutoff_res.status.code, cutoff_res.status.message,
                          cutoff_res.status.code == ProtocolErrorCode::TrackViolation);
      }
      const auto blob_res =
          cas_media_->load_authorized_blob(req.chat_id(), req.sha256_hex(), *cutoff_res.value);
      if (!blob_res.ok()) {
        return make_error(blob_res.status.code, blob_res.status.message);
      }
      const auto& bytes = *blob_res.value;
      const uint64_t total_size = static_cast<uint64_t>(bytes.size());
      const uint64_t offset = std::min<uint64_t>(req.offset(), total_size);
      constexpr uint32_t kDefaultChunkBytes = 4U * 1024U * 1024U;
      constexpr uint32_t kMaxChunkBytes = 7U * 1024U * 1024U;
      const uint32_t requested =
          (req.max_bytes() == 0) ? kDefaultChunkBytes : std::min(req.max_bytes(), kMaxChunkBytes);
      const size_t slice_len = static_cast<size_t>(
          std::min<uint64_t>(requested, total_size - offset));

      teleneko::proto::media::MediaDownloadChunkResponse resp;
      resp.set_sha256_hex(req.sha256_hex());
      resp.set_offset(offset);
      resp.set_total_size_bytes(total_size);
      if (slice_len > 0) {
        resp.set_chunk_data(bytes.data() + offset, slice_len);
      }
      resp.set_is_final_chunk((offset + slice_len) >= total_size);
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

    if (header.msg_type == FrameMsgType::TrackAListChats) {
      const auto chats_res = track_a_.list_chats_for_principal(principal.principal_id);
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
        item->set_notifications_muted_until_ms(s.membership.notifications_muted_until_ms);
        item->set_my_muted_until_ms(s.membership.muted_until_ms);
        item->set_slow_mode_max_msgs_per_min(s.chat.slow_mode_max_msgs_per_min);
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

    if (header.msg_type == FrameMsgType::TrackACreateChat) {
      teleneko::proto::track_a::CreateChatRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed CreateChatRequest");
      }
      std::vector<std::string> init_members(req.initial_member_ids().begin(),
                                            req.initial_member_ids().end());
      bool already_existed = false;
      const auto res = track_a_.create_chat_online(
          principal.principal_id, req.chat_type(), req.title(), init_members, now_ms,
          &already_existed);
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

    if (header.msg_type == FrameMsgType::TrackAInviteMember) {
      teleneko::proto::track_a::InviteMemberRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed InviteMemberRequest");
      }
      shared::identity::ChatRole role = shared::identity::ChatRole::Member;
      if (req.role() == "guest") role = shared::identity::ChatRole::Guest;
      else if (req.role() == "moderator") role = shared::identity::ChatRole::Moderator;
      else if (req.role() == "admin") role = shared::identity::ChatRole::Admin;
      else if (req.role() == "owner") role = shared::identity::ChatRole::Owner;

      const auto res = track_a_.invite_member(
          req.chat_id(), principal.principal_id, req.target_principal_id(), role, now_ms);
      if (!res.ok()) {
        return make_error(res.status.code, res.status.message,
                          res.status.code == ProtocolErrorCode::TrackViolation);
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

    if (header.msg_type == FrameMsgType::TrackAKickMember) {
      teleneko::proto::track_a::KickMemberRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed KickMemberRequest");
      }
      const auto epoch_res = track_a_.kick_member_and_rotate_epoch(
          req.chat_id(), principal.principal_id, req.target_principal_id(), now_ms);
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
      return RoutedFrameResponse{
          FrameTrack::TrackA,
          FrameMsgType::TrackAEpochRotate,
          std::vector<uint8_t>(wire.begin(), wire.end()),
          false,
          true,
      };
    }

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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false, true};
    }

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

    if (header.msg_type == FrameMsgType::TrackASetMemberRole) {
      teleneko::proto::track_a::SetMemberRoleRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SetMemberRoleRequest",
                          false, header.request_id);
      }
      shared::identity::ChatRole new_role = shared::identity::ChatRole::Member;
      if (req.new_role() == "guest") new_role = shared::identity::ChatRole::Guest;
      else if (req.new_role() == "member") new_role = shared::identity::ChatRole::Member;
      else if (req.new_role() == "moderator") new_role = shared::identity::ChatRole::Moderator;
      else if (req.new_role() == "admin") new_role = shared::identity::ChatRole::Admin;
      else if (req.new_role() == "owner") new_role = shared::identity::ChatRole::Owner;
      else {
        return make_error(ProtocolErrorCode::InvalidIdentifier, "unknown role name",
                          false, header.request_id);
      }
      const auto res = track_a_.set_member_role(
          req.chat_id(), principal.principal_id, req.target_principal_id(), new_role, now_ms);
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

    return make_error(ProtocolErrorCode::BadFrameHeader, "unhandled Track A frame type",
                      false, header.request_id);
  }

  // Control: lookup active registered user devices & public keys (for Track B bind / group sealing).
  if (header.msg_type == FrameMsgType::ControlLookupUserDevices) {
    if (principal.is_guest) {
      return make_error(ProtocolErrorCode::Forbidden, "guests cannot lookup user devices");
    }
    teleneko::proto::control::UserDeviceLookupRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size())) ||
        (req.user_id().empty() && req.username().empty())) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed UserDeviceLookupRequest");
    }
    const auto res = track_a_.lookup_user_devices(req.user_id(), req.username());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::UserDeviceLookupResponse resp;
    resp.set_user_id(res.value->user_id);
    resp.set_username(res.value->username);
    for (const auto& d : res.value->devices) {
      auto* out = resp.add_devices();
      out->set_device_id(d.device_id);
      out->set_device_name(d.device_name);
      out->set_sign_ed25519_pub(d.sign_ed25519_pub.data(), d.sign_ed25519_pub.size());
      out->set_dh_x25519_pub(d.dh_x25519_pub.data(), d.dh_x25519_pub.size());
      const bool online =
          device_online_check_fn_ ? device_online_check_fn_(res.value->user_id, d.device_id) : false;
      out->set_is_online(online);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlLookupUserDevices,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: online device revocation (registered users only; kicks live sessions of revoked device).
  if (header.msg_type == FrameMsgType::ControlDeviceRevoke) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "device revocation requires registered user");
    }
    teleneko::proto::control::DeviceRevokeRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size())) ||
        req.target_device_id().empty()) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed DeviceRevokeRequest");
    }
    const auto st =
        auth_svc_->revoke_user_device(principal.principal_id, req.target_device_id(), now_ms);
    if (!st.ok()) {
      return make_error(st.code, st.message);
    }
    const bool revoking_self = (req.target_device_id() == principal.device_id);
    if (!revoking_self && device_disconnect_fn_) {
      device_disconnect_fn_(principal.principal_id, req.target_device_id());
    }
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlHeartbeat,
        {},
        revoking_self,
        true,
    };
  }

  // Control: authenticated user self-service password change.
  if (header.msg_type == FrameMsgType::ControlChangePassword) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "password change requires registered user",
                        false, header.request_id);
    }
    teleneko::proto::control::ChangePasswordRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ChangePasswordRequest",
                        false, header.request_id);
    }
    const auto st = auth_svc_->change_user_password(
        principal.principal_id, req.current_password_proof(), req.new_password_proof(),
        req.totp_code(), now_ms);
    if (!st.ok()) {
      return make_error(st.code, st.message, false, header.request_id);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "USER_PASSWORD_CHANGED",
        std::nullopt, principal.principal_id, "{}", now_ms);
    teleneko::proto::control::ChangePasswordResponse resp;
    resp.set_user_id(principal.principal_id);
    resp.set_updated_at_ms(now_ms);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlChangePassword,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: update caller's public profile (display_name, avatar_sha256, bio).
  if (header.msg_type == FrameMsgType::ControlUpdateProfile) {
    if (principal.is_guest) {
      return make_error(ProtocolErrorCode::Forbidden, "profile updates require a registered user");
    }
    teleneko::proto::control::UserProfileUpdateRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed UserProfileUpdateRequest");
    }
    const auto res = track_a_.update_user_profile(
        principal.principal_id, req.display_name(), req.avatar_sha256(), req.bio(),
        req.gpg_key_fingerprint(), req.gpg_public_key_armored(), now_ms);
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::UserProfilePayload resp;
    resp.set_user_id(res.value->user_id);
    resp.set_username(res.value->username);
    resp.set_display_name(res.value->display_name);
    resp.set_avatar_sha256(res.value->avatar_sha256);
    resp.set_bio(res.value->bio);
    resp.set_gpg_key_fingerprint(res.value->gpg_key_fingerprint);
    resp.set_gpg_public_key_armored(res.value->gpg_public_key_armored);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlUpdateProfile,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: query a registered user's public profile by user_id or username.
  if (header.msg_type == FrameMsgType::ControlGetProfile) {
    teleneko::proto::control::UserProfileGetRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed UserProfileGetRequest");
    }
    const auto res = track_a_.get_user_profile(req.user_id(), req.username());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::UserProfilePayload resp;
    resp.set_user_id(res.value->user_id);
    resp.set_username(res.value->username);
    resp.set_display_name(res.value->display_name);
    resp.set_avatar_sha256(res.value->avatar_sha256);
    resp.set_bio(res.value->bio);
    resp.set_gpg_key_fingerprint(res.value->gpg_key_fingerprint);
    resp.set_gpg_public_key_armored(res.value->gpg_public_key_armored);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlGetProfile,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: RAM-only presence status update ("online" | "busy" | "away" | "invisible").
  if (header.msg_type == FrameMsgType::ControlPresenceUpdate) {
    if (principal.is_guest) {
      return make_error(ProtocolErrorCode::Forbidden, "presence updates require a registered user");
    }
    teleneko::proto::control::PresenceUpdateRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed PresenceUpdateRequest");
    }
    const std::string& st = req.status();
    if (st != "online" && st != "busy" && st != "away" && st != "invisible") {
      return make_error(ProtocolErrorCode::InvalidIdentifier,
                        "presence status must be online, busy, away, or invisible");
    }
    if (presence_update_fn_) {
      presence_update_fn_(principal.principal_id, st);
    }
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlPresenceUpdate,
        std::vector<uint8_t>(payload.begin(), payload.end()),
        false,
        true,
    };
  }

  // Control: batch RAM-only presence query (up to 128 users; "invisible" reports as "offline").
  if (header.msg_type == FrameMsgType::ControlPresenceQuery) {
    teleneko::proto::control::PresenceQueryRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed PresenceQueryRequest");
    }
    if (req.user_ids_size() > 128) {
      return make_error(ProtocolErrorCode::InvalidIdentifier, "presence query exceeds 128 users");
    }
    teleneko::proto::control::PresenceQueryResponse resp;
    for (const auto& uid : req.user_ids()) {
      auto* item = resp.add_items();
      item->set_user_id(uid);
      item->set_status(presence_query_fn_ ? presence_query_fn_(uid) : "offline");
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlPresenceQuery,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: block/unblock a registered user or list caller's blocked users.
  if (header.msg_type == FrameMsgType::ControlBlockUser) {
    if (principal.is_guest) {
      return make_error(ProtocolErrorCode::Forbidden, "block list requires a registered user");
    }
    teleneko::proto::control::BlockUserRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed BlockUserRequest");
    }
    if (req.action() == "block" || req.action() == "unblock") {
      const auto st = track_a_.set_user_block(
          principal.principal_id, req.target_user_id(), req.action() == "block", now_ms);
      if (!st.ok()) {
        return make_error(st.code, st.message);
      }
    } else if (req.action() != "list") {
      return make_error(ProtocolErrorCode::InvalidIdentifier,
                        "action must be block, unblock, or list");
    }
    const auto list_res = track_a_.list_blocked_users(principal.principal_id);
    if (!list_res.ok()) {
      return make_error(list_res.status.code, list_res.status.message);
    }
    teleneko::proto::control::BlockUserResponse resp;
    for (const auto& uid : *list_res.value) {
      resp.add_blocked_user_ids(uid);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlBlockUser,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control heartbeat echo
  if (header.msg_type == FrameMsgType::ControlHeartbeat) {
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlHeartbeat,
        std::vector<uint8_t>(payload.begin(), payload.end()),
        false,
        true,
    };
  }
  return make_error(ProtocolErrorCode::BadFrameHeader, "unhandled control frame");
}

}  // namespace teleneko::server::network
