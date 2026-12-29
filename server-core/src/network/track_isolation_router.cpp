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

RoutedFrameResponse TrackIsolationRouter::make_error(ProtocolErrorCode code,
                                                     std::string_view message,
                                                     bool disconnect) {
  teleneko::proto::control::ErrorResponse err;
  err.set_error_code(static_cast<uint32_t>(code));
  err.set_message(std::string(message));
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

      const auto seq_res = track_a_.send_message(rec, now_ms, &rec.merkle_leaf_hash);
      if (!seq_res.ok()) {
        return make_error(seq_res.status.code, seq_res.status.message,
                          seq_res.status.code == ProtocolErrorCode::TrackViolation);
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
        if (!item.message.is_recalled) {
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

    return make_error(ProtocolErrorCode::BadFrameHeader, "unhandled Track A frame type");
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
