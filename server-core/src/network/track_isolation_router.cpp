#include "teleneko/server/network/track_isolation_router.hpp"

#include "control_frames.pb.h"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace teleneko::server::network {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

TrackIsolationRouter::TrackIsolationRouter(track_a::TrackAChatService& track_a,
                                           track_b::RamOnlyFrameForwarder& track_b)
    : track_a_(track_a), track_b_(track_b) {}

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
  };
}

RoutedFrameResponse TrackIsolationRouter::dispatch(const auth::AuthenticatedPrincipal& principal,
                                                   const BinaryFrameHeader& header,
                                                   std::span<const uint8_t> payload,
                                                   int64_t now_ms) {
  if (!shared::protocol::is_msg_type_valid_for_track(header.track, header.msg_type)) {
    return make_error(ProtocolErrorCode::TrackViolation, "cross-track frame violation", true);
  }

  // Track B hard isolation: guests are unconditionally rejected.
  if (header.track == FrameTrack::TrackB) {
    if (principal.is_guest || principal.device_id.empty()) {
      return make_error(ProtocolErrorCode::TrackBGuestForbidden,
                        "guests and unbound devices cannot access Track B", true);
    }

    const track_b::DeviceEndpointKey sender{principal.principal_id, principal.device_id};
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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false};
    }

    if (header.msg_type == FrameMsgType::TrackBSessionOffer) {
      teleneko::proto::track_b::SessionBindOffer offer;
      if (!offer.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B offer");
      }
      if (offer.initiator_user_id() != principal.principal_id ||
          offer.initiator_device_id() != principal.device_id) {
        return make_error(ProtocolErrorCode::Forbidden, "spoofed Track B initiator");
      }
      const track_b::DeviceEndpointKey peer{offer.peer_user_id(), offer.peer_device_id()};
      const auto rc = track_b_.bind_session(offer.session_id(), sender, peer);
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlHeartbeat, {}, false};
    }

    return make_error(ProtocolErrorCode::TrackViolation, "unsupported Track B frame type");
  }

  if (header.track == FrameTrack::TrackA) {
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
    };
  }
  return make_error(ProtocolErrorCode::BadFrameHeader, "unhandled control frame");
}

}  // namespace teleneko::server::network
