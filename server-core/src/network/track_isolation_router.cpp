/**
 * @file track_isolation_router.cpp
 * @brief Central dual-track binary frame isolation router and Control-plane dispatcher.
 *
 * Architectural role:
 *   Routes every post-authentication binary frame received by `TlsFrameGateway` across
 *   three isolated protocol tracks:
 *     - Track B (`FrameTrack::TrackB`, `s_<uuidv7>`): RAM-only 1:1 secret sessions
 *       handled exclusively by `RamOnlyFrameForwarder`.
 *     - Track A (`FrameTrack::TrackA`, `c_<uuidv7>`): persistent auditable chats and
 *       CAS media delegated to `dispatch_track_a()` (`track_a_frame_dispatch.cpp`).
 *     - Control (`FrameTrack::Control`): identity directory, device revocation and
 *       cross-endorsement, password/TOTP/GPG security management, profiles, RAM-only
 *       presence, user blocks, same-account historical key relay, and heartbeats.
 *
 * Concurrency and locking:
 *   Callbacks are configured once during server bootstrap before accepting sessions.
 *   `dispatch()` holds no internal router locks; thread safety is provided by
 *   `TrackAChatService`, `RamOnlyFrameForwarder`, `AuthenticationService`, and the
 *   gateway's thread-safe push/presence callbacks.
 *
 * Security invariants:
 *   - Track/opcode coherence (`is_msg_type_valid_for_track`) is checked first; any
 *     mismatch triggers immediate disconnect (`TrackViolation`).
 *   - Every `ControlError` response propagates the inbound `header.request_id` as
 *     `correlation_id` so pipelined clients match errors to pending requests.
 *   - Track B unconditionally rejects guests and unbound devices (`TrackBGuestForbidden`,
 *     disconnect=true), enforces a +/-5 minute handshake freshness window on offers and
 *     accepts, verifies active Ed25519 device signatures over canonical v2 preimages,
 *     enforces DM/user-block policies, and never persists Track B payloads to disk/DB.
 *   - Mutual user blocks suppress peer online status and `last_seen_ms` across device
 *     directory lookups and batch presence queries.
 *   - Online device revocation disconnects the revoked session and immediately rotates
 *     `current_epoch` across all active chats with `TrackAEpochRotate` push fan-out.
 *   - Historical key sync (`ControlSyncHistoricalKeys`) enforces a strict same-account
 *     active-device boundary and relays the E2EE bundle blindly.
 */
#include "teleneko/server/network/track_isolation_router.hpp"

#include <algorithm>
#include <cstdio>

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

void TrackIsolationRouter::set_same_user_other_devices_push_callback(SameUserOtherDevicesPushFn fn) {
  same_user_push_fn_ = std::move(fn);
}

void TrackIsolationRouter::set_control_device_push_callback(ControlDevicePushFn fn) {
  control_device_push_fn_ = std::move(fn);
}

// Builds a serialized ControlError response frame. When `request_id` is non-zero,
// populates `correlation_id` so async clients can match errors to the originating frame.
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

// Top-level post-authentication frame dispatcher. Enforces track/opcode coherence,
// isolates Track B (RAM-only, registered devices only) from Track A (persistent),
// and handles all Control-plane account, security, presence, and relay opcodes.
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

    // Track B Offer: bind a fresh s_<uuidv7> 1:1 session in RAM after validating
    // initiator identity, key/sig lengths, +/-5 min freshness window, Ed25519 device
    // bind signature, and peer DM/block policy; then forward immediately to peer in RAM.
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
      // Enforce +/-5 minute freshness window to reject replayed historical offers.
      constexpr int64_t kTrackBHandshakeMaxSkewMs = 5LL * 60LL * 1000LL;
      const int64_t offer_skew_ms =
          (now_ms >= offer.created_at_ms()) ? (now_ms - offer.created_at_ms())
                                            : (offer.created_at_ms() - now_ms);
      if (offer.created_at_ms() <= 0 || offer_skew_ms > kTrackBHandshakeMaxSkewMs) {
        return make_error(ProtocolErrorCode::InvalidSignature,
                          "Track B SessionBindOffer timestamp outside +/-5 minute freshness window");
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
      // Enforce user blocks and target user's direct-message privacy policy on Track B offers.
      const auto dm_st = track_a_.check_direct_message_allowed(offer.initiator_user_id(),
                                                               offer.peer_user_id());
      if (!dm_st.ok()) {
        return make_error(dm_st.code, dm_st.message);
      }
      const track_b::DeviceEndpointKey peer{offer.peer_user_id(), offer.peer_device_id()};
      const auto rc = track_b_.bind_session(offer.session_id(), sender, peer);
      if (rc != ProtocolErrorCode::Ok) {
        return make_error(rc, shared::protocol::error_code_name(rc));
      }
      // Forward the offer frame to the bound peer immediately in RAM.
      const auto fwd_rc = track_b_.forward_frame(
          offer.session_id(), sender, FrameMsgType::TrackBSessionOffer,
          std::vector<uint8_t>(payload.begin(), payload.end()));
      if (fwd_rc != ProtocolErrorCode::Ok) {
        return make_error(fwd_rc, shared::protocol::error_code_name(fwd_rc));
      }
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    // Track B Accept: validate peer identity, v2 transcript fields (both ephemeral X25519
    // pubkeys and initiator IDs to bind the accept to a specific offer), +/-5 min freshness
    // window, and peer Ed25519 device signature; then forward in RAM to the initiator.
    if (header.msg_type == FrameMsgType::TrackBSessionAccept) {
      teleneko::proto::track_b::SessionBindAccept accept;
      if (!accept.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        return make_error(ProtocolErrorCode::BadFrameHeader, "malformed Track B accept");
      }
      if (accept.peer_user_id() != principal.principal_id ||
          accept.peer_device_id() != principal.device_id) {
        return make_error(ProtocolErrorCode::Forbidden, "spoofed Track B accept peer");
      }
      if (accept.ephemeral_x25519_pub().size() != 32 ||
          accept.initiator_ephemeral_x25519_pub().size() != 32 ||
          accept.initiator_user_id().empty() || accept.initiator_device_id().empty() ||
          accept.bind_sig().size() != 64) {
        return make_error(
            ProtocolErrorCode::InvalidSignature,
            "Track B accept requires full v2 transcript fields (both 32-byte X25519 pubkeys, initiator IDs, and 64-byte Ed25519 bind_sig)");
      }
      constexpr int64_t kTrackBHandshakeMaxSkewMs = 5LL * 60LL * 1000LL;
      const int64_t accept_skew_ms =
          (now_ms >= accept.accepted_at_ms()) ? (now_ms - accept.accepted_at_ms())
                                              : (accept.accepted_at_ms() - now_ms);
      if (accept.accepted_at_ms() <= 0 || accept_skew_ms > kTrackBHandshakeMaxSkewMs) {
        return make_error(ProtocolErrorCode::InvalidSignature,
                          "Track B SessionBindAccept timestamp outside +/-5 minute freshness window");
      }
      // Verify peer's Ed25519 device signature over the canonical v2 transcript bind-accept preimage.
      const auto accept_preimage = shared::crypto::canonical_track_b_bind_accept_payload(
          accept.session_id(), accept.initiator_user_id(), accept.initiator_device_id(),
          std::span<const uint8_t>(
              reinterpret_cast<const uint8_t*>(accept.initiator_ephemeral_x25519_pub().data()),
              accept.initiator_ephemeral_x25519_pub().size()),
          accept.peer_user_id(), accept.peer_device_id(),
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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    // Track B Double-Ratchet message: opaque RAM-only forwarding strictly between bound peers.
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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    // Track B ephemeral media chunk: forwarded purely in RAM without touching Track A CAS.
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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    // Track B burn acknowledgment: RAM-only signal confirming peer burned an ephemeral item.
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
      return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
    }

    return make_error(ProtocolErrorCode::TrackViolation, "unsupported Track B frame type");
  }

  // =========================================================================
  // Track A (auditable persistent chats & CAS encrypted media).
  // =========================================================================
  if (header.track == FrameTrack::TrackA) {
    return dispatch_track_a(principal, header, payload, now_ms);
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
    const auto res = track_a_.lookup_user_devices(
        req.user_id(), req.username(), req.include_revoked());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    // Suppress online status and last_seen timestamps when either user blocked the other
    // (the caller always sees their own devices accurately).
    const bool hide_presence =
        (res.value->user_id != principal.principal_id) &&
        track_a_.is_blocked_between(principal.principal_id, res.value->user_id);
    teleneko::proto::control::UserDeviceLookupResponse resp;
    resp.set_user_id(res.value->user_id);
    resp.set_username(res.value->username);
    for (const auto& d : res.value->devices) {
      auto* out = resp.add_devices();
      out->set_device_id(d.device_id);
      out->set_device_name(d.device_name);
      out->set_sign_ed25519_pub(d.sign_ed25519_pub.data(), d.sign_ed25519_pub.size());
      out->set_dh_x25519_pub(d.dh_x25519_pub.data(), d.dh_x25519_pub.size());
      const bool revoked = d.revoked_at_ms.has_value();
      const bool online =
          (!hide_presence && !revoked && device_online_check_fn_)
              ? device_online_check_fn_(res.value->user_id, d.device_id)
              : false;
      out->set_is_online(online);
      out->set_is_revoked(revoked);
      out->set_last_seen_ms(hide_presence ? 0 : d.last_seen_ms);
      out->set_created_at_ms(d.created_at_ms);
      if (!d.endorsed_by_device_id.empty() && !d.endorsement_sig.empty()) {
        out->set_endorsed_by_device_id(d.endorsed_by_device_id);
        out->set_endorsement_sig(d.endorsement_sig.data(), d.endorsement_sig.size());
        out->set_endorsed_at_ms(d.endorsed_at_ms);
      }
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

  // Control: prefix/substring search over active registered users (capped at 20).
  if (header.msg_type == FrameMsgType::ControlSearchUsers) {
    if (principal.is_guest) {
      return make_error(ProtocolErrorCode::Forbidden, "guests cannot search users", false,
                        header.request_id);
    }
    teleneko::proto::control::SearchUsersRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size())) ||
        req.query().empty()) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed SearchUsersRequest", false,
                        header.request_id);
    }
    const auto res = track_a_.search_users(req.query(), req.limit() == 0 ? 20U : req.limit());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message, false, header.request_id);
    }
    teleneko::proto::control::SearchUsersResponse resp;
    for (const auto& u : *res.value) {
      auto* item = resp.add_users();
      item->set_user_id(u.user_id);
      item->set_username(u.username);
      item->set_display_name(u.display_name);
      item->set_avatar_sha256(u.avatar_sha256);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlSearchUsers,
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
    // If the caller is revoking a different own device, disconnect it immediately;
    // if revoking the current device, set `disconnect = true` so the Ack flushes before close.
    const bool revoking_self = (req.target_device_id() == principal.device_id);
    if (!revoking_self && device_disconnect_fn_) {
      device_disconnect_fn_(principal.principal_id, req.target_device_id());
    }
    // BD-3: Immediately rotate current_epoch across all active chats and broadcast TrackAEpochRotate.
    const auto rotated = track_a_.rotate_epochs_after_device_revocation(
        principal.principal_id, req.target_device_id(), now_ms);
    if (rotated.ok() && track_a_push_fanout_) {
      for (const auto& [chat_id, new_epoch] : *rotated.value) {
        teleneko::proto::track_a::EpochRotateEvent ev;
        ev.set_chat_id(chat_id);
        ev.set_new_epoch(new_epoch);
        ev.set_rotated_at_ms(now_ms);
        std::string push_wire;
        if (ev.SerializeToString(&push_wire)) {
          track_a_push_fanout_(chat_id, principal.principal_id, principal.device_id,
                               FrameMsgType::TrackAEpochRotate,
                               std::vector<uint8_t>(push_wire.begin(), push_wire.end()));
        }
      }
    }
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlAck,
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
    if (auto audit_st = track_a_.record_audit_event(
            principal.principal_id, "user", "USER_PASSWORD_CHANGED",
            std::nullopt, principal.principal_id, "{}", now_ms);
        !audit_st.ok()) {
      std::fprintf(stderr, "[teleneko][warn] failed to record USER_PASSWORD_CHANGED audit event: %s\n",
                   audit_st.message.c_str());
    }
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
        req.gpg_key_fingerprint(), req.gpg_public_key_armored(), now_ms, req.dm_policy());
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
    resp.set_dm_policy(res.value->dm_policy);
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
    resp.set_dm_policy(res.value->dm_policy);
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
      // Report "offline" when blocked by either party to prevent presence side-channel leaks.
      const bool hide_presence =
          (uid != principal.principal_id) &&
          track_a_.is_blocked_between(principal.principal_id, uid);
      item->set_status(
          (!hide_presence && presence_query_fn_) ? presence_query_fn_(uid) : "offline");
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

  // Control: Step 1 of two-step TOTP enrollment / rotation.
  if (header.msg_type == FrameMsgType::ControlBeginTotpSetup) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "TOTP setup requires a registered user");
    }
    teleneko::proto::control::BeginTotpSetupRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed BeginTotpSetupRequest");
    }
    const auto res = auth_svc_->begin_totp_setup(
        principal.principal_id, req.current_password_proof(), req.current_totp_code(),
        req.issuer(), now_ms);
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::BeginTotpSetupResponse resp;
    resp.set_secret_base32(res.value->secret_base32);
    resp.set_otpauth_uri(res.value->otpauth_uri);
    resp.set_expires_at_ms(res.value->expires_at_ms);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlBeginTotpSetup,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: Step 2 of two-step TOTP enrollment / rotation.
  if (header.msg_type == FrameMsgType::ControlConfirmTotpSetup) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "TOTP confirm requires a registered user");
    }
    teleneko::proto::control::ConfirmTotpSetupRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ConfirmTotpSetupRequest");
    }
    const auto res = auth_svc_->confirm_totp_setup(
        principal.principal_id, req.totp_code(), now_ms);
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user",
        res.value->was_rotation ? "USER_TOTP_ROTATED" : "USER_TOTP_ENABLED",
        std::nullopt, principal.principal_id, "{}", now_ms);
    teleneko::proto::control::ConfirmTotpSetupResponse resp;
    resp.set_totp_enabled(true);
    for (const auto& c : res.value->recovery_codes) {
      resp.add_recovery_codes(c);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlConfirmTotpSetup,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: disable TOTP 2FA and zero stored state.
  if (header.msg_type == FrameMsgType::ControlDisableTotp) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "TOTP disable requires a registered user");
    }
    teleneko::proto::control::DisableTotpRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed DisableTotpRequest");
    }
    const auto st = auth_svc_->disable_totp(
        principal.principal_id, req.current_password_proof(), req.totp_code(), now_ms);
    if (!st.ok()) {
      return make_error(st.code, st.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "USER_TOTP_DISABLED",
        std::nullopt, principal.principal_id, "{}", now_ms);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlAck,
        {},
        false,
        true,
    };
  }

  // Control: regenerate single-use TOTP recovery codes.
  if (header.msg_type == FrameMsgType::ControlRegenerateRecoveryCodes) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden,
                        "recovery code regeneration requires a registered user");
    }
    teleneko::proto::control::RegenerateRecoveryCodesRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader,
                        "malformed RegenerateRecoveryCodesRequest");
    }
    const auto res = auth_svc_->regenerate_recovery_codes(
        principal.principal_id, req.current_password_proof(), req.totp_code(), now_ms,
        req.count() == 0 ? 8U : req.count());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "USER_RECOVERY_CODES_REGENERATED",
        std::nullopt, principal.principal_id, "{}", now_ms);
    teleneko::proto::control::RegenerateRecoveryCodesResponse resp;
    for (const auto& c : *res.value) {
      resp.add_recovery_codes(c);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlRegenerateRecoveryCodes,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: Step 1 of GPG key PoP bind/rotation.
  if (header.msg_type == FrameMsgType::ControlBeginGpgBind) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "GPG key binding requires a registered user");
    }
    teleneko::proto::control::BeginGpgBindRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed BeginGpgBindRequest");
    }
    const auto res = auth_svc_->begin_gpg_key_bind(
        principal.principal_id, req.current_password_proof(), req.totp_code(), now_ms);
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::BeginGpgBindResponse resp;
    resp.set_nonce(res.value->nonce);
    resp.set_challenge_text(res.value->challenge_text);
    resp.set_expires_at_ms(res.value->expires_at_ms);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlBeginGpgBind,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: Step 2 of GPG key PoP bind/rotation.
  if (header.msg_type == FrameMsgType::ControlCommitGpgBind) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "GPG key binding requires a registered user");
    }
    teleneko::proto::control::CommitGpgBindRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed CommitGpgBindRequest");
    }
    const auto res = auth_svc_->commit_gpg_key_bind(
        principal.principal_id, req.gpg_key_fingerprint(), req.gpg_public_key_armored(),
        req.pop_armored_signature(), now_ms, req.old_key_handover_signature());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "USER_GPG_KEY_BOUND",
        std::nullopt, principal.principal_id,
        "{\"fingerprint\":\"" + res.value->fingerprint + "\"}", now_ms);
    teleneko::proto::control::UserGpgKeyItem resp;
    resp.set_fingerprint(res.value->fingerprint);
    resp.set_public_key_armored(res.value->public_key_armored);
    resp.set_status(res.value->status);
    resp.set_created_at_ms(res.value->created_at_ms);
    resp.set_handover_from_fingerprint(res.value->handover_from_fingerprint);
    resp.set_handover_sig_armored(res.value->handover_sig_armored);
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlCommitGpgBind,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: explicitly revoke a hosted GPG key (active or retired).
  if (header.msg_type == FrameMsgType::ControlRevokeGpgKey) {
    if (principal.is_guest || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden, "GPG key revocation requires a registered user");
    }
    teleneko::proto::control::RevokeGpgKeyRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed RevokeGpgKeyRequest");
    }
    const auto st = auth_svc_->revoke_gpg_key(
        principal.principal_id, req.gpg_key_fingerprint(), req.current_password_proof(),
        req.totp_code(), now_ms);
    if (!st.ok()) {
      return make_error(st.code, st.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "USER_GPG_KEY_REVOKED",
        std::nullopt, principal.principal_id,
        "{\"fingerprint\":\"" + req.gpg_key_fingerprint() + "\"}", now_ms);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlAck,
        {},
        false,
        true,
    };
  }

  // Control: list hosted GPG key history for a registered user.
  if (header.msg_type == FrameMsgType::ControlListUserGpgKeys) {
    if (auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::InternalError, "auth service unavailable");
    }
    teleneko::proto::control::ListUserGpgKeysRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed ListUserGpgKeysRequest");
    }
    const auto res = auth_svc_->list_user_gpg_keys(req.user_id(), req.username());
    if (!res.ok()) {
      return make_error(res.status.code, res.status.message);
    }
    teleneko::proto::control::ListUserGpgKeysResponse resp;
    resp.set_user_id(res.value->first);
    for (const auto& k : res.value->second) {
      auto* item = resp.add_keys();
      item->set_fingerprint(k.fingerprint);
      item->set_public_key_armored(k.public_key_armored);
      item->set_status(k.status);
      item->set_created_at_ms(k.created_at_ms);
      if (k.retired_at_ms.has_value()) item->set_retired_at_ms(*k.retired_at_ms);
      if (k.revoked_at_ms.has_value()) item->set_revoked_at_ms(*k.revoked_at_ms);
      item->set_handover_from_fingerprint(k.handover_from_fingerprint);
      item->set_handover_sig_armored(k.handover_sig_armored);
    }
    std::string wire;
    resp.SerializeToString(&wire);
    return RoutedFrameResponse{
        FrameTrack::Control,
        FrameMsgType::ControlListUserGpgKeys,
        std::vector<uint8_t>(wire.begin(), wire.end()),
        false,
        true,
    };
  }

  // Control: cross-sign another active own device with caller's active device key (KEY-2).
  if (header.msg_type == FrameMsgType::ControlEndorseDevice) {
    if (principal.is_guest || principal.device_id.empty() || auth_svc_ == nullptr) {
      return make_error(ProtocolErrorCode::Forbidden,
                        "device endorsement requires an authenticated registered device");
    }
    teleneko::proto::control::EndorseDeviceRequest req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size())) ||
        req.target_device_id().empty() || req.endorsement_sig().size() != 64U) {
      return make_error(ProtocolErrorCode::BadFrameHeader, "malformed EndorseDeviceRequest");
    }
    const std::span<const uint8_t> sig_span(
        reinterpret_cast<const uint8_t*>(req.endorsement_sig().data()),
        req.endorsement_sig().size());
    const auto st = auth_svc_->endorse_own_device(
        principal.principal_id, principal.device_id, req.target_device_id(), sig_span,
        req.endorsed_at_ms());
    if (!st.ok()) {
      return make_error(st.code, st.message);
    }
    (void)track_a_.record_audit_event(
        principal.principal_id, "user", "DEVICE_ENDORSED",
        std::nullopt, req.target_device_id(),
        "{\"endorsed_by\":\"" + principal.device_id + "\"}", now_ms);
    return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
  }

  // Control: same-account opaque E2EE historical K_epoch transfer relay (KEY-3).
  if (header.msg_type == FrameMsgType::ControlSyncHistoricalKeys) {
    if (principal.is_guest || principal.device_id.empty()) {
      return make_error(ProtocolErrorCode::Forbidden,
                        "historical key sync requires an authenticated registered device");
    }
    teleneko::proto::control::SyncHistoricalKeysPayload req;
    if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size())) ||
        req.target_device_id().empty() || req.sealed_bundle().empty()) {
      return make_error(ProtocolErrorCode::BadFrameHeader,
                        "malformed SyncHistoricalKeysPayload");
    }
    if (req.target_device_id() == principal.device_id) {
      return make_error(ProtocolErrorCode::Forbidden, "cannot relay historical keys to self");
    }
    // Strict same-account boundary: verify target_device_id is an active device of principal.
    const auto dir = track_a_.lookup_user_devices(principal.principal_id, "", false);
    bool target_owned = false;
    if (dir.ok()) {
      for (const auto& d : dir.value->devices) {
        if (d.device_id == req.target_device_id() && !d.revoked_at_ms.has_value()) {
          target_owned = true;
          break;
        }
      }
    }
    if (!target_owned) {
      return make_error(ProtocolErrorCode::Forbidden,
                        "target device is not an active device of the authenticated user");
    }
    // Stamp authenticated sender_device_id and relay opaque ciphertext blindly (zero plaintext visibility).
    teleneko::proto::control::SyncHistoricalKeysPayload relay;
    relay.set_sender_device_id(principal.device_id);
    relay.set_target_device_id(req.target_device_id());
    relay.set_sealed_bundle(req.sealed_bundle());
    std::string relay_wire;
    relay.SerializeToString(&relay_wire);
    if (!control_device_push_fn_ ||
        !control_device_push_fn_(principal.principal_id, req.target_device_id(),
                                 FrameMsgType::ControlSyncHistoricalKeys,
                                 std::vector<uint8_t>(relay_wire.begin(), relay_wire.end()))) {
      return make_error(ProtocolErrorCode::NotFound,
                        "target own device is not currently online");
    }
    return RoutedFrameResponse{FrameTrack::Control, FrameMsgType::ControlAck, {}, false, true};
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