/**
 * @file client_app_engine_extensions.cpp
 * @brief Extended `ClientAppEngine` implementation covering:
 *        - Control-plane extras (guest lease, `KEY-2` peer device directory TOFU +
 *          fixed-point cross-signature endorsement, device revocation, password change).
 *        - Track A governance, `ST-6` encrypted announcements, sanitized forwarding,
 *          zero-knowledge CAS encrypted media upload/download, `DB-2` Merkle checkpoint
 *          rollback/equivocation pinning, `GPG-4` hosted GPG TOFU & handover proofs,
 *          `KEY-3` `"TKS1"` multi-device historical epoch key migration, and `BD-9`
 *          soft-archive read-only mode.
 *        - Track B v2 signed transcript handshake (`+/-5 min` replay window + Ed25519
 *          `bind_sig`), 60-digit Safety Number derivation, Double Ratchet text messaging,
 *          ephemeral per-stream chunked media keys (`<= 8 MiB` RAM-only), burn receipts
 *          (`TrackBBurnAck`), expiry sweeping, and `TrackBShutdownWipe`.
 */

#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "client_app_engine_internal.hpp"
#include "control_frames.pb.h"
#include "media_frames.pb.h"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace teleneko::client::session {

namespace {

using shared::crypto::AuditPolicyConfig;
using shared::crypto::Ed25519KeyPair;
using shared::crypto::SecureByteBuffer;
using shared::crypto::X25519KeyPair;
using shared::crypto::XChaCha20Poly1305Cipher;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::MediaAttachment;
using shared::protocol::MessageContentCodec;
using shared::protocol::ProtocolErrorCode;

/// Max encrypted Track A CAS blob size fitting in a single upload frame (7 MiB).
constexpr size_t kMaxSingleUploadMediaBytes = 7U * 1024U * 1024U;
/// Streaming chunk size for Track A CAS downloads (256 KiB).
constexpr uint32_t kMediaDownloadChunkBytes = 256U * 1024U;
/// Hard RAM cap on any Track B ephemeral media payload (8 MiB, never touches disk).
constexpr size_t kTrackBMaxEphemeralMediaBytes = 8U * 1024U * 1024U;
/// Plaintext slice size per Track B ephemeral media chunk frame (256 KiB).
constexpr size_t kTrackBMediaChunkPlainBytes = 256U * 1024U;
/// Static domain-separation AAD bound to Track A CAS XChaCha20-Poly1305 file encryption.
constexpr std::string_view kMediaFileAad = "teleneko.v1.media.file";

/// Builds the canonical `"user_id:device_id"` lookup key for `known_device_sign_pubs_`.
std::string device_pub_cache_key(std::string_view user_id, std::string_view device_id) {
  std::string k;
  k.reserve(user_id.size() + 1U + device_id.size());
  k.append(user_id);
  k.push_back(':');
  k.append(device_id);
  return k;
}

/// Builds canonical AEAD AAD for a Track B ephemeral media chunk, cryptographically
/// binding `session_id`, `stream_id`, `chunk_index`, `is_final_chunk`, and `burn_after_read_sec`
/// so a relay cannot reorder, truncate, splice streams, or extend burn TTLs.
std::vector<uint8_t> build_track_b_media_chunk_aad(std::string_view session_id,
                                                   std::string_view stream_id,
                                                   uint32_t chunk_index,
                                                   bool is_final_chunk,
                                                   uint32_t burn_after_read_sec) {
  shared::protocol::CanonicalSerializer ser("teleneko.v2.track_b.media_chunk");
  ser.write_string(session_id);
  ser.write_string(stream_id);
  ser.write_u32(chunk_index);
  ser.write_u32(is_final_chunk ? 1U : 0U);
  ser.write_u32(burn_after_read_sec);
  return ser.bytes();
}

using detail::now_utc_ms;
using detail::parse_audit_policy_from_auth_resp;
using detail::parse_proto;
using detail::serialize_proto;

SecureByteBuffer derive_ed25519_sk(const std::array<uint8_t, 32>& seed,
                                   std::array<uint8_t, 32>& out_pk) {
  return detail::derive_ed25519_sk_from_seed(seed, out_pk);
}

ChatPolicyView policy_from_proto(const teleneko::proto::track_a::ChatPolicyPayload& p) {
  ChatPolicyView v;
  if (p.has_retention_days_override()) v.retention_days_override = p.retention_days_override();
  v.slow_mode_max_msgs_per_min = p.slow_mode_max_msgs_per_min();
  if (p.has_mention_all_daily_limit_override()) {
    v.mention_all_daily_limit_override = p.mention_all_daily_limit_override();
  }
  if (p.has_allow_guests_override()) v.allow_guests_override = p.allow_guests_override();
  v.allow_media_upload = p.allow_media_upload();
  v.allow_member_invite = p.allow_member_invite();
  v.extra_policy_json = p.extra_policy_json();
  return v;
}

}  // namespace

// ============================================================================
// Control Plane Completeness
// ============================================================================

EngineResult<AuthSessionInfo> ClientAppEngine::login_as_guest(
    const std::string& display_name,
    std::chrono::milliseconds timeout) {
  teleneko::proto::control::GuestLeaseRequest req;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ensure_device_keys_locked();
    req.set_display_name(display_name);
    req.set_ephemeral_ed25519_pub(device_sign_pub_.data(), device_sign_pub_.size());
    req.set_ephemeral_x25519_pub(device_dh_pub_.data(), device_dh_pub_.size());
  }

  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlGuestLeaseRequest,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<AuthSessionInfo>::failure(rpc.code, rpc.error);

  teleneko::proto::control::GuestLeaseResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed GuestLeaseResponse");
  }

  AuditPolicyConfig policy;
  uint32_t key_ver = 1;
  if (!parse_audit_policy_from_auth_resp(resp, policy, key_ver)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::InternalError,
                                                  "server returned invalid guest audit policy");
  }

  AuthSessionInfo info;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    authenticated_ = true;
    is_guest_ = true;
    has_authenticated_once_ = false;  // Guests do not retain password credentials for re-auth.
    user_id_ = resp.guest_id();
    username_ = display_name;
    device_id_.clear();
    device_name_ = "guest";
    active_audit_key_version_ = key_ver;
    active_audit_policy_ = std::move(policy);
    last_status_message_ = "authenticated as guest";

    info.user_id = user_id_;
    info.username = username_;
    info.is_guest = true;
    info.guest_expires_at_ms = resp.expires_at_ms();
    info.active_audit_key_version = active_audit_key_version_;
    info.audit_policy_mode = active_audit_policy_.mode;
    info.auditor_count = active_audit_policy_.auditors.size();
  }
  notify_ui();
  return EngineResult<AuthSessionInfo>::success(std::move(info));
}

EngineResult<UserDeviceDirectoryView> ClientAppEngine::lookup_user_devices(
    const std::string& user_id,
    const std::string& username,
    std::chrono::milliseconds timeout,
    bool include_revoked) {
  teleneko::proto::control::UserDeviceLookupRequest req;
  req.set_user_id(user_id);
  req.set_username(username);
  req.set_include_revoked(include_revoked);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlLookupUserDevices,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<UserDeviceDirectoryView>::failure(rpc.code, rpc.error);

  teleneko::proto::control::UserDeviceLookupResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<UserDeviceDirectoryView>::failure(ProtocolErrorCode::BadFrameHeader,
                                                          "malformed UserDeviceLookupResponse");
  }

  UserDeviceDirectoryView out;
  out.user_id = resp.user_id();
  out.username = resp.username();
  out.devices.reserve(static_cast<size_t>(resp.devices_size()));
  for (const auto& d : resp.devices()) {
    UserDeviceView dv;
    dv.device_id = d.device_id();
    dv.device_name = d.device_name();
    if (d.sign_ed25519_pub().size() == 32U) {
      std::memcpy(dv.sign_ed25519_pub.data(), d.sign_ed25519_pub().data(), 32U);
    }
    if (d.dh_x25519_pub().size() == 32U) {
      std::memcpy(dv.dh_x25519_pub.data(), d.dh_x25519_pub().data(), 32U);
    }
    dv.is_online = d.is_online();
    dv.is_revoked = d.is_revoked();
    dv.last_seen_ms = d.last_seen_ms();
    dv.created_at_ms = d.created_at_ms();
    dv.endorsed_by_device_id = d.endorsed_by_device_id();
    dv.endorsement_sig.assign(d.endorsement_sig().begin(), d.endorsement_sig().end());
    dv.endorsed_at_ms = d.endorsed_at_ms();
    out.devices.push_back(std::move(dv));
  }
  {
    // Populate local TOFU cache for Ed25519 device signing keys and enforce KEY-2 peer active
    // device roster TOFU pinning + cross-signature verification (anti-ghost-device injection).
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& dv : out.devices) {
      const std::string key = device_pub_cache_key(out.user_id, dv.device_id);
      const auto it = known_device_sign_pubs_.find(key);
      if (it != known_device_sign_pubs_.end() && it->second != dv.sign_ed25519_pub) {
        return EngineResult<UserDeviceDirectoryView>::failure(
            ProtocolErrorCode::InvalidSignature,
            "TOFU violation: server returned changed Ed25519 signing key for pinned device " +
                dv.device_id);
      }
    }

    const bool is_peer = (!user_id_.empty() && out.user_id != user_id_);
    if (!is_peer) {
      for (const auto& dv : out.devices) {
        known_device_sign_pubs_[device_pub_cache_key(out.user_id, dv.device_id)] =
            dv.sign_ed25519_pub;
      }
    } else {
      auto& peer_trusted = trusted_peer_devices_[out.user_id];
      const bool first_use = peer_trusted.empty();
      if (first_use) {
        // First-use TOFU: pin the peer's initial active device roster.
        for (auto& dv : out.devices) {
          known_device_sign_pubs_[device_pub_cache_key(out.user_id, dv.device_id)] =
              dv.sign_ed25519_pub;
          if (!dv.is_revoked) {
            peer_trusted[dv.device_id] =
                TrustedPeerDeviceInfo{dv.sign_ed25519_pub, dv.dh_x25519_pub};
            dv.trusted = true;
          }
        }
        untrusted_peer_devices_.erase(out.user_id);
      } else {
        // Subsequent lookups: verify existing device keys and require either prior trust or a
        // valid Ed25519 cross-signature from an already-trusted device of the same peer (KEY-2).
        std::vector<std::string> newly_untrusted;
        // First pass: check pinned devices for silent sign or DH key substitution.
        for (auto& dv : out.devices) {
          if (dv.is_revoked) {
            known_device_sign_pubs_.emplace(device_pub_cache_key(out.user_id, dv.device_id),
                                            dv.sign_ed25519_pub);
            continue;
          }
          const auto tit = peer_trusted.find(dv.device_id);
          if (tit != peer_trusted.end()) {
            if (tit->second.sign_ed25519_pub != dv.sign_ed25519_pub ||
                tit->second.dh_x25519_pub != dv.dh_x25519_pub) {
              return EngineResult<UserDeviceDirectoryView>::failure(
                  ProtocolErrorCode::InvalidSignature,
                  "TOFU violation: server mutated public keys of trusted peer device " +
                      dv.device_id);
            }
            dv.trusted = true;
          } else {
            dv.trusted = false;
          }
        }
        // Second pass (fixed-point): iteratively promote newly discovered peer devices
        // that carry a valid Ed25519 cross-signature from an already-trusted device of the
        // same peer (`KEY-2`), supporting multi-hop endorsement chains (D1 -> D2 -> D3).
        bool promoted = true;
        while (promoted) {
          promoted = false;
          for (auto& dv : out.devices) {
            if (dv.is_revoked || dv.trusted) continue;
            if (dv.endorsed_by_device_id.empty() || dv.endorsement_sig.size() != 64U) continue;
            const auto endorser_it = peer_trusted.find(dv.endorsed_by_device_id);
            if (endorser_it == peer_trusted.end()) continue;
            const auto preimage = shared::crypto::canonical_device_endorsement_payload(
                out.user_id, dv.endorsed_by_device_id, dv.device_id, dv.sign_ed25519_pub,
                dv.dh_x25519_pub, dv.endorsed_at_ms);
            if (shared::crypto::ed25519_verify(preimage, dv.endorsement_sig,
                                               endorser_it->second.sign_ed25519_pub)) {
              peer_trusted[dv.device_id] =
                  TrustedPeerDeviceInfo{dv.sign_ed25519_pub, dv.dh_x25519_pub};
              known_device_sign_pubs_[device_pub_cache_key(out.user_id, dv.device_id)] =
                  dv.sign_ed25519_pub;
              dv.trusted = true;
              promoted = true;
            }
          }
        }
        for (const auto& dv : out.devices) {
          if (!dv.is_revoked && !dv.trusted) {
            newly_untrusted.push_back(dv.device_id);
          }
        }
        if (!newly_untrusted.empty()) {
          out.unknown_new_device_warning = true;
          out.untrusted_device_ids = newly_untrusted;
          untrusted_peer_devices_[out.user_id] = std::move(newly_untrusted);
          last_status_message_ =
              "SECURITY WARNING: unverified new device(s) detected for " + out.user_id;
        } else {
          untrusted_peer_devices_.erase(out.user_id);
        }
      }
    }
  }
  return EngineResult<UserDeviceDirectoryView>::success(std::move(out));
}

EngineResult<EmptyOk> ClientAppEngine::revoke_device(const std::string& target_device_id,
                                                     const std::string& totp_code,
                                                     std::chrono::milliseconds timeout) {
  teleneko::proto::control::DeviceRevokeRequest req;
  req.set_target_device_id(target_device_id);
  req.set_totp_code(totp_code);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlDeviceRevoke,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::change_password(const std::string& current_password,
                                                       const std::string& new_password,
                                                       const std::string& totp_code,
                                                       std::chrono::milliseconds timeout) {
  teleneko::proto::control::ChangePasswordRequest req;
  req.set_current_password_proof(current_password);
  req.set_new_password_proof(new_password);
  req.set_totp_code(totp_code);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlChangePassword,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    // Password rotation invalidates server-side session resume tokens; require fresh login on drop.
    stored_creds_.valid = false;
    detail::wipe_string(stored_creds_.resume_token);
  }
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

// ============================================================================
// Track A Governance, Forwarding, Media CAS, Merkle & GPG
// ============================================================================

EngineResult<EmptyOk> ClientAppEngine::set_member_role(const std::string& chat_id,
                                                       const std::string& target_principal_id,
                                                       const std::string& new_role,
                                                       std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::SetMemberRoleRequest req;
  req.set_chat_id(chat_id);
  req.set_target_principal_id(target_principal_id);
  req.set_new_role(new_role);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASetMemberRole,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::transfer_ownership(const std::string& chat_id,
                                                          const std::string& target_user_id,
                                                          std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::TransferOwnershipRequest req;
  req.set_chat_id(chat_id);
  req.set_target_user_id(target_user_id);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackATransferOwnership,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::mute_member(const std::string& chat_id,
                                                   const std::string& target_principal_id,
                                                   int64_t muted_until_ms,
                                                   std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::MuteMemberRequest req;
  req.set_chat_id(chat_id);
  req.set_target_principal_id(target_principal_id);
  req.set_muted_until_ms(muted_until_ms);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAMuteMember,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::set_chat_mute(const std::string& chat_id,
                                                     int64_t muted_until_ms,
                                                     std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::SetChatMuteRequest req;
  req.set_chat_id(chat_id);
  req.set_muted_until_ms(muted_until_ms);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASetChatMute,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.notifications_muted_until_ms = muted_until_ms;
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::set_slow_mode(const std::string& chat_id,
                                                     uint32_t max_msgs_per_min,
                                                     std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::SetSlowModeRequest req;
  req.set_chat_id(chat_id);
  req.set_max_msgs_per_min(max_msgs_per_min);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASetSlowMode,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.slow_mode_max_msgs_per_min = max_msgs_per_min;
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<ChatPolicyView> ClientAppEngine::update_chat_policy(
    const std::string& chat_id,
    const ChatPolicyUpdateInput& update,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::UpdateChatPolicyRequest req;
  req.set_chat_id(chat_id);
  if (update.retention_days_override.has_value()) {
    req.set_retention_days_override(*update.retention_days_override);
  }
  req.set_reset_retention_days_override(update.reset_retention_days_override);
  if (update.slow_mode_max_msgs_per_min.has_value()) {
    req.set_slow_mode_max_msgs_per_min(*update.slow_mode_max_msgs_per_min);
  }
  if (update.mention_all_daily_limit_override.has_value()) {
    req.set_mention_all_daily_limit_override(*update.mention_all_daily_limit_override);
  }
  req.set_reset_mention_all_daily_limit_override(update.reset_mention_all_daily_limit_override);
  if (update.allow_guests_override.has_value()) {
    req.set_allow_guests_override(*update.allow_guests_override);
  }
  req.set_reset_allow_guests_override(update.reset_allow_guests_override);
  if (update.allow_media_upload.has_value()) {
    req.set_allow_media_upload(*update.allow_media_upload);
  }
  if (update.allow_member_invite.has_value()) {
    req.set_allow_member_invite(*update.allow_member_invite);
  }
  if (update.extra_policy_json.has_value()) {
    req.set_extra_policy_json(*update.extra_policy_json);
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAUpdateChatPolicy,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<ChatPolicyView>::failure(rpc.code, rpc.error);

  teleneko::proto::track_a::UpdateChatPolicyResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<ChatPolicyView>::failure(ProtocolErrorCode::BadFrameHeader,
                                                 "malformed UpdateChatPolicyResponse");
  }
  (void)refresh_chats(timeout);
  return EngineResult<ChatPolicyView>::success(policy_from_proto(resp.policy()));
}

EngineResult<EmptyOk> ClientAppEngine::set_announcement(
    const std::string& chat_id,
    const std::vector<uint8_t>& announcement_blob,
    const std::vector<uint8_t>& announcement_sig,
    std::chrono::milliseconds timeout) {
  const std::string ann_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  teleneko::proto::track_a::AnnouncementSetRequest req;
  req.set_chat_id(chat_id);
  req.set_announcement_id(ann_id);
  req.set_announcement_blob(announcement_blob.data(), announcement_blob.size());
  if (!announcement_sig.empty()) {
    req.set_announcement_sig(announcement_sig.data(), announcement_sig.size());
  }
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAAnnouncementSet,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.latest_announcement_id = ann_id;
      it->second.latest_announcement_blob = announcement_blob;
      it->second.latest_announcement_sig = announcement_sig;
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::set_encrypted_announcement(
    const std::string& chat_id,
    std::string_view plaintext_body,
    std::chrono::milliseconds timeout) {
  uint64_t epoch = 0;
  std::array<uint8_t, 32> epoch_key{};
  std::string sender_id;
  std::string sender_device_id;
  SecureByteBuffer sign_sk(Ed25519KeyPair::kSecretKeyBytes);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::Forbidden,
                                            "registered user required to set announcement");
    }
    const auto cit = chats_.find(chat_id);
    if (cit == chats_.end()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::NotFound,
                                            "chat not found in local state");
    }
    epoch = cit->second.current_epoch;
    const auto key_opt = lookup_epoch_key_locked(chat_id, epoch);
    if (!key_opt.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::NotFound,
                                            "missing epoch key for encrypted announcement");
    }
    epoch_key = *key_opt;
    sender_id = user_id_;
    sender_device_id = device_id_;
    std::copy(device_sign_seed_.begin(), device_sign_seed_.end(), sign_sk.data());
    std::copy(device_sign_pub_.begin(), device_sign_pub_.end(), sign_sk.data() + 32U);
  }

  // ST-6: Seal plaintext under the active Track A epoch key in a "TKA1" envelope
  // signed with this device's Ed25519 key, then scrub the local epoch key copy immediately.
  const std::string ann_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const int64_t now = now_utc_ms();
  const auto sealed = shared::crypto::EncryptedAnnouncementCodec::seal(
      chat_id, ann_id, epoch, sender_id, sender_device_id, now, plaintext_body, epoch_key, sign_sk);
  sodium_memzero(epoch_key.data(), epoch_key.size());
  if (!sealed.has_value()) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                          "failed to seal encrypted announcement");
  }

  teleneko::proto::track_a::AnnouncementSetRequest req;
  req.set_chat_id(chat_id);
  req.set_announcement_id(ann_id);
  req.set_announcement_blob(sealed->blob.data(), sealed->blob.size());
  req.set_announcement_sig(sealed->sig.data(), sealed->sig.size());
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAAnnouncementSet,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.latest_announcement_id = ann_id;
      it->second.latest_announcement_blob = sealed->blob;
      it->second.latest_announcement_sig.assign(sealed->sig.begin(), sealed->sig.end());
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<shared::crypto::OpenedAnnouncement> ClientAppEngine::decrypt_chat_announcement(
    const std::string& chat_id,
    std::chrono::milliseconds timeout) {
  std::string ann_id;
  std::vector<uint8_t> blob;
  std::vector<uint8_t> sig;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    const auto cit = chats_.find(chat_id);
    if (cit == chats_.end() || cit->second.latest_announcement_blob.empty()) {
      return EngineResult<shared::crypto::OpenedAnnouncement>::failure(
          ProtocolErrorCode::NotFound, "no announcement available for chat");
    }
    ann_id = cit->second.latest_announcement_id;
    blob = cit->second.latest_announcement_blob;
    sig = cit->second.latest_announcement_sig;
  }

  // ST-6: Peek unencrypted TKA1 header to locate (epoch, sender_id, sender_device_id),
  // fetch sender's Ed25519 key (including revoked devices for historical announcements),
  // and verify the Ed25519 signature BEFORE trusting decrypted plaintext.
  const auto meta = shared::crypto::EncryptedAnnouncementCodec::peek_metadata(blob);
  if (!meta.has_value()) {
    return EngineResult<shared::crypto::OpenedAnnouncement>::failure(
        ProtocolErrorCode::InvalidSignature, "announcement blob is not a valid TKA1 envelope");
  }

  std::optional<std::array<uint8_t, 32>> epoch_key;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    epoch_key = lookup_epoch_key_locked(chat_id, meta->epoch);
  }
  if (!epoch_key.has_value()) {
    return EngineResult<shared::crypto::OpenedAnnouncement>::failure(
        ProtocolErrorCode::NotFound, "missing chat epoch key for announcement decryption");
  }

  const auto dir = lookup_user_devices(meta->sender_id, "", timeout, /*include_revoked=*/true);
  if (!dir.ok) {
    sodium_memzero(epoch_key->data(), epoch_key->size());
    return EngineResult<shared::crypto::OpenedAnnouncement>::failure(dir.code, dir.error);
  }
  std::optional<std::array<uint8_t, 32>> sender_pub;
  for (const auto& d : dir.value->devices) {
    if (d.device_id == meta->sender_device_id) {
      sender_pub = d.sign_ed25519_pub;
      break;
    }
  }
  if (!sender_pub.has_value()) {
    sodium_memzero(epoch_key->data(), epoch_key->size());
    return EngineResult<shared::crypto::OpenedAnnouncement>::failure(
        ProtocolErrorCode::InvalidSignature, "announcement sender device public key not found");
  }

  auto opened = shared::crypto::EncryptedAnnouncementCodec::open_and_verify(
      chat_id, ann_id, blob, sig, *epoch_key, *sender_pub);
  sodium_memzero(epoch_key->data(), epoch_key->size());
  if (!opened.has_value()) {
    return EngineResult<shared::crypto::OpenedAnnouncement>::failure(
        ProtocolErrorCode::InvalidSignature,
        "announcement Ed25519 signature or AEAD verification failed");
  }
  return EngineResult<shared::crypto::OpenedAnnouncement>::success(std::move(*opened));
}

EngineResult<SendMessageResult> ClientAppEngine::forward_track_a_message(
    const std::string& from_chat_id,
    const std::string& message_id,
    const std::string& to_chat_id,
    std::string_view origin_sender_hint,
    std::chrono::milliseconds timeout) {
  if (!PrefixedUuidV7::parse_expecting(from_chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(to_chat_id, EntityPrefix::ChatA).has_value()) {
    return EngineResult<SendMessageResult>::failure(
        ProtocolErrorCode::Forbidden,
        "Track A forwarding requires valid c_<uuidv7> source and target chat IDs");
  }
  const auto orig = message_index_.find_message(from_chat_id, message_id);
  if (!orig.has_value() || orig->is_recalled || !orig->decrypted_ok) {
    return EngineResult<SendMessageResult>::failure(
        ProtocolErrorCode::NotFound, "source message not found or not decrypted in local cache");
  }
  const auto fwd = MessageContentCodec::build_forwarded_content(
      orig->content,
      origin_sender_hint.empty() ? std::string_view(orig->sender_id) : origin_sender_hint,
      orig->created_at_ms, now_utc_ms());
  if (!fwd.has_value()) {
    return EngineResult<SendMessageResult>::failure(ProtocolErrorCode::BadFrameHeader,
                                                    "failed to build forwarded message payload");
  }
  return send_track_a_message(to_chat_id, *fwd, timeout);
}

EngineResult<MediaAttachment> ClientAppEngine::upload_track_a_media(
    const std::string& chat_id,
    std::span<const uint8_t> plaintext_bytes,
    const std::string& filename,
    const std::string& mime_type,
    uint32_t width,
    uint32_t height,
    std::chrono::milliseconds timeout) {
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    return EngineResult<MediaAttachment>::failure(
        ProtocolErrorCode::Forbidden,
        "Track A media upload requires a valid c_<uuidv7> chat_id");
  }
  if (plaintext_bytes.empty()) {
    return EngineResult<MediaAttachment>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "cannot upload empty media payload");
  }
  if (sodium_init() < 0) {
    return EngineResult<MediaAttachment>::failure(ProtocolErrorCode::InternalError,
                                                  "libsodium init failed");
  }

  uint64_t epoch = 1;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    const auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      // BD-9: Archived chats are strictly read-only (block media upload locally).
      if (it->second.is_archived) {
        return EngineResult<MediaAttachment>::failure(ProtocolErrorCode::Forbidden,
                                                      "chat is archived (read-only)");
      }
      epoch = it->second.current_epoch;
    }
  }

  // Zero-knowledge Track A CAS upload: generate a random per-file 256-bit XChaCha20-Poly1305
  // key + 192-bit nonce client-side, upload only ciphertext addressed by its SHA-256 digest,
  // and return the secret file_key/nonce inside MediaAttachment (embedded in E2EE message body).
  std::array<uint8_t, 32> file_key{};
  randombytes_buf(file_key.data(), file_key.size());
  const auto file_nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const std::span<const uint8_t> aad(reinterpret_cast<const uint8_t*>(kMediaFileAad.data()),
                                     kMediaFileAad.size());
  const auto ciphertext =
      XChaCha20Poly1305Cipher::encrypt(file_key, file_nonce, plaintext_bytes, aad);
  if (!ciphertext.has_value()) {
    sodium_memzero(file_key.data(), file_key.size());
    return EngineResult<MediaAttachment>::failure(ProtocolErrorCode::InternalError,
                                                  "XChaCha20-Poly1305 media encryption failed");
  }

  const std::string sha256_hex = shared::crypto::sha256_hex(*ciphertext);
  const uint64_t total_size = static_cast<uint64_t>(ciphertext->size());
  if (total_size > kMaxSingleUploadMediaBytes) {
    sodium_memzero(file_key.data(), file_key.size());
    return EngineResult<MediaAttachment>::failure(
        ProtocolErrorCode::PayloadTooLarge,
        "encrypted media blob exceeds 7 MiB Track A CAS frame limit");
  }

  teleneko::proto::media::MediaUploadChunkRequest req;
  req.set_chat_id(chat_id);
  req.set_epoch(epoch);
  req.set_sha256_hex(sha256_hex);
  req.set_total_size_bytes(total_size);
  req.set_chunk_offset(0);
  req.set_chunk_data(ciphertext->data(), ciphertext->size());
  req.set_mime_hint(mime_type);

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    sodium_memzero(file_key.data(), file_key.size());
    return EngineResult<MediaAttachment>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::media::MediaUploadChunkAck ack;
  if (!parse_proto(rpc.value->payload, ack) || ack.sha256_hex() != sha256_hex) {
    sodium_memzero(file_key.data(), file_key.size());
    return EngineResult<MediaAttachment>::failure(ProtocolErrorCode::InvalidSignature,
                                                  "MediaUploadChunkAck SHA-256 mismatch");
  }

  MediaAttachment att;
  att.sha256_hex = sha256_hex;
  att.file_key = file_key;
  att.file_nonce = file_nonce;
  att.filename = filename;
  att.mime_type = mime_type;
  att.size_bytes = static_cast<uint64_t>(plaintext_bytes.size());
  att.width = width;
  att.height = height;
  sodium_memzero(file_key.data(), file_key.size());
  return EngineResult<MediaAttachment>::success(std::move(att));
}

EngineResult<SecureByteBuffer> ClientAppEngine::download_track_a_media(
    const std::string& chat_id,
    const MediaAttachment& attachment,
    std::chrono::milliseconds timeout) {
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    return EngineResult<SecureByteBuffer>::failure(
        ProtocolErrorCode::Forbidden,
        "Track A media download requires a valid c_<uuidv7> chat_id");
  }
  if (attachment.sha256_hex.size() != 64U) {
    return EngineResult<SecureByteBuffer>::failure(
        ProtocolErrorCode::BadFrameHeader,
        "invalid media attachment SHA-256 hex digest");
  }
  std::vector<uint8_t> ciphertext;
  uint64_t offset = 0;
  bool done = false;

  while (!done) {
    teleneko::proto::media::MediaDownloadRequest req;
    req.set_chat_id(chat_id);
    req.set_sha256_hex(attachment.sha256_hex);
    req.set_offset(offset);
    req.set_max_bytes(kMediaDownloadChunkBytes);

    const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest,
                                    serialize_proto(req), timeout);
    if (!rpc.ok) return EngineResult<SecureByteBuffer>::failure(rpc.code, rpc.error);

    teleneko::proto::media::MediaDownloadChunkResponse resp;
    if (!parse_proto(rpc.value->payload, resp)) {
      return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::BadFrameHeader,
                                                     "malformed MediaDownloadChunkResponse");
    }
    const auto& chunk = resp.chunk_data();
    ciphertext.insert(ciphertext.end(), chunk.begin(), chunk.end());
    offset += static_cast<uint64_t>(chunk.size());
    done = resp.is_final_chunk() || chunk.empty();
  }

  // Authenticate downloaded CAS ciphertext integrity against the E2EE-delivered SHA-256
  // digest BEFORE passing untrusted bytes to AEAD decryption in RAM.
  if (shared::crypto::sha256_hex(ciphertext) != attachment.sha256_hex) {
    return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::InvalidSignature,
                                                   "downloaded CAS blob SHA-256 mismatch");
  }

  const std::span<const uint8_t> aad(reinterpret_cast<const uint8_t*>(kMediaFileAad.data()),
                                     kMediaFileAad.size());
  auto plain = XChaCha20Poly1305Cipher::decrypt(attachment.file_key, attachment.file_nonce,
                                                ciphertext, aad);
  if (!plain.has_value()) {
    return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::InvalidSignature,
                                                   "E2EE media decryption failed");
  }
  return EngineResult<SecureByteBuffer>::success(std::move(*plain));
}

EngineResult<state::ClientCheckpointView> ClientAppEngine::verify_chat_checkpoint(
    const std::string& chat_id,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::CheckpointFetchRequest req;
  req.set_chat_id(chat_id);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackACheckpointFetch,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<state::ClientCheckpointView>::failure(rpc.code, rpc.error);

  teleneko::proto::track_a::MerkleCheckpointPayload resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<state::ClientCheckpointView>::failure(ProtocolErrorCode::BadFrameHeader,
                                                              "malformed MerkleCheckpointPayload");
  }
  if (resp.prev_checkpoint_hash().size() != 32U || resp.merkle_root().size() != 32U ||
      resp.server_sig().size() != 64U) {
    return EngineResult<state::ClientCheckpointView>::failure(ProtocolErrorCode::InvalidSignature,
                                                              "invalid checkpoint digest/sig size");
  }

  state::ClientCheckpointView view;
  view.chat_id = resp.chat_id();
  view.checkpoint_seq = resp.checkpoint_seq();
  view.epoch = resp.epoch();
  view.range_start_seq = resp.range_start_seq();
  view.range_end_seq = resp.range_end_seq();
  std::memcpy(view.prev_checkpoint_hash.data(), resp.prev_checkpoint_hash().data(), 32U);
  std::memcpy(view.merkle_root.data(), resp.merkle_root().data(), 32U);
  std::memcpy(view.server_sig.data(), resp.server_sig().data(), 64U);
  view.created_at_ms = resp.created_at_ms();

  return verify_checkpoint_against_pin(view);
}

EngineResult<state::ClientCheckpointView> ClientAppEngine::verify_checkpoint_against_pin(
    const state::ClientCheckpointView& candidate) {
  std::lock_guard<std::mutex> lock(state_mutex_);
  const state::MerkleCheckpointVerifier verifier(server_checkpoint_pub_);
  std::optional<state::ClientCheckpointView> prev;
  // DB-2: Compare against the persisted per-chat checkpoint pin to detect:
  // 1. Sequence rollback (candidate.checkpoint_seq < pinned.checkpoint_seq)
  // 2. Root fork / equivocation at the same sequence number
  // 3. Broken prev_checkpoint_hash linkage when advancing by +1
  if (const auto it = verified_checkpoints_.find(candidate.chat_id);
      it != verified_checkpoints_.end()) {
    if (candidate.checkpoint_seq < it->second.checkpoint_seq) {
      return EngineResult<state::ClientCheckpointView>::failure(
          ProtocolErrorCode::InvalidSignature,
          "DB-2 violation: server checkpoint rollback detected");
    }
    if (candidate.checkpoint_seq == it->second.checkpoint_seq) {
      if (candidate.merkle_root != it->second.merkle_root ||
          candidate.prev_checkpoint_hash != it->second.prev_checkpoint_hash ||
          candidate.range_end_seq != it->second.range_end_seq) {
        return EngineResult<state::ClientCheckpointView>::failure(
            ProtocolErrorCode::InvalidSignature,
            "DB-2 violation: server checkpoint root fork/equivocation detected");
      }
    } else if (candidate.checkpoint_seq == it->second.checkpoint_seq + 1U) {
      prev = it->second;
    }
  }
  if (!verifier.verify_checkpoint(candidate, prev)) {
    return EngineResult<state::ClientCheckpointView>::failure(
        ProtocolErrorCode::InvalidSignature, "Merkle checkpoint signature or hash-chain invalid");
  }
  verified_checkpoints_[candidate.chat_id] = candidate;
  return EngineResult<state::ClientCheckpointView>::success(candidate);
}

EngineResult<crypto::GpgVerifyResult> ClientAppEngine::verify_message_gpg_signature(
    const std::string& sender_user_id,
    const shared::protocol::StructuredMessageContent& content,
    std::chrono::milliseconds timeout) {
  // GPG-4: Enforce persisted peer GPG fingerprint TOFU pinning before trusting server key.
  const auto tofu = check_peer_gpg_tofu(sender_user_id, timeout);
  if (!tofu.ok) return EngineResult<crypto::GpgVerifyResult>::failure(tofu.code, tofu.error);
  if (tofu.value->tofu_changed_warning) {
    crypto::GpgVerifyResult blocked;
    blocked.valid = false;
    blocked.tofu_changed_warning = true;
    blocked.status = crypto::GpgVerifyStatus::Invalid;
    blocked.diagnostic = tofu.value->diagnostic;
    return EngineResult<crypto::GpgVerifyResult>::success(std::move(blocked));
  }
  const auto res = crypto::GpgDetachedSigner::verify_message_content(
      content, tofu.value->public_key_armored, tofu.value->observed_fingerprint);
  return EngineResult<crypto::GpgVerifyResult>::success(res);
}

// ============================================================================
// Batch 4 Security Pinning, Device Endorsement, Historical Key Sync & Archive
// ============================================================================

EngineResult<EmptyOk> ClientAppEngine::confirm_audit_policy_rotation() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (pending_audit_policy_.has_value()) {
      pinned_audit_policy_ = *pending_audit_policy_;
      pinned_audit_key_version_ = pending_audit_key_version_;
      active_audit_policy_ = *pending_audit_policy_;
      active_audit_key_version_ = pending_audit_key_version_;
      pending_audit_policy_.reset();
      pending_audit_key_version_ = 0;
    }
    audit_policy_pin_ok_ = true;
    audit_policy_changed_warning_ = false;
    last_status_message_ = "audit policy rotation confirmed";
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

bool ClientAppEngine::audit_policy_pin_ok() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return audit_policy_pin_ok_;
}

bool ClientAppEngine::audit_policy_changed_warning() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return audit_policy_changed_warning_;
}

EngineResult<std::vector<UserGpgKeyHistoryItem>> ClientAppEngine::list_user_gpg_keys(
    const std::string& user_id,
    const std::string& username,
    std::chrono::milliseconds timeout) {
  teleneko::proto::control::ListUserGpgKeysRequest req;
  req.set_user_id(user_id);
  req.set_username(username);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlListUserGpgKeys,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<std::vector<UserGpgKeyHistoryItem>>::failure(rpc.code, rpc.error);
  teleneko::proto::control::ListUserGpgKeysResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<UserGpgKeyHistoryItem>>::failure(
        ProtocolErrorCode::BadFrameHeader, "malformed ListUserGpgKeysResponse");
  }
  std::vector<UserGpgKeyHistoryItem> out;
  out.reserve(static_cast<size_t>(resp.keys_size()));
  for (const auto& k : resp.keys()) {
    out.push_back(UserGpgKeyHistoryItem{
        k.fingerprint(), k.public_key_armored(), k.status(), k.created_at_ms(), k.retired_at_ms(),
        k.revoked_at_ms(), k.handover_from_fingerprint(), k.handover_sig_armored()});
  }
  return EngineResult<std::vector<UserGpgKeyHistoryItem>>::success(std::move(out));
}

EngineResult<PeerGpgTofuCheckResult> ClientAppEngine::check_peer_gpg_tofu(
    const std::string& user_id,
    std::chrono::milliseconds timeout) {
  std::string observed_fpr;
  std::string observed_pub;
  std::string handover_from;
  std::string handover_sig;
  std::vector<UserGpgKeyHistoryItem> history;

  const auto hist_res = list_user_gpg_keys(user_id, "", timeout);
  if (hist_res.ok && !hist_res.value->empty()) {
    history = *hist_res.value;
    for (const auto& item : history) {
      if (item.status == "active") {
        observed_fpr = MessageContentCodec::normalize_gpg_fingerprint(item.fingerprint);
        observed_pub = item.public_key_armored;
        handover_from = MessageContentCodec::normalize_gpg_fingerprint(item.handover_from_fingerprint);
        handover_sig = item.handover_sig_armored;
        break;
      }
    }
  }
  if (observed_fpr.empty()) {
    const auto prof = get_profile(user_id, "", timeout);
    if (!prof.ok) {
      return EngineResult<PeerGpgTofuCheckResult>::failure(prof.code, prof.error);
    }
    if (!prof.value->gpg_key_fingerprint.empty()) {
      observed_fpr =
          MessageContentCodec::normalize_gpg_fingerprint(prof.value->gpg_key_fingerprint);
      observed_pub = prof.value->gpg_public_key_armored;
    }
  }

  PeerGpgTofuCheckResult out;
  out.observed_fingerprint = observed_fpr;
  out.public_key_armored = observed_pub;
  if (observed_fpr.empty()) {
    out.tofu_status = GpgTofuStatus::Unpinned;
    out.diagnostic = "peer has no active hosted GPG key";
    return EngineResult<PeerGpgTofuCheckResult>::success(std::move(out));
  }

  std::string pinned_fpr;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (const auto it = pinned_gpg_keys_.find(user_id); it != pinned_gpg_keys_.end()) {
      pinned_fpr = it->second.first;
    } else {
      pinned_gpg_keys_[user_id] = {observed_fpr, now_utc_ms()};
      out.pinned_fingerprint = observed_fpr;
      out.tofu_status = GpgTofuStatus::Trusted;
      out.diagnostic = "pinned peer GPG fingerprint via TOFU";
      return EngineResult<PeerGpgTofuCheckResult>::success(std::move(out));
    }
  }

  out.pinned_fingerprint = pinned_fpr;
  if (pinned_fpr == observed_fpr) {
    out.tofu_status = GpgTofuStatus::Trusted;
    out.diagnostic = "peer GPG fingerprint matches persisted Vault TOFU pin";
    return EngineResult<PeerGpgTofuCheckResult>::success(std::move(out));
  }

  // Fingerprint changed! Attempt optional old-GPG-key handover proof verification before warning.
  if (!handover_sig.empty() && handover_from == pinned_fpr) {
    for (const auto& old_item : history) {
      if (MessageContentCodec::normalize_gpg_fingerprint(old_item.fingerprint) == pinned_fpr &&
          old_item.status != "revoked" && !old_item.public_key_armored.empty()) {
        const auto ho_ver = crypto::GpgDetachedSigner::verify_gpg_key_handover(
            user_id, pinned_fpr, old_item.public_key_armored, observed_fpr, handover_sig);
        if (ho_ver.valid) {
          {
            std::lock_guard<std::mutex> lock(state_mutex_);
            pinned_gpg_keys_[user_id] = {observed_fpr, now_utc_ms()};
          }
          out.pinned_fingerprint = observed_fpr;
          out.tofu_status = GpgTofuStatus::Trusted;
          out.tofu_changed_warning = false;
          out.handover_verified = true;
          out.diagnostic = "peer GPG key rotation verified via old-key handover proof";
          return EngineResult<PeerGpgTofuCheckResult>::success(std::move(out));
        }
        break;
      }
    }
  }

  out.tofu_status = GpgTofuStatus::ChangedWarning;
  out.tofu_changed_warning = true;
  out.diagnostic = "GPG TOFU WARNING: peer fingerprint changed from " + pinned_fpr + " to " +
                   observed_fpr + " without valid old-key handover proof";
  return EngineResult<PeerGpgTofuCheckResult>::success(std::move(out));
}

EngineResult<EmptyOk> ClientAppEngine::confirm_peer_gpg_fingerprint(
    const std::string& user_id,
    const std::string& new_fingerprint) {
  if (!PrefixedUuidV7::parse_expecting(user_id, EntityPrefix::User).has_value() ||
      !MessageContentCodec::is_valid_gpg_fingerprint(new_fingerprint)) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InvalidIdentifier,
                                          "invalid user_id or GPG fingerprint");
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    pinned_gpg_keys_[user_id] = {
        MessageContentCodec::normalize_gpg_fingerprint(new_fingerprint), now_utc_ms()};
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::endorse_own_device(
    const std::string& target_device_id,
    const std::array<uint8_t, 32>& target_sign_ed25519_pub,
    const std::array<uint8_t, 32>& target_dh_x25519_pub,
    std::chrono::milliseconds timeout) {
  const int64_t endorsed_at_ms = now_utc_ms();
  teleneko::proto::control::EndorseDeviceRequest req;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_ || device_id_.empty() || !device_keys_initialized_) {
      return EngineResult<EmptyOk>::failure(
          ProtocolErrorCode::Forbidden, "registered authenticated device required to endorse");
    }
    std::array<uint8_t, 32> pk_tmp{};
    const auto ed_sk = derive_ed25519_sk(device_sign_seed_, pk_tmp);
    const auto preimage = shared::crypto::canonical_device_endorsement_payload(
        user_id_, device_id_, target_device_id, target_sign_ed25519_pub, target_dh_x25519_pub,
        endorsed_at_ms);
    const auto sig = shared::crypto::ed25519_sign(preimage, ed_sk);
    if (!sig.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "failed to sign device endorsement");
    }
    req.set_target_device_id(target_device_id);
    req.set_endorsement_sig(sig->data(), sig->size());
    req.set_endorsed_at_ms(endorsed_at_ms);
  }
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlEndorseDevice,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::trust_peer_device(
    const std::string& user_id,
    const std::string& device_id,
    const std::array<uint8_t, 32>& sign_ed25519_pub,
    const std::array<uint8_t, 32>& dh_x25519_pub) {
  if (!PrefixedUuidV7::parse_expecting(user_id, EntityPrefix::User).has_value() ||
      !PrefixedUuidV7::parse_expecting(device_id, EntityPrefix::Device).has_value()) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InvalidIdentifier,
                                          "invalid user_id or device_id");
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    trusted_peer_devices_[user_id][device_id] =
        TrustedPeerDeviceInfo{sign_ed25519_pub, dh_x25519_pub};
    known_device_sign_pubs_[device_pub_cache_key(user_id, device_id)] = sign_ed25519_pub;
    if (auto uit = untrusted_peer_devices_.find(user_id); uit != untrusted_peer_devices_.end()) {
      auto& vec = uit->second;
      vec.erase(std::remove(vec.begin(), vec.end(), device_id), vec.end());
      if (vec.empty()) {
        untrusted_peer_devices_.erase(uit);
      }
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

bool ClientAppEngine::has_unknown_peer_device_warning(std::string_view user_id) const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (user_id.empty()) {
    return !untrusted_peer_devices_.empty();
  }
  const auto it = untrusted_peer_devices_.find(std::string(user_id));
  return it != untrusted_peer_devices_.end() && !it->second.empty();
}

EngineResult<std::vector<uint8_t>> ClientAppEngine::export_historical_epoch_keys_for_device(
    const std::string& target_device_id,
    const std::array<uint8_t, 32>& target_dh_x25519_pub) const {
  std::string self_uid;
  std::string self_did;
  std::vector<shared::crypto::HistoricalEpochKeyEntry> entries;
  SecureByteBuffer ed_sk;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!device_keys_initialized_ || user_id_.empty() || device_id_.empty() || is_guest_) {
      return EngineResult<std::vector<uint8_t>>::failure(
          ProtocolErrorCode::Forbidden, "registered device identity required to export keys");
    }
    self_uid = user_id_;
    self_did = device_id_;
    std::array<uint8_t, 32> pk_tmp{};
    ed_sk = derive_ed25519_sk(device_sign_seed_, pk_tmp);
    for (const auto& [cid, epoch_map] : chat_epoch_keys_) {
      for (const auto& [ep, key] : epoch_map) {
        entries.push_back(shared::crypto::HistoricalEpochKeyEntry{cid, ep, key});
      }
    }
  }

  // KEY-3: Seal every locally held Track A (c_*) epoch key into an Ed25519-signed,
  // X25519-encrypted "TKS1" migration bundle addressed to target_device_id, then scrub
  // temporary plaintext epoch key copies immediately.
  auto sealed = shared::crypto::EpochKeyDistributor::seal_historical_keys_for_device(
      self_uid, self_did, ed_sk, target_device_id, target_dh_x25519_pub, entries, now_utc_ms());
  for (auto& e : entries) {
    sodium_memzero(e.epoch_key.data(), e.epoch_key.size());
  }
  if (!sealed.has_value()) {
    return EngineResult<std::vector<uint8_t>>::failure(
        ProtocolErrorCode::InternalError, "failed to seal historical epoch key bundle");
  }
  return EngineResult<std::vector<uint8_t>>::success(std::move(*sealed));
}

EngineResult<size_t> ClientAppEngine::import_historical_epoch_keys_bundle(
    std::span<const uint8_t> sealed_bundle,
    const std::array<uint8_t, 32>& sender_sign_ed25519_pub) {
  std::string self_uid;
  std::string self_did;
  SecureByteBuffer dh_sk;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!device_keys_initialized_ || user_id_.empty() || device_id_.empty() || is_guest_) {
      return EngineResult<size_t>::failure(
          ProtocolErrorCode::Forbidden, "registered device identity required to import keys");
    }
    self_uid = user_id_;
    self_did = device_id_;
    dh_sk = SecureByteBuffer(device_dh_secret_.size());
    std::memcpy(dh_sk.data(), device_dh_secret_.data(), device_dh_secret_.size());
  }

  const auto opened = shared::crypto::EpochKeyDistributor::open_historical_keys_for_device(
      self_uid, self_did, dh_sk, sender_sign_ed25519_pub, sealed_bundle);
  if (!opened.has_value()) {
    return EngineResult<size_t>::failure(
        ProtocolErrorCode::InvalidSignature,
        "historical epoch key bundle authentication or decryption failed");
  }

  size_t installed = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& entry : opened->entries) {
      chat_epoch_keys_[entry.chat_id][entry.epoch] = entry.epoch_key;
      ++installed;
    }
  }
  notify_ui();
  return EngineResult<size_t>::success(installed);
}

EngineResult<size_t> ClientAppEngine::send_historical_epoch_keys_to_own_device(
    const std::string& target_device_id,
    std::chrono::milliseconds timeout) {
  std::string self_uid;
  size_t key_count = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_ || user_id_.empty() || device_id_.empty()) {
      return EngineResult<size_t>::failure(
          ProtocolErrorCode::Forbidden, "authenticated registered device required");
    }
    self_uid = user_id_;
    for (const auto& [cid, emap] : chat_epoch_keys_) {
      key_count += emap.size();
    }
  }

  const auto dir = lookup_user_devices(self_uid, "", timeout);
  if (!dir.ok) {
    return EngineResult<size_t>::failure(dir.code, dir.error);
  }
  std::optional<std::array<uint8_t, 32>> target_dh_pub;
  for (const auto& d : dir.value->devices) {
    if (d.device_id == target_device_id && !d.is_revoked) {
      target_dh_pub = d.dh_x25519_pub;
      break;
    }
  }
  if (!target_dh_pub.has_value()) {
    return EngineResult<size_t>::failure(ProtocolErrorCode::NotFound,
                                         "target own active device not found");
  }

  const auto bundle = export_historical_epoch_keys_for_device(target_device_id, *target_dh_pub);
  if (!bundle.ok) {
    return EngineResult<size_t>::failure(bundle.code, bundle.error);
  }

  teleneko::proto::control::SyncHistoricalKeysPayload req;
  req.set_target_device_id(target_device_id);
  req.set_sealed_bundle(bundle.value->data(), bundle.value->size());
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlSyncHistoricalKeys,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<size_t>::failure(rpc.code, rpc.error);
  }
  return EngineResult<size_t>::success(key_count);
}

EngineResult<size_t> ClientAppEngine::process_pending_historical_key_bundles(
    std::chrono::milliseconds timeout) {
  std::vector<PendingHistoricalKeyBundle> queued;
  std::string self_uid;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (pending_historical_key_bundles_.empty()) {
      return EngineResult<size_t>::success(0U);
    }
    queued.swap(pending_historical_key_bundles_);
    self_uid = user_id_;
  }

  if (!self_uid.empty()) {
    (void)lookup_user_devices(self_uid, "", timeout);
  }

  size_t total_installed = 0;
  for (const auto& item : queued) {
    std::optional<std::array<uint8_t, 32>> sender_pub;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      const auto kit =
          known_device_sign_pubs_.find(device_pub_cache_key(self_uid, item.sender_device_id));
      if (kit != known_device_sign_pubs_.end()) {
        sender_pub = kit->second;
      }
    }
    if (!sender_pub.has_value()) continue;
    const auto imp = import_historical_epoch_keys_bundle(item.sealed_bundle, *sender_pub);
    if (imp.ok) {
      total_installed += *imp.value;
    }
  }
  return EngineResult<size_t>::success(total_installed);
}

EngineResult<EmptyOk> ClientAppEngine::archive_chat(const std::string& chat_id,
                                                    bool archived,
                                                    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::ArchiveChatRequest req;
  req.set_chat_id(chat_id);
  req.set_archived(archived);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAArchiveChat,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  teleneko::proto::track_a::ArchiveChatResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::BadFrameHeader,
                                          "malformed ArchiveChatResponse");
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.status = resp.status().empty() ? (archived ? "archived" : "active") : resp.status();
      it->second.is_archived = (it->second.status == "archived");
      it->second.archived_at_ms = resp.archived_at_ms();
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

size_t ClientAppEngine::count_local_epoch_keys(std::string_view chat_id) const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  const auto it = chat_epoch_keys_.find(std::string(chat_id));
  return it == chat_epoch_keys_.end() ? 0U : it->second.size();
}

// ============================================================================
// Track B (1:1 Online-Only, Device-Bound, RAM-Only Burn-After-Read)
// ============================================================================

void ClientAppEngine::reset_pinned_server_checkpoint_key() {
  std::lock_guard<std::mutex> lock(state_mutex_);
  server_checkpoint_pub_.fill(0);
}

void ClientAppEngine::register_trusted_device_sign_key(
    const std::string& user_id,
    const std::string& device_id,
    const std::array<uint8_t, 32>& sign_ed25519_pub) {
  std::lock_guard<std::mutex> lock(state_mutex_);
  known_device_sign_pubs_[device_pub_cache_key(user_id, device_id)] = sign_ed25519_pub;
}

EngineResult<std::string> ClientAppEngine::get_track_b_safety_number(
    const std::string& session_id) const {
  // Derives a symmetric 60-digit Safety Number from both endpoints' canonical IDs and
  // Ed25519 signing public keys so initiator and responder see identical digits out-of-band.
  std::lock_guard<std::mutex> lock(state_mutex_);
  const auto it = track_b_sessions_.find(session_id);
  if (it == track_b_sessions_.end()) {
    return EngineResult<std::string>::failure(ProtocolErrorCode::NotFound,
                                              "Track B session is not active");
  }
  return EngineResult<std::string>::success(shared::crypto::compute_track_b_safety_number(
      user_id_, device_id_, device_sign_pub_, it->second.peer_user_id, it->second.peer_device_id,
      it->second.peer_sign_ed25519_pub));
}

EngineResult<std::string> ClientAppEngine::initiate_track_b_session(
    const std::string& peer_user_id,
    const std::string& peer_device_id,
    std::chrono::milliseconds timeout) {
  // Resolve & pin the peer device's Ed25519 signing public key before initiating so the
  // client can cryptographically authenticate the incoming SessionBindAccept (anti-MitM).
  std::array<uint8_t, 32> peer_sign_pub{};
  bool have_peer_key = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_ || device_id_.empty()) {
      return EngineResult<std::string>::failure(
          ProtocolErrorCode::TrackBGuestForbidden,
          "Track B requires an authenticated registered user device");
    }
    const auto kit = known_device_sign_pubs_.find(device_pub_cache_key(peer_user_id, peer_device_id));
    if (kit != known_device_sign_pubs_.end()) {
      peer_sign_pub = kit->second;
      have_peer_key = true;
    }
  }
  if (!have_peer_key) {
    const auto dir = lookup_user_devices(peer_user_id, "", timeout);
    if (!dir.ok) {
      return EngineResult<std::string>::failure(dir.code, dir.error);
    }
    for (const auto& d : dir.value->devices) {
      if (d.device_id == peer_device_id && !d.is_revoked) {
        peer_sign_pub = d.sign_ed25519_pub;
        have_peer_key = true;
        break;
      }
    }
    if (!have_peer_key) {
      return EngineResult<std::string>::failure(
          ProtocolErrorCode::NotFound, "target Track B peer device not found in user directory");
    }
  }

  const std::string session_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const int64_t created_at_ms = now_utc_ms();

  teleneko::proto::track_b::SessionBindOffer offer;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto eph = X25519KeyPair::generate();
    std::array<uint8_t, 32> pk_tmp{};
    const auto ed_sk = derive_ed25519_sk(device_sign_seed_, pk_tmp);
    const auto pre = shared::crypto::canonical_track_b_bind_offer_payload(
        session_id, user_id_, device_id_, peer_user_id, peer_device_id, eph.public_key,
        created_at_ms);
    const auto sig = shared::crypto::ed25519_sign(pre, ed_sk);
    if (!sig.has_value()) {
      return EngineResult<std::string>::failure(ProtocolErrorCode::InternalError,
                                                "failed to sign Track B SessionBindOffer");
    }

    offer.set_session_id(session_id);
    offer.set_initiator_user_id(user_id_);
    offer.set_initiator_device_id(device_id_);
    offer.set_peer_user_id(peer_user_id);
    offer.set_peer_device_id(peer_device_id);
    offer.set_ephemeral_x25519_pub(eph.public_key.data(), eph.public_key.size());
    offer.set_created_at_ms(created_at_ms);
    offer.set_bind_sig(sig->data(), sig->size());

    track_b_pending_offers_.emplace(
        session_id,
        PendingTrackBOffer{session_id, peer_user_id, peer_device_id, peer_sign_pub,
                           std::move(eph)});
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer,
                                  serialize_proto(offer), timeout);
  if (!rpc.ok) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    track_b_pending_offers_.erase(session_id);
    return EngineResult<std::string>::failure(rpc.code, rpc.error);
  }
  notify_ui();
  return EngineResult<std::string>::success(session_id);
}

EngineResult<EmptyOk> ClientAppEngine::accept_track_b_session(
    const std::string& session_id,
    std::chrono::milliseconds timeout) {
  const int64_t accepted_at_ms = now_utc_ms();

  IncomingTrackBOffer inc;
  std::array<uint8_t, 32> initiator_sign_pub{};
  bool have_init_key = false;
  std::string local_uid;
  std::string local_did;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_ || device_id_.empty()) {
      return EngineResult<EmptyOk>::failure(
          ProtocolErrorCode::TrackBGuestForbidden,
          "Track B requires an authenticated registered user device");
    }
    const auto it = track_b_incoming_offers_.find(session_id);
    if (it == track_b_incoming_offers_.end()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::NotFound,
                                            "no pending incoming Track B offer for session_id");
    }
    inc = it->second;
    local_uid = user_id_;
    local_did = device_id_;
    const auto kit = known_device_sign_pubs_.find(
        device_pub_cache_key(inc.initiator_user_id, inc.initiator_device_id));
    if (kit != known_device_sign_pubs_.end()) {
      initiator_sign_pub = kit->second;
      have_init_key = true;
    }
  }

  // Verify the offer is explicitly addressed to this exact (user_id, device_id) endpoint
  // and falls within the +/-5 minute freshness window (anti-replay).
  if (inc.peer_user_id != local_uid || inc.peer_device_id != local_did) {
    return EngineResult<EmptyOk>::failure(
        ProtocolErrorCode::InvalidSignature,
        "Track B offer target endpoint mismatch (possible relay substitution)");
  }
  constexpr int64_t kTrackBHandshakeMaxSkewMs = 5LL * 60LL * 1000LL;
  const int64_t offer_skew_ms =
      (accepted_at_ms >= inc.created_at_ms) ? (accepted_at_ms - inc.created_at_ms)
                                            : (inc.created_at_ms - accepted_at_ms);
  if (inc.created_at_ms <= 0 || offer_skew_ms > kTrackBHandshakeMaxSkewMs) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    track_b_incoming_offers_.erase(session_id);
    return EngineResult<EmptyOk>::failure(
        ProtocolErrorCode::InvalidSignature,
        "Track B offer timestamp outside +/-5 minute freshness window");
  }

  // Fetch & pin initiator's Ed25519 device signing key if not yet cached, then verify bind_sig.
  if (!have_init_key) {
    const auto dir = lookup_user_devices(inc.initiator_user_id, "", timeout);
    if (!dir.ok) {
      return EngineResult<EmptyOk>::failure(dir.code, dir.error);
    }
    for (const auto& d : dir.value->devices) {
      if (d.device_id == inc.initiator_device_id && !d.is_revoked) {
        initiator_sign_pub = d.sign_ed25519_pub;
        have_init_key = true;
        break;
      }
    }
    if (!have_init_key) {
      return EngineResult<EmptyOk>::failure(
          ProtocolErrorCode::InvalidSignature,
          "Track B offer initiator device key not found");
    }
  }

  // Verify the initiator's Ed25519 v2 transcript binding signature over the full offer
  // (session_id, both endpoints, initiator ephemeral X25519 pub, created_at_ms) BEFORE
  // computing any DH secret or instantiating a responder Double Ratchet.
  const auto offer_pre = shared::crypto::canonical_track_b_bind_offer_payload(
      inc.session_id, inc.initiator_user_id, inc.initiator_device_id,
      inc.peer_user_id, inc.peer_device_id, inc.initiator_ephemeral_pub, inc.created_at_ms);
  if (!shared::crypto::ed25519_verify(offer_pre, inc.bind_sig, initiator_sign_pub)) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    track_b_incoming_offers_.erase(session_id);
    return EngineResult<EmptyOk>::failure(
        ProtocolErrorCode::InvalidSignature,
        "Track B offer Ed25519 signature verification failed (possible MitM)");
  }

  teleneko::proto::track_b::SessionBindAccept accept;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    const auto it = track_b_incoming_offers_.find(session_id);
    if (it == track_b_incoming_offers_.end()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::NotFound,
                                            "pending incoming Track B offer disappeared");
    }

    auto resp_eph = X25519KeyPair::generate();
    const auto shared_dh =
        shared::crypto::x25519_shared_secret(resp_eph.secret_key, inc.initiator_ephemeral_pub);
    if (!shared_dh.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InvalidSignature,
                                            "Track B X25519 key agreement failed");
    }
    const auto resp_pub = resp_eph.public_key;
    const auto root_key = shared::crypto::derive_track_b_transcript_root_key(
        shared_dh->span(), session_id, inc.initiator_user_id, inc.initiator_device_id,
        inc.initiator_ephemeral_pub, user_id_, device_id_, resp_pub);
    if (!root_key.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "Track B root key derivation failed");
    }

    auto ratchet = crypto::TrackBDoubleRatchetSession::create_responder(
        session_id, user_id_, device_id_, inc.initiator_user_id, inc.initiator_device_id,
        SecureByteBuffer(root_key->span()), std::move(resp_eph));
    if (!ratchet.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "failed to initialize Track B responder ratchet");
    }

    std::array<uint8_t, 32> pk_tmp{};
    const auto ed_sk = derive_ed25519_sk(device_sign_seed_, pk_tmp);
    const auto pre = shared::crypto::canonical_track_b_bind_accept_payload(
        session_id, inc.initiator_user_id, inc.initiator_device_id, inc.initiator_ephemeral_pub,
        user_id_, device_id_, resp_pub, accepted_at_ms);
    const auto sig = shared::crypto::ed25519_sign(pre, ed_sk);
    if (!sig.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "failed to sign Track B SessionBindAccept");
    }

    accept.set_session_id(session_id);
    accept.set_initiator_user_id(inc.initiator_user_id);
    accept.set_initiator_device_id(inc.initiator_device_id);
    accept.set_initiator_ephemeral_x25519_pub(inc.initiator_ephemeral_pub.data(),
                                              inc.initiator_ephemeral_pub.size());
    accept.set_peer_user_id(user_id_);
    accept.set_peer_device_id(device_id_);
    accept.set_ephemeral_x25519_pub(resp_pub.data(), resp_pub.size());
    accept.set_accepted_at_ms(accepted_at_ms);
    accept.set_bind_sig(sig->data(), sig->size());

    track_b_incoming_offers_.erase(it);
    track_b_sessions_.emplace(
        session_id,
        ActiveTrackBSessionEntry{session_id, inc.initiator_user_id, inc.initiator_device_id,
                                 initiator_sign_pub, false, std::move(*ratchet), {}, {}, {}, {}});
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackB, FrameMsgType::TrackBSessionAccept,
                                  serialize_proto(accept), timeout);
  if (!rpc.ok) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    track_b_sessions_.erase(session_id);
    return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<uint32_t> ClientAppEngine::send_track_b_message(
    const std::string& session_id,
    std::span<const uint8_t> plaintext,
    uint32_t burn_after_read_sec,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_b::RatchetMessageFrame frame;
  uint32_t msg_num = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = track_b_sessions_.find(session_id);
    if (it == track_b_sessions_.end()) {
      return EngineResult<uint32_t>::failure(ProtocolErrorCode::NotFound,
                                             "Track B session is not active");
    }
    const auto pkt = it->second.ratchet.encrypt_message(plaintext, burn_after_read_sec);
    if (!pkt.has_value()) {
      return EngineResult<uint32_t>::failure(ProtocolErrorCode::InternalError,
                                             "Track B Double Ratchet encryption failed");
    }
    msg_num = pkt->msg_num;
    frame.set_session_id(pkt->session_id);
    frame.set_ratchet_dh_pub(pkt->dh_pub.data(), pkt->dh_pub.size());
    frame.set_prev_chain_len(pkt->prev_chain_len);
    frame.set_msg_num(pkt->msg_num);
    frame.set_nonce(pkt->nonce.data(), pkt->nonce.size());
    frame.set_ciphertext(pkt->ciphertext.data(), pkt->ciphertext.size());
    frame.set_burn_after_read_sec(pkt->burn_after_read_sec);
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackB, FrameMsgType::TrackBRatchetMessage,
                                  serialize_proto(frame), timeout);
  if (!rpc.ok) return EngineResult<uint32_t>::failure(rpc.code, rpc.error);
  return EngineResult<uint32_t>::success(msg_num);
}

EngineResult<SecureByteBuffer> ClientAppEngine::read_and_burn_track_b_message(
    const std::string& session_id,
    uint64_t volatile_id) {
  const int64_t now_ms = now_utc_ms();
  uint32_t msg_num = 0;
  std::optional<SecureByteBuffer> plain;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = track_b_sessions_.find(session_id);
    if (it == track_b_sessions_.end()) {
      return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::NotFound,
                                                     "Track B session not found");
    }
    plain = it->second.ratchet.read_and_burn(volatile_id, now_ms);
    auto& notices = it->second.unread_notices;
    for (auto nit = notices.begin(); nit != notices.end(); ++nit) {
      if (nit->volatile_id == volatile_id) {
        msg_num = nit->msg_num;
        notices.erase(nit);
        break;
      }
    }
  }
  if (!plain.has_value()) {
    return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::NotFound,
                                                   "Track B message already burned or expired");
  }

  // Relay burn-after-read acknowledgement in RAM to the bound peer.
  teleneko::proto::track_b::BurnAckFrame ack;
  ack.set_session_id(session_id);
  ack.set_msg_num(msg_num);
  ack.set_burned_at_ms(now_ms);
  CmdSendWireFrame cmd;
  cmd.track = FrameTrack::TrackB;
  cmd.msg_type = FrameMsgType::TrackBBurnAck;
  cmd.payload = serialize_proto(ack);
  (void)session_->submit(std::move(cmd));

  notify_ui();
  return EngineResult<SecureByteBuffer>::success(std::move(*plain));
}

EngineResult<std::string> ClientAppEngine::send_track_b_ephemeral_media(
    const std::string& session_id,
    std::span<const uint8_t> plaintext_bytes,
    uint32_t burn_after_read_sec,
    std::chrono::milliseconds timeout) {
  if (plaintext_bytes.empty()) {
    return EngineResult<std::string>::failure(ProtocolErrorCode::BadFrameHeader,
                                              "cannot send empty Track B ephemeral media");
  }
  if (plaintext_bytes.size() > kTrackBMaxEphemeralMediaBytes) {
    return EngineResult<std::string>::failure(ProtocolErrorCode::PayloadTooLarge,
                                              "Track B ephemeral media exceeds 8 MiB RAM limit");
  }
  const uint32_t effective_ttl = (burn_after_read_sec == 0U) ? 30U : burn_after_read_sec;

  // Generate a fresh single-stream 256-bit key and seal it via the Double Ratchet so
  // every ephemeral media stream inherits full Forward Secrecy and Post-Compromise Security.
  SecureByteBuffer stream_key = SecureByteBuffer::random(32U);
  teleneko::proto::track_b::RatchetMessageFrame key_env;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = track_b_sessions_.find(session_id);
    if (it == track_b_sessions_.end() || it->second.ratchet.is_wiped()) {
      return EngineResult<std::string>::failure(ProtocolErrorCode::NotFound,
                                                "Track B session is not active");
    }
    const auto pkt = it->second.ratchet.encrypt_message(stream_key.span(), effective_ttl);
    if (!pkt.has_value()) {
      return EngineResult<std::string>::failure(ProtocolErrorCode::InternalError,
                                                "Track B Double Ratchet media key sealing failed");
    }
    key_env.set_session_id(pkt->session_id);
    key_env.set_ratchet_dh_pub(pkt->dh_pub.data(), pkt->dh_pub.size());
    key_env.set_prev_chain_len(pkt->prev_chain_len);
    key_env.set_msg_num(pkt->msg_num);
    key_env.set_nonce(pkt->nonce.data(), pkt->nonce.size());
    key_env.set_ciphertext(pkt->ciphertext.data(), pkt->ciphertext.size());
    key_env.set_burn_after_read_sec(effective_ttl);
  }

  const std::string stream_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  size_t offset = 0;
  uint32_t chunk_index = 0;

  // Chunk plaintext into <=256 KiB slices encrypted under the ephemeral per-stream key.
  // Chunk 0 carries the Double Ratchet key_envelope so the receiver unwraps stream_key
  // on first arrival; every chunk authenticates (session_id, stream_id, index, final, ttl).
  while (offset < plaintext_bytes.size()) {
    const size_t chunk_len =
        std::min<size_t>(kTrackBMediaChunkPlainBytes, plaintext_bytes.size() - offset);
    const bool is_final = (offset + chunk_len >= plaintext_bytes.size());
    const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
    const auto aad = build_track_b_media_chunk_aad(session_id, stream_id, chunk_index, is_final,
                                                   effective_ttl);
    const auto ct = XChaCha20Poly1305Cipher::encrypt(
        stream_key.span(), nonce, plaintext_bytes.subspan(offset, chunk_len), aad);
    if (!ct.has_value()) {
      return EngineResult<std::string>::failure(ProtocolErrorCode::InternalError,
                                                "Track B ephemeral media encryption failed");
    }

    teleneko::proto::track_b::EphemeralMediaChunkFrame frame;
    frame.set_session_id(session_id);
    frame.set_stream_id(stream_id);
    frame.set_chunk_index(chunk_index);
    frame.set_is_final_chunk(is_final);
    frame.set_nonce(nonce.data(), nonce.size());
    frame.set_ciphertext(ct->data(), ct->size());
    frame.set_burn_after_read_sec(effective_ttl);
    if (chunk_index == 0U) {
      *frame.mutable_key_envelope() = key_env;
    }

    const auto rpc = send_rpc_frame(FrameTrack::TrackB, FrameMsgType::TrackBEphemeralMediaChunk,
                                    serialize_proto(frame), timeout);
    if (!rpc.ok) {
      return EngineResult<std::string>::failure(rpc.code, rpc.error);
    }

    offset += chunk_len;
    ++chunk_index;
  }
  return EngineResult<std::string>::success(stream_id);
}

EngineResult<SecureByteBuffer> ClientAppEngine::read_and_burn_track_b_media(
    const std::string& session_id,
    const std::string& stream_id) {
  const int64_t now_ms = now_utc_ms();
  std::optional<SecureByteBuffer> plain;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = track_b_sessions_.find(session_id);
    if (it == track_b_sessions_.end()) {
      return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::NotFound,
                                                     "Track B session not found");
    }
    auto mit = it->second.completed_media.find(stream_id);
    if (mit == it->second.completed_media.end()) {
      return EngineResult<SecureByteBuffer>::failure(
          ProtocolErrorCode::NotFound, "Track B ephemeral media already burned or not found");
    }
    const int64_t expires_at =
        mit->second.received_at_ms + static_cast<int64_t>(mit->second.burn_after_read_sec) * 1000LL;
    if (now_ms >= expires_at) {
      mit->second.plaintext.wipe();
      it->second.completed_media.erase(mit);
      return EngineResult<SecureByteBuffer>::failure(ProtocolErrorCode::NotFound,
                                                     "Track B ephemeral media expired");
    }
    plain = std::move(mit->second.plaintext);
    it->second.completed_media.erase(mit);
  }

  teleneko::proto::track_b::BurnAckFrame ack;
  ack.set_session_id(session_id);
  ack.set_msg_num(0);
  ack.set_burned_at_ms(now_ms);
  CmdSendWireFrame cmd;
  cmd.track = FrameTrack::TrackB;
  cmd.msg_type = FrameMsgType::TrackBBurnAck;
  cmd.payload = serialize_proto(ack);
  (void)session_->submit(std::move(cmd));

  notify_ui();
  return EngineResult<SecureByteBuffer>::success(std::move(*plain));
}

size_t ClientAppEngine::sweep_expired_track_b_messages() {
  const int64_t now_ms = now_utc_ms();
  size_t total = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (auto& [sid, entry] : track_b_sessions_) {
      total += entry.ratchet.sweep_expired_messages(now_ms);
      auto& notices = entry.unread_notices;
      notices.erase(
          std::remove_if(notices.begin(), notices.end(),
                         [now_ms](const TrackBVolatileNotice& n) {
                           return n.received_at_ms +
                                      static_cast<int64_t>(n.burn_after_read_sec) * 1000LL <=
                                  now_ms;
                         }),
          notices.end());
      for (auto mit = entry.completed_media.begin(); mit != entry.completed_media.end();) {
        if (mit->second.received_at_ms +
                static_cast<int64_t>(mit->second.burn_after_read_sec) * 1000LL <=
            now_ms) {
          mit->second.plaintext.wipe();
          mit = entry.completed_media.erase(mit);
          ++total;
        } else {
          ++mit;
        }
      }
      for (auto pit = entry.pending_media_streams.begin();
           pit != entry.pending_media_streams.end();) {
        if (pit->second.started_at_ms + 60'000LL <= now_ms) {
          pit->second.stream_key.wipe();
          if (!pit->second.assembled.empty()) {
            sodium_memzero(pit->second.assembled.data(), pit->second.assembled.size());
          }
          pit = entry.pending_media_streams.erase(pit);
        } else {
          ++pit;
        }
      }
    }
  }
  if (total > 0) notify_ui();
  return total;
}

void ClientAppEngine::wipe_all_track_b_sessions() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (auto& [sid, entry] : track_b_sessions_) {
      entry.ratchet.emergency_shutdown_wipe();
      entry.unread_notices.clear();
      entry.burn_acks.clear();
      for (auto& [mid, st] : entry.pending_media_streams) {
        st.stream_key.wipe();
        if (!st.assembled.empty()) sodium_memzero(st.assembled.data(), st.assembled.size());
      }
      entry.pending_media_streams.clear();
      for (auto& [mid, cm] : entry.completed_media) {
        cm.plaintext.wipe();
      }
      entry.completed_media.clear();
    }
    track_b_sessions_.clear();
    track_b_pending_offers_.clear();
    track_b_incoming_offers_.clear();
  }
  notify_ui();
}

void ClientAppEngine::handle_track_b_push(const EvtServerPushFrame& push) {
  if (push.msg_type == FrameMsgType::TrackBSessionOffer) {
    teleneko::proto::track_b::SessionBindOffer offer;
    if (!parse_proto(push.payload, offer) || offer.ephemeral_x25519_pub().size() != 32U ||
        offer.bind_sig().size() != 64U) {
      return;
    }
    IncomingTrackBOffer inc;
    inc.session_id = offer.session_id();
    inc.initiator_user_id = offer.initiator_user_id();
    inc.initiator_device_id = offer.initiator_device_id();
    inc.peer_user_id = offer.peer_user_id();
    inc.peer_device_id = offer.peer_device_id();
    std::memcpy(inc.initiator_ephemeral_pub.data(), offer.ephemeral_x25519_pub().data(), 32U);
    std::memcpy(inc.bind_sig.data(), offer.bind_sig().data(), 64U);
    inc.created_at_ms = offer.created_at_ms();
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      track_b_incoming_offers_[inc.session_id] = std::move(inc);
    }
    notify_ui();
  } else if (push.msg_type == FrameMsgType::TrackBSessionAccept) {
    teleneko::proto::track_b::SessionBindAccept accept;
    if (!parse_proto(push.payload, accept) || accept.ephemeral_x25519_pub().size() != 32U ||
        accept.initiator_ephemeral_x25519_pub().size() != 32U || accept.bind_sig().size() != 64U) {
      return;
    }
    const int64_t accept_now_ms = now_utc_ms();
    constexpr int64_t kTrackBHandshakeMaxSkewMs = 5LL * 60LL * 1000LL;
    const int64_t accept_skew_ms =
        (accept_now_ms >= accept.accepted_at_ms()) ? (accept_now_ms - accept.accepted_at_ms())
                                                   : (accept.accepted_at_ms() - accept_now_ms);
    if (accept.accepted_at_ms() <= 0 || accept_skew_ms > kTrackBHandshakeMaxSkewMs) {
      return;
    }
    std::array<uint8_t, 32> peer_eph_pub{};
    std::memcpy(peer_eph_pub.data(), accept.ephemeral_x25519_pub().data(), 32U);

    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      const auto it = track_b_pending_offers_.find(accept.session_id());
      if (it == track_b_pending_offers_.end()) return;

      // Strict anti-MitM validation: verify responder identity, echoed initiator identity &
      // ephemeral key, AND Ed25519 bind_sig against the peer device's pinned signing key.
      if (accept.peer_user_id() != it->second.peer_user_id ||
          accept.peer_device_id() != it->second.peer_device_id ||
          accept.initiator_user_id() != user_id_ || accept.initiator_device_id() != device_id_) {
        return;
      }
      if (!std::equal(it->second.own_ephemeral.public_key.begin(),
                      it->second.own_ephemeral.public_key.end(),
                      reinterpret_cast<const uint8_t*>(
                          accept.initiator_ephemeral_x25519_pub().data()))) {
        return;
      }
      const auto accept_pre = shared::crypto::canonical_track_b_bind_accept_payload(
          accept.session_id(), user_id_, device_id_, it->second.own_ephemeral.public_key,
          it->second.peer_user_id, it->second.peer_device_id, peer_eph_pub,
          accept.accepted_at_ms());
      const std::span<const uint8_t> sig_span(
          reinterpret_cast<const uint8_t*>(accept.bind_sig().data()), accept.bind_sig().size());
      if (!shared::crypto::ed25519_verify(accept_pre, sig_span,
                                          it->second.peer_sign_ed25519_pub)) {
        return;
      }

      const auto shared_dh =
          shared::crypto::x25519_shared_secret(it->second.own_ephemeral.secret_key, peer_eph_pub);
      if (!shared_dh.has_value()) return;
      const auto root_key = shared::crypto::derive_track_b_transcript_root_key(
          shared_dh->span(), accept.session_id(), user_id_, device_id_,
          it->second.own_ephemeral.public_key, it->second.peer_user_id, it->second.peer_device_id,
          peer_eph_pub);
      if (!root_key.has_value()) return;

      auto ratchet = crypto::TrackBDoubleRatchetSession::create_initiator(
          accept.session_id(), user_id_, device_id_, it->second.peer_user_id,
          it->second.peer_device_id, SecureByteBuffer(root_key->span()), peer_eph_pub);
      if (!ratchet.has_value()) return;

      const std::string peer_uid = it->second.peer_user_id;
      const std::string peer_did = it->second.peer_device_id;
      const auto peer_sign_pub = it->second.peer_sign_ed25519_pub;
      track_b_pending_offers_.erase(it);
      track_b_sessions_.emplace(
          accept.session_id(),
          ActiveTrackBSessionEntry{accept.session_id(), peer_uid, peer_did, peer_sign_pub, true,
                                   std::move(*ratchet), {}, {}, {}, {}});
    }
    notify_ui();
  } else if (push.msg_type == FrameMsgType::TrackBRatchetMessage) {
    teleneko::proto::track_b::RatchetMessageFrame frame;
    if (!parse_proto(push.payload, frame) || frame.ratchet_dh_pub().size() != 32U ||
        frame.nonce().size() != 24U) {
      return;
    }
    crypto::TrackBRatchetPacket pkt;
    pkt.session_id = frame.session_id();
    std::memcpy(pkt.dh_pub.data(), frame.ratchet_dh_pub().data(), 32U);
    pkt.prev_chain_len = frame.prev_chain_len();
    pkt.msg_num = frame.msg_num();
    std::memcpy(pkt.nonce.data(), frame.nonce().data(), 24U);
    pkt.ciphertext.assign(frame.ciphertext().begin(), frame.ciphertext().end());
    pkt.burn_after_read_sec = frame.burn_after_read_sec();

    const int64_t now_ms = now_utc_ms();
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = track_b_sessions_.find(pkt.session_id);
      if (it == track_b_sessions_.end()) return;
      const auto vid = it->second.ratchet.decrypt_into_volatile_buffer(pkt, now_ms);
      if (!vid.has_value()) return;
      it->second.unread_notices.push_back(
          TrackBVolatileNotice{pkt.session_id, *vid, pkt.msg_num, pkt.burn_after_read_sec, now_ms});
    }
    notify_ui();
  } else if (push.msg_type == FrameMsgType::TrackBEphemeralMediaChunk) {
    teleneko::proto::track_b::EphemeralMediaChunkFrame frame;
    if (!parse_proto(push.payload, frame) || frame.stream_id().empty() ||
        frame.nonce().size() != 24U) {
      return;
    }
    std::array<uint8_t, 24> nonce{};
    std::memcpy(nonce.data(), frame.nonce().data(), 24U);
    const std::span<const uint8_t> ct(
        reinterpret_cast<const uint8_t*>(frame.ciphertext().data()), frame.ciphertext().size());
    const uint32_t frame_ttl =
        (frame.burn_after_read_sec() == 0U) ? 30U : frame.burn_after_read_sec();
    const auto aad = build_track_b_media_chunk_aad(frame.session_id(), frame.stream_id(),
                                                   frame.chunk_index(), frame.is_final_chunk(),
                                                   frame_ttl);
    const int64_t now_ms = now_utc_ms();
    bool completed = false;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = track_b_sessions_.find(frame.session_id());
      if (it == track_b_sessions_.end() || it->second.ratchet.is_wiped()) {
        return;
      }

      // Chunk 0 carries the Double Ratchet-wrapped per-stream 32-byte key_envelope.
      // Unwrap and immediately burn the transient key slot from the ratchet's volatile buffer,
      // verifying that key_envelope's authenticated TTL matches the outer chunk frame TTL.
      if (frame.chunk_index() == 0U) {
        if (!frame.has_key_envelope() || frame.key_envelope().ratchet_dh_pub().size() != 32U ||
            frame.key_envelope().nonce().size() != 24U ||
            frame.key_envelope().session_id() != frame.session_id()) {
          return;
        }
        crypto::TrackBRatchetPacket key_pkt;
        key_pkt.session_id = frame.key_envelope().session_id();
        std::memcpy(key_pkt.dh_pub.data(), frame.key_envelope().ratchet_dh_pub().data(), 32U);
        key_pkt.prev_chain_len = frame.key_envelope().prev_chain_len();
        key_pkt.msg_num = frame.key_envelope().msg_num();
        std::memcpy(key_pkt.nonce.data(), frame.key_envelope().nonce().data(), 24U);
        key_pkt.ciphertext.assign(frame.key_envelope().ciphertext().begin(),
                                  frame.key_envelope().ciphertext().end());
        key_pkt.burn_after_read_sec = frame.key_envelope().burn_after_read_sec();
        if (key_pkt.burn_after_read_sec != frame_ttl) {
          return;
        }

        const auto vid = it->second.ratchet.decrypt_into_volatile_buffer(key_pkt, now_ms);
        if (!vid.has_value()) return;
        auto sk = it->second.ratchet.read_and_burn(*vid, now_ms);
        if (!sk.has_value() || sk->size() != 32U) return;

        PendingTrackBMediaStream fresh;
        fresh.next_chunk_index = 0;
        fresh.burn_after_read_sec = frame_ttl;
        fresh.stream_key = std::move(*sk);
        fresh.started_at_ms = now_ms;
        it->second.pending_media_streams[frame.stream_id()] = std::move(fresh);
      }

      auto pit = it->second.pending_media_streams.find(frame.stream_id());
      if (pit == it->second.pending_media_streams.end() ||
          pit->second.stream_key.size() != 32U ||
          pit->second.burn_after_read_sec != frame_ttl) {
        return;
      }
      auto& stream = pit->second;
      auto plain = XChaCha20Poly1305Cipher::decrypt(stream.stream_key.span(), nonce, ct, aad);
      if (!plain.has_value()) {
        stream.stream_key.wipe();
        if (!stream.assembled.empty()) {
          sodium_memzero(stream.assembled.data(), stream.assembled.size());
        }
        it->second.pending_media_streams.erase(pit);
        return;
      }

      // Enforce strict contiguous 0..N chunk ordering and the 8 MiB RAM cap; on any
      // decryption, ordering, or size violation, wipe stream_key + assembled bytes and abort.
      if (frame.chunk_index() != stream.next_chunk_index ||
          stream.assembled.size() + plain->size() > kTrackBMaxEphemeralMediaBytes) {
        stream.stream_key.wipe();
        if (!stream.assembled.empty()) {
          sodium_memzero(stream.assembled.data(), stream.assembled.size());
        }
        it->second.pending_media_streams.erase(pit);
        return;
      }
      stream.assembled.insert(stream.assembled.end(), plain->data(), plain->data() + plain->size());
      ++stream.next_chunk_index;

      if (frame.is_final_chunk()) {
        // Transfer reassembled plaintext into a zeroizing SecureByteBuffer and wipe
        // both the per-stream key and transient staging vector immediately.
        SecureByteBuffer final_buf(stream.assembled);
        const uint32_t ttl_sec = stream.burn_after_read_sec;
        stream.stream_key.wipe();
        if (!stream.assembled.empty()) {
          sodium_memzero(stream.assembled.data(), stream.assembled.size());
        }
        it->second.pending_media_streams.erase(pit);
        it->second.completed_media.emplace(
            frame.stream_id(), CompletedTrackBMedia{std::move(final_buf), ttl_sec, now_ms});
        completed = true;
      }
    }
    if (completed) notify_ui();
  } else if (push.msg_type == FrameMsgType::TrackBBurnAck) {
    teleneko::proto::track_b::BurnAckFrame ack;
    if (!parse_proto(push.payload, ack)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = track_b_sessions_.find(ack.session_id());
      if (it == track_b_sessions_.end()) return;
      it->second.burn_acks.push_back(
          TrackBBurnAckNotice{ack.session_id(), ack.msg_num(), ack.burned_at_ms()});
    }
    notify_ui();
  } else if (push.msg_type == FrameMsgType::TrackBShutdownWipe) {
    wipe_all_track_b_sessions();
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      last_status_message_ = "Track B sessions wiped by server shutdown broadcast";
    }
    notify_ui();
  }
}

}  // namespace teleneko::client::session
