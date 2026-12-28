#include "teleneko/server/auth/authentication_service.hpp"

#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::server::auth {

using shared::crypto::TotpAuthenticator;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::ProtocolErrorCode;

AuthenticationService::AuthenticationService(storage::ITrackAStore& store) : store_(store) {}

storage::StorageResult<AuthenticatedPrincipal> AuthenticationService::authenticate_user(
    std::string_view username,
    std::string_view password,
    std::string_view totp_code,
    std::string_view device_id,
    std::string_view device_name,
    const std::array<uint8_t, 32>& device_sign_pub,
    const std::array<uint8_t, 32>& device_dh_pub,
    int64_t now_ms) {
  const auto user_res = store_.find_user_by_username(username);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid credentials");
  }
  const auto& user = *user_res.value;

  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, password)) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid credentials");
  }

  if (user.totp_enabled) {
    if (totp_code.empty()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::TotpRequired, "TOTP code required");
    }
    const auto accepted_step = TotpAuthenticator::verify_code(
        user.totp_secret_enc, totp_code, now_ms / 1000LL, user.totp_last_step, 1);
    if (!accepted_step.has_value()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP code");
    }
    (void)store_.update_user_totp_step(user.user_id, *accepted_step);
  }

  std::string resolved_device_id(device_id);
  if (resolved_device_id.empty()) {
    resolved_device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    storage::DeviceRecord dev;
    dev.device_id = resolved_device_id;
    dev.user_id = user.user_id;
    dev.device_name = device_name.empty() ? "unnamed-device" : std::string(device_name);
    dev.sign_ed25519_pub = device_sign_pub;
    dev.dh_x25519_pub = device_dh_pub;
    dev.last_seen_ms = now_ms;
    dev.created_at_ms = now_ms;
    if (auto st = store_.register_device(dev); !st.ok()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(st.code, st.message);
    }
  } else {
    if (!PrefixedUuidV7::parse_expecting(resolved_device_id, EntityPrefix::Device).has_value()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::InvalidIdentifier, "invalid device_id format");
    }
    const auto active_devs = store_.list_active_devices(user.user_id);
    bool found_active = false;
    if (active_devs.ok()) {
      for (const auto& d : *active_devs.value) {
        if (d.device_id == resolved_device_id) {
          found_active = true;
          break;
        }
      }
    }
    if (!found_active) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::DeviceRevoked, "device revoked or not registered to user");
    }
  }

  return storage::StorageResult<AuthenticatedPrincipal>::success(
      AuthenticatedPrincipal{user.user_id, std::move(resolved_device_id), false});
}

storage::StorageResult<storage::GuestLeaseRecord> AuthenticationService::issue_guest_lease(
    std::string_view display_name,
    const std::array<uint8_t, 32>& ephemeral_ed25519_pub,
    int64_t now_ms) {
  const auto pol = store_.get_policy();
  if (!pol.ok() || !pol.value->guest_enabled) {
    return storage::StorageResult<storage::GuestLeaseRecord>::failure(
        ProtocolErrorCode::GuestDisabled, "guest access is disabled by server policy");
  }

  storage::GuestLeaseRecord lease;
  lease.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
  lease.display_name = display_name.empty() ? "guest" : std::string(display_name);
  lease.ephemeral_ed25519_pub = ephemeral_ed25519_pub;
  lease.issued_at_ms = now_ms;
  lease.expires_at_ms = now_ms + static_cast<int64_t>(pol.value->guest_ttl_sec) * 1000LL;

  if (auto st = store_.upsert_guest_lease(lease); !st.ok()) {
    return storage::StorageResult<storage::GuestLeaseRecord>::failure(st.code, st.message);
  }
  return storage::StorageResult<storage::GuestLeaseRecord>::success(std::move(lease));
}

storage::StorageStatus AuthenticationService::revoke_user_device(std::string_view user_id,
                                                                 std::string_view target_device_id,
                                                                 int64_t now_ms) {
  const auto devs = store_.list_active_devices(user_id);
  if (!devs.ok()) {
    return devs.status;
  }
  for (const auto& d : *devs.value) {
    if (d.device_id == target_device_id) {
      return store_.revoke_device(target_device_id, now_ms);
    }
  }
  return storage::StorageStatus::error(ProtocolErrorCode::NotFound, "active device not found for user");
}

}  // namespace teleneko::server::auth
