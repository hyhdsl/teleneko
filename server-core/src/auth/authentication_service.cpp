/**
 * @file authentication_service.cpp
 * @brief Implementation of registered user login, TOTP/recovery 2FA, device management, and guest leases.
 */
#include "teleneko/server/auth/authentication_service.hpp"

#include <nlohmann/json.hpp>

#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::server::auth {

using shared::crypto::TotpAuthenticator;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::ProtocolErrorCode;

AuthenticationService::AuthenticationService(
    storage::ITrackAStore& store,
    std::optional<std::array<uint8_t, 32>> totp_kek)
    : store_(store), totp_kek_(totp_kek) {}

storage::StorageResult<AuthenticatedPrincipal> AuthenticationService::authenticate_user(
    std::string_view username,
    std::string_view password,
    std::string_view totp_code,
    std::string_view device_id,
    std::string_view device_name,
    const std::array<uint8_t, 32>& device_sign_pub,
    const std::array<uint8_t, 32>& device_dh_pub,
    int64_t now_ms) {
  // 1. Lookup active registered user (avoid distinguishing missing user vs. wrong password).
  const auto user_res = store_.find_user_by_username(username);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid credentials");
  }
  const auto& user = *user_res.value;

  // 2. Verify Argon2id password hash via libsodium constant-time verification.
  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, password)) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid credentials");
  }

  // 3. Enforce RFC 6238 TOTP 2FA with replay protection or single-use recovery code fallback.
  if (user.totp_enabled) {
    if (totp_code.empty()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::TotpRequired, "TOTP code required");
    }

    // Decrypt at-rest KEK-encrypted TOTP secret when configured; reject mismatched/tampered blobs.
    std::optional<int64_t> accepted_step;
    if (totp_kek_.has_value()) {
      const auto decrypted = TotpAuthenticator::decrypt_totp_secret(
          user.totp_secret_enc, *totp_kek_, user.user_id);
      if (decrypted.has_value()) {
        accepted_step = TotpAuthenticator::verify_code(
            decrypted->span(), totp_code, now_ms / 1000LL, user.totp_last_step, 1);
      }
    } else if (!TotpAuthenticator::is_encrypted_totp_secret(user.totp_secret_enc)) {
      accepted_step = TotpAuthenticator::verify_code(
          user.totp_secret_enc, totp_code, now_ms / 1000LL, user.totp_last_step, 1);
    }
    if (accepted_step.has_value()) {
      // Advance last_step monotonically so the same 30s TOTP code cannot be replayed.
      (void)store_.update_user_totp_step(user.user_id, *accepted_step);
    } else {
      // Fallback: check single-use Argon2id-hashed TOTP recovery codes and atomically consume on hit.
      bool consumed_recovery = false;
      try {
        auto hashes = nlohmann::json::parse(user.recovery_codes_hash_json);
        if (hashes.is_array()) {
          for (size_t i = 0; i < hashes.size(); ++i) {
            if (!hashes[i].is_string()) {
              continue;
            }
            const std::string encoded = hashes[i].get<std::string>();
            if (TotpAuthenticator::verify_secret_argon2id(encoded, totp_code)) {
              // Remove matched hash immediately and persist updated array before granting access.
              hashes.erase(hashes.begin() + static_cast<ptrdiff_t>(i));
              const auto st = store_.update_user_recovery_codes_json(user.user_id, hashes.dump());
              if (!st.ok()) {
                return storage::StorageResult<AuthenticatedPrincipal>::failure(
                    st.code, st.message);
              }
              consumed_recovery = true;
              break;
            }
          }
        }
      } catch (...) {
        consumed_recovery = false;
      }
      if (!consumed_recovery) {
        return storage::StorageResult<AuthenticatedPrincipal>::failure(
            ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP / recovery code");
      }
    }
  }

  // 4. Enroll a new device if device_id is empty, or verify an existing device is active (not revoked).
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
  // Enforce tenant policy gate before issuing any Track A guest lease.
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
  // Verify ownership: a user may only revoke devices registered to their own account.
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

storage::StorageResult<std::vector<std::string>> AuthenticationService::provision_totp_recovery_codes(
    std::string_view user_id,
    size_t count) {
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }

  // Generate fresh high-entropy codes, hash each with Argon2id, and store only the hashes.
  auto plaintext_codes = TotpAuthenticator::generate_recovery_codes(count);
  nlohmann::json hashed = nlohmann::json::array();
  for (const auto& code : plaintext_codes) {
    const auto h = TotpAuthenticator::hash_secret_argon2id(code);
    if (!h.has_value()) {
      return storage::StorageResult<std::vector<std::string>>::failure(
          ProtocolErrorCode::InternalError, "failed to hash recovery code");
    }
    hashed.push_back(*h);
  }

  const auto st = store_.update_user_recovery_codes_json(user_id, hashed.dump());
  if (!st.ok()) {
    return storage::StorageResult<std::vector<std::string>>::failure(st.code, st.message);
  }
  // Plaintext codes are returned once to the caller and never stored in plaintext.
  return storage::StorageResult<std::vector<std::string>>::success(std::move(plaintext_codes));
}

storage::StorageStatus AuthenticationService::change_user_password(
    std::string_view user_id,
    std::string_view current_password,
    std::string_view new_password,
    std::string_view totp_code,
    int64_t now_ms) {
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageStatus::error(ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto& user = *user_res.value;

  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, current_password)) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::AuthenticationFailed, "current password verification failed");
  }
  if (new_password.size() < 8U) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InvalidIdentifier, "new password must be at least 8 characters");
  }

  if (user.totp_enabled) {
    if (totp_code.empty()) {
      return storage::StorageStatus::error(ProtocolErrorCode::TotpRequired, "TOTP code required");
    }
    std::optional<int64_t> accepted_step;
    if (totp_kek_.has_value()) {
      const auto decrypted = TotpAuthenticator::decrypt_totp_secret(
          user.totp_secret_enc, *totp_kek_, user.user_id);
      if (decrypted.has_value()) {
        accepted_step = TotpAuthenticator::verify_code(
            decrypted->span(), totp_code, now_ms / 1000LL, user.totp_last_step, 1);
      }
    } else if (!TotpAuthenticator::is_encrypted_totp_secret(user.totp_secret_enc)) {
      accepted_step = TotpAuthenticator::verify_code(
          user.totp_secret_enc, totp_code, now_ms / 1000LL, user.totp_last_step, 1);
    }
    if (!accepted_step.has_value()) {
      return storage::StorageStatus::error(
          ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP code");
    }
    (void)store_.update_user_totp_step(user.user_id, *accepted_step);
  }

  const auto new_hash = TotpAuthenticator::hash_secret_argon2id(new_password);
  if (!new_hash.has_value()) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InternalError, "failed to hash replacement password");
  }
  return store_.update_user_password_hash(user.user_id, *new_hash);
}

}  // namespace teleneko::server::auth
