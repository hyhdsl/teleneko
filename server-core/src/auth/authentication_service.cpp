/**
 * @file authentication_service.cpp
 * @brief Implementation of registered user login, TOTP/recovery 2FA, device management, and guest leases.
 */
#include "teleneko/server/auth/authentication_service.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::server::auth {

namespace {

std::string sha256_hex_token(std::string_view input) {
  std::array<uint8_t, crypto_hash_sha256_BYTES> digest{};
  crypto_hash_sha256(digest.data(),
                     reinterpret_cast<const unsigned char*>(input.data()),
                     input.size());
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(digest.size() * 2U);
  for (uint8_t b : digest) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

bool is_six_digit_totp(std::string_view code) noexcept {
  if (code.size() != 6U) return false;
  for (char c : code) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

}  // namespace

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
  // 1. Lookup active registered user (run a dummy Argon2id verification on missing/disabled
  // accounts to equalize response latency and mitigate username enumeration timing side channels).
  static const std::string kDummyArgon2idHash = []() {
    auto h = TotpAuthenticator::hash_secret_argon2id("teleneko-dummy-timing-equalizer-v1");
    return h.has_value() ? *h : std::string{};
  }();
  const auto user_res = store_.find_user_by_username(username);
  if (!user_res.ok() || user_res.value->status != "active") {
    if (!kDummyArgon2idHash.empty()) {
      (void)TotpAuthenticator::verify_secret_argon2id(kDummyArgon2idHash, password);
    }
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

    // Pre-classify 6-digit numeric TOTP vs recovery code format so an incorrect 6-digit TOTP
    // NEVER triggers an 8x Argon2id scan across all stored recovery code hashes (anti-CPU-amplification).
    const bool looks_like_totp = is_six_digit_totp(totp_code);
    std::optional<int64_t> accepted_step;
    if (looks_like_totp) {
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
    }
    if (accepted_step.has_value()) {
      // Advance last_step monotonically so the same 30s TOTP code cannot be replayed.
      if (auto st = store_.update_user_totp_step(user.user_id, *accepted_step); !st.ok()) {
        return storage::StorageResult<AuthenticatedPrincipal>::failure(st.code, st.message);
      }
    } else if (!looks_like_totp && totp_code.size() >= 8U) {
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
    } else {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP / recovery code");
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
    int64_t now_ms,
    std::optional<std::array<uint8_t, 32>> ephemeral_x25519_pub) {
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
  lease.ephemeral_x25519_pub = ephemeral_x25519_pub;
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
      const auto st = store_.revoke_device(target_device_id, now_ms);
      if (st.ok()) {
        revoke_resume_tokens_for_device(target_device_id);
      }
      return st;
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
    if (auto st = store_.update_user_totp_step(user.user_id, *accepted_step); !st.ok()) {
      return st;
    }
  }

  const auto new_hash = TotpAuthenticator::hash_secret_argon2id(new_password);
  if (!new_hash.has_value()) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InternalError, "failed to hash replacement password");
  }
  const auto st = store_.update_user_password_hash(user.user_id, *new_hash);
  if (st.ok()) {
    revoke_resume_tokens_for_user(user.user_id);
  }
  return st;
}

std::string AuthenticationService::issue_resume_token(std::string_view user_id,
                                                      std::string_view device_id,
                                                      int64_t now_ms,
                                                      int64_t ttl_ms) {
  auto raw = shared::crypto::SecureByteBuffer::random(32);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string token;
  token.reserve(64U);
  for (uint8_t b : raw.span()) {
    token.push_back(kHex[(b >> 4U) & 0x0FU]);
    token.push_back(kHex[b & 0x0FU]);
  }
  // Store only SHA-256(token) in RAM so a server process memory dump does not expose
  // raw reconnect credentials directly.
  const std::string token_hash = sha256_hex_token(token);
  std::lock_guard<std::mutex> lock(resume_tokens_mutex_);
  if (resume_tokens_.size() >= 4096U) {
    for (auto it = resume_tokens_.begin(); it != resume_tokens_.end();) {
      if (it->second.expires_at_ms <= now_ms) {
        it = resume_tokens_.erase(it);
      } else {
        ++it;
      }
    }
  }
  resume_tokens_[token_hash] = ResumeTokenEntry{
      std::string(user_id), std::string(device_id), now_ms + std::max<int64_t>(1000LL, ttl_ms)};
  return token;
}

storage::StorageResult<AuthenticatedPrincipal>
AuthenticationService::authenticate_with_resume_token(std::string_view username,
                                                      std::string_view device_id,
                                                      std::string_view resume_token,
                                                      int64_t now_ms) {
  if (resume_token.size() != 64U || device_id.empty()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid session resume token");
  }

  const std::string token_hash = sha256_hex_token(resume_token);
  ResumeTokenEntry entry;
  {
    std::lock_guard<std::mutex> lock(resume_tokens_mutex_);
    const auto it = resume_tokens_.find(token_hash);
    if (it == resume_tokens_.end()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          ProtocolErrorCode::AuthenticationFailed, "unknown or already-consumed session resume token");
    }
    entry = std::move(it->second);
    resume_tokens_.erase(it);  // Single-use rotation: consume unconditionally on first attempt.
  }

  if (entry.expires_at_ms <= now_ms) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "session resume token expired");
  }
  if (entry.device_id != device_id) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "session resume token device mismatch");
  }

  const auto user_res = store_.find_user_by_id(entry.user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "user account is not active");
  }
  if (!username.empty() && user_res.value->username != username) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "session resume token username mismatch");
  }

  const auto devs = store_.list_active_devices(entry.user_id);
  bool device_active = false;
  if (devs.ok()) {
    for (const auto& d : *devs.value) {
      if (d.device_id == entry.device_id) {
        device_active = true;
        break;
      }
    }
  }
  if (!device_active) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::DeviceRevoked, "device has been revoked");
  }

  return storage::StorageResult<AuthenticatedPrincipal>::success(
      AuthenticatedPrincipal{std::move(entry.user_id), std::move(entry.device_id), false});
}

void AuthenticationService::revoke_resume_tokens_for_device(std::string_view device_id) {
  std::lock_guard<std::mutex> lock(resume_tokens_mutex_);
  for (auto it = resume_tokens_.begin(); it != resume_tokens_.end();) {
    if (it->second.device_id == device_id) {
      it = resume_tokens_.erase(it);
    } else {
      ++it;
    }
  }
}

void AuthenticationService::revoke_resume_tokens_for_user(std::string_view user_id) {
  std::lock_guard<std::mutex> lock(resume_tokens_mutex_);
  for (auto it = resume_tokens_.begin(); it != resume_tokens_.end();) {
    if (it->second.user_id == user_id) {
      it = resume_tokens_.erase(it);
    } else {
      ++it;
    }
  }
}

namespace {

std::string sha256_hex(std::string_view input) {
  std::array<uint8_t, crypto_hash_sha256_BYTES> digest{};
  crypto_hash_sha256(digest.data(),
                     reinterpret_cast<const unsigned char*>(input.data()),
                     input.size());
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(digest.size() * 2U);
  for (uint8_t b : digest) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

bool is_valid_username(std::string_view u) noexcept {
  if (u.size() < 3U || u.size() > 64U) return false;
  for (char c : u) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!ok) return false;
  }
  return true;
}

}  // namespace

storage::StorageResult<AuthenticationService::IssuedInviteToken>
AuthenticationService::issue_invite_token(std::string_view created_by,
                                          uint32_t max_uses,
                                          uint32_t ttl_sec,
                                          std::string_view note,
                                          int64_t now_ms) {
  if (sodium_init() < 0) {
    return storage::StorageResult<IssuedInviteToken>::failure(
        ProtocolErrorCode::InternalError, "libsodium initialization failed");
  }
  if (max_uses == 0 || ttl_sec == 0) {
    return storage::StorageResult<IssuedInviteToken>::failure(
        ProtocolErrorCode::InvalidIdentifier, "max_uses and ttl_sec must be >= 1");
  }

  std::array<uint8_t, 16> raw{};
  randombytes_buf(raw.data(), raw.size());
  static constexpr char kHex[] = "0123456789abcdef";
  std::string token = "tnk_inv_";
  token.reserve(8U + raw.size() * 2U);
  for (uint8_t b : raw) {
    token.push_back(kHex[(b >> 4U) & 0x0FU]);
    token.push_back(kHex[b & 0x0FU]);
  }

  storage::InviteTokenRecord rec;
  rec.invite_id = PrefixedUuidV7::generate(EntityPrefix::Invite).str();
  rec.token_hash_sha256 = sha256_hex(token);
  rec.created_by = created_by.empty() ? "cli" : std::string(created_by);
  rec.max_uses = max_uses;
  rec.used_count = 0;
  rec.expires_at_ms = now_ms + static_cast<int64_t>(ttl_sec) * 1000LL;
  rec.note = std::string(note);
  rec.created_at_ms = now_ms;

  if (auto st = store_.create_invite_token(rec); !st.ok()) {
    return storage::StorageResult<IssuedInviteToken>::failure(st.code, st.message);
  }
  return storage::StorageResult<IssuedInviteToken>::success(
      IssuedInviteToken{std::move(rec), std::move(token)});
}

storage::StorageResult<AuthenticatedPrincipal> AuthenticationService::register_user_with_invite(
    std::string_view invite_token,
    std::string_view username,
    std::string_view password,
    std::string_view device_name,
    const std::array<uint8_t, 32>& device_sign_pub,
    const std::array<uint8_t, 32>& device_dh_pub,
    int64_t now_ms,
    std::string* out_invite_id) {
  if (invite_token.empty()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invite_token is required");
  }
  if (!is_valid_username(username)) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::InvalidIdentifier,
        "username must be 3..64 ASCII characters [a-zA-Z0-9._-]");
  }
  if (password.size() < 8U) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::InvalidIdentifier, "password must be at least 8 characters");
  }

  // Pre-check username availability BEFORE consuming the invite token so duplicates do not burn invites.
  if (store_.find_user_by_username(username).ok()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::Forbidden, "username already exists");
  }

  const auto consumed = store_.consume_invite_token_atomic(sha256_hex(invite_token), now_ms);
  if (!consumed.ok()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        consumed.status.code, consumed.status.message);
  }
  if (out_invite_id != nullptr) {
    *out_invite_id = consumed.value->invite_id;
  }

  const auto pw_hash = TotpAuthenticator::hash_secret_argon2id(password);
  if (!pw_hash.has_value()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(
        ProtocolErrorCode::InternalError, "failed to hash password");
  }

  storage::UserRecord user;
  user.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  user.username = std::string(username);
  user.password_hash = *pw_hash;
  user.identity_ed25519_pub = device_sign_pub;
  user.status = "active";
  user.created_at_ms = now_ms;
  if (auto st = store_.create_user(user); !st.ok()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(st.code, st.message);
  }

  storage::DeviceRecord dev;
  dev.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  dev.user_id = user.user_id;
  dev.device_name = device_name.empty() ? "primary-device" : std::string(device_name);
  dev.sign_ed25519_pub = device_sign_pub;
  dev.dh_x25519_pub = device_dh_pub;
  dev.last_seen_ms = now_ms;
  dev.created_at_ms = now_ms;
  if (auto st = store_.register_device(dev); !st.ok()) {
    return storage::StorageResult<AuthenticatedPrincipal>::failure(st.code, st.message);
  }

  return storage::StorageResult<AuthenticatedPrincipal>::success(
      AuthenticatedPrincipal{std::move(user.user_id), std::move(dev.device_id), false});
}

}  // namespace teleneko::server::auth
