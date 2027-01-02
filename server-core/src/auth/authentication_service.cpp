/**
 * @file authentication_service.cpp
 * @brief Implementation of registered user login, TOTP/recovery 2FA, device management,
 *        GPG PoP key binding, invite self-registration, and Track A guest leases.
 *
 * Key Security Mechanisms:
 * - Username-enumeration timing defense: executes a constant dummy Argon2id verification
 *   for missing or inactive accounts to equalize response latency.
 * - TOTP & recovery-code replay defense: pre-classifies 6-digit TOTP codes (avoiding an
 *   8x Argon2id scan DoS on mistyped TOTP) and enforces atomic DB advancement
 *   (`totp_last_step < accepted_step`) or CAS deletion on single-use Argon2id recovery codes.
 * - At-rest `"TKT1"` KEK encryption: encrypts/decrypts TOTP secrets with XChaCha20-Poly1305
 *   bound to `user_id` AAD, failing closed when `require_totp_kek_` is enabled without a KEK.
 * - Two-step RAM-only TOTP setup & GPG PoP challenges: 5-minute TTLs with explicit
 *   `wipe_memory()` zeroization of pending TOTP secrets on expiry, replacement, or commit.
 * - Single-use SHA-256-hashed RAM resume tokens: raw reconnect tokens are never stored in
 *   RAM; consumption is atomic and re-verifies account active status + device revocation.
 * - Atomic invite consumption: validates username format/availability and password strength
 *   before atomically consuming the SHA-256-hashed invite token.
 */
#include "teleneko/server/auth/authentication_service.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include "teleneko/shared/crypto/gpg_detached_signer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::server::auth {

namespace {

/// Computes lowercase 64-char SHA-256 hex digest of a raw RAM resume token so plaintext
/// reconnect tokens are never retained in server heap memory.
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

/// Returns true iff @p code is an exact 6-digit ASCII RFC 6238 TOTP token.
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
    std::optional<std::array<uint8_t, 32>> totp_kek,
    bool require_totp_kek)
    : store_(store), totp_kek_(totp_kek), require_totp_kek_(require_totp_kek) {}

storage::StorageStatus AuthenticationService::verify_totp_or_recovery_atomic(
    const storage::UserRecord& user,
    std::string_view totp_code,
    int64_t now_ms,
    bool allow_recovery_code) {
  if (!user.totp_enabled) {
    return storage::StorageStatus::success();
  }
  if (totp_code.empty()) {
    return storage::StorageStatus::error(ProtocolErrorCode::TotpRequired, "TOTP code required");
  }

  // Pre-classify 6-digit numeric TOTP vs recovery code format so an incorrect 6-digit TOTP
  // NEVER triggers an 8x Argon2id scan across all stored recovery code hashes.
  const bool looks_like_totp = is_six_digit_totp(totp_code);
  if (looks_like_totp) {
    std::optional<int64_t> accepted_step;
    if (totp_kek_.has_value()) {
      // Unwrap "TKT1" XChaCha20-Poly1305 encrypted secret (AAD = user_id) into a zeroizing buffer.
      const auto decrypted = TotpAuthenticator::decrypt_totp_secret(
          user.totp_secret_enc, *totp_kek_, user.user_id);
      if (decrypted.has_value()) {
        // Verify within +/-1 30-second drift window while requiring step > user.totp_last_step.
        accepted_step = TotpAuthenticator::verify_code(
            decrypted->span(), totp_code, now_ms / 1000LL, user.totp_last_step, 1);
      }
    } else if (!TotpAuthenticator::is_encrypted_totp_secret(user.totp_secret_enc)) {
      // Legacy/dev plaintext secret path (never accepts an encrypted "TKT1" blob without KEK).
      accepted_step = TotpAuthenticator::verify_code(
          user.totp_secret_enc, totp_code, now_ms / 1000LL, user.totp_last_step, 1);
    }
    if (!accepted_step.has_value()) {
      return storage::StorageStatus::error(
          ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP / recovery code");
    }
    // Conditional atomic advance: WHERE user_id = ? AND totp_last_step < ?
    // Ensures two concurrent logins presenting the same valid 6-digit code cannot both succeed.
    return store_.update_user_totp_step(user.user_id, *accepted_step);
  }

  // Fallback path for high-entropy single-use recovery codes (>= 8 chars).
  if (allow_recovery_code && totp_code.size() >= 8U) {
    try {
      auto hashes = nlohmann::json::parse(user.recovery_codes_hash_json);
      if (hashes.is_array()) {
        for (size_t i = 0; i < hashes.size(); ++i) {
          if (!hashes[i].is_string()) {
            continue;
          }
          const std::string encoded = hashes[i].get<std::string>();
          if (TotpAuthenticator::verify_secret_argon2id(encoded, totp_code)) {
            // Remove the matched recovery hash and atomically CAS the JSON array in storage
            // so concurrent logins using the same recovery code cannot double-spend it.
            hashes.erase(hashes.begin() + static_cast<ptrdiff_t>(i));
            return store_.compare_and_swap_user_recovery_codes_json(
                user.user_id, user.recovery_codes_hash_json, hashes.dump());
          }
        }
      }
    } catch (...) {
      return storage::StorageStatus::error(
          ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP / recovery code");
    }
  }

  return storage::StorageStatus::error(
      ProtocolErrorCode::TotpInvalid, "invalid or replayed TOTP / recovery code");
}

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

  // 3. Enforce RFC 6238 TOTP 2FA with atomic replay protection or single-use recovery code fallback.
  if (user.totp_enabled) {
    const auto totp_st = verify_totp_or_recovery_atomic(user, totp_code, now_ms, true);
    if (!totp_st.ok()) {
      return storage::StorageResult<AuthenticatedPrincipal>::failure(
          totp_st.code, totp_st.message);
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

  // Mint a Track A ephemeral guest lease (`g_<uuidv7>`) bounded by tenant `guest_ttl_sec`.
  // Guests are strictly barred from Track B by the router and forwarder.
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
  // Immediately purges any RAM-only resume tokens bound to the revoked device.
  const auto devs = store_.list_active_devices(user_id);
  if (!devs.ok()) {
    return devs.status;
  }
  for (const auto& d : *devs.value) {
    if (d.device_id == target_device_id) {
      auto st = store_.revoke_device(target_device_id, now_ms);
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
  if (!user_res.value->totp_enabled) {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::Forbidden, "cannot provision recovery codes when TOTP is disabled");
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
    if (auto st = verify_totp_or_recovery_atomic(user, totp_code, now_ms, true); !st.ok()) {
      return st;
    }
  }

  const auto new_hash = TotpAuthenticator::hash_secret_argon2id(new_password);
  if (!new_hash.has_value()) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InternalError, "failed to hash replacement password");
  }
  // Replace Argon2id password hash and invalidate all existing RAM resume tokens for this user
  // so other devices must re-authenticate under the new credentials.
  auto st = store_.update_user_password_hash(user.user_id, *new_hash);
  if (st.ok()) {
    revoke_resume_tokens_for_user(user.user_id);
  }
  return st;
}

std::string AuthenticationService::issue_resume_token(std::string_view user_id,
                                                      std::string_view device_id,
                                                      int64_t now_ms,
                                                      int64_t ttl_ms) {
  // Mint 256 bits of CSPRNG entropy (64 lowercase hex chars) for one-time reconnect.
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
  // Opportunistically sweep expired entries once the table grows past 4096 entries.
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

  // Look up by SHA-256 digest and unconditionally erase on first touch (strict single-use
  // rotation: even a failed/expired attempt consumes the entry so replay is impossible).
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

  // Re-validate live DB state: disabled accounts or revoked devices must not resume.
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

storage::StorageResult<AuthenticationService::BeginTotpSetupResult>
AuthenticationService::begin_totp_setup(std::string_view user_id,
                                        std::string_view current_password,
                                        std::string_view current_totp_code,
                                        std::string_view issuer,
                                        int64_t now_ms,
                                        int64_t ttl_ms) {
  // Production fail-closed guard: never initiate TOTP setup when KEK is mandatory but absent.
  if (require_totp_kek_ && !totp_kek_.has_value()) {
    return storage::StorageResult<BeginTotpSetupResult>::failure(
        ProtocolErrorCode::Forbidden,
        "server requires TOTP KEK for at-rest encryption; refusing plaintext TOTP setup");
  }
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<BeginTotpSetupResult>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto& user = *user_res.value;
  // Require current password (plus active TOTP/recovery code if rotating existing 2FA).
  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, current_password)) {
    return storage::StorageResult<BeginTotpSetupResult>::failure(
        ProtocolErrorCode::AuthenticationFailed, "current password verification failed");
  }
  if (user.totp_enabled) {
    const auto st = verify_totp_or_recovery_atomic(user, current_totp_code, now_ms, true);
    if (!st.ok()) {
      return storage::StorageResult<BeginTotpSetupResult>::failure(st.code, st.message);
    }
  }

  // Generate ephemeral 160-bit shared secret kept strictly in RAM until step 2 confirms it.
  auto secret = TotpAuthenticator::generate_secret();
  const std::string base32 = TotpAuthenticator::base32_encode(secret.span());
  const std::string uri = TotpAuthenticator::build_otpauth_uri(issuer, user.username, secret.span());
  const int64_t expires_at = now_ms + std::max<int64_t>(1000LL, ttl_ms);

  {
    std::lock_guard<std::mutex> lock(pending_totp_mutex_);
    // Evict expired entries opportunistically and zeroize their raw secrets to bound memory.
    for (auto it = pending_totp_setups_.begin(); it != pending_totp_setups_.end();) {
      if (it->second.expires_at_ms <= now_ms) {
        shared::crypto::wipe_memory(it->second.raw_secret.data(), it->second.raw_secret.size());
        it = pending_totp_setups_.erase(it);
      } else {
        ++it;
      }
    }
    // Zeroize any superseded pending secret for the same user before overwriting.
    auto prev = pending_totp_setups_.find(user.user_id);
    if (prev != pending_totp_setups_.end()) {
      shared::crypto::wipe_memory(prev->second.raw_secret.data(), prev->second.raw_secret.size());
    }
    PendingTotpSetupEntry entry;
    entry.raw_secret.assign(secret.span().begin(), secret.span().end());
    entry.expires_at_ms = expires_at;
    entry.was_rotation = user.totp_enabled;
    pending_totp_setups_[user.user_id] = std::move(entry);
  }

  return storage::StorageResult<BeginTotpSetupResult>::success(
      BeginTotpSetupResult{base32, uri, expires_at});
}

storage::StorageResult<AuthenticationService::ConfirmTotpSetupResult>
AuthenticationService::confirm_totp_setup(std::string_view user_id,
                                          std::string_view new_totp_code,
                                          int64_t now_ms,
                                          size_t recovery_code_count) {
  if (require_totp_kek_ && !totp_kek_.has_value()) {
    return storage::StorageResult<ConfirmTotpSetupResult>::failure(
        ProtocolErrorCode::Forbidden,
        "server requires TOTP KEK for at-rest encryption; refusing plaintext TOTP commit");
  }
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<ConfirmTotpSetupResult>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }

  // Snapshot the pending secret under lock (enforcing TTL); keep it in RAM on wrong-code
  // retry until expiry or successful commit so the user can fix a typo within the 5-min window.
  std::vector<uint8_t> candidate_secret;
  bool was_rotation = false;
  {
    std::lock_guard<std::mutex> lock(pending_totp_mutex_);
    const auto it = pending_totp_setups_.find(std::string(user_id));
    if (it == pending_totp_setups_.end()) {
      return storage::StorageResult<ConfirmTotpSetupResult>::failure(
          ProtocolErrorCode::Forbidden, "no pending TOTP setup found for user");
    }
    if (now_ms > it->second.expires_at_ms) {
      shared::crypto::wipe_memory(it->second.raw_secret.data(), it->second.raw_secret.size());
      pending_totp_setups_.erase(it);
      return storage::StorageResult<ConfirmTotpSetupResult>::failure(
          ProtocolErrorCode::Forbidden, "pending TOTP setup expired; restart setup");
    }
    candidate_secret = it->second.raw_secret;
    was_rotation = it->second.was_rotation;
  }

  // RAII scrubber guarantees `candidate_secret` is zeroized on every return path.
  struct SecretWiper {
    std::vector<uint8_t>& buf;
    ~SecretWiper() { shared::crypto::wipe_memory(buf.data(), buf.size()); }
  } wiper{candidate_secret};

  // Verify the authenticator app's first 6-digit code before committing to the database.
  const auto accepted_step = TotpAuthenticator::verify_code(
      candidate_secret, new_totp_code, now_ms / 1000LL, -1, 1);
  if (!accepted_step.has_value()) {
    return storage::StorageResult<ConfirmTotpSetupResult>::failure(
        ProtocolErrorCode::TotpInvalid, "invalid 6-digit TOTP verification code");
  }

  // Encrypt TOTP secret with the 256-bit server KEK ("TKT1" XChaCha20-Poly1305, AAD = user_id)
  // whenever a KEK is configured; otherwise store raw secret only in non-KEK dev setups.
  std::vector<uint8_t> stored_secret;
  if (totp_kek_.has_value()) {
    const auto enc = TotpAuthenticator::encrypt_totp_secret(candidate_secret, *totp_kek_, user_id);
    if (!enc.has_value()) {
      return storage::StorageResult<ConfirmTotpSetupResult>::failure(
          ProtocolErrorCode::InternalError, "failed to encrypt TOTP secret with server KEK");
    }
    stored_secret = *enc;
  } else {
    stored_secret = candidate_secret;
  }

  // Generate fresh single-use recovery codes and hash each with Argon2id before DB commit.
  auto plaintext_codes = TotpAuthenticator::generate_recovery_codes(
      recovery_code_count == 0 ? 8U : recovery_code_count);
  nlohmann::json hashed = nlohmann::json::array();
  for (const auto& code : plaintext_codes) {
    const auto h = TotpAuthenticator::hash_secret_argon2id(code);
    if (!h.has_value()) {
      return storage::StorageResult<ConfirmTotpSetupResult>::failure(
          ProtocolErrorCode::InternalError, "failed to hash recovery code");
    }
    hashed.push_back(*h);
  }

  // Atomically persist encrypted secret, enable flag, initial accepted step (preventing replay
  // of the confirmation code), and hashed recovery codes in one storage transaction.
  const auto st = store_.update_user_totp_config(
      user_id, stored_secret, true, *accepted_step, hashed.dump());
  if (!st.ok()) {
    return storage::StorageResult<ConfirmTotpSetupResult>::failure(st.code, st.message);
  }

  // Wipe and discard the pending RAM secret and revoke all existing session resume tokens.
  {
    std::lock_guard<std::mutex> lock(pending_totp_mutex_);
    const auto it = pending_totp_setups_.find(std::string(user_id));
    if (it != pending_totp_setups_.end()) {
      shared::crypto::wipe_memory(it->second.raw_secret.data(), it->second.raw_secret.size());
      pending_totp_setups_.erase(it);
    }
  }
  revoke_resume_tokens_for_user(user_id);

  return storage::StorageResult<ConfirmTotpSetupResult>::success(
      ConfirmTotpSetupResult{was_rotation, std::move(plaintext_codes)});
}

storage::StorageStatus AuthenticationService::disable_totp(
    std::string_view user_id,
    std::string_view current_password,
    std::string_view totp_or_recovery_code,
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
  if (user.totp_enabled) {
    if (auto st = verify_totp_or_recovery_atomic(user, totp_or_recovery_code, now_ms, true);
        !st.ok()) {
      return st;
    }
  }

  auto st = store_.update_user_totp_config(user.user_id, {}, false, 0, "[]");
  if (!st.ok()) {
    return st;
  }
  {
    std::lock_guard<std::mutex> lock(pending_totp_mutex_);
    const auto it = pending_totp_setups_.find(user.user_id);
    if (it != pending_totp_setups_.end()) {
      shared::crypto::wipe_memory(it->second.raw_secret.data(), it->second.raw_secret.size());
      pending_totp_setups_.erase(it);
    }
  }
  revoke_resume_tokens_for_user(user.user_id);
  return storage::StorageStatus::success();
}

storage::StorageResult<std::vector<std::string>>
AuthenticationService::regenerate_recovery_codes(std::string_view user_id,
                                                 std::string_view current_password,
                                                 std::string_view totp_code,
                                                 int64_t now_ms,
                                                 size_t count) {
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto& user = *user_res.value;
  if (!user.totp_enabled) {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::Forbidden, "cannot regenerate recovery codes when TOTP is disabled");
  }
  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, current_password)) {
    return storage::StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::AuthenticationFailed, "current password verification failed");
  }
  // Require live 6-digit TOTP (allow_recovery_code = false) before replacing all recovery codes.
  if (auto st = verify_totp_or_recovery_atomic(user, totp_code, now_ms, false); !st.ok()) {
    return storage::StorageResult<std::vector<std::string>>::failure(st.code, st.message);
  }
  auto res = provision_totp_recovery_codes(user.user_id, count == 0 ? 8U : count);
  if (res.ok()) {
    revoke_resume_tokens_for_user(user.user_id);
  }
  return res;
}

storage::StorageResult<AuthenticationService::BeginGpgBindResult>
AuthenticationService::begin_gpg_key_bind(std::string_view user_id,
                                          std::string_view current_password,
                                          std::string_view totp_code,
                                          int64_t now_ms,
                                          int64_t ttl_ms) {
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<BeginGpgBindResult>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  const auto& user = *user_res.value;
  if (!TotpAuthenticator::verify_secret_argon2id(user.password_hash, current_password)) {
    return storage::StorageResult<BeginGpgBindResult>::failure(
        ProtocolErrorCode::AuthenticationFailed, "current password verification failed");
  }
  if (user.totp_enabled) {
    if (auto st = verify_totp_or_recovery_atomic(user, totp_code, now_ms, true); !st.ok()) {
      return storage::StorageResult<BeginGpgBindResult>::failure(st.code, st.message);
    }
  }

  // Mint a 128-bit CSPRNG challenge nonce bound to `user_id` and `expires_at_ms` so a
  // detached GPG Proof-of-Possession signature cannot be replayed across users or sessions.
  auto raw = shared::crypto::SecureByteBuffer::random(16);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string nonce;
  nonce.reserve(32U);
  for (uint8_t b : raw.span()) {
    nonce.push_back(kHex[(b >> 4U) & 0x0FU]);
    nonce.push_back(kHex[b & 0x0FU]);
  }
  const int64_t expires_at = now_ms + std::max<int64_t>(1000LL, ttl_ms);
  std::string challenge = "teleneko.v1.gpg.pop\nuser_id=" + user.user_id +
                          "\nnonce=" + nonce +
                          "\nexpires_at_ms=" + std::to_string(expires_at) + "\n";
  {
    std::lock_guard<std::mutex> lock(pending_gpg_mutex_);
    for (auto it = pending_gpg_challenges_.begin(); it != pending_gpg_challenges_.end();) {
      if (it->second.expires_at_ms <= now_ms) {
        it = pending_gpg_challenges_.erase(it);
      } else {
        ++it;
      }
    }
    pending_gpg_challenges_[user.user_id] = PendingGpgBindEntry{nonce, challenge, expires_at};
  }
  return storage::StorageResult<BeginGpgBindResult>::success(
      BeginGpgBindResult{std::move(nonce), std::move(challenge), expires_at});
}

storage::StorageResult<storage::UserGpgKeyRecord>
AuthenticationService::commit_gpg_key_bind(std::string_view user_id,
                                           std::string_view declared_fingerprint,
                                           std::string_view public_key_armored,
                                           std::string_view pop_armored_signature,
                                           int64_t now_ms,
                                           std::string_view old_key_handover_signature) {
  const auto user_res = store_.find_user_by_id(user_id);
  if (!user_res.ok() || user_res.value->status != "active") {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  if (!shared::protocol::MessageContentCodec::is_valid_gpg_fingerprint(declared_fingerprint)) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "declared GPG fingerprint must be 40 or 64 hex chars");
  }
  if (!shared::protocol::MessageContentCodec::is_valid_gpg_public_key_armored(public_key_armored)) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid ASCII-armored PGP public key block");
  }
  if (!shared::protocol::MessageContentCodec::is_valid_gpg_signature_armored(pop_armored_signature)) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidSignature, "missing or invalid detached GPG PoP signature");
  }

  PendingGpgBindEntry challenge;
  {
    std::lock_guard<std::mutex> lock(pending_gpg_mutex_);
    const auto it = pending_gpg_challenges_.find(std::string(user_id));
    if (it == pending_gpg_challenges_.end()) {
      return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
          ProtocolErrorCode::Forbidden, "no active GPG bind challenge; call begin_gpg_key_bind first");
    }
    if (now_ms > it->second.expires_at_ms) {
      pending_gpg_challenges_.erase(it);
      return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
          ProtocolErrorCode::Forbidden, "GPG bind challenge expired");
    }
    challenge = it->second;
  }

  const std::string norm_fpr =
      shared::protocol::MessageContentCodec::normalize_gpg_fingerprint(declared_fingerprint);

  // Inspect public key block in an isolated keyring: enforce strictly 1 valid primary key
  // and exact fingerprint match with the declared fingerprint.
  const auto insp = shared::crypto::GpgDetachedSigner::inspect_public_key_armored(public_key_armored);
  if (!insp.gpg_available) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InternalError, "server gpg binary unavailable for key verification");
  }
  if (!insp.ok) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier, insp.diagnostic);
  }
  if (insp.primary_fingerprint != norm_fpr) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidIdentifier,
        "declared GPG fingerprint does not match parsed primary key fingerprint");
  }

  // Verify Proof-of-Possession detached signature over the one-time server challenge.
  const auto ver = shared::crypto::GpgDetachedSigner::verify_detached(
      challenge.challenge_text, pop_armored_signature, public_key_armored, norm_fpr,
      shared::crypto::GpgVerifyMode::Live);
  if (!ver.valid) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InvalidSignature, "GPG Proof-of-Possession signature verification failed");
  }

  // Prevent re-activating a previously revoked key fingerprint for this user.
  const auto existing_key = store_.find_user_gpg_key(user_id, norm_fpr);
  if (existing_key.ok() && existing_key.value->status == "revoked") {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
        ProtocolErrorCode::Forbidden, "cannot re-bind a previously revoked GPG key fingerprint");
  }

  // Optional old-GPG-key handover proof verification (GPG-4): if provided, verify that the
  // currently active GPG key signed canonical_gpg_handover_text(user_id, old_fpr, norm_fpr).
  std::string verified_handover_from;
  std::string verified_handover_sig;
  if (!old_key_handover_signature.empty()) {
    const auto prior_keys = store_.list_user_gpg_keys(user_id);
    std::optional<storage::UserGpgKeyRecord> active_prior;
    if (prior_keys.ok()) {
      for (const auto& k : *prior_keys.value) {
        if (k.status == "active" && k.fingerprint != norm_fpr) {
          active_prior = k;
          break;
        }
      }
    }
    if (!active_prior.has_value()) {
      return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
          ProtocolErrorCode::InvalidSignature,
          "old_key_handover_signature provided but no prior active GPG key exists");
    }
    const auto ho_ver = shared::crypto::GpgDetachedSigner::verify_gpg_key_handover(
        user_id, active_prior->fingerprint, active_prior->public_key_armored, norm_fpr,
        old_key_handover_signature);
    if (!ho_ver.valid) {
      return storage::StorageResult<storage::UserGpgKeyRecord>::failure(
          ProtocolErrorCode::InvalidSignature,
          "old GPG key handover signature verification failed");
    }
    verified_handover_from = active_prior->fingerprint;
    verified_handover_sig = std::string(old_key_handover_signature);
  }

  // Retire any previously active key so historical messages signed by it remain verifiable.
  if (auto st = store_.retire_active_user_gpg_keys(user_id, now_ms); !st.ok()) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(st.code, st.message);
  }

  storage::UserGpgKeyRecord rec;
  rec.user_id = std::string(user_id);
  rec.fingerprint = norm_fpr;
  rec.public_key_armored = std::string(public_key_armored);
  rec.status = "active";
  rec.created_at_ms = now_ms;
  rec.handover_from_fingerprint = std::move(verified_handover_from);
  rec.handover_sig_armored = std::move(verified_handover_sig);
  if (auto st = store_.upsert_user_gpg_key(rec); !st.ok()) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(st.code, st.message);
  }

  // Mirror active key onto users profile columns for backward-compatible profile queries.
  const auto& u = *user_res.value;
  if (auto st = store_.update_user_profile(u.user_id, u.display_name, u.avatar_sha256, u.bio,
                                           norm_fpr, public_key_armored);
      !st.ok()) {
    return storage::StorageResult<storage::UserGpgKeyRecord>::failure(st.code, st.message);
  }

  {
    std::lock_guard<std::mutex> lock(pending_gpg_mutex_);
    pending_gpg_challenges_.erase(std::string(user_id));
  }
  return storage::StorageResult<storage::UserGpgKeyRecord>::success(std::move(rec));
}

storage::StorageStatus AuthenticationService::endorse_own_device(
    std::string_view user_id,
    std::string_view endorser_device_id,
    std::string_view target_device_id,
    std::span<const uint8_t> endorsement_sig,
    int64_t endorsed_at_ms) {
  // KEY-2 same-account device cross-endorsement: forbid self-endorsement and require exact
  // 64-byte Ed25519 signature length before hitting storage.
  if (endorser_device_id.empty() || target_device_id.empty() ||
      endorser_device_id == target_device_id ||
      endorsement_sig.size() != shared::crypto::Ed25519KeyPair::kSignatureBytes) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InvalidSignature, "invalid device endorsement arguments");
  }
  // Both endorser and target must be active (non-revoked) devices belonging to `user_id`.
  const auto devs_res = store_.list_active_devices(user_id);
  if (!devs_res.ok()) {
    return devs_res.status;
  }
  const storage::DeviceRecord* endorser = nullptr;
  const storage::DeviceRecord* target = nullptr;
  for (const auto& d : *devs_res.value) {
    if (d.device_id == endorser_device_id) endorser = &d;
    if (d.device_id == target_device_id) target = &d;
  }
  if (endorser == nullptr || target == nullptr) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::NotFound,
        "endorser and target must both be active devices belonging to the caller");
  }
  // Verify canonical endorsement preimage binding target's Ed25519 + X25519 pubkeys & timestamp.
  const auto preimage = shared::crypto::canonical_device_endorsement_payload(
      user_id, endorser_device_id, target_device_id, target->sign_ed25519_pub,
      target->dh_x25519_pub, endorsed_at_ms);
  if (!shared::crypto::ed25519_verify(preimage, endorsement_sig, endorser->sign_ed25519_pub)) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InvalidSignature,
        "device endorsement Ed25519 signature verification failed");
  }
  return store_.set_device_endorsement(
      user_id, target_device_id, endorser_device_id, endorsement_sig, endorsed_at_ms);
}

storage::StorageStatus AuthenticationService::revoke_gpg_key(std::string_view user_id,
                                                             std::string_view fingerprint,
                                                             std::string_view current_password,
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
  if (user.totp_enabled) {
    if (auto st = verify_totp_or_recovery_atomic(user, totp_code, now_ms, true); !st.ok()) {
      return st;
    }
  }
  if (!shared::protocol::MessageContentCodec::is_valid_gpg_fingerprint(fingerprint)) {
    return storage::StorageStatus::error(
        ProtocolErrorCode::InvalidIdentifier, "invalid GPG fingerprint");
  }
  const std::string norm_fpr =
      shared::protocol::MessageContentCodec::normalize_gpg_fingerprint(fingerprint);
  if (auto st = store_.update_user_gpg_key_status(user.user_id, norm_fpr, "revoked", now_ms);
      !st.ok()) {
    return st;
  }
  if (user.gpg_key_fingerprint == norm_fpr) {
    (void)store_.update_user_profile(user.user_id, user.display_name, user.avatar_sha256,
                                     user.bio, "", "");
  }
  return storage::StorageStatus::success();
}

storage::StorageResult<std::pair<std::string, std::vector<storage::UserGpgKeyRecord>>>
AuthenticationService::list_user_gpg_keys(std::string_view user_id, std::string_view username) {
  auto ures = !user_id.empty() ? store_.find_user_by_id(user_id)
                               : store_.find_user_by_username(username);
  if (!ures.ok() || ures.value->status != "active") {
    return storage::StorageResult<
        std::pair<std::string, std::vector<storage::UserGpgKeyRecord>>>::failure(
        ProtocolErrorCode::NotFound, "active user not found");
  }
  auto keys = store_.list_user_gpg_keys(ures.value->user_id);
  if (!keys.ok()) {
    return storage::StorageResult<
        std::pair<std::string, std::vector<storage::UserGpgKeyRecord>>>::failure(
        keys.status.code, keys.status.message);
  }
  return storage::StorageResult<
      std::pair<std::string, std::vector<storage::UserGpgKeyRecord>>>::success(
      std::make_pair(ures.value->user_id, std::move(*keys.value)));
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

  // Generate a 128-bit CSPRNG invite token (`tnk_inv_<32-hex>`); persist ONLY its SHA-256
  // digest in `invite_tokens` so database dumps cannot leak valid registration invites.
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

  // Atomically increment `used_count` under `used_count < max_uses AND revoked_at_ms IS NULL
  // AND expires_at_ms > now_ms` using the SHA-256 digest of the caller-supplied invite token.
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
