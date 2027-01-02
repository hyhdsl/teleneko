/**
 * @file authentication_service.hpp
 * @brief Authentication, 2FA (TOTP + recovery codes), device enrollment, GPG PoP binding,
 *        invite self-registration, and guest lease issuance.
 *
 * Architectural role:
 *   Compiled into `teleneko_server_track_a` and backed by `ITrackAStore`. Owns all
 *   server-side Track A credential verification, timing-safe Argon2id password checks
 *   (including dummy hash verification against username enumeration), at-rest `"TKT1"`
 *   KEK-encrypted TOTP secrets, atomic replay-safe TOTP/recovery-code consumption,
 *   RAM-only SHA-256-hashed single-use reconnect tokens, GPG Proof-of-Possession
 *   challenges, same-account device cross-endorsements (`KEY-2`), and policy-gated
 *   Track A guest leases.
 *
 * Thread-safety:
 *   Safe for concurrent invocation from `TlsFrameGateway`'s bounded authentication
 *   worker pool and control/frame dispatchers: delegates durable atomic state
 *   transitions to `ITrackAStore` and guards in-memory RAM maps (`resume_tokens_`,
 *   `pending_totp_setups_`, `pending_gpg_challenges_`) with dedicated mutexes
 *   (`resume_tokens_mutex_`, `pending_totp_mutex_`, `pending_gpg_mutex_`).
 */
#pragma once

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::auth {

/**
 * @brief Identity of a successfully authenticated client session.
 */
struct AuthenticatedPrincipal {
  std::string principal_id;  ///< Canonical principal ID: `u_<uuidv7>` for registered users or `g_<uuidv7>` for guests.
  std::string device_id;     ///< Enrolled device ID (`d_<uuidv7>`); empty for ephemeral guest principals.
  bool is_guest = false;     ///< True if authenticated via a Track A guest lease rather than a registered account.
};

/**
 * @brief Handles registered user authentication, device lifecycle, and Track A guest leases.
 *
 * Security Invariants:
 * - Passwords are verified against stored Argon2id hashes via libsodium.
 * - Users with TOTP enabled must supply either a valid RFC 6238 TOTP code (protected
 *   against replay via monotonically advancing `last_totp_step`) or a single-use
 *   Argon2id-hashed recovery code (atomically consumed on use).
 * - Guest leases are gated by tenant policy (`allow_guest_track_a`) and strictly
 *   restricted to Track A chats; guests can never join Track B secret sessions.
 */
class AuthenticationService {
 public:
  /**
   * @brief Constructs the authentication service backed by Track A storage.
   *
   * @param store            Track A persistent repository (must outlive this service).
   * @param totp_kek         Optional 32-byte server Key Encryption Key used to encrypt/decrypt
   *                         `"TKT1"` XChaCha20-Poly1305 encrypted TOTP secrets at rest.
   * @param require_totp_kek When `true`, refuses to persist unencrypted plaintext TOTP secrets
   *                         if @p totp_kek is not configured (production KEK enforcement).
   */
  explicit AuthenticationService(
      storage::ITrackAStore& store,
      std::optional<std::array<uint8_t, 32>> totp_kek = std::nullopt,
      bool require_totp_kek = false);

  /// @brief Toggles mandatory TOTP KEK enforcement (rejects plaintext secret writes when true).
  void set_require_totp_kek(bool require) noexcept { require_totp_kek_ = require; }

  /// @brief Returns true if mandatory TOTP KEK enforcement is enabled.
  bool require_totp_kek() const noexcept { return require_totp_kek_; }

  /**
   * @brief Authenticates a registered user and enrolls or updates their device keys.
   *
   * Verifies account active status, Argon2id password hash, and (when enabled)
   * TOTP or single-use recovery code, then upserts the device's Ed25519 signing
   * and X25519 DH public keys.
   *
   * @param username         Account login name.
   * @param password         Cleartext password verified against Argon2id hash.
   * @param totp_code        6-digit RFC 6238 TOTP code or single-use recovery code (if 2FA enabled).
   * @param device_id        Client device identifier (`d_<uuidv7>`).
   * @param device_name      Human-readable device label.
   * @param device_sign_pub  32-byte Ed25519 device signing public key.
   * @param device_dh_pub    32-byte X25519 device key-agreement public key.
   * @param now_ms           Current wall-clock timestamp in milliseconds since Unix epoch.
   * @return `AuthenticatedPrincipal` on success, or a storage/auth error status.
   */
  storage::StorageResult<AuthenticatedPrincipal> authenticate_user(
      std::string_view username,
      std::string_view password,
      std::string_view totp_code,
      std::string_view device_id,
      std::string_view device_name,
      const std::array<uint8_t, 32>& device_sign_pub,
      const std::array<uint8_t, 32>& device_dh_pub,
      int64_t now_ms);

  /**
   * @brief Issues a time-bounded Track A guest lease if permitted by tenant policy.
   *
   * @param display_name           Guest display label.
   * @param ephemeral_ed25519_pub  32-byte ephemeral Ed25519 public key bound to the lease.
   * @param now_ms                 Current wall-clock timestamp in milliseconds since Unix epoch.
   * @return Persisted `GuestLeaseRecord` on success, or `kForbidden` if guest access is disabled.
   */
  storage::StorageResult<storage::GuestLeaseRecord> issue_guest_lease(
      std::string_view display_name,
      const std::array<uint8_t, 32>& ephemeral_ed25519_pub,
      int64_t now_ms,
      std::optional<std::array<uint8_t, 32>> ephemeral_x25519_pub = std::nullopt);

  /**
   * @brief Revokes a previously enrolled device belonging to a registered user.
   *
   * @param user_id           Owner user identifier (`u_<uuidv7>`).
   * @param target_device_id  Device identifier (`d_<uuidv7>`) to revoke.
   * @param now_ms            Revocation timestamp in milliseconds since Unix epoch.
   * @return `StorageStatus::ok()` on success, or an error status if not found/unauthorized.
   */
  storage::StorageStatus revoke_user_device(std::string_view user_id,
                                            std::string_view target_device_id,
                                            int64_t now_ms);

  /**
   * @brief Generates single-use TOTP recovery codes, persists Argon2id hashes, and returns plaintext once.
   *
   * Replaces any previously unconsumed recovery codes for @p user_id. The returned
   * plaintext codes are never persisted and must be presented to the user immediately.
   *
   * @param user_id  Target user identifier (`u_<uuidv7>`).
   * @param count    Number of recovery codes to generate (defaults to 8).
   * @return Vector of plaintext recovery codes on success, or a storage error status.
   */
  storage::StorageResult<std::vector<std::string>> provision_totp_recovery_codes(
      std::string_view user_id,
      size_t count = 8);

  /**
   * @brief Changes an authenticated registered user's password after verifying current credentials.
   *
   * Enforces Argon2id verification of @p current_password, minimum new password length (>= 8),
   * and RFC 6238 TOTP verification when 2FA is enabled on the account.
   *
   * @param user_id           Authenticated registered user ID (`u_<uuidv7>`).
   * @param current_password  Existing plaintext password for verification.
   * @param new_password      Replacement plaintext password (minimum 8 bytes).
   * @param totp_code         6-digit TOTP code (required when `totp_enabled == true`).
   * @param now_ms            Current UTC timestamp in milliseconds.
   * @return `StorageStatus::success()` on update, or an auth/validation error.
   */
  storage::StorageStatus change_user_password(std::string_view user_id,
                                              std::string_view current_password,
                                              std::string_view new_password,
                                              std::string_view totp_code,
                                              int64_t now_ms);

  /**
   * @brief Result of issuing a new registration invite token (plaintext shown once).
   */
  struct IssuedInviteToken {
    storage::InviteTokenRecord record;  ///< Persisted invite metadata (stores SHA-256 hash only).
    std::string plaintext_token;        ///< High-entropy `tnk_inv_<32-hex>` token returned once.
  };

  /**
   * @brief Generates a high-entropy invite token, persists its SHA-256 hash, and returns plaintext once.
   */
  storage::StorageResult<IssuedInviteToken> issue_invite_token(
      std::string_view created_by,
      uint32_t max_uses,
      uint32_t ttl_sec,
      std::string_view note,
      int64_t now_ms);

  /**
   * @brief Self-registers a new user + initial device using an admin-issued invite token.
   *
   * Validates username format/availability and password strength BEFORE atomically
   * consuming the invite token so invalid input or duplicate usernames never burn a
   * single-use invite.
   */
  storage::StorageResult<AuthenticatedPrincipal> register_user_with_invite(
      std::string_view invite_token,
      std::string_view username,
      std::string_view password,
      std::string_view device_name,
      const std::array<uint8_t, 32>& device_sign_pub,
      const std::array<uint8_t, 32>& device_dh_pub,
      int64_t now_ms,
      std::string* out_invite_id = nullptr);

  /**
   * @brief Mints a single-use RAM-only session resume token bound to `(user_id, device_id)`.
   *
   * Allows TOTP-enabled clients to auto-reconnect after transient network drops without
   * caching plaintext passwords or replaying expired/used 6-digit TOTP codes.
   */
  std::string issue_resume_token(std::string_view user_id,
                                 std::string_view device_id,
                                 int64_t now_ms,
                                 int64_t ttl_ms = 86'400'000LL);

  /**
   * @brief Atomically verifies and consumes a single-use session resume token.
   *
   * Re-checks that the user account is still `active` and that @p device_id is still enrolled
   * and unrevoked before returning the authenticated principal.
   */
  storage::StorageResult<AuthenticatedPrincipal> authenticate_with_resume_token(
      std::string_view username,
      std::string_view device_id,
      std::string_view resume_token,
      int64_t now_ms);

  /// @brief Immediately purges all RAM-only resume tokens bound to @p device_id.
  void revoke_resume_tokens_for_device(std::string_view device_id);

  /// @brief Immediately purges all RAM-only resume tokens bound to @p user_id.
  void revoke_resume_tokens_for_user(std::string_view user_id);

  /**
   * @brief Result of step 1 (`begin_totp_setup`) held in RAM until confirmed or expired.
   */
  struct BeginTotpSetupResult {
    std::string secret_base32;  ///< Unpadded RFC 4648 Base32 shared secret.
    std::string otpauth_uri;    ///< Standard `otpauth://totp/...` provisioning URI.
    int64_t expires_at_ms = 0;  ///< Expiration deadline (UTC epoch ms; 5-minute TTL).
  };

  /**
   * @brief Result of step 2 (`confirm_totp_setup`) after atomic DB activation.
   */
  struct ConfirmTotpSetupResult {
    bool was_rotation = false;                 ///< True if replacing an existing TOTP secret.
    std::vector<std::string> recovery_codes;   ///< Fresh single-use recovery codes shown once.
  };

  /**
   * @brief Step 1 of two-step TOTP enrollment or secret rotation (RAM-only pending secret, 5-min TTL).
   *
   * Verifies @p current_password (and @p current_totp_code when TOTP is already enabled) without
   * mutating the database. The user's existing TOTP state remains untouched until `confirm_totp_setup()`.
   */
  storage::StorageResult<BeginTotpSetupResult> begin_totp_setup(
      std::string_view user_id,
      std::string_view current_password,
      std::string_view current_totp_code,
      std::string_view issuer,
      int64_t now_ms,
      int64_t ttl_ms = 300'000LL);

  /**
   * @brief Step 2 of two-step TOTP enrollment/rotation: verifies 6-digit code against pending secret,
   *        atomically commits encrypted secret + fresh recovery codes, and invalidates all resume tokens.
   */
  storage::StorageResult<ConfirmTotpSetupResult> confirm_totp_setup(
      std::string_view user_id,
      std::string_view new_totp_code,
      int64_t now_ms,
      size_t recovery_code_count = 8);

  /**
   * @brief Disables TOTP 2FA after verifying password and current TOTP/recovery code, atomically
   *        zeroing `totp_enabled`, `totp_secret_enc`, `totp_last_step`, `recovery_codes_hash_json`,
   *        and revoking all session resume tokens for @p user_id.
   */
  storage::StorageStatus disable_totp(std::string_view user_id,
                                      std::string_view current_password,
                                      std::string_view totp_or_recovery_code,
                                      int64_t now_ms);

  /**
   * @brief Regenerates single-use recovery codes for an account with `totp_enabled == true`.
   */
  storage::StorageResult<std::vector<std::string>> regenerate_recovery_codes(
      std::string_view user_id,
      std::string_view current_password,
      std::string_view totp_code,
      int64_t now_ms,
      size_t count = 8);

  /**
   * @brief Step 1 result of GPG Proof-of-Possession binding/rotation challenge.
   */
  struct BeginGpgBindResult {
    std::string nonce;           ///< Random 128-bit hex challenge nonce.
    std::string challenge_text;  ///< Canonical UTF-8 challenge to detach-sign with GPG private key.
    int64_t expires_at_ms = 0;   ///< Challenge deadline (UTC epoch ms; 5-minute TTL).
  };

  /**
   * @brief Step 1 of GPG public key bind/rotation: verifies password + TOTP and issues a one-time
   *        RAM-only Proof-of-Possession challenge bound to `user_id` and `nonce`.
   */
  storage::StorageResult<BeginGpgBindResult> begin_gpg_key_bind(
      std::string_view user_id,
      std::string_view current_password,
      std::string_view totp_code,
      int64_t now_ms,
      int64_t ttl_ms = 300'000LL);

  /**
   * @brief Step 2 of GPG public key bind/rotation: inspects armored public key (single valid primary
   *        key matching declared fingerprint), verifies detached PoP signature over the challenge,
   *        optionally verifies an old-key handover signature (`GPG-4`), retires any previous active
   *        key in `user_gpg_keys`, and activates the new key.
   */
  storage::StorageResult<storage::UserGpgKeyRecord> commit_gpg_key_bind(
      std::string_view user_id,
      std::string_view declared_fingerprint,
      std::string_view public_key_armored,
      std::string_view pop_armored_signature,
      int64_t now_ms,
      std::string_view old_key_handover_signature = {});

  /**
   * @brief Verifies and persists a same-account device cross-signature endorsement (`KEY-2`).
   *
   * Requires both @p endorser_device_id and @p target_device_id to be distinct active
   * (non-revoked) devices owned by @p user_id and verifies @p endorsement_sig under
   * the endorser's registered Ed25519 signing public key.
   */
  storage::StorageStatus endorse_own_device(std::string_view user_id,
                                            std::string_view endorser_device_id,
                                            std::string_view target_device_id,
                                            std::span<const uint8_t> endorsement_sig,
                                            int64_t endorsed_at_ms);

  /**
   * @brief Explicitly revokes a user's active or retired hosted GPG public key after verifying
   *        password + TOTP. Clears `users.gpg_*` if the revoked key was active.
   */
  storage::StorageStatus revoke_gpg_key(std::string_view user_id,
                                        std::string_view fingerprint,
                                        std::string_view current_password,
                                        std::string_view totp_code,
                                        int64_t now_ms);

  /**
   * @brief Lists all hosted GPG keys (`active`, `retired`, `revoked`) for @p user_id or @p username.
   */
  storage::StorageResult<std::pair<std::string, std::vector<storage::UserGpgKeyRecord>>>
  list_user_gpg_keys(std::string_view user_id, std::string_view username = {});

 private:
  /// RAM-only single-use reconnect token record keyed by SHA-256 hex digest of the raw token.
  struct ResumeTokenEntry {
    std::string user_id;      ///< Bound registered user ID (`u_<uuidv7>`).
    std::string device_id;    ///< Bound enrolled device ID (`d_<uuidv7>`).
    int64_t expires_at_ms = 0;///< Token expiration deadline in UTC epoch ms.
  };

  /// RAM-only two-step TOTP enrollment/rotation state held between `begin_totp_setup` and `confirm_totp_setup`.
  struct PendingTotpSetupEntry {
    std::vector<uint8_t> raw_secret; ///< Ephemeral 160-bit TOTP shared secret (zeroized on confirm/replace).
    int64_t expires_at_ms = 0;       ///< Pending enrollment expiration deadline (default 5 min).
    bool was_rotation = false;       ///< True if user already had TOTP enabled when step 1 started.
  };

  /// RAM-only one-time GPG Proof-of-Possession challenge held between `begin_gpg_key_bind` and `commit_gpg_key_bind`.
  struct PendingGpgBindEntry {
    std::string nonce;          ///< Random 128-bit hex challenge nonce.
    std::string challenge_text; ///< Exact canonical text the user must detach-sign with their GPG key.
    int64_t expires_at_ms = 0;  ///< Challenge expiration deadline (default 5 min).
  };

  /// @brief Shared atomic verifier for 6-digit TOTP or single-use recovery codes (replay-safe).
  storage::StorageStatus verify_totp_or_recovery_atomic(const storage::UserRecord& user,
                                                        std::string_view totp_code,
                                                        int64_t now_ms,
                                                        bool allow_recovery_code = true);

  storage::ITrackAStore& store_;                     ///< Track A repository for user, device, recovery code, and lease persistence.
  std::optional<std::array<uint8_t, 32>> totp_kek_;  ///< Optional 256-bit KEK for encrypting/decrypting at-rest TOTP secrets.
  bool require_totp_kek_ = false;                    ///< When true, refuses silent plaintext TOTP secret writes.
  std::mutex resume_tokens_mutex_;                   ///< Protects `resume_tokens_`.
  std::unordered_map<std::string, ResumeTokenEntry> resume_tokens_;        ///< Map: SHA-256(raw_token) -> RAM resume entry.
  std::mutex pending_totp_mutex_;                    ///< Protects `pending_totp_setups_`.
  std::unordered_map<std::string, PendingTotpSetupEntry> pending_totp_setups_; ///< Map: user_id -> pending 2-step TOTP secret.
  std::mutex pending_gpg_mutex_;                     ///< Protects `pending_gpg_challenges_`.
  std::unordered_map<std::string, PendingGpgBindEntry> pending_gpg_challenges_;///< Map: user_id -> pending GPG PoP challenge.
};

}  // namespace teleneko::server::auth
