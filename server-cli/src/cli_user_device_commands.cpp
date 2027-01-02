/**
 * @file cli_user_device_commands.cpp
 * @brief Administrative CLI handlers for `user` and `device` command trees.
 *
 * Security & lifecycle invariants:
 * - **No hard user deletion**: Registered accounts transition across lifecycle
 *   states (`active | disabled | locked`) via `user set-status` so message
 *   attribution, foreign-key references, and tamper-evident `audit_logs` remain
 *   intact permanently.
 * - **TOTP secret protection at rest**: When `--totp-kek-file` is supplied,
 *   TOTP secrets are sealed with `TKT1` AEAD bound to `user_id`; when
 *   `--require-totp-kek` is set, plaintext secret writes are refused.
 *   `user totp-rotate-kek` performs an all-or-nothing two-phase re-encryption
 *   across all TOTP-enabled users before committing any DB writes.
 * - **Hosted OpenPGP key lifecycle**: `user gpg list` / `user gpg revoke`
 *   inspect and revoke 40-hex v4 fingerprints, clearing the active profile key
 *   on `users` if the revoked fingerprint was currently active.
 * - **Revocation + online session invalidation (`BD-1` & `BD-3`)**: Disabling/
 *   locking a user or revoking one/all devices rotates active Track A chat
 *   epochs (on device revocation) and invokes `notify_control_plane_invalidate_session()`
 *   when `--control-url` is configured to evict live daemon sessions immediately.
 */

#include "cli_admin_commands.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace teleneko::cli {

namespace {

using shared::crypto::Ed25519KeyPair;
using shared::crypto::TotpAuthenticator;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

/**
 * @brief Resolves a canonical `u_<uuidv7>` from either explicit `user_id` or a
 *        `username` lookup in Track A storage.
 */
std::string resolve_user_id_unlocked(server::storage::ITrackAStore& store,
                                     std::string_view user_id,
                                     std::string_view username,
                                     std::string* err_out) {
  if (!user_id.empty()) {
    return std::string(user_id);
  }
  if (username.empty()) {
    if (err_out) *err_out = "--user-id or --username is required";
    return {};
  }
  const auto res = store.find_user_by_username(username);
  if (!res.ok()) {
    if (err_out) *err_out = "user not found: " + std::string(username);
    return {};
  }
  return res.value->user_id;
}

}  // namespace

CliExitCode run_cmd_user_create(const UserCreateOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  if (opts.username.empty() || opts.password.empty()) {
    err << style.err_tag() << "--username and --password are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  // Hash the account password with Argon2id before persisting any user record.
  const auto pw_hash = TotpAuthenticator::hash_secret_argon2id(opts.password);
  if (!pw_hash.has_value()) {
    err << style.err_tag() << "failed to hash password with Argon2id\n";
    return CliExitCode::RuntimeError;
  }

  const auto id_kp = Ed25519KeyPair::generate();
  const int64_t now = current_utc_ms();

  server::storage::UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = opts.username;
  u.password_hash = *pw_hash;
  u.identity_ed25519_pub = id_kp.public_key;
  u.totp_enabled = opts.enable_totp;
  u.status = "active";
  u.created_at_ms = now;

  // Provision optional TOTP 2FA secret, encrypting at rest under `totp_kek_file` (`TKT1`)
  // when configured and refusing plaintext writes if `--require-totp-kek` is active.
  std::string totp_secret_hex;
  std::string totp_secret_base32;
  std::string totp_otpauth_uri;
  if (opts.enable_totp) {
    auto sec = TotpAuthenticator::generate_secret();
    totp_secret_hex = bytes_to_hex(sec.span());
    totp_secret_base32 = TotpAuthenticator::base32_encode(sec.span());
    totp_otpauth_uri = TotpAuthenticator::build_otpauth_uri("Teleneko", u.username, sec.span());
    if (!opts.conn.totp_kek_file.empty()) {
      if (!std::filesystem::exists(opts.conn.totp_kek_file)) {
        err << style.err_tag() << "TOTP KEK file does not exist: "
            << opts.conn.totp_kek_file.string() << "\n";
        return CliExitCode::RuntimeError;
      }
      const auto kek_raw = hex_to_secure_bytes(load_text_file(opts.conn.totp_kek_file));
      if (!kek_raw.has_value() || kek_raw->size() != TotpAuthenticator::kTotpKekBytes) {
        err << style.err_tag() << "invalid 32-byte hex TOTP KEK file: "
            << opts.conn.totp_kek_file.string() << "\n";
        return CliExitCode::RuntimeError;
      }
      const auto enc = TotpAuthenticator::encrypt_totp_secret(sec.span(), kek_raw->span(), u.user_id);
      if (!enc.has_value()) {
        err << style.err_tag() << "failed to encrypt TOTP secret with KEK\n";
        return CliExitCode::RuntimeError;
      }
      u.totp_secret_enc = *enc;
    } else if (opts.conn.require_totp_kek) {
      err << style.err_tag()
          << "TOTP KEK is required (--require-totp-kek / TELENEKO_REQUIRE_TOTP_KEK); "
             "refusing to write unencrypted TOTP secret\n";
      return CliExitCode::InvalidArguments;
    } else {
      u.totp_secret_enc.assign(sec.span().begin(), sec.span().end());
    }
  }

  if (auto st = store->create_user(u); !st.ok()) {
    err << style.err_tag() << "create user failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_CREATED", std::nullopt, u.user_id,
      nlohmann::json{{"username", u.username}, {"totp_enabled", u.totp_enabled}}.dump(), now);

  std::vector<std::string> recovery_codes;
  if (opts.enable_totp && opts.recovery_code_count > 0) {
    server::auth::AuthenticationService auth(*store);
    auto rc = auth.provision_totp_recovery_codes(u.user_id, opts.recovery_code_count);
    if (!rc.ok()) {
      err << style.err_tag() << "failed to provision recovery codes: " << rc.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    recovery_codes = std::move(*rc.value);
  }

  if (style.json_output) {
    nlohmann::json j = {
        {"user_id", u.user_id},
        {"username", u.username},
        {"status", u.status},
        {"totp_enabled", u.totp_enabled},
        {"created_at_ms", u.created_at_ms},
    };
    if (opts.enable_totp) {
      j["totp_secret_hex"] = totp_secret_hex;
      j["totp_secret_base32"] = totp_secret_base32;
      j["otpauth_uri"] = totp_otpauth_uri;
      j["recovery_codes"] = recovery_codes;
    }
    out << j.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Created user " << u.username << " (" << u.user_id << ")\n";
    if (opts.enable_totp) {
      out << style.warn_tag() << "TOTP secret (base32, save once): " << totp_secret_base32 << "\n";
      out << style.warn_tag() << "TOTP otpauth URI: " << totp_otpauth_uri << "\n";
      out << style.warn_tag() << "TOTP secret (hex, save once): " << totp_secret_hex << "\n";
      out << style.warn_tag() << "Single-use recovery codes (" << recovery_codes.size() << "):\n";
      for (const auto& c : recovery_codes) {
        out << "  " << c << "\n";
      }
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_list(const UserListOptions& opts,
                              const OutputStyle& style,
                              std::ostream& out,
                              std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto res = store->list_users(opts.limit);
  if (!res.ok()) {
    err << style.err_tag() << "list users failed: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& u : *res.value) {
      arr.push_back({
          {"user_id", u.user_id},
          {"username", u.username},
          {"status", u.status},
          {"dm_policy", u.dm_policy},
          {"totp_enabled", u.totp_enabled},
          {"created_at_ms", u.created_at_ms},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "USER_ID\tUSERNAME\tSTATUS\tDM_POLICY\tTOTP\tCREATED_AT_MS\n";
    for (const auto& u : *res.value) {
      out << u.user_id << "\t" << u.username << "\t" << u.status << "\t" << u.dm_policy << "\t"
          << (u.totp_enabled ? "on" : "off") << "\t" << u.created_at_ms << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_info(const UserInfoOptions& opts,
                              const OutputStyle& style,
                              std::ostream& out,
                              std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  std::string resolve_err;
  const std::string uid = resolve_user_id_unlocked(*store, opts.user_id, opts.username, &resolve_err);
  if (uid.empty()) {
    err << style.err_tag() << resolve_err << "\n";
    return opts.user_id.empty() && opts.username.empty() ? CliExitCode::InvalidArguments
                                                         : CliExitCode::RuntimeError;
  }

  const auto res = store->find_user_by_id(uid);
  if (!res.ok()) {
    err << style.err_tag() << "user not found: " << uid << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto& u = *res.value;
  size_t remaining_codes = 0;
  try {
    auto parsed = nlohmann::json::parse(u.recovery_codes_hash_json);
    if (parsed.is_array()) remaining_codes = parsed.size();
  } catch (...) {
  }

  if (style.json_output) {
    nlohmann::json j = {
        {"user_id", u.user_id},
        {"username", u.username},
        {"display_name", u.display_name},
        {"avatar_sha256", u.avatar_sha256},
        {"bio", u.bio},
        {"gpg_key_fingerprint", u.gpg_key_fingerprint},
        {"has_gpg_public_key", !u.gpg_public_key_armored.empty()},
        {"dm_policy", u.dm_policy},
        {"status", u.status},
        {"totp_enabled", u.totp_enabled},
        {"remaining_recovery_codes", remaining_codes},
        {"identity_ed25519_pub", bytes_to_hex(u.identity_ed25519_pub)},
        {"created_at_ms", u.created_at_ms},
    };
    out << j.dump(2) << "\n";
  } else {
    out << "user_id: " << u.user_id << "\n"
        << "username: " << u.username << "\n"
        << "display_name: " << u.display_name << "\n"
        << "avatar_sha256: " << u.avatar_sha256 << "\n"
        << "bio: " << u.bio << "\n"
        << "gpg_key_fingerprint: " << u.gpg_key_fingerprint << "\n"
        << "has_gpg_public_key: " << (!u.gpg_public_key_armored.empty() ? "true" : "false") << "\n"
        << "dm_policy: " << u.dm_policy << "\n"
        << "status: " << u.status << "\n"
        << "totp_enabled: " << (u.totp_enabled ? "true" : "false") << "\n"
        << "remaining_recovery_codes: " << remaining_codes << "\n"
        << "identity_ed25519_pub: " << bytes_to_hex(u.identity_ed25519_pub) << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_set_status(const UserSetStatusOptions& opts,
                                    const OutputStyle& style,
                                    std::ostream& out,
                                    std::ostream& err) {
  // Account lifecycle transitions only (`active | disabled | locked`); hard user deletion
  // is intentionally unsupported to preserve audit attribution and referential integrity.
  if (opts.user_id.empty() ||
      (opts.status != "active" && opts.status != "disabled" && opts.status != "locked")) {
    err << style.err_tag() << "--user-id and --status (active|disabled|locked) are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto st = store->update_user_status(opts.user_id, opts.status);
  if (!st.ok()) {
    err << style.err_tag() << "update user status failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_STATUS_UPDATED", std::nullopt, opts.user_id,
      nlohmann::json{{"status", opts.status}}.dump(), now);

  // BD-1 online invalidation: when suspending/locking an account, evict all active
  // live sessions immediately if `--control-url` points to a running daemon.
  size_t invalidated_sessions = 0;
  if (opts.status != "active" && !opts.conn.control_url.empty()) {
    std::string ctrl_err;
    if (!notify_control_plane_invalidate_session(
            opts.conn, opts.user_id, "", &invalidated_sessions, &ctrl_err)) {
      err << style.err_tag() << "live session invalidation failed: " << ctrl_err << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"status", opts.status},
                          {"invalidated_sessions", invalidated_sessions}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated user " << opts.user_id << " status -> " << opts.status;
    if (!opts.conn.control_url.empty() && opts.status != "active") {
      out << " (invalidated " << invalidated_sessions << " live session(s))";
    }
    out << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_set_dm_policy(const UserSetDmPolicyOptions& opts,
                                       const OutputStyle& style,
                                       std::ostream& out,
                                       std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.user_id, EntityPrefix::User).has_value() ||
      !server::track_a::TrackAChatService::is_valid_dm_policy(opts.dm_policy)) {
    err << style.err_tag()
        << "--user-id (u_<uuidv7>) and --policy (everyone|shared_chat_only|nobody) are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService svc(*store, shared::crypto::Ed25519KeyPair::generate());
  const auto res = svc.set_user_dm_policy(opts.user_id, opts.dm_policy, opts.operator_id, "cli",
                                          current_utc_ms());
  if (!res.ok()) {
    err << style.err_tag() << "update user dm_policy failed: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json j = {
        {"user_id", res.value->user_id},
        {"dm_policy", res.value->dm_policy},
    };
    out << j.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Updated user " << res.value->user_id << " dm_policy -> "
        << res.value->dm_policy << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_reset_password(const UserResetPasswordOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.user_id, EntityPrefix::User).has_value()) {
    err << style.err_tag() << "invalid --user-id (expected u_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.new_password.size() < 8) {
    err << style.err_tag() << "--password must be at least 8 bytes\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto existing = store->find_user_by_id(opts.user_id);
  if (!existing.ok()) {
    err << style.err_tag() << "user not found: " << opts.user_id << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto hash = shared::crypto::TotpAuthenticator::hash_secret_argon2id(opts.new_password);
  if (!hash.has_value()) {
    err << style.err_tag() << "Argon2id password hashing failed\n";
    return CliExitCode::RuntimeError;
  }
  if (auto st = store->update_user_password_hash(opts.user_id, *hash); !st.ok()) {
    err << style.err_tag() << "password reset failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_PASSWORD_RESET", std::nullopt, opts.user_id,
      nlohmann::json{{"username", existing.value->username}}.dump(), now);

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"username", existing.value->username},
                          {"password_reset", true},
                          {"updated_at_ms", now}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Reset password for user " << existing.value->username << " ("
        << opts.user_id << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_reset_recovery_codes(const UserResetRecoveryCodesOptions& opts,
                                              const OutputStyle& style,
                                              std::ostream& out,
                                              std::ostream& err) {
  if (opts.user_id.empty() || opts.count == 0) {
    err << style.err_tag() << "--user-id and --count (>0) are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::auth::AuthenticationService auth(*store);
  const auto res = auth.provision_totp_recovery_codes(opts.user_id, opts.count);
  if (!res.ok()) {
    err << style.err_tag() << "reset recovery codes failed: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_RECOVERY_CODES_RESET", std::nullopt, opts.user_id,
      nlohmann::json{{"count", res.value->size()}}.dump(), now);

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id}, {"recovery_codes", *res.value}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Provisioned " << res.value->size()
        << " single-use recovery codes for " << opts.user_id << ":\n";
    for (const auto& c : *res.value) {
      out << "  " << c << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_totp_disable(const UserTotpDisableOptions& opts,
                                      const OutputStyle& style,
                                      std::ostream& out,
                                      std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.user_id, EntityPrefix::User).has_value()) {
    err << style.err_tag() << "invalid --user-id (expected u_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto existing = store->find_user_by_id(opts.user_id);
  if (!existing.ok()) {
    err << style.err_tag() << "user not found: " << opts.user_id << "\n";
    return CliExitCode::RuntimeError;
  }
  // Atomically zeroize TOTP secret blob, disable 2FA, reset replay step, and clear recovery codes.
  if (auto st = store->update_user_totp_config(opts.user_id, {}, false, 0, "[]"); !st.ok()) {
    err << style.err_tag() << "totp-disable failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_TOTP_DISABLED", std::nullopt, opts.user_id,
      nlohmann::json{{"username", existing.value->username}}.dump(), now);

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"totp_enabled", false},
                          {"updated_at_ms", now}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Disabled TOTP and cleared recovery codes for user "
        << existing.value->username << " (" << opts.user_id << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_totp_rotate_kek(const UserTotpRotateKekOptions& opts,
                                         const OutputStyle& style,
                                         std::ostream& out,
                                         std::ostream& err) {
  if (opts.old_kek_file.empty() || opts.new_kek_file.empty()) {
    err << style.err_tag() << "--old-kek-file and --new-kek-file are required\n";
    return CliExitCode::InvalidArguments;
  }
  const auto old_kek = hex_to_secure_bytes(load_text_file(opts.old_kek_file));
  const auto new_kek = hex_to_secure_bytes(load_text_file(opts.new_kek_file));
  if (!old_kek.has_value() || old_kek->size() != TotpAuthenticator::kTotpKekBytes) {
    err << style.err_tag() << "invalid 32-byte hex --old-kek-file: "
        << opts.old_kek_file.string() << "\n";
    return CliExitCode::RuntimeError;
  }
  if (!new_kek.has_value() || new_kek->size() != TotpAuthenticator::kTotpKekBytes) {
    err << style.err_tag() << "invalid 32-byte hex --new-kek-file: "
        << opts.new_kek_file.string() << "\n";
    return CliExitCode::RuntimeError;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto users_res = store->list_users(100000U);
  if (!users_res.ok()) {
    err << style.err_tag() << "list users failed: " << users_res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Phase 1 (validate & re-wrap all secrets in memory): abort with zero DB writes if any
  // user's TOTP secret cannot be decrypted under `old_kek` or is unencrypted without opt-in.
  struct RewrappedSecret {
    server::storage::UserRecord user;
    std::vector<uint8_t> new_enc;
  };
  std::vector<RewrappedSecret> plan;
  for (const auto& u : *users_res.value) {
    if (!u.totp_enabled || u.totp_secret_enc.empty()) {
      continue;
    }
    std::optional<shared::crypto::SecureByteBuffer> raw_secret;
    if (TotpAuthenticator::is_encrypted_totp_secret(u.totp_secret_enc)) {
      raw_secret = TotpAuthenticator::decrypt_totp_secret(
          u.totp_secret_enc, old_kek->span(), u.user_id);
      if (!raw_secret.has_value()) {
        err << style.err_tag() << "failed to decrypt TOTP secret for user " << u.user_id
            << " with old KEK; aborting rotation with zero changes\n";
        return CliExitCode::RuntimeError;
      }
    } else if (opts.allow_plaintext_migration) {
      shared::crypto::SecureByteBuffer buf(u.totp_secret_enc.size());
      std::copy(u.totp_secret_enc.begin(), u.totp_secret_enc.end(), buf.data());
      raw_secret = std::move(buf);
    } else {
      err << style.err_tag() << "user " << u.user_id
          << " has unencrypted TOTP secret (pass --allow-plaintext-migration to migrate)\n";
      return CliExitCode::RuntimeError;
    }

    const auto reenc = TotpAuthenticator::encrypt_totp_secret(
        raw_secret->span(), new_kek->span(), u.user_id);
    if (!reenc.has_value()) {
      err << style.err_tag() << "failed to re-encrypt TOTP secret for user " << u.user_id << "\n";
      return CliExitCode::RuntimeError;
    }
    plan.push_back(RewrappedSecret{u, *reenc});
  }

  // Phase 2 (commit): persist every re-encrypted `TKT1` secret while preserving
  // existing `totp_last_step` replay watermarks and recovery code hashes.
  uint64_t rotated_count = 0;
  for (const auto& item : plan) {
    const auto st = store->update_user_totp_config(
        item.user.user_id, item.new_enc, item.user.totp_enabled, item.user.totp_last_step,
        item.user.recovery_codes_hash_json);
    if (!st.ok()) {
      err << style.err_tag() << "failed to persist re-encrypted TOTP secret for "
          << item.user.user_id << ": " << st.message << "\n";
      return CliExitCode::RuntimeError;
    }
    ++rotated_count;
  }

  const int64_t now = current_utc_ms();
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_TOTP_KEK_ROTATED", std::nullopt, std::nullopt,
      nlohmann::json{{"rotated_users", rotated_count}}.dump(), now);

  if (style.json_output) {
    out << nlohmann::json{{"rotated_users", rotated_count}, {"updated_at_ms", now}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Rotated TOTP KEK for " << rotated_count << " user(s)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_gpg_list(const UserGpgListOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  std::string resolve_err;
  const std::string uid = resolve_user_id_unlocked(*store, opts.user_id, opts.username, &resolve_err);
  if (uid.empty()) {
    err << style.err_tag() << resolve_err << "\n";
    return opts.user_id.empty() && opts.username.empty() ? CliExitCode::InvalidArguments
                                                         : CliExitCode::RuntimeError;
  }
  const auto keys = store->list_user_gpg_keys(uid);
  if (!keys.ok()) {
    err << style.err_tag() << "list user GPG keys failed: " << keys.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& k : *keys.value) {
      nlohmann::json item = {
          {"user_id", k.user_id},
          {"fingerprint", k.fingerprint},
          {"status", k.status},
          {"created_at_ms", k.created_at_ms},
      };
      if (k.retired_at_ms.has_value()) item["retired_at_ms"] = *k.retired_at_ms;
      else item["retired_at_ms"] = nullptr;
      if (k.revoked_at_ms.has_value()) item["revoked_at_ms"] = *k.revoked_at_ms;
      else item["revoked_at_ms"] = nullptr;
      arr.push_back(std::move(item));
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "FINGERPRINT\tSTATUS\tCREATED_AT_MS\tREVOKED_AT_MS\n";
    for (const auto& k : *keys.value) {
      out << k.fingerprint << "\t" << k.status << "\t" << k.created_at_ms << "\t"
          << (k.revoked_at_ms.has_value() ? std::to_string(*k.revoked_at_ms) : "-") << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_user_gpg_revoke(const UserGpgRevokeOptions& opts,
                                    const OutputStyle& style,
                                    std::ostream& out,
                                    std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.user_id, EntityPrefix::User).has_value() ||
      opts.fingerprint.empty()) {
    err << style.err_tag() << "--user-id (u_<uuidv7>) and --fingerprint are required\n";
    return CliExitCode::InvalidArguments;
  }
  // Normalize OpenPGP v4 fingerprint by stripping visual separators and uppercasing hex.
  std::string norm_fpr;
  norm_fpr.reserve(opts.fingerprint.size());
  for (char c : opts.fingerprint) {
    if (c == ' ' || c == ':' || c == '-') continue;
    if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
      err << style.err_tag() << "invalid hexadecimal OpenPGP --fingerprint\n";
      return CliExitCode::InvalidArguments;
    }
    norm_fpr.push_back(c);
  }
  if (norm_fpr.size() != 40U) {
    err << style.err_tag() << "--fingerprint must be a 40-hex v4 OpenPGP fingerprint\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto existing = store->find_user_gpg_key(opts.user_id, norm_fpr);
  if (!existing.ok()) {
    err << style.err_tag() << "hosted GPG key not found for user: " << norm_fpr << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  if (auto st = store->update_user_gpg_key_status(opts.user_id, norm_fpr, "revoked", now);
      !st.ok()) {
    err << style.err_tag() << "failed to revoke GPG key: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // If this fingerprint is the user's currently active hosted key on `users`, clear it.
  if (const auto user = store->find_user_by_id(opts.user_id);
      user.ok() && user.value->gpg_key_fingerprint == norm_fpr) {
    (void)store->update_user_profile(opts.user_id, user.value->display_name,
                                     user.value->avatar_sha256, user.value->bio, "", "");
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_USER_GPG_REVOKED", std::nullopt, opts.user_id,
      nlohmann::json{{"fingerprint", norm_fpr}}.dump(), now);

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"fingerprint", norm_fpr},
                          {"status", "revoked"},
                          {"revoked_at_ms", now}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Revoked hosted GPG key " << norm_fpr << " for user "
        << opts.user_id << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_device_list(const DeviceListOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  std::string resolve_err;
  const std::string uid = resolve_user_id_unlocked(*store, opts.user_id, opts.username, &resolve_err);
  if (uid.empty()) {
    err << style.err_tag() << resolve_err << "\n";
    return opts.user_id.empty() && opts.username.empty() ? CliExitCode::InvalidArguments
                                                         : CliExitCode::RuntimeError;
  }

  const auto devs = opts.include_revoked ? store->list_all_devices(uid)
                                         : store->list_active_devices(uid);
  if (!devs.ok()) {
    err << style.err_tag() << "list devices failed: " << devs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& d : *devs.value) {
      nlohmann::json item = {
          {"device_id", d.device_id},
          {"user_id", d.user_id},
          {"device_name", d.device_name},
          {"revoked", d.revoked_at_ms.has_value()},
          {"last_seen_ms", d.last_seen_ms},
          {"created_at_ms", d.created_at_ms},
      };
      if (d.revoked_at_ms.has_value()) item["revoked_at_ms"] = *d.revoked_at_ms;
      else item["revoked_at_ms"] = nullptr;
      arr.push_back(std::move(item));
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "DEVICE_ID\tNAME\tSTATUS\tLAST_SEEN_MS\n";
    for (const auto& d : *devs.value) {
      out << d.device_id << "\t" << d.device_name << "\t"
          << (d.revoked_at_ms.has_value() ? "revoked" : "active") << "\t" << d.last_seen_ms << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_device_revoke(const DeviceRevokeOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  if (opts.user_id.empty() || opts.device_id.empty()) {
    err << style.err_tag() << "--user-id and --device-id are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::auth::AuthenticationService auth(*store);
  const auto st = auth.revoke_user_device(opts.user_id, opts.device_id, now);
  if (!st.ok()) {
    err << style.err_tag() << "revoke device failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // BD-3: Immediately rotate current_epoch on all active Track A chats for this user.
  server::track_a::TrackAChatService track_a(*store, Ed25519KeyPair::generate());
  const auto rot = track_a.rotate_epochs_after_device_revocation(opts.user_id, opts.device_id, now);
  const size_t rotated_chats = rot.ok() ? rot.value->size() : 0U;

  (void)track_a.record_audit_event(
      opts.operator_id, "cli", "CLI_DEVICE_REVOKED", std::nullopt, opts.device_id,
      nlohmann::json{{"user_id", opts.user_id}, {"rotated_chats", rotated_chats}}.dump(), now);

  // BD-1 online invalidation: evict live sessions bound to this revoked device immediately.
  size_t invalidated_sessions = 0;
  if (!opts.conn.control_url.empty()) {
    std::string ctrl_err;
    if (!notify_control_plane_invalidate_session(
            opts.conn, opts.user_id, opts.device_id, &invalidated_sessions, &ctrl_err)) {
      err << style.err_tag() << "live session invalidation failed: " << ctrl_err << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"device_id", opts.device_id},
                          {"revoked", true},
                          {"rotated_chats", rotated_chats},
                          {"invalidated_sessions", invalidated_sessions}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Revoked device " << opts.device_id << " for user " << opts.user_id
        << " (rotated " << rotated_chats << " active chat(s)";
    if (!opts.conn.control_url.empty()) {
      out << ", invalidated " << invalidated_sessions << " live session(s)";
    }
    out << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_device_revoke_all(const DeviceRevokeAllOptions& opts,
                                      const OutputStyle& style,
                                      std::ostream& out,
                                      std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.user_id, EntityPrefix::User).has_value()) {
    err << style.err_tag() << "invalid --user-id (expected u_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto existing_user = store->find_user_by_id(opts.user_id);
  if (!existing_user.ok()) {
    err << style.err_tag() << "user not found: " << opts.user_id << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto active_devs = store->list_active_devices(opts.user_id);
  if (!active_devs.ok()) {
    err << style.err_tag() << "list active devices failed: " << active_devs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::auth::AuthenticationService auth(*store);
  server::track_a::TrackAChatService track_a(*store, Ed25519KeyPair::generate());
  std::vector<std::string> revoked_ids;
  size_t rotated_chats = 0;
  for (const auto& d : *active_devs.value) {
    if (auto st = auth.revoke_user_device(opts.user_id, d.device_id, now); !st.ok()) {
      err << style.err_tag() << "failed to revoke device " << d.device_id << ": " << st.message
          << "\n";
      return CliExitCode::RuntimeError;
    }
    revoked_ids.push_back(d.device_id);
  }
  // Rotate active Track A chat epochs once after revoking all active devices (`BD-3`)
  // so revoked devices lose forward key access without redundant per-device epoch bumps.
  if (!revoked_ids.empty()) {
    const auto rot =
        track_a.rotate_epochs_after_device_revocation(opts.user_id, revoked_ids.back(), now);
    rotated_chats = rot.ok() ? rot.value->size() : 0U;
  }

  (void)track_a.record_audit_event(
      opts.operator_id, "cli", "CLI_DEVICE_REVOKE_ALL", std::nullopt, opts.user_id,
      nlohmann::json{{"revoked_count", revoked_ids.size()},
                     {"rotated_chats", rotated_chats}}
          .dump(),
      now);

  // BD-1 online invalidation: pass empty `device_id` to evict every live session for `user_id`.
  size_t invalidated_sessions = 0;
  if (!opts.conn.control_url.empty()) {
    std::string ctrl_err;
    if (!notify_control_plane_invalidate_session(
            opts.conn, opts.user_id, "", &invalidated_sessions, &ctrl_err)) {
      err << style.err_tag() << "live session invalidation failed: " << ctrl_err << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id},
                          {"revoked_count", revoked_ids.size()},
                          {"revoked_device_ids", revoked_ids},
                          {"rotated_chats", rotated_chats},
                          {"invalidated_sessions", invalidated_sessions}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Revoked " << revoked_ids.size() << " active device(s) for user "
        << opts.user_id << " (rotated " << rotated_chats << " active chat(s))\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli