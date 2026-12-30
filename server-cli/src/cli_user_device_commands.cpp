/**
 * @file cli_user_device_commands.cpp
 * @brief Administrative CLI handlers for user and device command trees.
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
using shared::identity::ChatRole;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::identity::default_permission_mask;
using shared::identity::role_to_string;
using server::storage::ChatMemberRecord;
using server::storage::ChatRecord;
using server::storage::UserRecord;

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

  std::string totp_secret_hex;
  if (opts.enable_totp) {
    auto sec = TotpAuthenticator::generate_secret();
    totp_secret_hex = bytes_to_hex(sec.span());
    if (!opts.conn.totp_kek_file.empty() && std::filesystem::exists(opts.conn.totp_kek_file)) {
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
    } else {
      u.totp_secret_enc.assign(sec.span().begin(), sec.span().end());
    }
  }

  if (auto st = store->create_user(u); !st.ok()) {
    err << style.err_tag() << "create user failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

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
      j["recovery_codes"] = recovery_codes;
    }
    out << j.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Created user " << u.username << " (" << u.user_id << ")\n";
    if (opts.enable_totp) {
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
  if (opts.user_id.empty() || (opts.status != "active" && opts.status != "disabled")) {
    err << style.err_tag() << "--user-id and --status (active|disabled) are required\n";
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

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id}, {"status", opts.status}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Updated user " << opts.user_id << " status -> " << opts.status << "\n";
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
  const auto res = svc.set_user_dm_policy(opts.user_id, opts.dm_policy, "cli_admin", "cli",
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

  const auto devs = store->list_active_devices(uid);
  if (!devs.ok()) {
    err << style.err_tag() << "list devices failed: " << devs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& d : *devs.value) {
      arr.push_back({
          {"device_id", d.device_id},
          {"user_id", d.user_id},
          {"device_name", d.device_name},
          {"last_seen_ms", d.last_seen_ms},
          {"created_at_ms", d.created_at_ms},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "DEVICE_ID\tNAME\tLAST_SEEN_MS\n";
    for (const auto& d : *devs.value) {
      out << d.device_id << "\t" << d.device_name << "\t" << d.last_seen_ms << "\n";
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

  server::auth::AuthenticationService auth(*store);
  const auto st = auth.revoke_user_device(opts.user_id, opts.device_id, current_utc_ms());
  if (!st.ok()) {
    err << style.err_tag() << "revoke device failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"user_id", opts.user_id}, {"device_id", opts.device_id}, {"revoked", true}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Revoked device " << opts.device_id << " for user " << opts.user_id << "\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli