/**
 * @file cli_admin_commands.cpp
 * @brief Implementation of administrative `user`, `device`, `chat` (Track A),
 *        `policy`, and `audit` CLI command handlers.
 */

#include "cli_admin_commands.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <nlohmann/json.hpp>

#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/audit_subkey_deriver.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::cli {

namespace {

using shared::crypto::Ed25519KeyPair;
using shared::crypto::TotpAuthenticator;
using shared::identity::ChatRole;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::identity::default_permission_mask;
using shared::identity::role_to_string;

/** @brief Returns `true` if `id` is a Track B secret session ID (`s_<uuidv7>`). */
bool is_track_b_id(std::string_view id) {
  return id.rfind("s_", 0) == 0 ||
         PrefixedUuidV7::parse_expecting(id, EntityPrefix::SecretB).has_value();
}

/**
 * @brief Enforces Track A/B isolation for CLI chat commands.
 *
 * Returns `PolicyOrTrackViolation` for Track B (`s_*`) IDs and
 * `InvalidArguments` for malformed non-`c_<uuidv7>` IDs.
 */
CliExitCode reject_if_not_track_a_chat(std::string_view chat_id,
                                       const OutputStyle& style,
                                       std::ostream& err) {
  if (is_track_b_id(chat_id)) {
    err << style.err_tag() << "Track B sessions (s_*) are RAM-only and cannot be managed via CLI\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    err << style.err_tag() << "invalid Track A chat_id (expected c_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  return CliExitCode::Ok;
}

/**
 * @brief Resolves a canonical `user_id` from either an explicit `--user-id`
 *        or a `--username` lookup against `store`.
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
          {"totp_enabled", u.totp_enabled},
          {"created_at_ms", u.created_at_ms},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "USER_ID\tUSERNAME\tSTATUS\tTOTP\tCREATED_AT_MS\n";
    for (const auto& u : *res.value) {
      out << u.user_id << "\t" << u.username << "\t" << u.status << "\t"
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

CliExitCode run_cmd_chat_create(const ChatCreateOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  if (opts.title.empty()) {
    err << style.err_tag() << "--title is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.chat_type != "direct" && opts.chat_type != "group" &&
      opts.chat_type != "public_channel" && opts.chat_type != "private_room") {
    err << style.err_tag() << "invalid --type (expected direct|group|public_channel|private_room)\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now = current_utc_ms();
  server::storage::ChatRecord chat;
  chat.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  chat.chat_type = opts.chat_type;
  chat.title = opts.title;
  chat.current_epoch = 1;
  chat.retention_days_override = opts.retention_days_override;
  chat.created_at_ms = now;

  if (auto st = store->create_chat(chat); !st.ok()) {
    err << style.err_tag() << "create chat failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (!opts.owner_user_id.empty()) {
    if (!PrefixedUuidV7::parse_expecting(opts.owner_user_id, EntityPrefix::User).has_value()) {
      err << style.err_tag() << "invalid --owner (expected u_<uuidv7>)\n";
      return CliExitCode::InvalidArguments;
    }
    server::storage::ChatMemberRecord owner;
    owner.chat_id = chat.chat_id;
    owner.principal_id = opts.owner_user_id;
    owner.role = ChatRole::Owner;
    owner.permission_mask = default_permission_mask(ChatRole::Owner);
    owner.joined_epoch = 1;
    owner.join_state = "active";
    owner.updated_at_ms = now;
    if (auto st = store->upsert_chat_member(owner); !st.ok()) {
      err << style.err_tag() << "failed to add owner member: " << st.message << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    nlohmann::json j = {
        {"chat_id", chat.chat_id},
        {"chat_type", chat.chat_type},
        {"title", chat.title},
        {"current_epoch", chat.current_epoch},
        {"created_at_ms", chat.created_at_ms},
    };
    if (chat.retention_days_override.has_value()) {
      j["retention_days_override"] = *chat.retention_days_override;
    }
    out << j.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Created Track A chat " << chat.chat_id << " (" << chat.title << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_list(const ChatListOptions& opts,
                              const OutputStyle& style,
                              std::ostream& out,
                              std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto chats = store->list_all_chats(opts.limit);
  if (!chats.ok()) {
    err << style.err_tag() << "list chats failed: " << chats.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& c : *chats.value) {
      nlohmann::json item{
          {"chat_id", c.chat_id},
          {"chat_type", c.chat_type},
          {"title", c.title},
          {"current_epoch", c.current_epoch},
          {"slow_mode_max_msgs_per_min", c.slow_mode_max_msgs_per_min},
          {"created_at_ms", c.created_at_ms},
      };
      if (c.retention_days_override.has_value()) {
        item["retention_days_override"] = *c.retention_days_override;
      } else {
        item["retention_days_override"] = nullptr;
      }
      arr.push_back(std::move(item));
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "CHAT_ID\tTYPE\tEPOCH\tSLOW_MODE\tTITLE\n";
    for (const auto& c : *chats.value) {
      out << c.chat_id << "\t" << c.chat_type << "\t" << c.current_epoch << "\t"
          << c.slow_mode_max_msgs_per_min << "\t" << c.title << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_info(const ChatInfoOptions& opts,
                              const OutputStyle& style,
                              std::ostream& out,
                              std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto res = store->find_chat(opts.chat_id);
  if (!res.ok()) {
    err << style.err_tag() << "chat not found: " << opts.chat_id << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto& c = *res.value;
  if (style.json_output) {
    nlohmann::json j = {
        {"chat_id", c.chat_id},
        {"chat_type", c.chat_type},
        {"title", c.title},
        {"current_epoch", c.current_epoch},
        {"slow_mode_max_msgs_per_min", c.slow_mode_max_msgs_per_min},
        {"created_at_ms", c.created_at_ms},
    };
    if (c.retention_days_override.has_value()) {
      j["retention_days_override"] = *c.retention_days_override;
    } else {
      j["retention_days_override"] = nullptr;
    }
    out << j.dump(2) << "\n";
  } else {
    out << "chat_id: " << c.chat_id << "\n"
        << "chat_type: " << c.chat_type << "\n"
        << "title: " << c.title << "\n"
        << "current_epoch: " << c.current_epoch << "\n"
        << "slow_mode_max_msgs_per_min: " << c.slow_mode_max_msgs_per_min << "\n"
        << "retention_days_override: "
        << (c.retention_days_override.has_value() ? std::to_string(*c.retention_days_override) : "default")
        << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_members(const ChatMembersOptions& opts,
                                 const OutputStyle& style,
                                 std::ostream& out,
                                 std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto res = store->list_active_chat_members(opts.chat_id);
  if (!res.ok()) {
    err << style.err_tag() << "list members failed: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& m : *res.value) {
      arr.push_back({
          {"principal_id", m.principal_id},
          {"role", std::string(role_to_string(m.role))},
          {"permission_mask", m.permission_mask},
          {"joined_epoch", m.joined_epoch},
          {"join_state", m.join_state},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "PRINCIPAL_ID\tROLE\tJOINED_EPOCH\tSTATE\n";
    for (const auto& m : *res.value) {
      out << m.principal_id << "\t" << role_to_string(m.role) << "\t" << m.joined_epoch << "\t"
          << m.join_state << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_add_member(const ChatAddMemberOptions& opts,
                                    const OutputStyle& style,
                                    std::ostream& out,
                                    std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  const auto role = parse_chat_role(opts.role);
  if (!role.has_value()) {
    err << style.err_tag() << "invalid --role (expected owner|admin|moderator|member|guest)\n";
    return CliExitCode::InvalidArguments;
  }
  const auto parsed_p = PrefixedUuidV7::parse(opts.principal_id);
  if (!parsed_p.has_value() || (!parsed_p->is_registered_user() && !parsed_p->is_guest())) {
    err << style.err_tag() << "invalid --principal-id (expected u_<uuidv7> or g_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  // Enforce guest RBAC boundary: guest principals (g_*) may never hold elevated roles.
  if (parsed_p->is_guest() && *role != ChatRole::Guest) {
    err << style.err_tag() << "guests can only be assigned the 'guest' role\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto chat = store->find_chat(opts.chat_id);
  if (!chat.ok()) {
    err << style.err_tag() << "chat not found: " << opts.chat_id << "\n";
    return CliExitCode::RuntimeError;
  }

  server::storage::ChatMemberRecord m;
  m.chat_id = opts.chat_id;
  m.principal_id = opts.principal_id;
  m.role = *role;
  m.permission_mask = default_permission_mask(*role);
  m.joined_epoch = chat.value->current_epoch;
  m.join_state = "active";
  m.updated_at_ms = current_utc_ms();

  if (auto st = store->upsert_chat_member(m); !st.ok()) {
    err << style.err_tag() << "add member failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", m.chat_id},
                          {"principal_id", m.principal_id},
                          {"role", std::string(role_to_string(m.role))},
                          {"joined_epoch", m.joined_epoch}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Added " << m.principal_id << " to " << m.chat_id << " as "
        << role_to_string(m.role) << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_kick(const ChatKickOptions& opts,
                              const OutputStyle& style,
                              std::ostream& out,
                              std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty() || opts.target_principal_id.empty()) {
    err << style.err_tag() << "--actor and --target are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  // Delegate kick + epoch+1 rotation + per-device X25519 epoch key sealing to TrackAChatService.
  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto res = svc.kick_member_and_rotate_epoch(
      opts.chat_id, opts.actor_user_id, opts.target_principal_id, current_utc_ms());
  if (!res.ok()) {
    err << style.err_tag() << "kick failed: " << res.status.message << "\n";
    return res.status.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"kicked", opts.target_principal_id},
                          {"new_epoch", *res.value}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Kicked " << opts.target_principal_id << " from " << opts.chat_id
        << "; rotated to epoch " << *res.value << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_set_retention(const ChatSetRetentionOptions& opts,
                                       const OutputStyle& style,
                                       std::ostream& out,
                                       std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (!opts.clear_override && !opts.retention_days.has_value()) {
    err << style.err_tag() << "specify --days <N> or --clear\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const std::optional<uint32_t> val = opts.clear_override ? std::nullopt : opts.retention_days;
  const auto st = store->update_chat_retention_override(opts.chat_id, val);
  if (!st.ok()) {
    err << style.err_tag() << "update retention failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json j = {{"chat_id", opts.chat_id}};
    if (val.has_value()) j["retention_days_override"] = *val;
    else j["retention_days_override"] = nullptr;
    out << j.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Updated retention override for " << opts.chat_id << " -> "
        << (val.has_value() ? std::to_string(*val) + " days" : "default") << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_rename(const ChatRenameOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty() || opts.title.empty()) {
    err << style.err_tag() << "--actor and --title are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto st = svc.rename_chat(opts.chat_id, opts.actor_user_id, opts.title, current_utc_ms());
  if (!st.ok()) {
    err << style.err_tag() << "rename chat failed: " << st.message << "\n";
    return st.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"title", opts.title},
                          {"actor", opts.actor_user_id}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Renamed " << opts.chat_id << " -> \"" << opts.title << "\"\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_transfer_owner(const ChatTransferOwnerOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty() || opts.new_owner_user_id.empty()) {
    err << style.err_tag() << "--actor and --new-owner are required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto st = svc.transfer_ownership(
      opts.chat_id, opts.actor_user_id, opts.new_owner_user_id, current_utc_ms());
  if (!st.ok()) {
    err << style.err_tag() << "transfer ownership failed: " << st.message << "\n";
    return st.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"previous_owner", opts.actor_user_id},
                          {"new_owner", opts.new_owner_user_id}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Transferred ownership of " << opts.chat_id << " to "
        << opts.new_owner_user_id << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_mute_member(const ChatMuteMemberOptions& opts,
                                     const OutputStyle& style,
                                     std::ostream& out,
                                     std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty() || opts.target_principal_id.empty()) {
    err << style.err_tag() << "--actor and --target are required\n";
    return CliExitCode::InvalidArguments;
  }
  const int mode_count = (opts.unmute ? 1 : 0) + (opts.duration_sec.has_value() ? 1 : 0) +
                         (opts.until_ms.has_value() ? 1 : 0);
  if (mode_count != 1) {
    err << style.err_tag() << "specify exactly one of --duration-sec, --until-ms, or --unmute\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now_ms = current_utc_ms();
  int64_t muted_until_ms = 0;
  if (opts.duration_sec.has_value()) {
    muted_until_ms = now_ms + static_cast<int64_t>(*opts.duration_sec) * 1000LL;
  } else if (opts.until_ms.has_value()) {
    muted_until_ms = *opts.until_ms;
  }

  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto st = svc.mute_member(
      opts.chat_id, opts.actor_user_id, opts.target_principal_id, muted_until_ms, now_ms);
  if (!st.ok()) {
    err << style.err_tag() << "mute member failed: " << st.message << "\n";
    return st.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"target", opts.target_principal_id},
                          {"muted_until_ms", muted_until_ms},
                          {"muted", muted_until_ms > 0}}
               .dump(2)
        << "\n";
  } else {
    if (muted_until_ms > 0) {
      out << style.ok_tag() << "Muted " << opts.target_principal_id << " in " << opts.chat_id
          << " until " << muted_until_ms << "\n";
    } else {
      out << style.ok_tag() << "Unmuted " << opts.target_principal_id << " in " << opts.chat_id
          << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_set_slow_mode(const ChatSetSlowModeOptions& opts,
                                       const OutputStyle& style,
                                       std::ostream& out,
                                       std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty()) {
    err << style.err_tag() << "--actor is required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto st = svc.set_chat_slow_mode(
      opts.chat_id, opts.actor_user_id, opts.max_msgs_per_min, current_utc_ms());
  if (!st.ok()) {
    err << style.err_tag() << "set slow mode failed: " << st.message << "\n";
    return st.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"slow_mode_max_msgs_per_min", opts.max_msgs_per_min}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Set slow mode on " << opts.chat_id << " -> "
        << (opts.max_msgs_per_min == 0 ? "disabled" : std::to_string(opts.max_msgs_per_min) + " msgs/min")
        << "\n";
  }
  return CliExitCode::Ok;
}

namespace {

nlohmann::json chat_policy_to_json(std::string_view chat_id,
                                   const server::storage::ChatPolicyRecord& p) {
  nlohmann::json j = {
      {"chat_id", std::string(chat_id)},
      {"slow_mode_max_msgs_per_min", p.slow_mode_max_msgs_per_min},
      {"allow_media_upload", p.allow_media_upload},
      {"allow_member_invite", p.allow_member_invite},
      {"extra_policy_json", p.extra_policy_json},
  };
  if (p.retention_days_override.has_value()) {
    j["retention_days_override"] = *p.retention_days_override;
  } else {
    j["retention_days_override"] = nullptr;
  }
  if (p.mention_all_daily_limit_override.has_value()) {
    j["mention_all_daily_limit_override"] = *p.mention_all_daily_limit_override;
  } else {
    j["mention_all_daily_limit_override"] = nullptr;
  }
  if (p.allow_guests_override.has_value()) {
    j["allow_guests_override"] = *p.allow_guests_override;
  } else {
    j["allow_guests_override"] = nullptr;
  }
  return j;
}

void print_chat_policy_text(std::ostream& out,
                            std::string_view chat_id,
                            const server::storage::ChatPolicyRecord& p) {
  out << "chat_id: " << chat_id << "\n"
      << "retention_days_override: "
      << (p.retention_days_override.has_value() ? std::to_string(*p.retention_days_override)
                                                : "inherit")
      << "\n"
      << "slow_mode_max_msgs_per_min: " << p.slow_mode_max_msgs_per_min << "\n"
      << "mention_all_daily_limit_override: "
      << (p.mention_all_daily_limit_override.has_value()
              ? std::to_string(*p.mention_all_daily_limit_override)
              : "inherit")
      << "\n"
      << "allow_guests_override: "
      << (p.allow_guests_override.has_value() ? (*p.allow_guests_override ? "true" : "false")
                                              : "inherit")
      << "\n"
      << "allow_media_upload: " << (p.allow_media_upload ? "true" : "false") << "\n"
      << "allow_member_invite: " << (p.allow_member_invite ? "true" : "false") << "\n"
      << "extra_policy_json: " << p.extra_policy_json << "\n";
}

}  // namespace

CliExitCode run_cmd_chat_policy_show(const ChatPolicyShowOptions& opts,
                                     const OutputStyle& style,
                                     std::ostream& out,
                                     std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto res = store->find_chat(opts.chat_id);
  if (!res.ok()) {
    err << style.err_tag() << "chat not found: " << opts.chat_id << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto pol = res.value->policy();
  if (style.json_output) {
    out << chat_policy_to_json(opts.chat_id, pol).dump(2) << "\n";
  } else {
    print_chat_policy_text(out, opts.chat_id, pol);
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_policy_set(const ChatPolicySetOptions& opts,
                                    const OutputStyle& style,
                                    std::ostream& out,
                                    std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  if (opts.actor_user_id.empty()) {
    err << style.err_tag() << "--actor is required\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto res = svc.update_chat_policy(
      opts.chat_id, opts.actor_user_id, opts.patch, current_utc_ms());
  if (!res.ok()) {
    err << style.err_tag() << "update chat policy failed: " << res.status.message << "\n";
    return res.status.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << chat_policy_to_json(opts.chat_id, *res.value).dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Updated L2 chat policy for " << opts.chat_id << "\n";
    print_chat_policy_text(out, opts.chat_id, *res.value);
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_policy_show(const PolicyShowOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not found: " << pol.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto& p = *pol.value;
  const auto eff = p.effective_audit_policy();
  const std::string audit_mode_str(shared::crypto::audit_policy_mode_to_string(eff.mode));
  if (style.json_output) {
    nlohmann::json auditors_json = nlohmann::json::array();
    for (const auto& a : eff.auditors) {
      auditors_json.push_back({{"auditor_id", a.auditor_id},
                               {"tak_pub_hex", bytes_to_hex(a.public_key)}});
    }
    out << nlohmann::json{
               {"guest_enabled", p.guest_enabled},
               {"guest_ttl_sec", p.guest_ttl_sec},
               {"default_retention_days", p.default_retention_days},
               {"max_retention_days", p.max_retention_days},
               {"active_audit_key_version", p.active_audit_key_version},
               {"active_tak_pub", bytes_to_hex(p.active_tak_pub)},
               {"audit_policy_mode", audit_mode_str},
               {"active_audit_auditors", std::move(auditors_json)},
               {"mention_all_daily_limit", p.mention_all_daily_limit},
               {"self_recall_window_sec", p.self_recall_window_sec},
               {"updated_at_ms", p.updated_at_ms},
           }
               .dump(2)
        << "\n";
  } else {
    out << "guest_enabled: " << (p.guest_enabled ? "true" : "false") << "\n"
        << "guest_ttl_sec: " << p.guest_ttl_sec << "\n"
        << "default_retention_days: " << p.default_retention_days << "\n"
        << "max_retention_days: " << p.max_retention_days << "\n"
        << "mention_all_daily_limit: " << p.mention_all_daily_limit << "\n"
        << "self_recall_window_sec: " << p.self_recall_window_sec << "\n"
        << "active_audit_key_version: " << p.active_audit_key_version << "\n"
        << "audit_policy_mode: " << audit_mode_str << "\n"
        << "active_tak_pub: " << bytes_to_hex(p.active_tak_pub) << "\n";
    for (const auto& a : eff.auditors) {
      out << "auditor[" << a.auditor_id << "]: " << bytes_to_hex(a.public_key) << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_policy_set(const PolicySetOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not initialized (run `teleneko init` first)\n";
    return CliExitCode::RuntimeError;
  }

  auto p = *pol.value;
  if (opts.guest_enabled.has_value()) p.guest_enabled = *opts.guest_enabled;
  if (opts.guest_ttl_sec.has_value()) p.guest_ttl_sec = *opts.guest_ttl_sec;
  if (opts.default_retention_days.has_value()) p.default_retention_days = *opts.default_retention_days;
  if (opts.max_retention_days.has_value()) p.max_retention_days = *opts.max_retention_days;
  if (opts.mention_all_daily_limit.has_value()) {
    p.mention_all_daily_limit = *opts.mention_all_daily_limit;
  }
  if (opts.self_recall_window_sec.has_value()) {
    p.self_recall_window_sec = *opts.self_recall_window_sec;
  }
  if (p.default_retention_days > p.max_retention_days) {
    err << style.err_tag() << "default_retention_days cannot exceed max_retention_days\n";
    return CliExitCode::InvalidArguments;
  }
  p.updated_at_ms = current_utc_ms();

  if (auto st = store->upsert_policy(p); !st.ok()) {
    err << style.err_tag() << "update policy failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{
               {"guest_enabled", p.guest_enabled},
               {"guest_ttl_sec", p.guest_ttl_sec},
               {"default_retention_days", p.default_retention_days},
               {"max_retention_days", p.max_retention_days},
               {"mention_all_daily_limit", p.mention_all_daily_limit},
               {"self_recall_window_sec", p.self_recall_window_sec},
               {"updated_at_ms", p.updated_at_ms},
           }
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated server policy (guest=" << (p.guest_enabled ? "on" : "off")
        << ", retention=" << p.default_retention_days << "/" << p.max_retention_days
        << "d, mention_all_daily_limit=" << p.mention_all_daily_limit
        << ", self_recall_window_sec=" << p.self_recall_window_sec << "s)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_list(const AuditListOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto logs = store->list_audit_logs(opts.limit);
  if (!logs.ok()) {
    err << style.err_tag() << "list audit logs failed: " << logs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& l : *logs.value) {
      arr.push_back({
          {"audit_id", l.audit_id},
          {"actor_id", l.actor_id},
          {"actor_kind", l.actor_kind},
          {"action_type", l.action_type},
          {"target_chat_id", l.target_chat_id.value_or("")},
          {"target_entity_id", l.target_entity_id.value_or("")},
          {"entry_hash", bytes_to_hex(l.entry_hash)},
          {"created_at_ms", l.created_at_ms},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "AUDIT_ID\tACTOR_KIND\tACTOR_ID\tACTION\tTARGET_CHAT\tCREATED_AT_MS\n";
    for (const auto& l : *logs.value) {
      out << l.audit_id << "\t" << l.actor_kind << "\t" << l.actor_id << "\t" << l.action_type
          << "\t" << l.target_chat_id.value_or("-") << "\t" << l.created_at_ms << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_verify_chain(const AuditVerifyChainOptions& opts,
                                       const OutputStyle& style,
                                       std::ostream& out,
                                       std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto logs = store->list_audit_logs(opts.limit);
  if (!logs.ok()) {
    err << style.err_tag() << "failed to read audit logs: " << logs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Recompute every entry_hash over Canonical("teleneko.v1.audit.log") to detect
  // any out-of-band modification or truncation of persisted audit_logs rows.
  size_t verified = 0;
  for (const auto& rec : *logs.value) {
    shared::protocol::CanonicalSerializer ser("teleneko.v1.audit.log");
    ser.write_string(rec.audit_id);
    ser.write_string(rec.actor_id);
    ser.write_string(rec.actor_kind);
    ser.write_string(rec.action_type);
    ser.write_string(rec.target_chat_id.value_or(""));
    ser.write_string(rec.target_entity_id.value_or(""));
    ser.write_string(rec.metadata_json);
    ser.write_fixed_bytes(rec.prev_log_hash);
    ser.write_i64(rec.created_at_ms);
    const auto expected = shared::crypto::sha256_digest(ser.span());
    if (expected != rec.entry_hash) {
      if (style.json_output) {
        out << nlohmann::json{{"valid", false}, {"tampered_audit_id", rec.audit_id}}.dump(2) << "\n";
      } else {
        err << style.err_tag() << "Audit log hash mismatch detected at " << rec.audit_id << "\n";
      }
      return CliExitCode::PolicyOrTrackViolation;
    }
    ++verified;
  }

  if (style.json_output) {
    out << nlohmann::json{{"valid", true}, {"verified_entries", verified}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Verified " << verified << " audit log entries (intact)\n";
  }
  return CliExitCode::Ok;
}

namespace {

bool write_text_0600(const std::filesystem::path& path, std::string_view content) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) return false;
  (void)::fchmod(fd, 0600);
  const ssize_t n = ::write(fd, content.data(), content.size());
  const bool ok = (n == static_cast<ssize_t>(content.size())) && (::fsync(fd) == 0);
  ::close(fd);
  return ok;
}

bool write_secret_hex_0600(const std::filesystem::path& path, std::span<const uint8_t> secret) {
  const std::string hex = bytes_to_hex(secret) + "\n";
  return write_text_0600(path, hex);
}

}  // namespace

CliExitCode run_cmd_audit_keygen(const AuditKeygenOptions& opts,
                                 const OutputStyle& style,
                                 std::ostream& out,
                                 std::ostream& err) {
  if (opts.priv_out_path.empty()) {
    err << style.err_tag() << "--priv-out is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (std::filesystem::exists(opts.priv_out_path)) {
    err << style.err_tag() << "output key file already exists (refusing to overwrite): "
        << opts.priv_out_path.string() << "\n";
    return CliExitCode::RuntimeError;
  }
  auto kp = shared::crypto::X25519KeyPair::generate();
  const bool wrote = write_secret_hex_0600(opts.priv_out_path, kp.secret_key.span());
  kp.secret_key.wipe();
  if (!wrote) {
    err << style.err_tag() << "failed to write 0600 auditor private key file\n";
    return CliExitCode::RuntimeError;
  }

  const std::string pub_hex = bytes_to_hex(kp.public_key);
  if (style.json_output) {
    out << nlohmann::json{{"tak_pub_hex", pub_hex},
                          {"priv_out", opts.priv_out_path.string()}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Generated independent offline X25519 auditor keypair\n"
        << "  tak_pub_hex: " << pub_hex << "\n"
        << "  priv_out:    " << opts.priv_out_path.string() << " (0600)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_policy_show(const AuditPolicyShowOptions& opts,
                                      const OutputStyle& style,
                                      std::ostream& out,
                                      std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not found: " << pol.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto& p = *pol.value;
  const auto eff = p.effective_audit_policy();
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(eff.mode));
  nlohmann::json auditors_json = nlohmann::json::array();
  for (const auto& a : eff.auditors) {
    auditors_json.push_back({{"auditor_id", a.auditor_id},
                             {"tak_pub_hex", bytes_to_hex(a.public_key)}});
  }
  if (style.json_output) {
    out << nlohmann::json{{"active_audit_key_version", p.active_audit_key_version},
                          {"audit_policy_mode", mode_str},
                          {"active_tak_pub", bytes_to_hex(p.active_tak_pub)},
                          {"active_audit_auditors", std::move(auditors_json)},
                          {"updated_at_ms", p.updated_at_ms}}
               .dump(2)
        << "\n";
  } else {
    out << "active_audit_key_version: " << p.active_audit_key_version << "\n"
        << "audit_policy_mode: " << mode_str << "\n"
        << "active_tak_pub: " << bytes_to_hex(p.active_tak_pub) << "\n";
    for (const auto& a : eff.auditors) {
      out << "auditor[" << a.auditor_id << "]: " << bytes_to_hex(a.public_key) << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_policy_set(const AuditPolicySetOptions& opts,
                                     const OutputStyle& style,
                                     std::ostream& out,
                                     std::ostream& err) {
  const auto parsed_mode = shared::crypto::parse_audit_policy_mode(opts.mode);
  if (!parsed_mode.has_value()) {
    err << style.err_tag() << "invalid --mode (expected: single | any_of_n | all_of_n)\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.auditor_specs.empty()) {
    err << style.err_tag() << "at least one --auditor <id>:<64-hex-pub> is required\n";
    return CliExitCode::InvalidArguments;
  }

  shared::crypto::AuditPolicyConfig cfg;
  cfg.mode = *parsed_mode;
  for (const auto& spec : opts.auditor_specs) {
    const auto sep = spec.find(':');
    if (sep == std::string::npos || sep == 0 || sep + 1 >= spec.size()) {
      err << style.err_tag() << "invalid --auditor spec '" << spec
          << "' (expected '<auditor_id>:<64-hex-x25519-pub>')\n";
      return CliExitCode::InvalidArguments;
    }
    const std::string auditor_id = spec.substr(0, sep);
    const std::string pub_hex = spec.substr(sep + 1);
    auto pub_bytes = hex_to_secure_bytes(pub_hex);
    if (!pub_bytes.has_value() || pub_bytes->size() != 32) {
      err << style.err_tag() << "invalid 32-byte hex public key for auditor '" << auditor_id << "'\n";
      return CliExitCode::InvalidArguments;
    }
    shared::crypto::AuditorPublicKey entry;
    entry.auditor_id = auditor_id;
    std::copy_n(pub_bytes->data(), 32, entry.public_key.begin());
    cfg.auditors.push_back(std::move(entry));
  }

  std::string val_err;
  if (!shared::crypto::validate_audit_policy_config(cfg, &val_err)) {
    err << style.err_tag() << "invalid audit policy: " << val_err << "\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  auto pol_res = store->get_policy();
  if (!pol_res.ok()) {
    err << style.err_tag() << "failed to load server policy: " << pol_res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  auto pol = *pol_res.value;
  const uint32_t next_ver =
      opts.key_version.value_or(pol.active_audit_key_version + 1U);
  if (next_ver == 0) {
    err << style.err_tag() << "--version must be >= 1\n";
    return CliExitCode::InvalidArguments;
  }
  pol.active_audit_key_version = next_ver;
  pol.audit_policy_mode = cfg.mode;
  pol.active_audit_auditors = cfg.auditors;
  pol.active_tak_pub = cfg.auditors[0].public_key;
  pol.updated_at_ms = current_utc_ms();

  if (auto st = store->upsert_policy(pol); !st.ok()) {
    err << style.err_tag() << "failed to update server policy: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  nlohmann::json auditors_json = nlohmann::json::array();
  for (const auto& a : cfg.auditors) {
    auditors_json.push_back({{"auditor_id", a.auditor_id},
                             {"tak_pub_hex", bytes_to_hex(a.public_key)}});
  }
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(cfg.mode));
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_POLICY_UPDATED", std::nullopt, std::nullopt,
      nlohmann::json{{"audit_key_version", next_ver},
                     {"audit_policy_mode", mode_str},
                     {"auditors", auditors_json}}
          .dump(),
      pol.updated_at_ms);

  if (style.json_output) {
    out << nlohmann::json{{"active_audit_key_version", next_ver},
                          {"audit_policy_mode", mode_str},
                          {"active_audit_auditors", auditors_json},
                          {"updated_at_ms", pol.updated_at_ms}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated audit policy to mode=" << mode_str
        << " (v" << next_ver << ", auditors=" << cfg.auditors.size() << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_decrypt_share(const AuditDecryptShareOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  if (opts.chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::SecretB).has_value()) {
    err << style.err_tag() << "Track B sessions (s_*) are excluded from audit decryption\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(opts.message_id, EntityPrefix::Message).has_value()) {
    err << style.err_tag() << "invalid --chat-id or --message-id\n";
    return CliExitCode::InvalidArguments;
  }

  auto tak_priv = hex_to_secure_bytes(load_text_file(opts.offline_tak_priv_path));
  if (!tak_priv.has_value() || tak_priv->size() != 32) {
    err << style.err_tag() << "failed to load 32-byte offline TAK_priv hex key\n";
    return CliExitCode::RuntimeError;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    tak_priv->wipe();
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto retained = store->fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    tak_priv->wipe();
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  auto share = server::audit::decrypt_retained_audit_share_offline(*retained.value, *tak_priv);
  tak_priv->wipe();
  if (!share.has_value()) {
    err << style.err_tag() << "failed to decrypt audit DEK share (wrong key or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(share->mode));
  const std::string share_hex = bytes_to_hex(share->share_bytes.span());
  share->share_bytes.wipe();

  const nlohmann::json share_doc{
      {"chat_id", opts.chat_id},
      {"message_id", opts.message_id},
      {"slot_index", share->slot_index},
      {"total_slots", share->total_slots},
      {"mode", mode_str},
      {"share_hex", share_hex},
  };

  if (!opts.out_share_path.empty()) {
    if (!write_text_0600(opts.out_share_path, share_doc.dump(2) + "\n")) {
      err << style.err_tag() << "failed to write 0600 share file: "
          << opts.out_share_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    if (style.json_output) {
      out << nlohmann::json{{"chat_id", opts.chat_id},
                            {"message_id", opts.message_id},
                            {"slot_index", share->slot_index},
                            {"total_slots", share->total_slots},
                            {"mode", mode_str},
                            {"out_path", opts.out_share_path.string()}}
                 .dump(2)
          << "\n";
    } else {
      out << style.ok_tag() << "Wrote decrypted audit share (slot "
          << static_cast<unsigned>(share->slot_index) << "/"
          << static_cast<unsigned>(share->total_slots) << ", mode=" << mode_str << ") to "
          << opts.out_share_path.string() << " (0600)\n";
    }
    return CliExitCode::Ok;
  }

  out << share_doc.dump(2) << "\n";
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_combine_shares(const AuditCombineSharesOptions& opts,
                                         const OutputStyle& style,
                                         std::ostream& out,
                                         std::ostream& err) {
  if (opts.chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::SecretB).has_value()) {
    err << style.err_tag() << "Track B sessions (s_*) are excluded from audit decryption\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(opts.message_id, EntityPrefix::Message).has_value() ||
      opts.share_specs.empty()) {
    err << style.err_tag() << "valid --chat-id, --message-id, and at least one --share are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::vector<shared::crypto::AuditDecryptedShare> shares;
  shares.reserve(opts.share_specs.size());
  auto wipe_all = [&]() {
    for (auto& s : shares) s.share_bytes.wipe();
  };

  for (const auto& spec : opts.share_specs) {
    shared::crypto::AuditDecryptedShare item;
    if (std::filesystem::exists(spec)) {
      const auto raw = load_text_file(spec);
      const auto j = nlohmann::json::parse(raw, nullptr, false);
      if (!j.is_object() || !j.contains("slot_index") || !j.contains("total_slots") ||
          !j.contains("mode") || !j.contains("share_hex")) {
        wipe_all();
        err << style.err_tag() << "malformed share JSON file: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      if (j.contains("chat_id") && j["chat_id"].is_string() &&
          j["chat_id"].get<std::string>() != opts.chat_id) {
        wipe_all();
        err << style.err_tag() << "share file chat_id mismatch: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      if (j.contains("message_id") && j["message_id"].is_string() &&
          j["message_id"].get<std::string>() != opts.message_id) {
        wipe_all();
        err << style.err_tag() << "share file message_id mismatch: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      const auto mode_opt = shared::crypto::parse_audit_policy_mode(j["mode"].get<std::string>());
      auto bytes_opt = hex_to_secure_bytes(j["share_hex"].get<std::string>());
      if (!mode_opt.has_value() || !bytes_opt.has_value() || bytes_opt->size() != 32) {
        wipe_all();
        err << style.err_tag() << "invalid mode or 32-byte share_hex in: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      item.slot_index = static_cast<uint8_t>(j["slot_index"].get<unsigned>());
      item.total_slots = static_cast<uint8_t>(j["total_slots"].get<unsigned>());
      item.mode = *mode_opt;
      item.share_bytes = std::move(*bytes_opt);
    } else {
      // Inline format: "<slot_index>:<total_slots>:<mode>:<64-hex>"
      const auto p1 = spec.find(':');
      const auto p2 = (p1 == std::string::npos) ? std::string::npos : spec.find(':', p1 + 1);
      const auto p3 = (p2 == std::string::npos) ? std::string::npos : spec.find(':', p2 + 1);
      if (p3 == std::string::npos) {
        wipe_all();
        err << style.err_tag() << "share not found as file and invalid inline spec: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      try {
        item.slot_index = static_cast<uint8_t>(std::stoul(spec.substr(0, p1)));
        item.total_slots = static_cast<uint8_t>(std::stoul(spec.substr(p1 + 1, p2 - p1 - 1)));
      } catch (...) {
        wipe_all();
        err << style.err_tag() << "invalid slot indices in inline share spec\n";
        return CliExitCode::InvalidArguments;
      }
      const auto mode_opt = shared::crypto::parse_audit_policy_mode(spec.substr(p2 + 1, p3 - p2 - 1));
      auto bytes_opt = hex_to_secure_bytes(spec.substr(p3 + 1));
      if (!mode_opt.has_value() || !bytes_opt.has_value() || bytes_opt->size() != 32) {
        wipe_all();
        err << style.err_tag() << "invalid mode or 32-byte hex in inline share spec\n";
        return CliExitCode::InvalidArguments;
      }
      item.mode = *mode_opt;
      item.share_bytes = std::move(*bytes_opt);
    }
    shares.push_back(std::move(item));
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    wipe_all();
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto retained = store->fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    wipe_all();
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  auto plaintext = server::audit::decrypt_retained_message_from_shares_offline(*retained.value, shares);
  wipe_all();
  if (!plaintext.has_value()) {
    err << style.err_tag()
        << "combining audit shares failed (incomplete/duplicate shares or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_COMBINE_SHARES_DECRYPT",
      opts.chat_id, opts.message_id,
      nlohmann::json{{"recall_event_id", retained.value->recall_event_id},
                     {"shares_combined", shares.size()}}
          .dump(),
      current_utc_ms());

  const std::string pt_str(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  plaintext->wipe();
  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"message_id", opts.message_id},
                          {"plaintext", pt_str}}
               .dump(2)
        << "\n";
  } else {
    out << pt_str << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_derive_subkey(const AuditDeriveSubkeyOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  if (opts.master_seed_path.empty() || opts.key_version == 0 || opts.scope_label.empty()) {
    err << style.err_tag() << "--master-seed, --version (>=1), and non-empty --scope are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::optional<shared::crypto::SecureByteBuffer> master_seed;
  if (opts.generate_master_seed) {
    if (std::filesystem::exists(opts.master_seed_path)) {
      err << style.err_tag() << "master seed file already exists (refusing to overwrite): "
          << opts.master_seed_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    master_seed = shared::crypto::AuditSubkeyDeriver::generate_master_seed();
    if (!write_secret_hex_0600(opts.master_seed_path, master_seed->span())) {
      err << style.err_tag() << "failed to write master seed with 0600 permissions\n";
      return CliExitCode::RuntimeError;
    }
  } else {
    master_seed = hex_to_secure_bytes(load_text_file(opts.master_seed_path));
    if (!master_seed.has_value() ||
        master_seed->size() != shared::crypto::AuditSubkeyDeriver::kMasterSeedBytes) {
      err << style.err_tag() << "invalid or missing 32-byte hex TAK_master_seed file: "
          << opts.master_seed_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  auto derived = shared::crypto::AuditSubkeyDeriver::derive_subkey(
      master_seed->span(), opts.key_version, opts.scope_label);
  master_seed->wipe();
  if (!derived.has_value()) {
    err << style.err_tag() << "failed to derive HKDF-SHA256 audit subkey\n";
    return CliExitCode::RuntimeError;
  }

  bool priv_written = false;
  if (!opts.subkey_priv_out.empty()) {
    if (!write_secret_hex_0600(opts.subkey_priv_out, derived->keypair.secret_key.span())) {
      err << style.err_tag() << "failed to write derived subkey private file: "
          << opts.subkey_priv_out.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    priv_written = true;
  }
  derived->keypair.secret_key.wipe();

  bool policy_updated = false;
  if (opts.apply_to_policy) {
    std::string open_err;
    auto store = open_track_a_store(opts.conn, &open_err);
    if (!store) {
      err << style.err_tag() << open_err << "\n";
      return CliExitCode::RuntimeError;
    }
    auto pol_res = store->get_policy();
    if (!pol_res.ok()) {
      err << style.err_tag() << "failed to load server policy: " << pol_res.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    auto pol = *pol_res.value;
    pol.active_audit_key_version = derived->key_version;
    pol.active_tak_pub = derived->keypair.public_key;
    pol.updated_at_ms = current_utc_ms();
    if (auto st = store->upsert_policy(pol); !st.ok()) {
      err << style.err_tag() << "failed to update server policy: " << st.message << "\n";
      return CliExitCode::RuntimeError;
    }
    server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
    (void)audit_recorder.record_audit_event(
        opts.operator_id, "cli", "CLI_TAK_SUBKEY_ROTATED", std::nullopt, std::nullopt,
        nlohmann::json{{"key_version", derived->key_version},
                       {"scope", derived->scope_label},
                       {"tak_pub_hex", bytes_to_hex(derived->keypair.public_key)}}
            .dump(),
        pol.updated_at_ms);
    policy_updated = true;
  }

  const std::string pub_hex = bytes_to_hex(derived->keypair.public_key);
  if (style.json_output) {
    out << nlohmann::json{{"key_version", derived->key_version},
                          {"scope", derived->scope_label},
                          {"subkey_public_hex", pub_hex},
                          {"subkey_priv_written", priv_written},
                          {"policy_updated", policy_updated}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Derived TAK subkey v" << derived->key_version << " (scope: "
        << derived->scope_label << ")\n"
        << "  public_hex:      " << pub_hex << "\n"
        << "  priv_written:    " << (priv_written ? opts.subkey_priv_out.string() : "(not written)") << "\n"
        << "  policy_updated:  " << (policy_updated ? "true" : "false") << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_invite_create(const InviteCreateOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  server::auth::AuthenticationService auth(*store);
  const int64_t now = current_utc_ms();
  const auto res = auth.issue_invite_token("cli", opts.max_uses, opts.ttl_sec, opts.note, now);
  if (!res.ok()) {
    err << style.err_tag() << "failed to create invite token: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  server::track_a::TrackAChatService chat_svc(*store, shared::crypto::Ed25519KeyPair::generate());
  (void)chat_svc.record_audit_event(
      "cli", "cli", "CLI_INVITE_CREATED", std::nullopt, res.value->record.invite_id,
      "{\"max_uses\":" + std::to_string(res.value->record.max_uses) + "}", now);

  if (style.json_output) {
    out << nlohmann::json{{"invite_id", res.value->record.invite_id},
                          {"invite_token", res.value->plaintext_token},
                          {"max_uses", res.value->record.max_uses},
                          {"expires_at_ms", res.value->record.expires_at_ms},
                          {"note", res.value->record.note}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Created registration invite " << res.value->record.invite_id << "\n"
        << "  invite_token:   " << res.value->plaintext_token << " (shown once; store securely)\n"
        << "  max_uses:       " << res.value->record.max_uses << "\n"
        << "  expires_at_ms:  " << res.value->record.expires_at_ms << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_invite_list(const InviteListOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto res = store->list_invite_tokens(opts.limit);
  if (!res.ok()) {
    err << style.err_tag() << "failed to list invites: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& inv : *res.value) {
      arr.push_back({
          {"invite_id", inv.invite_id},
          {"created_by", inv.created_by},
          {"used_count", inv.used_count},
          {"max_uses", inv.max_uses},
          {"expires_at_ms", inv.expires_at_ms},
          {"revoked", inv.revoked_at_ms.has_value()},
          {"note", inv.note},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "INVITE_ID\tUSES\tREVOKED\tEXPIRES_AT_MS\tNOTE\n";
    for (const auto& inv : *res.value) {
      out << inv.invite_id << "\t" << inv.used_count << "/" << inv.max_uses << "\t"
          << (inv.revoked_at_ms.has_value() ? "yes" : "no") << "\t" << inv.expires_at_ms << "\t"
          << (inv.note.empty() ? "-" : inv.note) << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_invite_revoke(const InviteRevokeOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  if (!shared::identity::PrefixedUuidV7::parse_expecting(
           opts.invite_id, shared::identity::EntityPrefix::Invite)
           .has_value()) {
    err << style.err_tag() << "invalid invite_id (expected i_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const int64_t now = current_utc_ms();
  const auto st = store->revoke_invite_token(opts.invite_id, now);
  if (!st.ok()) {
    err << style.err_tag() << "failed to revoke invite: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }
  server::track_a::TrackAChatService chat_svc(*store, shared::crypto::Ed25519KeyPair::generate());
  (void)chat_svc.record_audit_event(
      "cli", "cli", "CLI_INVITE_REVOKED", std::nullopt, opts.invite_id, "{}", now);
  if (style.json_output) {
    out << nlohmann::json{{"invite_id", opts.invite_id}, {"revoked_at_ms", now}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Revoked invite " << opts.invite_id << "\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli
