/**
 * @file cli_chat_commands.cpp
 * @brief Administrative CLI handlers for the Track A `chat` command tree.
 *
 * Key invariants enforced across all handlers:
 * - **Track A/B isolation**: Every chat-scoped handler calls
 *   `reject_if_not_track_a_chat()`, returning `CliExitCode::PolicyOrTrackViolation`
 *   for any RAM-only Track B session ID (`s_<uuidv7>`).
 * - **Single-Owner guard**: `chat set-role` delegates to `TrackAChatService`,
 *   which forbids creating a second Owner; ownership transitions must use atomic
 *   `chat transfer-owner`.
 * - **L2 per-chat policy ceilings**: `chat policy set` validates all overrides
 *   against global L1 `server_policies` bounds inside `TrackAChatService`.
 * - **Soft-archive vs hard-purge**: `chat archive`/`unarchive` are Owner-only
 *   soft-freezes that preserve all history and CAS blobs (and are skipped by
 *   `teleneko prune`). `chat purge` is a CLI-only, double-confirmed
 *   (`--confirm-chat-id == --chat-id`) irreversible physical destruction that
 *   deletes dependent rows in FK-safe order and loops CAS GC until zero
 *   unreferenced blobs remain.
 */

#include "cli_admin_commands.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace teleneko::cli {

namespace {

using shared::crypto::Ed25519KeyPair;
using shared::identity::ChatRole;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::identity::default_permission_mask;
using shared::identity::role_to_string;

/** @brief Returns `true` if @p id is a Track B ephemeral session identifier (`s_<uuidv7>`). */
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

}  // namespace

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

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_CHAT_CREATED", chat.chat_id, chat.chat_id,
      nlohmann::json{{"chat_type", chat.chat_type}, {"title", chat.title}}.dump(), now);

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
          {"status", c.status},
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

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_CHAT_MEMBER_ADDED", m.chat_id, m.principal_id,
      nlohmann::json{{"role", std::string(role_to_string(m.role))}}.dump(), m.updated_at_ms);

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

CliExitCode run_cmd_chat_set_role(const ChatSetRoleOptions& opts,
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
  const auto role = parse_chat_role(opts.role);
  if (!role.has_value()) {
    err << style.err_tag() << "invalid --role (expected owner|admin|moderator|member|guest)\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  // Delegate to TrackAChatService to enforce ManageRoles RBAC, privilege hierarchy,
  // and the single-Owner invariant (rejecting attempts to assign a second Owner).
  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto res = svc.set_member_role(
      opts.chat_id, opts.actor_user_id, opts.target_principal_id, *role, current_utc_ms());
  if (!res.ok()) {
    err << style.err_tag() << "set role failed: " << res.status.message << "\n";
    return res.status.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", res.value->chat_id},
                          {"principal_id", res.value->principal_id},
                          {"role", std::string(role_to_string(res.value->role))},
                          {"permission_mask", res.value->permission_mask}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated " << res.value->principal_id << " role in "
        << res.value->chat_id << " -> " << role_to_string(res.value->role) << "\n";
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

  // Delegate kick + epoch+1 rotation (lazy rotation on private chats with zero server plaintext).
  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const auto res = svc.kick_member_and_rotate_epoch(
      opts.chat_id, opts.actor_user_id, opts.target_principal_id, current_utc_ms(),
      nullptr, /*allow_lazy_rotation_for_offline_cli=*/true);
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
  // Enforce mutually exclusive mute modes: relative duration, absolute expiry, or unmute.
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

/** @brief Serializes a unified L2 `ChatPolicyRecord` to JSON (`null` represents L1 inheritance). */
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

/** @brief Formats a unified L2 `ChatPolicyRecord` as human-readable `key: value` lines. */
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

  // Enforce Admin/Owner RBAC and L1 tenant ceilings (retention <= L1 max,
  // mention_all <= L1 cap, guest allow requires L1 guest_enabled, extra_json <= 4 KiB).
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

CliExitCode run_cmd_chat_archive(const ChatArchiveOptions& opts,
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
  // Soft-archive freezes message writes and protects the chat from routine `prune`,
  // without deleting messages or CAS blobs; Owner-only RBAC is enforced in TrackAChatService.
  server::track_a::TrackAChatService svc(*store, Ed25519KeyPair::generate());
  const int64_t now_ms = current_utc_ms();
  const auto st = opts.archive ? svc.archive_chat(opts.chat_id, opts.actor_user_id, now_ms)
                               : svc.unarchive_chat(opts.chat_id, opts.actor_user_id, now_ms);
  if (!st.ok()) {
    err << style.err_tag() << (opts.archive ? "archive" : "unarchive")
        << " chat failed: " << st.message << "\n";
    return st.code == shared::protocol::ProtocolErrorCode::Forbidden
               ? CliExitCode::PolicyOrTrackViolation
               : CliExitCode::RuntimeError;
  }
  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"status", opts.archive ? "archived" : "active"},
                          {"archived_at_ms", opts.archive ? now_ms : 0}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << (opts.archive ? "Archived" : "Unarchived") << " Track A chat "
        << opts.chat_id << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_chat_purge(const ChatPurgeOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  if (auto rc = reject_if_not_track_a_chat(opts.chat_id, style, err); rc != CliExitCode::Ok) {
    return rc;
  }
  // Require explicit double-confirmation matching the exact chat_id before physical destruction.
  if (opts.confirm_chat_id != opts.chat_id) {
    err << style.err_tag()
        << "hard purge requires --confirm-chat-id to exactly match --chat-id\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  // Atomically delete the chat and all dependent rows in FK-safe order (messages,
  // retained envelopes, epoch keys, memberships, media refs, then chats row).
  const int64_t now_ms = current_utc_ms();
  if (auto st = store->purge_chat_hard_atomic(opts.chat_id); !st.ok()) {
    err << style.err_tag() << "hard purge failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Drain CAS garbage collection in batches of 256 until zero unreferenced blobs
  // remain on disk (blobs still referenced by other chats remain untouched).
  server::track_a::CasMediaStorage cas(opts.media_root, *store);
  uint64_t total_reclaimed = 0;
  while (true) {
    const auto gc = cas.prune_unreferenced_blobs(256, now_ms);
    if (!gc.ok() || *gc.value == 0U) {
      break;
    }
    total_reclaimed += *gc.value;
  }

  // Record tamper-evident CLI_CHAT_HARD_PURGED audit log entry.
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_CHAT_HARD_PURGED", opts.chat_id, opts.chat_id,
      nlohmann::json{{"reclaimed_media_blobs", total_reclaimed}}.dump(), now_ms);

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"purged", true},
                          {"reclaimed_media_blobs", total_reclaimed}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Hard-purged Track A chat " << opts.chat_id
        << " (reclaimed " << total_reclaimed << " unreferenced CAS blobs)\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli