/**
 * @file cli_invite_commands.cpp
 * @brief Administrative CLI handlers for the self-registration `invite` token
 *        lifecycle (`invite create`, `invite list`, `invite revoke`).
 *
 * Security invariants:
 * - Invite tokens are generated with high entropy; only their SHA-256 hash is
 *   persisted in storage, so the plaintext token is emitted exactly once at
 *   creation time (`invite create`) and is never recoverable via `invite list`.
 * - Creation and revocation are attributed to `opts.operator_id` in the
 *   tamper-evident `audit_logs` hash chain.
 */

#include "cli_admin_commands.hpp"

#include <nlohmann/json.hpp>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"

namespace teleneko::cli {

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
  // Delegate token generation and SHA-256 persistence to AuthenticationService.
  server::auth::AuthenticationService auth(*store);
  const int64_t now = current_utc_ms();
  const auto res =
      auth.issue_invite_token(opts.operator_id, opts.max_uses, opts.ttl_sec, opts.note, now);
  if (!res.ok()) {
    err << style.err_tag() << "failed to create invite token: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  // Record operator-attributed creation event in `audit_logs` (without plaintext token).
  server::track_a::TrackAChatService chat_svc(*store, shared::crypto::Ed25519KeyPair::generate());
  (void)chat_svc.record_audit_event(
      opts.operator_id, "cli", "CLI_INVITE_CREATED", std::nullopt, res.value->record.invite_id,
      "{\"max_uses\":" + std::to_string(res.value->record.max_uses) + "}", now);

  // Print the plaintext token once; subsequent `invite list` calls show metadata only.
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
  // Fetch invite metadata records (usage counters, expiry, revocation flag, note).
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
  // Enforce canonical `i_<uuidv7>` identifier format before touching storage.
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
  // Soft-revoke by recording `revoked_at_ms` so registration attempts fail while preserving audit history.
  const int64_t now = current_utc_ms();
  const auto st = store->revoke_invite_token(opts.invite_id, now);
  if (!st.ok()) {
    err << style.err_tag() << "failed to revoke invite: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }
  server::track_a::TrackAChatService chat_svc(*store, shared::crypto::Ed25519KeyPair::generate());
  (void)chat_svc.record_audit_event(
      opts.operator_id, "cli", "CLI_INVITE_REVOKED", std::nullopt, opts.invite_id, "{}", now);
  if (style.json_output) {
    out << nlohmann::json{{"invite_id", opts.invite_id}, {"revoked_at_ms", now}}.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Revoked invite " << opts.invite_id << "\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli