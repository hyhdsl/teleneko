#pragma once

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>

#include "cli_context.hpp"

namespace teleneko::cli {

// --- user subcommands ---
struct UserCreateOptions {
  StoreConnectionConfig conn;
  std::string username;
  std::string password;
  bool enable_totp = false;
  size_t recovery_code_count = 8;
};

struct UserListOptions {
  StoreConnectionConfig conn;
  uint32_t limit = 100;
};

struct UserInfoOptions {
  StoreConnectionConfig conn;
  std::string user_id;
  std::string username;
};

struct UserSetStatusOptions {
  StoreConnectionConfig conn;
  std::string user_id;
  std::string status;  // active | disabled
};

struct UserResetRecoveryCodesOptions {
  StoreConnectionConfig conn;
  std::string user_id;
  size_t count = 8;
};

// --- device subcommands ---
struct DeviceListOptions {
  StoreConnectionConfig conn;
  std::string user_id;
  std::string username;
};

struct DeviceRevokeOptions {
  StoreConnectionConfig conn;
  std::string user_id;
  std::string device_id;
};

// --- chat subcommands ---
struct ChatCreateOptions {
  StoreConnectionConfig conn;
  std::string chat_type = "group";  // direct | group | public_channel | private_room
  std::string title;
  std::optional<uint32_t> retention_days_override;
  std::string owner_user_id;  // optional initial owner u_<uuidv7>
};

struct ChatInfoOptions {
  StoreConnectionConfig conn;
  std::string chat_id;
};

struct ChatMembersOptions {
  StoreConnectionConfig conn;
  std::string chat_id;
};

struct ChatAddMemberOptions {
  StoreConnectionConfig conn;
  std::string chat_id;
  std::string principal_id;  // u_<uuidv7> or g_<uuidv7>
  std::string role = "member";
};

struct ChatKickOptions {
  StoreConnectionConfig conn;
  std::string chat_id;
  std::string actor_user_id;
  std::string target_principal_id;
};

struct ChatSetRetentionOptions {
  StoreConnectionConfig conn;
  std::string chat_id;
  std::optional<uint32_t> retention_days;
  bool clear_override = false;
};

// --- policy subcommands ---
struct PolicyShowOptions {
  StoreConnectionConfig conn;
};

struct PolicySetOptions {
  StoreConnectionConfig conn;
  std::optional<bool> guest_enabled;
  std::optional<uint32_t> guest_ttl_sec;
  std::optional<uint32_t> default_retention_days;
  std::optional<uint32_t> max_retention_days;
};

// --- audit subcommands ---
struct AuditListOptions {
  StoreConnectionConfig conn;
  uint32_t limit = 50;
};

struct AuditVerifyChainOptions {
  StoreConnectionConfig conn;
  uint32_t limit = 1000;
};

CliExitCode run_cmd_user_create(const UserCreateOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_user_list(const UserListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_user_info(const UserInfoOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_user_set_status(const UserSetStatusOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_user_reset_recovery_codes(const UserResetRecoveryCodesOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

CliExitCode run_cmd_device_list(const DeviceListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_device_revoke(const DeviceRevokeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

CliExitCode run_cmd_chat_create(const ChatCreateOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_chat_info(const ChatInfoOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_chat_members(const ChatMembersOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_chat_add_member(const ChatAddMemberOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_chat_kick(const ChatKickOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_chat_set_retention(const ChatSetRetentionOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

CliExitCode run_cmd_policy_show(const PolicyShowOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_policy_set(const PolicySetOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

CliExitCode run_cmd_audit_list(const AuditListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_audit_verify_chain(const AuditVerifyChainOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

}  // namespace teleneko::cli
