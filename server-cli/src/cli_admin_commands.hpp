/**
 * @file cli_admin_commands.hpp
 * @brief Administrative subcommand option structs and handlers for `user`,
 *        `device`, `chat` (Track A only), `policy`, `audit`, `invite`,
 *        `guest`, `restore`, `doctor`, and `keys` command trees.
 *
 * Architectural notes:
 * - **Track A vs Track B isolation**: All `chat` and `audit` handlers reject
 *   Track B session IDs (`s_<uuidv7>`) with `CliExitCode::PolicyOrTrackViolation`.
 * - **Offline DB access vs online invalidation (`BD-1`)**: Handlers mutate
 *   Track A storage directly offline; security-critical revocations (`user
 *   set-status`, `user reset-password`, `device revoke`, `device revoke-all`,
 *   `guest revoke`) additionally call `notify_control_plane_invalidate_session()`
 *   when `--control-url` is configured to evict active daemon sessions immediately.
 * - **Audit attribution (`--operator-id`)**: Mutating option structs carry
 *   `operator_id` (populated from global `--operator-id` / `TELENEKO_OPERATOR_ID`)
 *   and append hash-chained entries to `audit_logs`.
 * - **Exit-code contract**: Every handler returns a `CliExitCode` (`0` = Ok,
 *   `1` = RuntimeError, `2` = InvalidArguments, `3` = PolicyOrTrackViolation).
 * - **Physical key/data separation**: `backup`/`restore` exclude key files
 *   entirely, whereas `keys export-encrypted`/`import-encrypted` manage keys in
 *   authenticated `TKB1` Argon2id + XChaCha20-Poly1305 containers.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#include "cli_context.hpp"

namespace teleneko::cli {

// --- user subcommands ---

/** @brief Options for `user create` (Argon2id password hashing + optional TOTP/recovery codes). */
struct UserCreateOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string username;                     ///< Unique account username.
  std::string password;                     ///< Raw password to hash via Argon2id.
  bool enable_totp = false;                 ///< Whether to generate a TOTP secret and recovery codes.
  size_t recovery_code_count = 8;           ///< Number of single-use recovery codes when TOTP is enabled.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user list`. */
struct UserListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  uint32_t limit = 100;        ///< Maximum number of users to return.
};

/** @brief Options for `user info` (lookup by `--user-id` or `--username`). */
struct UserInfoOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string user_id;         ///< Optional canonical user ID (`u_<uuidv7>`).
  std::string username;        ///< Optional username fallback when `user_id` is omitted.
};

/** @brief Options for `user set-status` (`active`, `disabled`, or `locked`). */
struct UserSetStatusOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  std::string status;                       ///< Target status (`"active"`, `"disabled"`, or `"locked"`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user set-dm-policy` (`everyone`, `shared_chat_only`, or `nobody`). */
struct UserSetDmPolicyOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  std::string dm_policy;                    ///< Target DM privacy policy (`"everyone"|"shared_chat_only"|"nobody"`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user reset-recovery-codes`. */
struct UserResetRecoveryCodesOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  size_t count = 8;                         ///< Number of fresh single-use recovery codes to generate.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user totp-disable` (atomically zeroes all TOTP state and recovery codes). */
struct UserTotpDisableOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user totp-rotate-kek` (re-encrypts all at-rest TOTP secrets from old KEK to new KEK). */
struct UserTotpRotateKekOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::filesystem::path old_kek_file;       ///< Current 32-byte hex TOTP KEK file.
  std::filesystem::path new_kek_file;       ///< Replacement 32-byte hex TOTP KEK file.
  bool allow_plaintext_migration = false;   ///< Also encrypt legacy non-TKT1 plaintext secrets.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user reset-password` (operator Argon2id password reset). */
struct UserResetPasswordOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  std::string new_password;                 ///< New password (min 8 bytes; hashed with Argon2id).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `user gpg list`. */
struct UserGpgListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string user_id;         ///< Optional canonical user ID (`u_<uuidv7>`).
  std::string username;        ///< Optional username fallback when `user_id` is omitted.
};

/** @brief Options for `user gpg revoke`. */
struct UserGpgRevokeOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Target user ID (`u_<uuidv7>`).
  std::string fingerprint;                  ///< 40-hex uppercase OpenPGP fingerprint to revoke.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

// --- device subcommands ---

/** @brief Options for `device list` (active or all devices for a user). */
struct DeviceListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string user_id;         ///< Optional canonical user ID (`u_<uuidv7>`).
  std::string username;        ///< Optional username fallback when `user_id` is omitted.
  bool include_revoked = false;///< Include revoked devices in output (`--include-revoked`).
};

/** @brief Options for `device revoke` (single-device revocation). */
struct DeviceRevokeOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Owning user ID (`u_<uuidv7>`).
  std::string device_id;                    ///< Device ID to revoke (`d_<uuidv7>`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `device revoke-all` (revokes every active device for a user). */
struct DeviceRevokeAllOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string user_id;                      ///< Owning user ID (`u_<uuidv7>`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

// --- chat subcommands (Track A only) ---

/** @brief Options for `chat create` (creates a new `c_<uuidv7>` Track A chat at epoch 1). */
struct ChatCreateOptions {
  StoreConnectionConfig conn;                      ///< Track A store connection configuration.
  std::string chat_type = "group";                 ///< `direct | group | public_channel | private_room`.
  std::string title;                               ///< Human-readable chat title.
  std::optional<uint32_t> retention_days_override; ///< Optional per-chat retention window in days.
  std::string owner_user_id;                       ///< Optional initial owner user ID (`u_<uuidv7>`).
  std::string operator_id = "cli_operator";        ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `chat list` (list Track A `c_<uuidv7>` chats). */
struct ChatListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  uint32_t limit = 100;        ///< Maximum number of Track A chats to return.
};

/** @brief Options for `chat info`. */
struct ChatInfoOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string chat_id;         ///< Track A chat ID (`c_<uuidv7>`).
};

/** @brief Options for `chat members`. */
struct ChatMembersOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string chat_id;         ///< Track A chat ID (`c_<uuidv7>`).
};

/** @brief Options for `chat add-member` (adds a `u_*` or `g_*` principal with RBAC role). */
struct ChatAddMemberOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string chat_id;                      ///< Track A chat ID (`c_<uuidv7>`).
  std::string principal_id;                 ///< Registered user (`u_<uuidv7>`) or guest (`g_<uuidv7>`).
  std::string role = "member";              ///< RBAC role (`owner|admin|moderator|member|guest`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `chat set-role` (updates member RBAC role; rejects setting a 2nd Owner). */
struct ChatSetRoleOptions {
  StoreConnectionConfig conn;      ///< Track A store connection configuration.
  std::string chat_id;             ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;       ///< Acting user ID requiring `ManageRoles` permission.
  std::string target_principal_id; ///< Target member ID (`u_*` or `g_*`).
  std::string role;                ///< Target RBAC role (`admin|moderator|member|guest`; `owner` rejected).
};

/** @brief Options for `chat kick` (kicks target and rotates epoch + 1 with per-device sealing). */
struct ChatKickOptions {
  StoreConnectionConfig conn;      ///< Track A store connection configuration.
  std::string chat_id;             ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;       ///< Acting user ID requiring `KickMembers` RBAC permission.
  std::string target_principal_id; ///< Principal ID to evict from the chat.
};

/** @brief Options for `chat set-retention`. */
struct ChatSetRetentionOptions {
  StoreConnectionConfig conn;             ///< Track A store connection configuration.
  std::string chat_id;                    ///< Track A chat ID (`c_<uuidv7>`).
  std::optional<uint32_t> retention_days; ///< New per-chat retention override in days.
  bool clear_override = false;            ///< When `true`, clears override to inherit global policy.
};

/** @brief Options for `chat rename` (Admin/Owner only; forbids `direct` chats). */
struct ChatRenameOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  std::string chat_id;         ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;   ///< Acting Admin/Owner user ID (`u_<uuidv7>`).
  std::string title;           ///< New non-empty UTF-8 chat title (<= 128 bytes).
};

/** @brief Options for `chat transfer-owner` (atomic Owner -> Admin, target -> Owner). */
struct ChatTransferOwnerOptions {
  StoreConnectionConfig conn;      ///< Track A store connection configuration.
  std::string chat_id;             ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;       ///< Current Owner user ID (`u_<uuidv7>`).
  std::string new_owner_user_id;   ///< Active registered member receiving ownership (`u_<uuidv7>`).
};

/** @brief Options for `chat mute-member` (temporarily mute or unmute a lower-role member). */
struct ChatMuteMemberOptions {
  StoreConnectionConfig conn;          ///< Track A store connection configuration.
  std::string chat_id;                 ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;           ///< Acting Moderator/Admin/Owner user ID (`u_<uuidv7>`).
  std::string target_principal_id;     ///< Target member (`u_*` or `g_*`) with lower RBAC role.
  std::optional<uint64_t> duration_sec;///< Relative mute duration in seconds from now.
  std::optional<int64_t> until_ms;     ///< Absolute mute expiry timestamp (UTC epoch ms).
  bool unmute = false;                 ///< When `true`, clears the mute (`muted_until_ms = 0`).
};

/** @brief Options for `chat set-slow-mode` (configure per-member messages/min cap; 0 disables). */
struct ChatSetSlowModeOptions {
  StoreConnectionConfig conn;       ///< Track A store connection configuration.
  std::string chat_id;              ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;        ///< Acting Admin/Owner user ID (`u_<uuidv7>`).
  uint32_t max_msgs_per_min = 0;    ///< Per-member messages/min cap (`0` disables slow mode).
};

/** @brief Options for `chat policy show` (inspect unified L2 per-chat policies). */
struct ChatPolicyShowOptions {
  StoreConnectionConfig conn;       ///< Track A store connection configuration.
  std::string chat_id;              ///< Track A chat ID (`c_<uuidv7>`).
};

/** @brief Options for `chat policy set` (partial update of unified L2 per-chat policies under L1 ceilings). */
struct ChatPolicySetOptions {
  StoreConnectionConfig conn;             ///< Track A store connection configuration.
  std::string chat_id;                    ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;              ///< Acting Admin/Owner user ID (`u_<uuidv7>`).
  server::storage::ChatPolicyPatch patch; ///< Partial L2 policy overrides and clear flags.
};

/** @brief Options for `chat archive` / `chat unarchive` (soft-archive freeze; never deletes data). */
struct ChatArchiveOptions {
  StoreConnectionConfig conn;       ///< Track A store connection configuration.
  std::string chat_id;              ///< Track A chat ID (`c_<uuidv7>`).
  std::string actor_user_id;        ///< Acting Owner user ID (`u_<uuidv7>`).
  bool archive = true;              ///< `true` = archive (freeze); `false` = unarchive (restore).
};

/** @brief Options for `chat purge` (CLI-only irreversible physical destruction of a Track A chat). */
struct ChatPurgeOptions {
  StoreConnectionConfig conn;                  ///< Track A store connection configuration.
  std::string chat_id;                         ///< Track A chat ID (`c_<uuidv7>`) to purge.
  std::string confirm_chat_id;                 ///< Mandatory double-confirmation matching `chat_id`.
  std::filesystem::path media_root = "./data/media"; ///< CAS media root directory for physical GC.
  std::string operator_id = "cli_operator";    ///< Operator ID recorded in `audit_logs`.
};

// --- policy subcommands ---

/** @brief Options for `policy show`. */
struct PolicyShowOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
};

/** @brief Options for `policy set` (partial update of global `server_policies`). */
struct PolicySetOptions {
  StoreConnectionConfig conn;                      ///< Track A store connection configuration.
  std::optional<bool> guest_enabled;               ///< Optional toggle for Track A guest leases.
  std::optional<uint32_t> guest_ttl_sec;           ///< Optional guest lease TTL in seconds.
  std::optional<uint32_t> default_retention_days;  ///< Optional global default retention window.
  std::optional<uint32_t> max_retention_days;      ///< Optional global maximum retention ceiling.
  std::optional<uint32_t> mention_all_daily_limit; ///< Optional per-user per-group daily `@all` limit (`0` disables).
  std::optional<uint32_t> self_recall_window_sec;  ///< Optional member self-recall window in seconds (`0` disables; default 120).
  std::optional<uint32_t> audit_retention_days;    ///< Independent L1 retention for `messages_retained` (`0` = permanent).
  std::string operator_id = "cli_operator";        ///< Operator ID recorded in `audit_logs`.
};

// --- audit subcommands ---

/** @brief Options for `audit list`. */
struct AuditListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  uint32_t limit = 50;         ///< Maximum audit log entries to return.
  std::string action_filter;   ///< Optional exact `action_type` filter (`--action`).
  std::string actor_id_filter; ///< Optional exact `actor_id` filter (`--actor-id`).
  std::string chat_id_filter;  ///< Optional exact `target_chat_id` filter (`--chat-id`).
};

/** @brief Options for `audit verify-chain`. */
struct AuditVerifyChainOptions {
  StoreConnectionConfig conn;        ///< Track A store connection configuration.
  uint32_t limit = 10000;            ///< Maximum audit log entries to hash-verify.
  std::string anchor_hash;           ///< Optional 64-hex external anchor `entry_hash` (`--anchor`).
  std::filesystem::path anchor_file; ///< Optional append-only JSONL anchor file (`--anchor-file`).
};

/** @brief Options for `audit prune-retained` (explicit admin cleanup of expired `messages_retained`). */
struct AuditPruneRetainedOptions {
  StoreConnectionConfig conn;                  ///< Track A store connection configuration.
  std::optional<uint32_t> older_than_days;     ///< Optional override age in days (defaults to `server_policies.audit_retention_days`).
  std::filesystem::path media_root = "./data/media"; ///< CAS media root directory for physical GC.
  std::string operator_id = "cli_operator";    ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `audit keygen` (independent offline X25519 auditor keypair, zero master key). */
struct AuditKeygenOptions {
  std::filesystem::path priv_out_path;  ///< Target `0600` output path for 32-byte hex `TAK_priv`.
};

/** @brief Options for `audit policy show` (inspect active single- or multi-auditor policy). */
struct AuditPolicyShowOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
};

/** @brief Options for `audit policy set` (configure single / any_of_n / all_of_n multi-auditor policy). */
struct AuditPolicySetOptions {
  StoreConnectionConfig conn;                 ///< Track A store connection configuration.
  std::string mode;                           ///< `"single"`, `"any_of_n"`, or `"all_of_n"`.
  std::vector<std::string> auditor_specs;     ///< Entries formatted as `"<auditor_id>:<64-hex-x25519-pub>"`.
  std::optional<uint32_t> key_version;        ///< Optional explicit `audit_key_version` (defaults to current + 1).
  std::string operator_id = "cli_operator";   ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `audit decrypt-share` (air-gapped single-auditor DEK share extraction). */
struct AuditDecryptShareOptions {
  StoreConnectionConfig conn;                  ///< Track A store connection configuration.
  std::filesystem::path offline_tak_priv_path; ///< Path to 32-byte hex `TAK_priv` on this auditor's machine.
  std::string chat_id;                         ///< Track A chat ID (`c_<uuidv7>`); `s_*` rejected.
  std::string message_id;                      ///< Retained message ID (`m_<uuidv7>`).
  std::filesystem::path out_share_path;        ///< Optional `0600` JSON output file path for the decrypted share.
};

/** @brief Options for `audit combine-shares` (combine air-gapped auditor shares to decrypt plaintext). */
struct AuditCombineSharesOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string chat_id;                      ///< Track A chat ID (`c_<uuidv7>`); `s_*` rejected.
  std::string message_id;                   ///< Retained message ID (`m_<uuidv7>`).
  std::vector<std::string> share_specs;     ///< Repeatable JSON share file paths or `<slot>:<total>:<mode>:<64-hex>` specs.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `audit derive-subkey` (hardened HKDF-SHA256 TAK subkey derivation). */
struct AuditDeriveSubkeyOptions {
  StoreConnectionConfig conn;              ///< Optional Track A store connection (used when `apply_to_policy` is true).
  std::filesystem::path master_seed_path;  ///< Path to offline 32-byte hex `TAK_master_seed` file.
  bool generate_master_seed = false;       ///< If true, generates and persists a new `0600` master seed at `master_seed_path`.
  uint32_t key_version = 1;                ///< Target `audit_key_version` (`>= 1`).
  std::string scope_label = "default";     ///< Scope label (e.g., `"2026-Q2"` or `"c_<uuidv7>"`).
  std::filesystem::path subkey_priv_out;   ///< Optional `0600` output path for derived 32-byte hex `sub_tak_priv`.
  bool apply_to_policy = false;            ///< If true, rotates `server_policies` to the derived public key & version.
  std::string operator_id = "cli_operator";///< Operator identifier recorded in `audit_logs` when rotating policy.
};

// --- invite subcommands ---

/** @brief Options for `invite create` (issues a SHA-256 hashed self-registration invite token). */
struct InviteCreateOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  uint32_t max_uses = 1;                    ///< Maximum permitted registrations for this token.
  uint32_t ttl_sec = 86400;                 ///< Token lifetime in seconds (default 24h).
  std::string note;                         ///< Optional operator note/label.
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `invite list`. */
struct InviteListOptions {
  StoreConnectionConfig conn;  ///< Track A store connection configuration.
  uint32_t limit = 50;         ///< Maximum invite records to display.
};

/** @brief Options for `invite revoke`. */
struct InviteRevokeOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string invite_id;                    ///< Target invite identifier (`i_<uuidv7>`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

// --- guest subcommands ---

/** @brief Options for `guest list`. */
struct GuestListOptions {
  StoreConnectionConfig conn;    ///< Track A store connection configuration.
  bool include_expired = false;  ///< Include expired and revoked guest leases.
  uint32_t limit = 100;          ///< Maximum guest leases to display.
  int64_t now_ms = 0;            ///< Optional UTC epoch ms override (`0` uses wall-clock time).
};

/** @brief Options for `guest revoke`. */
struct GuestRevokeOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  std::string guest_id;                     ///< Target guest lease ID (`g_<uuidv7>`).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/** @brief Options for `guest prune`. */
struct GuestPruneOptions {
  StoreConnectionConfig conn;               ///< Track A store connection configuration.
  int64_t now_ms = 0;                       ///< Optional UTC epoch ms override (`0` uses wall-clock time).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

// --- restore, doctor & encrypted key backup subcommands ---

/** @brief Options for `restore --in <dir>` (SHA-256 manifest verification + atomic restore). */
struct RestoreOptions {
  StoreConnectionConfig conn;         ///< Target SQLite DB and CAS media root configuration.
  std::filesystem::path input_dir;    ///< Backup directory created by `teleneko backup`.
};

/** @brief Options for `doctor` (offline Track A store, audit chain, CAS, and key hygiene check). */
struct DoctorOptions {
  StoreConnectionConfig conn;             ///< Track A store and media configuration.
  std::filesystem::path checkpoint_key_file; ///< Optional checkpoint signing key file to inspect.
};

/** @brief Options for `keys export-encrypted` (`TKB1` Argon2id + XChaCha20-Poly1305 container). */
struct KeysExportEncryptedOptions {
  std::filesystem::path out_file;             ///< Output path for encrypted `.tkb` container (`0600`).
  std::filesystem::path totp_kek_file;        ///< Optional 32-byte hex `totp_kek.key` path.
  std::filesystem::path checkpoint_key_file;  ///< Optional 64-byte hex `checkpoint_ed25519.key` path.
  std::string passphrase;                     ///< Strong passphrase (from `--passphrase-stdin` / `--passphrase-file`).
};

/** @brief Options for `keys import-encrypted` (decrypts `TKB1` container and writes `0600` keys). */
struct KeysImportEncryptedOptions {
  std::filesystem::path in_file;              ///< Input encrypted `.tkb` container path.
  std::filesystem::path totp_kek_out;         ///< Destination path for restored `totp_kek.key`.
  std::filesystem::path checkpoint_key_out;   ///< Destination path for restored `checkpoint_ed25519.key`.
  bool overwrite = false;                     ///< Permit overwriting existing key files.
  std::string passphrase;                     ///< Strong passphrase (from `--passphrase-stdin` / `--passphrase-file`).
};

/** @brief Creates a registered user account with Argon2id password hash and optional TOTP. */
CliExitCode run_cmd_user_create(const UserCreateOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Lists registered user accounts up to `opts.limit`. */
CliExitCode run_cmd_user_list(const UserListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Displays detailed metadata and remaining recovery code count for a user. */
CliExitCode run_cmd_user_info(const UserInfoOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Transitions a user account between `active` and `disabled`. */
CliExitCode run_cmd_user_set_status(const UserSetStatusOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Updates a user account's direct-message privacy policy (`everyone|shared_chat_only|nobody`). */
CliExitCode run_cmd_user_set_dm_policy(const UserSetDmPolicyOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Replaces a user's single-use TOTP recovery codes with freshly generated ones. */
CliExitCode run_cmd_user_reset_recovery_codes(const UserResetRecoveryCodesOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Atomically disables TOTP 2FA, zeroes all stored TOTP secret/replay state, and clears recovery codes. */
CliExitCode run_cmd_user_totp_disable(const UserTotpDisableOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Re-encrypts all at-rest `TKT1` TOTP secrets from `old_kek_file` to `new_kek_file` (with optional plaintext migration). */
CliExitCode run_cmd_user_totp_rotate_kek(const UserTotpRotateKekOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Resets a registered user's Argon2id password hash and records `CLI_USER_PASSWORD_RESET`. */
CliExitCode run_cmd_user_reset_password(const UserResetPasswordOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Lists all hosted OpenPGP public keys (active, retired, revoked) for a user. */
CliExitCode run_cmd_user_gpg_list(const UserGpgListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Revokes a specific hosted OpenPGP key for a user and records `CLI_USER_GPG_REVOKED`. */
CliExitCode run_cmd_user_gpg_revoke(const UserGpgRevokeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Lists active (or all with `--include-revoked`) registered devices for a user. */
CliExitCode run_cmd_device_list(const DeviceListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Revokes a single user device via AuthenticationService, logs audit, and notifies live daemon. */
CliExitCode run_cmd_device_revoke(const DeviceRevokeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Revokes all active devices for a user, rotates active chat epochs, logs audit, and notifies live daemon. */
CliExitCode run_cmd_device_revoke_all(const DeviceRevokeAllOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Creates a new Track A chat (`c_<uuidv7>`) and optionally assigns an initial owner. */
CliExitCode run_cmd_chat_create(const ChatCreateOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Lists Track A chats (`c_<uuidv7>`) up to `opts.limit`. */
CliExitCode run_cmd_chat_list(const ChatListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Displays Track A chat metadata, epoch, and retention override (rejects `s_*`). */
CliExitCode run_cmd_chat_info(const ChatInfoOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Lists active members and RBAC roles in a Track A chat (rejects `s_*`). */
CliExitCode run_cmd_chat_members(const ChatMembersOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Adds or updates a member in a Track A chat, enforcing guest-role isolation. */
CliExitCode run_cmd_chat_add_member(const ChatAddMemberOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Updates a Track A member's RBAC role via TrackAChatService (rejects setting a 2nd Owner). */
CliExitCode run_cmd_chat_set_role(const ChatSetRoleOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Evicts a member and atomically rotates the Track A chat to `epoch + 1`. */
CliExitCode run_cmd_chat_kick(const ChatKickOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Sets or clears a Track A chat's per-chat retention override (rejects `s_*`). */
CliExitCode run_cmd_chat_set_retention(const ChatSetRetentionOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Renames a Track A group/channel/room via TrackAChatService RBAC (rejects `s_*`). */
CliExitCode run_cmd_chat_rename(const ChatRenameOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Atomically transfers Track A group ownership via TrackAChatService (rejects `s_*`). */
CliExitCode run_cmd_chat_transfer_owner(const ChatTransferOwnerOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Temporarily mutes or unmutes a lower-privileged member in a Track A chat (rejects `s_*`). */
CliExitCode run_cmd_chat_mute_member(const ChatMuteMemberOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Configures per-chat slow mode (max messages per minute per normal member; rejects `s_*`). */
CliExitCode run_cmd_chat_set_slow_mode(const ChatSetSlowModeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Displays the unified L2 `ChatPolicyRecord` for a Track A chat (rejects `s_*`). */
CliExitCode run_cmd_chat_policy_show(const ChatPolicyShowOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Partially updates unified L2 per-chat policies under L1 ceilings (rejects `s_*`). */
CliExitCode run_cmd_chat_policy_set(const ChatPolicySetOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Soft-archives or unarchives a Track A chat (Owner-only via ArchiveChat; never deletes data). */
CliExitCode run_cmd_chat_archive(const ChatArchiveOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Hard-purges a Track A chat, dependent tables, and exclusive CAS blobs (CLI-only, double-confirmed). */
CliExitCode run_cmd_chat_purge(const ChatPurgeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Displays the active global `server_policies` record. */
CliExitCode run_cmd_policy_show(const PolicyShowOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Applies partial updates to global `server_policies`, enforcing `default <= max` retention. */
CliExitCode run_cmd_policy_set(const PolicySetOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Lists tamper-evident `audit_logs` entries. */
CliExitCode run_cmd_audit_list(const AuditListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Recomputes and verifies SHA-256 `entry_hash` integrity across `audit_logs`. */
CliExitCode run_cmd_audit_verify_chain(const AuditVerifyChainOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Explicitly prunes `messages_retained` older than retention horizon and GCs released CAS blobs. */
CliExitCode run_cmd_audit_prune_retained(const AuditPruneRetainedOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Generates an independent offline X25519 auditor keypair (no master key) and writes `0600` private key. */
CliExitCode run_cmd_audit_keygen(const AuditKeygenOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Displays the active single- or multi-auditor policy from `server_policies`. */
CliExitCode run_cmd_audit_policy_show(const AuditPolicyShowOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Updates the active multi-auditor sealing policy (`single | any_of_n | all_of_n`) in `server_policies`. */
CliExitCode run_cmd_audit_policy_set(const AuditPolicySetOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Extracts a single auditor's decrypted DEK share offline (private key never leaves this device). */
CliExitCode run_cmd_audit_decrypt_share(const AuditDecryptShareOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Combines collected offline auditor shares (order-independent) to decrypt a retained Track A message. */
CliExitCode run_cmd_audit_combine_shares(const AuditCombineSharesOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Derives a hardened HKDF-SHA256 X25519 TAK subkey from an offline master seed and optionally rotates policy. */
CliExitCode run_cmd_audit_derive_subkey(const AuditDeriveSubkeyOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Issues a high-entropy registration invite token (plaintext printed once, SHA-256 stored). */
CliExitCode run_cmd_invite_create(const InviteCreateOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Lists registration invite token metadata (never plaintext tokens). */
CliExitCode run_cmd_invite_list(const InviteListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Revokes an active registration invite token by `i_<uuidv7>`. */
CliExitCode run_cmd_invite_revoke(const InviteRevokeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Lists Track A guest leases (active-only or including expired/revoked). */
CliExitCode run_cmd_guest_list(const GuestListOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Revokes a Track A guest lease, evicts from chats, logs audit, and notifies live daemon. */
CliExitCode run_cmd_guest_revoke(const GuestRevokeOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Prunes all expired and revoked Track A guest leases (`expires_at_ms <= now_ms`). */
CliExitCode run_cmd_guest_prune(const GuestPruneOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/** @brief Verifies SHA-256 backup manifest and atomically restores SQLite Track A DB & CAS blobs. */
CliExitCode run_cmd_restore(const RestoreOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Runs offline self-checks on DB schema/policy, audit chain, CAS permissions, and key hygiene. */
CliExitCode run_cmd_doctor(const DoctorOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Exports server keys into an Argon2id + XChaCha20-Poly1305 authenticated `TKB1` backup file. */
CliExitCode run_cmd_keys_export_encrypted(const KeysExportEncryptedOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
/** @brief Decrypts a `TKB1` key backup container and atomically restores keys with `0600` permissions. */
CliExitCode run_cmd_keys_import_encrypted(const KeysImportEncryptedOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

}  // namespace teleneko::cli
