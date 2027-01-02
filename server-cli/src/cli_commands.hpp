/**
 * @file cli_commands.hpp
 * @brief Lifecycle and offline-audit command option structs, handlers, and the
 *        unified CLI11 `run_cli_argv()` dispatcher for `server-cli`.
 *
 * Covers Track A initialization (`init`), SQLite online backup with SHA-256
 * manifest (`backup`), retention pruning & CAS garbage collection (`prune`),
 * offline Track A audit decryption (`audit decrypt` / `audit-decrypt`), and
 * full `argv` routing across all administrative subcommands.
 *
 * Architectural notes:
 * - **Offline DB access vs online invalidation (`BD-1`)**: Lifecycle commands
 *   operate directly on the configured SQLite3 or MySQL 8.0 store without
 *   requiring a running `teleneko-server` daemon; global flags parsed by
 *   `run_cli_argv()` propagate `--control-url` / `--control-admin-token(-file)`
 *   to administrative handlers that need online session eviction.
 * - **Audit attribution (`--operator-id`)**: Global `--operator-id` (or
 *   `TELENEKO_OPERATOR_ID`) is copied into every mutating command's options so
 *   `audit_logs` records the responsible operator.
 * - **Exit-code contract**: Every handler returns a `CliExitCode` (`0` = Ok,
 *   `1` = RuntimeError, `2` = InvalidArguments, `3` = PolicyOrTrackViolation),
 *   which `run_cli_argv()` converts directly to the process exit status.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <ostream>
#include <string>
#include <vector>

#include "cli_context.hpp"

namespace teleneko::cli {

/**
 * @brief Options for `teleneko init` (database schema initialization and offline
 *        Tenant Audit Keypair generation).
 */
struct InitOptions {
  StoreConnectionConfig conn;              ///< Resolved SQLite3 or MySQL 8.0 connection config.
  std::filesystem::path db_path;           ///< Legacy/direct SQLite DB path override.
  std::filesystem::path media_root;        ///< Legacy/direct Track A CAS media root override.
  std::filesystem::path offline_tak_priv_out; ///< Destination file for 0600 offline `TAK_priv` hex key.
  bool guest_enabled = false;              ///< Initial Track A guest-lease enablement flag.
  uint32_t guest_ttl_sec = 3600;           ///< Initial Track A guest-lease TTL in seconds.
  uint32_t default_retention_days = 90;    ///< Global default Track A message retention window (days).
  uint32_t max_retention_days = 365;       ///< Upper bound on per-chat Track A retention overrides (days).
};

/**
 * @brief Options for `teleneko backup` (consistent SQLite online backup + CAS blob copy).
 */
struct BackupOptions {
  StoreConnectionConfig conn;        ///< Resolved storage connection config (SQLite only).
  std::filesystem::path db_path;     ///< Legacy/direct SQLite DB path override.
  std::filesystem::path media_root;  ///< Legacy/direct CAS media root override.
  std::filesystem::path output_dir;  ///< Target directory receiving `track_a_backup.db` and `blobs/`.
};

/**
 * @brief Options for `teleneko prune` (Track A retention pruning and CAS GC).
 */
struct PruneOptions {
  StoreConnectionConfig conn;        ///< Resolved Track A storage connection config.
  std::filesystem::path db_path;     ///< Legacy/direct SQLite DB path override.
  std::filesystem::path media_root;  ///< Legacy/direct CAS media root override.
  std::string chat_id;               ///< Target Track A chat ID (`c_<uuidv7>`); `s_*` rejected.
  bool all_chats = false;            ///< When `true`, paginates all `active` Track A chats and skips `archived` chats.
  int64_t now_ms = 0;                ///< Optional UTC epoch ms override (`0` uses wall-clock time).
  std::string operator_id = "cli_operator"; ///< Operator ID recorded in `audit_logs`.
};

/**
 * @brief Options for `teleneko audit decrypt` (offline decryption of a retained
 *        Track A message using the air-gapped `TAK_priv`).
 */
struct AuditDecryptOptions {
  StoreConnectionConfig conn;                               ///< Resolved Track A storage connection config.
  std::filesystem::path db_path;                            ///< Legacy/direct SQLite DB path override.
  std::filesystem::path offline_tak_priv_path;              ///< Single offline `TAK_priv` path (legacy callers).
  std::vector<std::filesystem::path> offline_tak_priv_paths;///< One or more offline `TAK_priv` hex files (for `Single`, `AnyOfN`, or `AllOfN`).
  std::string chat_id;                                      ///< Track A chat ID (`c_<uuidv7>`); `s_*` rejected with `PolicyOrTrackViolation`.
  std::string message_id;                                   ///< Retained Track A message ID (`m_<uuidv7>`).
  std::string operator_id = "u_cli_operator";               ///< Operator ID recorded in `audit_logs`.
};

/**
 * @brief Initializes the Track A database schema, generates the v1 Tenant Audit
 *        Keypair (`TAK_pub` stored in `server_policies`, `TAK_priv` written with
 *        mode `0600`), and persists initial global policies.
 *
 * @param opts Connection, migration, key-output, and initial L1 policy options.
 * @param style Output formatting options (ANSI / JSON).
 * @param out Standard output stream.
 * @param err Standard error stream.
 * @return `CliExitCode::Ok` on success, `InvalidArguments` if required paths are
 *         missing, or `RuntimeError` on migration/I/O failure.
 */
CliExitCode run_cmd_init(const InitOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/**
 * @brief Performs a consistent SQLite online backup via `sqlite3_backup_*`,
 *        copies Track A CAS `blobs/` (excluding transient `.tmp.*` files), and
 *        writes a SHA-256 `backup_manifest.json` (never copying private keys).
 *
 * Rejects MySQL targets with `InvalidArguments` (use `mysqldump --single-transaction`).
 *
 * @param opts SQLite source, optional CAS `media_root`, and backup destination directory.
 * @param style Output formatting options (ANSI / JSON).
 * @param out Standard output stream.
 * @param err Standard error stream.
 * @return `CliExitCode::Ok`, `InvalidArguments`, or `RuntimeError`.
 */
CliExitCode run_cmd_backup(const BackupOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/**
 * @brief Prunes expired Track A messages for `opts.chat_id` (or across all
 *        `active` chats when `opts.all_chats` is set, skipping `archived` chats)
 *        according to effective retention cutoffs and reclaims unreferenced CAS blobs.
 *
 * Rejects Track B IDs (`s_*`) with `CliExitCode::PolicyOrTrackViolation`.
 *
 * @param opts Target chat or `--all` flag, optional timestamp override, and operator ID.
 * @param style Output formatting options (ANSI / JSON).
 * @param out Standard output stream.
 * @param err Standard error stream.
 * @return `CliExitCode::Ok`, `InvalidArguments`, `PolicyOrTrackViolation`, or `RuntimeError`.
 */
CliExitCode run_cmd_prune(const PruneOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/**
 * @brief Decrypts a retained Track A message offline using one or more `TAK_priv`
 *        key files (`SINGLE`, `ANY_OF_N`, or `ALL_OF_N`), wipes secret key and
 *        plaintext buffers after output, and records a `CLI_AUDIT_DECRYPT_RETAINED`
 *        entry in `audit_logs`.
 *
 * Security invariant: Track B sessions (`s_*`) are strictly rejected with
 * `CliExitCode::PolicyOrTrackViolation`.
 *
 * @param opts Database connection, key file path(s), target chat/message IDs, and operator ID.
 * @param style Output formatting options (ANSI / JSON).
 * @param out Standard output stream.
 * @param err Standard error stream.
 * @return `CliExitCode::Ok`, `InvalidArguments`, `PolicyOrTrackViolation`, or `RuntimeError`.
 */
CliExitCode run_cmd_audit_decrypt(const AuditDecryptOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

/**
 * @brief Parses and dispatches a full `argc`/`argv` CLI invocation via CLI11.
 *
 * Shared entry point between `main()`, the interactive REPL, and unit tests.
 *
 * @param argc Argument count.
 * @param argv Argument vector.
 * @param style Base output style (may be overridden by `--json`).
 * @param out Standard output stream.
 * @param err Standard error stream.
 * @param stdin_stream Optional input stream for `--password-stdin` / `--passphrase-stdin` (defaults to `std::cin`).
 * @return Integer process exit code corresponding to `CliExitCode`.
 */
int run_cli_argv(int argc,
                 const char* const* argv,
                 const OutputStyle& style,
                 std::ostream& out,
                 std::ostream& err,
                 std::istream* stdin_stream = nullptr);

}  // namespace teleneko::cli
