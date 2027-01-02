/**
 * @file cli_context.hpp
 * @brief Shared CLI exit codes, output formatting, storage connection
 *        configuration, and utility helpers for `server-cli`.
 *
 * Defines the standard scripting exit code contract (`CliExitCode`), TTY/ANSI
 * styling helpers (`OutputStyle`), and precedence-resolved Track A storage
 * configuration (`StoreConnectionConfig`) supporting both SQLite3 and MySQL 8.0.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace teleneko::cli {

/**
 * @brief Standard process exit codes for one-shot scripting and CI pipelines.
 */
enum class CliExitCode : int {
  Ok = 0,                    ///< Command completed successfully.
  RuntimeError = 1,          ///< I/O, database, cryptographic, or runtime failure.
  InvalidArguments = 2,      ///< Missing, malformed, or conflicting CLI flags/arguments.
  PolicyOrTrackViolation = 3, ///< Rejected due to Track B isolation or RBAC/policy rules.
};

/**
 * @brief Controls ANSI colorization and structured JSON emission for CLI output.
 */
struct OutputStyle {
  bool enable_ansi = false;  ///< Emit ANSI SGR color tags when stdout is an interactive TTY.
  bool json_output = false;  ///< Emit machine-readable JSON instead of human-readable text.

  /** @brief Returns the `[OK] ` prefix (green when ANSI is enabled). */
  std::string ok_tag() const { return enable_ansi ? "\x1b[32m[OK]\x1b[0m " : "[OK] "; }
  /** @brief Returns the `[ERR] ` prefix (red when ANSI is enabled). */
  std::string err_tag() const { return enable_ansi ? "\x1b[31m[ERR]\x1b[0m " : "[ERR] "; }
  /** @brief Returns the `[WARN] ` prefix (yellow when ANSI is enabled). */
  std::string warn_tag() const { return enable_ansi ? "\x1b[33m[WARN]\x1b[0m " : "[WARN] "; }
};

/**
 * @brief Connection parameters for opening a Track A metadata/media store
 *        (either SQLite3 or MySQL 8.0).
 */
struct StoreConnectionConfig {
  std::filesystem::path config_toml_path;  ///< Optional TOML config file (`-c`/`--config` or `TELENEKO_CONFIG`).
  std::filesystem::path sqlite_db_path;    ///< SQLite3 database path (`--db` or `TELENEKO_DB`).
  std::filesystem::path media_root;        ///< Track A CAS media root directory (`--media-root` or `TELENEKO_MEDIA_ROOT`).
  std::string mysql_host;                  ///< MySQL 8.0 hostname (`--mysql-host` or `TELENEKO_MYSQL_HOST`).
  uint16_t mysql_port = 3306;              ///< MySQL 8.0 TCP port (default 3306).
  std::string mysql_user = "teleneko";     ///< MySQL 8.0 username.
  std::string mysql_password;              ///< MySQL 8.0 password.
  std::filesystem::path mysql_password_file; ///< Optional 0600 MySQL password file (`--mysql-password-file` / `TELENEKO_MYSQL_PASSWORD_FILE`).
  std::string mysql_db = "teleneko";       ///< MySQL 8.0 schema/database name.
  bool mysql_require_tls = false;          ///< Enforce TLS for MySQL 8.0 transport (`--mysql-require-tls`).
  std::string mysql_ssl_ca_pem;            ///< Optional PEM CA bundle for MySQL 8.0 server verification.
  std::string mysql_ssl_cert_pem;          ///< Optional PEM client certificate for MySQL 8.0 mTLS.
  std::string mysql_ssl_key_pem;           ///< Optional PEM client private key for MySQL 8.0 mTLS.
  bool mysql_ssl_verify_server_cert = true;///< Verify MySQL server certificate when `mysql_ssl_ca_pem` is set.
  std::filesystem::path totp_kek_file;     ///< Optional 32-byte hex KEK file (`--totp-kek-file` / `TELENEKO_TOTP_KEK_FILE`).
  bool require_totp_kek = false;           ///< When true, refuse writing plaintext TOTP secrets without a KEK file (`--require-totp-kek` / `TELENEKO_REQUIRE_TOTP_KEK`).
  std::string operator_id = "cli_operator";///< Global operator ID recorded in `audit_logs` (`--operator-id` / `TELENEKO_OPERATOR_ID`).
  std::string control_url;                 ///< Optional live daemon control-plane base URL (`--control-url` / `TELENEKO_CONTROL_URL`).
  std::string control_admin_token;         ///< Optional Bearer token for `/v1/admin/*` (`--control-admin-token`).
  std::filesystem::path control_admin_token_file; ///< Optional 0600 file supplying admin Bearer token (`--control-admin-token-file`).
  std::string control_tls_ca_pem;          ///< Optional PEM CA bundle for verifying HTTPS control plane.

  /** @brief Returns `true` when MySQL backend is selected (`mysql_host` is non-empty). */
  bool uses_mysql() const noexcept { return !mysql_host.empty(); }

  /**
   * @brief Populates unset fields from `TELENEKO_*` environment variables and
   *        the `[storage]` section of `config_toml_path` (if provided).
   *
   * Precedence order (highest to lowest):
   * `explicit CLI flags > environment variables > TOML config file > built-in defaults`.
   *
   * @param error_out Optional pointer receiving TOML parse error text on failure.
   * @return `true` on success; `false` if the specified TOML file fails to parse.
   */
  bool apply_config_and_env_defaults(std::string* error_out = nullptr);

  /** @brief Fills unset connection fields from `TELENEKO_*` environment variables. */
  void apply_env_defaults();
};

/** @brief Detects whether stdout is an interactive TTY and `NO_COLOR` is unset. */
bool detect_ansi_enabled() noexcept;

/** @brief Returns current wall-clock UTC time in milliseconds since Unix epoch. */
int64_t current_utc_ms();

/**
 * @brief Reads an entire UTF-8/ASCII text file into a `std::string`.
 * @param path File path to read.
 * @return File contents, or an empty string if the file cannot be opened.
 */
std::string load_text_file(const std::filesystem::path& path);

/** @brief Encodes raw bytes as lowercase hexadecimal characters. */
std::string bytes_to_hex(std::span<const uint8_t> data);

/**
 * @brief Decodes a hexadecimal string (trimming trailing whitespace/newlines)
 *        into a zeroized-on-destruction SecureByteBuffer.
 *
 * @param hex Hexadecimal key material string.
 * @return Decoded SecureByteBuffer, or `std::nullopt` if empty, odd-length, or non-hex.
 */
std::optional<shared::crypto::SecureByteBuffer> hex_to_secure_bytes(std::string_view hex);

/**
 * @brief Parses a CLI role name (`owner|admin|moderator|member|guest`) into ChatRole.
 */
std::optional<shared::identity::ChatRole> parse_chat_role(std::string_view role_str);

/**
 * @brief Reads a single secret from @p path, trimming trailing CR/LF characters.
 * @return Non-empty secret string, or `std::nullopt` if unreadable or empty.
 */
std::optional<std::string> read_secret_file_trimmed(const std::filesystem::path& path,
                                                    std::string* error_out = nullptr);

/**
 * @brief Reads one line from @p in (e.g., stdin) and trims trailing CR/LF.
 */
std::optional<std::string> read_secret_line_trimmed(std::istream& in,
                                                    std::string* error_out = nullptr);

/**
 * @brief Atomically writes @p data to @p path with POSIX mode `0600` (`fsync` + `rename`).
 */
bool write_bytes_atomic_0600(const std::filesystem::path& path,
                             std::span<const uint8_t> data,
                             std::string* error_out = nullptr);

/**
 * @brief Computes lowercase 64-char SHA-256 hex digest and byte size of a file on disk.
 */
std::optional<std::string> sha256_file_hex(const std::filesystem::path& path,
                                           uint64_t* size_out = nullptr,
                                           std::string* error_out = nullptr);

/**
 * @brief Invokes `POST /v1/admin/sessions/invalidate` on the live daemon configured in `cfg.control_url`.
 *
 * When `cfg.control_url` is empty, returns `true` with `*invalidated_out = 0` (no-op).
 */
bool notify_control_plane_invalidate_session(const StoreConnectionConfig& cfg,
                                             std::string_view user_id,
                                             std::string_view device_id,
                                             size_t* invalidated_out = nullptr,
                                             std::string* error_out = nullptr);

/**
 * @brief Opens either a SQLite3 or MySQL 8.0 Track A store according to `cfg`.
 *
 * @param cfg Resolved storage connection configuration.
 * @param error_out Optional pointer receiving a diagnostic message on failure.
 * @return Connected `ITrackAStore` instance, or `nullptr` on failure.
 */
std::unique_ptr<server::storage::ITrackAStore> open_track_a_store(
    const StoreConnectionConfig& cfg,
    std::string* error_out);

}  // namespace teleneko::cli
