/**
 * @file client_runtime_config.hpp
 * @brief Persistent TOML configuration loader and serializer for Teleneko clients (`client.toml`).
 *
 * Architectural role:
 * - Centralizes client connection settings (TLS 1.3 verification, `KEY-6` multi-SPKI pins,
 *   outbound proxy URL, heartbeat/reconnect backoff), sync window defaults (e.g., auto-syncing
 *   the most recent 7 days while fetching older history on demand), TUI rendering preferences,
 *   and security/GPG options so TUI, GUI, and CLI frontends share one configuration schema.
 *
 * Thread safety & persistence:
 * - `ClientRuntimeConfig` is a plain value type with no internal locking.
 * - `ClientRuntimeConfigLoader` methods are stateless; `save_to_file()` writes atomically via
 *   a sibling `.tmp` file (`0600` on POSIX) followed by `std::filesystem::rename()`.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/client/session/client_io_contract.hpp"

namespace teleneko::client::config {

/**
 * @brief Unified client runtime configuration loaded from `client.toml`.
 */
struct ClientRuntimeConfig {
  // [server]
  std::string server_host = "127.0.0.1";  ///< Target server hostname or IP literal.
  uint16_t server_port = 7443;            ///< Target server TLS 1.3 port.
  std::string ca_bundle_pem_path;         ///< Optional PEM CA bundle path (empty = OS trust store).
  std::string pinned_server_spki_sha256;  ///< Legacy single 64-hex SHA-256 leaf cert SPKI pin.
  std::vector<std::string> pinned_server_spki_sha256s; ///< Multi-SPKI TLS pin set (`[primary, backup]`, `KEY-6`).
  std::string proxy_url;                  ///< Optional outbound proxy (`socks5h://`, `socks5://`, `http://`).
  bool verify_peer = true;                ///< Enforce server TLS certificate verification.
  uint32_t heartbeat_interval_sec = 30;   ///< Periodic `ControlHeartbeat` interval (`0` disables).
  bool auto_reconnect = true;             ///< Automatically reconnect with exponential backoff.
  uint32_t reconnect_base_delay_ms = 500; ///< Initial reconnect backoff delay in milliseconds.
  uint32_t reconnect_max_delay_ms = 15000;///< Maximum reconnect backoff delay in milliseconds.

  // [sync]
  uint32_t auto_sync_window_days = 7;     ///< Default auto-sync lookback window in days (1..3650).
  uint32_t page_size = 50;                ///< Default history sync page size (1..200).

  // [ui]
  std::string theme = "default";          ///< TUI color theme identifier.
  std::string media_render_mode = "auto"; ///< "auto"|"kitty"|"iterm2"|"sixel"|"halfblock"|"ascii"|"off".
  bool show_timestamps = true;            ///< Render message timestamps in chat timeline.
  bool enable_notifications = true;       ///< Emit terminal bell / desktop notification cues.

  // [security]
  std::string vault_path;                 ///< Optional override path for the encrypted local vault.
  std::string gpg_key_fingerprint;        ///< Optional default OpenPGP key fingerprint for signing.
  bool gpg_auto_sign_messages = false;    ///< Automatically attach detached GPG signatures on send.

  /**
   * @brief Builds a `ClientSessionConfig` suitable for constructing `AsyncClientSession`.
   */
  session::ClientSessionConfig to_session_config() const;
};

/**
 * @brief Stateless loader, validator, and atomic saver for `ClientRuntimeConfig`.
 */
class ClientRuntimeConfigLoader {
 public:
  /**
   * @brief Parses a TOML string into @p out, preserving defaults for omitted keys.
   * @param toml_text UTF-8 TOML document text.
   * @param out       Destination configuration struct (initialized with defaults first).
   * @param error_out Optional diagnostic error message on syntax or range error.
   * @return `true` on success; `false` on parse or validation error.
   */
  static bool load_from_string(std::string_view toml_text,
                               ClientRuntimeConfig& out,
                               std::string* error_out = nullptr);

  /**
   * @brief Loads a `client.toml` file from disk.
   * @param path      Filesystem path to the TOML file.
   * @param out       Destination configuration struct.
   * @param error_out Optional diagnostic error message.
   * @return `true` on success; `false` on I/O, parse, or validation error.
   */
  static bool load_from_file(const std::filesystem::path& path,
                             ClientRuntimeConfig& out,
                             std::string* error_out = nullptr);

  /**
   * @brief Serializes @p cfg to canonical TOML text.
   */
  static std::string serialize_to_toml(const ClientRuntimeConfig& cfg);

  /**
   * @brief Atomically writes @p cfg to @p path (`.tmp` + rename, `0600` on POSIX).
   * @param path      Target configuration file path.
   * @param cfg       Configuration to serialize and save.
   * @param error_out Optional diagnostic error message.
   * @return `true` on success; `false` on validation or filesystem error.
   */
  static bool save_to_file(const std::filesystem::path& path,
                           const ClientRuntimeConfig& cfg,
                           std::string* error_out = nullptr);

  /**
   * @brief Validates range and enum constraints on @p cfg.
   */
  static bool validate(const ClientRuntimeConfig& cfg, std::string* error_out = nullptr) noexcept;

  /**
   * @brief Returns the platform-appropriate default path for `client.toml`.
   *
   * Uses `%APPDATA%/teleneko/client.toml` on Windows and
   * `$XDG_CONFIG_HOME/teleneko/client.toml` (falling back to `$HOME/.config/teleneko/client.toml`)
   * on POSIX systems.
   */
  static std::filesystem::path default_config_path();

  /**
   * @brief Returns the platform-appropriate default path for the encrypted local vault.
   *
   * Uses `%LOCALAPPDATA%/teleneko/vault.tkv1` on Windows and
   * `$XDG_DATA_HOME/teleneko/vault.tkv1` (falling back to `$HOME/.local/share/teleneko/vault.tkv1`)
   * on POSIX systems.
   */
  static std::filesystem::path default_vault_path();
};

}  // namespace teleneko::client::config
