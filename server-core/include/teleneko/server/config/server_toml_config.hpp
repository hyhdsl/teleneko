/**
 * @file server_toml_config.hpp
 * @brief Runtime configuration schema, TOML parser, and environment override loader.
 *
 * Architectural role:
 *   Defines `ServerRuntimeConfig` for `teleneko-server` across storage (SQLite/MySQL),
 *   TLS 1.3 binary gateway, Track A maintenance, HTTP/HTTPS control plane, persistent
 *   server keys, structured logging, and Linux hardening. Supports layered resolution:
 *   compiled defaults -> TOML file (`load_server_config_toml`) -> `TELENEKO_*` env vars
 *   and systemd/Docker `*_FILE` secret files (`apply_server_config_env`) -> CLI flags.
 *
 * Thread-safety:
 *   `load_server_config_toml()` is pure w.r.t. process globals. `apply_server_config_env()`
 *   reads process environment variables via `std::getenv` and must be called during
 *   single-threaded startup before spawning worker threads that might mutate `environ`.
 */
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

#include "teleneko/server/logging/structured_jsonl_logger.hpp"

namespace teleneko::server::config {

/**
 * @brief Complete runtime configuration for the Teleneko server daemon.
 *
 * Populated by `load_server_config_toml()` from a TOML file and optionally
 * overridden by `apply_server_config_env()` and CLI flags.
 */
struct ServerRuntimeConfig {
  // [storage]
  std::string sqlite_db_path = "./data/track_a.db";  ///< SQLite Track A database path (used when `mysql_host` is empty).
  std::string media_root = "./data/media";           ///< Root directory for Track A content-addressed media blobs.
  std::string mysql_host;                            ///< Optional MySQL hostname; when non-empty, enables MySQL Track A backend.
  uint16_t mysql_port = 3306;                        ///< MySQL TCP port.
  std::string mysql_user = "teleneko";               ///< MySQL authentication username.
  std::string mysql_password;                        ///< MySQL authentication password.
  std::string mysql_db = "teleneko";                 ///< MySQL schema/database name.
  bool mysql_require_tls = false;                    ///< Enforce TLS for server-to-MySQL transport.
  std::string mysql_ssl_ca_pem;                      ///< Optional PEM CA bundle for verifying MySQL server cert.
  std::string mysql_ssl_cert_pem;                    ///< Optional PEM client certificate for MySQL mTLS.
  std::string mysql_ssl_key_pem;                     ///< Optional PEM client private key for MySQL mTLS.
  bool mysql_ssl_verify_server_cert = true;          ///< Verify MySQL server certificate when `mysql_ssl_ca_pem` is set.

  // [tls]
  std::string tls_bind = "0.0.0.0";  ///< Bind IP address for the TLS 1.3 binary frame gateway.
  uint16_t tls_port = 9443;          ///< Listening TCP port for the TLS 1.3 frame gateway.
  std::string tls_cert_pem;          ///< Path to PEM-encoded TLS server certificate chain.
  std::string tls_key_pem;           ///< Path to PEM-encoded TLS server private key.
  uint32_t tls_auth_timeout_sec = 15;   ///< Max seconds for TLS handshake + initial Control auth.
  uint32_t tls_idle_timeout_sec = 300;  ///< Max idle read seconds on an authenticated TLS stream.
  uint32_t tls_max_connections = 4096;  ///< Max simultaneous active TCP/TLS sessions (`0` = unlimited).
  uint32_t tls_max_messages_per_minute = 120; ///< Sliding 60s per-principal cap on sends/reactions (`0` = unlimited).
  uint32_t tls_auth_worker_threads = 2; ///< Bounded worker threads offloading Argon2id login/registration.

  // [maintenance]
  bool maintenance_enabled = true;        ///< Enables periodic retention pruning, CAS GC, and Merkle checkpointing.
  uint32_t maintenance_interval_sec = 300;///< Interval in seconds between Track A maintenance cycles.
  std::string maintenance_audit_anchor_file; ///< Optional append-only JSONL file receiving external `audit_logs` anchors (`DB-3`).

  // [control_plane]
  std::string control_bind = "127.0.0.1";  ///< Bind IP address for the HTTP/1.1 control-plane & MCP server.
  uint16_t control_port = 8443;            ///< Listening TCP port for the control-plane HTTP server.
  std::string control_bearer_token;        ///< Optional legacy shared Bearer token fallback for `/v1/review/*`, `/v1/admin/*`, and `/mcp`.
  std::string control_review_bearer_token; ///< Optional least-privilege Bearer token scoped to `/v1/review/*`.
  std::string control_mcp_bearer_token;    ///< Optional least-privilege Bearer token scoped to `/mcp`.
  std::string control_admin_bearer_token;  ///< Optional least-privilege Bearer token scoped to `/v1/admin/*`.
  std::string control_tls_cert_pem;        ///< Optional PEM certificate chain for HTTPS (TLS 1.3) control plane.
  std::string control_tls_key_pem;         ///< Optional PEM private key for HTTPS (TLS 1.3) control plane.
  std::string control_tls_client_ca_pem;   ///< Optional PEM CA bundle enabling mandatory mTLS client cert verification.

  // [keys]
  std::string checkpoint_key_path = "./data/checkpoint_ed25519.key";  ///< Persistent 0600 Ed25519 checkpoint signing key file.
  std::string totp_kek_path = "./data/totp_kek.key";                  ///< Persistent 0600 32-byte KEK file for at-rest TOTP secrets.

  // [logging]
  logging::LoggerConfig logging;  ///< Structured JSONL logger sink, level, and rotation settings.

  // [hardening]
  bool allow_unhardened_dev = false;  ///< If true, tolerates missing Linux process-hardening privileges (dev only).
};

/**
 * @brief Parses a TOML configuration file into @p out_cfg.
 *
 * Only keys present in the file are modified; omitted keys retain their existing
 * values in @p out_cfg.
 *
 * @param path       Filesystem path to the `.toml` configuration file.
 * @param out_cfg    Configuration struct populated in-place on success.
 * @param error_out  Optional pointer receiving a human-readable diagnostic on failure.
 * @return `true` if the file was read and parsed without syntax or type errors; `false` otherwise.
 */
bool load_server_config_toml(const std::filesystem::path& path,
                             ServerRuntimeConfig& out_cfg,
                             std::string* error_out = nullptr);

/**
 * @brief Applies `TELENEKO_*` environment variable overrides onto an existing configuration.
 *
 * Unset or empty environment variables leave the corresponding fields unchanged.
 * For sensitive credentials (MySQL password and control-plane Bearer tokens), file-based
 * `*_FILE` variants (e.g., `TELENEKO_MYSQL_PASSWORD_FILE`, `TELENEKO_CONTROL_TOKEN_FILE`,
 * `TELENEKO_CONTROL_REVIEW_TOKEN_FILE`, `TELENEKO_CONTROL_MCP_TOKEN_FILE`,
 * `TELENEKO_CONTROL_ADMIN_TOKEN_FILE`) are also supported and take precedence over inline
 * environment variables to integrate cleanly with `systemd` `LoadCredential` / Docker secrets.
 *
 * @param cfg  Configuration struct to update in-place.
 */
void apply_server_config_env(ServerRuntimeConfig& cfg);

}  // namespace teleneko::server::config
