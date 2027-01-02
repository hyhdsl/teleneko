/**
 * @file server_daemon_main.cpp
 * @brief Entry point for the `teleneko-server` dual-track encrypted chat daemon.
 *
 * Startup & Lifecycle Sequence:
 *   1. Parse CLI11 flags, load TOML configuration, apply `TELENEKO_*` env overrides and
 *      `*_FILE` secret files (precedence: CLI > env/`*_FILE` > TOML > compiled defaults).
 *   2. Optionally run `--check-config` validation and exit without binding ports.
 *   3. Initialize structured JSONL logger (stderr/rotating file; never stdout) and apply
 *      Linux process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`,
 *      best-effort `mlockall`), failing closed unless `--allow-unhardened-dev` is enabled.
 *   4. Open Track A persistence store (MySQL 8 / MariaDB if `mysql_host` is set, else SQLite3),
 *      load or generate 0600-protected Ed25519 checkpoint signing key & 256-bit TOTP KEK.
 *   5. Run either `--mcp-stdio` (headless MCP over stdin/stdout) or the concurrent TLS 1.3
 *      binary frame gateway, HTTP/HTTPS control plane, and single-threaded background Track A
 *      maintenance runner.
 *   6. On `SIGINT`/`SIGTERM`, halt maintenance, broadcast `TrackBShutdownWipe` to all online
 *      Track B peers, allow a 250 ms async socket drain window, stop `io_ctx`, and join threads.
 */
#include <CLI/CLI.hpp>
#include <asio.hpp>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/config/server_toml_config.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"
#include "teleneko/server/logging/structured_jsonl_logger.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/mysql/mysql_track_a_store.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/maintenance_runner.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"

namespace {

/// Encodes raw key bytes into lowercase hexadecimal for 0600 secret file storage.
std::string encode_hex(std::span<const uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

/// Decodes a hex-encoded secret file into a libsodium-zeroizing `SecureByteBuffer`,
/// stripping trailing whitespace/newlines and rejecting odd-length or non-hex input.
std::optional<teleneko::shared::crypto::SecureByteBuffer> decode_hex_secret(
    std::string_view hex) {
  while (!hex.empty() &&
         (hex.back() == '\n' || hex.back() == '\r' || hex.back() == ' ' || hex.back() == '\t')) {
    hex.remove_suffix(1);
  }
  if (hex.empty() || (hex.size() % 2) != 0) {
    return std::nullopt;
  }
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  teleneko::shared::crypto::SecureByteBuffer buf(hex.size() / 2);
  for (size_t i = 0; i < buf.size(); ++i) {
    const int hi = nib(hex[i * 2]);
    const int lo = nib(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    buf.data()[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return buf;
}

/// Creates or overwrites a secret file strictly with owner-only `0600` permissions
/// (`open(..., 0600)` + explicit `fchmod(fd, 0600)` to guard against pre-existing perms)
/// and calls `fsync()` before closing so generated keys survive power loss.
bool write_secret_file_0600(const std::filesystem::path& path, std::string_view content) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) {
    return false;
  }
  (void)::fchmod(fd, 0600);
  const ssize_t written = ::write(fd, content.data(), content.size());
  const bool ok = (written == static_cast<ssize_t>(content.size())) && (::fsync(fd) == 0);
  ::close(fd);
  return ok;
}

/// Loads the persistent Ed25519 Merkle-checkpoint signing keypair from @p path, or generates
/// and persists a new `0600` keypair on first boot. Fails closed on corrupt existing key files
/// so the server never silently forks its checkpoint signing identity.
std::optional<teleneko::shared::crypto::Ed25519KeyPair> load_or_create_checkpoint_key(
    const std::filesystem::path& path,
    teleneko::server::logging::StructuredJsonlLogger& logger) {
  if (path.empty()) {
    logger.warn("keys", "checkpoint_key_ephemeral",
                {{"reason", "checkpoint_key_file is empty; generating ephemeral key"}});
    return teleneko::shared::crypto::Ed25519KeyPair::generate();
  }
  if (std::filesystem::exists(path)) {
    std::ifstream ifs(path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    auto raw = decode_hex_secret(oss.str());
    if (!raw.has_value()) {
      logger.fatal("keys", "checkpoint_key_invalid", {{"path", path.string()}});
      return std::nullopt;
    }
    auto kp = teleneko::shared::crypto::Ed25519KeyPair::from_secret_key(raw->span());
    if (!kp.has_value()) {
      logger.fatal("keys", "checkpoint_key_invalid_length", {{"path", path.string()}});
      return std::nullopt;
    }
    logger.info("keys", "checkpoint_key_loaded", {{"path", path.string()}});
    return kp;
  }
  auto kp = teleneko::shared::crypto::Ed25519KeyPair::generate();
  const std::string hex = encode_hex(kp.secret_key.span()) + "\n";
  if (!write_secret_file_0600(path, hex)) {
    logger.fatal("keys", "checkpoint_key_write_failed", {{"path", path.string()}});
    return std::nullopt;
  }
  logger.info("keys", "checkpoint_key_generated", {{"path", path.string()}});
  return kp;
}

/// Loads the persistent 256-bit TOTP at-rest Key Encryption Key (KEK) from @p path, or
/// generates and persists a fresh CSPRNG 32-byte key (`0600`) on first boot.
std::optional<std::array<uint8_t, 32>> load_or_create_totp_kek(
    const std::filesystem::path& path,
    teleneko::server::logging::StructuredJsonlLogger& logger) {
  if (path.empty()) {
    return std::nullopt;
  }
  if (std::filesystem::exists(path)) {
    std::ifstream ifs(path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    auto raw = decode_hex_secret(oss.str());
    if (!raw.has_value() || raw->size() != 32) {
      logger.fatal("keys", "totp_kek_invalid", {{"path", path.string()}});
      return std::nullopt;
    }
    std::array<uint8_t, 32> kek{};
    std::copy_n(raw->data(), 32, kek.begin());
    logger.info("keys", "totp_kek_loaded", {{"path", path.string()}});
    return kek;
  }
  auto raw = teleneko::shared::crypto::SecureByteBuffer::random(32);
  const std::string hex = encode_hex(raw.span()) + "\n";
  if (!write_secret_file_0600(path, hex)) {
    logger.fatal("keys", "totp_kek_write_failed", {{"path", path.string()}});
    return std::nullopt;
  }
  std::array<uint8_t, 32> kek{};
  std::copy_n(raw.data(), 32, kek.begin());
  logger.info("keys", "totp_kek_generated", {{"path", path.string()}});
  return kek;
}

/// Strictly reads a CLI `--*-file` credential file (trimming trailing CR/LF) and fails
/// startup if the explicitly passed secret file is missing, unreadable, or empty.
std::optional<std::string> read_secret_file_strict(const std::filesystem::path& path,
                                                   std::string* err_out) {
  std::ifstream ifs(path);
  if (!ifs) {
    if (err_out) *err_out = "failed to open secret file: " + path.string();
    return std::nullopt;
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  std::string secret = oss.str();
  while (!secret.empty() && (secret.back() == '\n' || secret.back() == '\r')) {
    secret.pop_back();
  }
  if (secret.empty()) {
    if (err_out) *err_out = "secret file is empty: " + path.string();
    return std::nullopt;
  }
  return secret;
}

}  // namespace

int run_server_daemon_main(int argc, char** argv) {
  CLI::App app{"teleneko-server — C++20 Dual-Track Encrypted Chat Server (x86-64 Linux)"};
  app.set_version_flag("-V,--version", std::string("teleneko-server ") + TELENEKO_VERSION);
  app.footer(
      "Advanced Tuning Configuration:\n"
      "  High-level concurrency, rate-limit, maintenance, and log-rotation knobs\n"
      "  (tls.auth_timeout_sec, tls.idle_timeout_sec, tls.max_connections,\n"
      "  tls.max_messages_per_minute, tls.auth_worker_threads, maintenance.enabled,\n"
      "  maintenance.interval_sec, maintenance.audit_anchor_file, logging.max_size_mb,\n"
      "  logging.max_files) are configured via TOML (-c/--config) or TELENEKO_* env vars.\n"
      "  Prefer *-file flags or systemd LoadCredential over plaintext secret argv options.");

  std::string config_path;
  if (const char* env_cfg = std::getenv("TELENEKO_CONFIG"); env_cfg != nullptr) {
    config_path = env_cfg;
  }

  std::string cli_db_path;
  std::string cli_mysql_host;
  uint16_t cli_mysql_port = 3306;
  std::string cli_mysql_user;
  std::string cli_mysql_password;
  std::string cli_mysql_password_file;
  std::string cli_mysql_db;
  bool cli_mysql_require_tls = false;
  std::string cli_mysql_ssl_ca;
  std::string cli_mysql_ssl_cert;
  std::string cli_mysql_ssl_key;
  std::string cli_media_root;

  std::string cli_tls_bind;
  uint16_t cli_tls_port = 9443;
  std::string cli_tls_cert;
  std::string cli_tls_key;

  std::string cli_control_bind;
  uint16_t cli_control_port = 8443;
  std::string cli_control_token;
  std::string cli_control_token_file;
  std::string cli_control_review_token;
  std::string cli_control_review_token_file;
  std::string cli_control_mcp_token;
  std::string cli_control_mcp_token_file;
  std::string cli_control_admin_token;
  std::string cli_control_admin_token_file;
  std::string cli_control_tls_cert;
  std::string cli_control_tls_key;
  std::string cli_control_tls_client_ca;

  std::string cli_checkpoint_key;
  std::string cli_totp_kek;
  std::string cli_audit_anchor_file;

  std::string cli_log_format;
  std::string cli_log_level;
  std::string cli_log_file;

  bool mcp_stdio_mode = false;
  bool check_config_only = false;
  bool cli_allow_unhardened = false;

  app.add_option("-c,--config", config_path, "TOML configuration file path (env: TELENEKO_CONFIG)");
  auto* opt_db = app.add_option("--db", cli_db_path, "SQLite Track A database path");
  auto* opt_mhost = app.add_option("--mysql-host", cli_mysql_host, "MySQL 8.0 host (overrides SQLite)");
  auto* opt_mport = app.add_option("--mysql-port", cli_mysql_port, "MySQL 8.0 port");
  auto* opt_muser = app.add_option("--mysql-user", cli_mysql_user, "MySQL 8.0 user");
  auto* opt_mpass = app.add_option("--mysql-password", cli_mysql_password,
                                   "MySQL 8.0 password (prefer --mysql-password-file in production)");
  auto* opt_mpass_file = app.add_option(
      "--mysql-password-file", cli_mysql_password_file,
      "Read MySQL 8.0 password from 0600 file / systemd LoadCredential (env: TELENEKO_MYSQL_PASSWORD_FILE)");
  auto* opt_mdb = app.add_option("--mysql-db", cli_mysql_db, "MySQL 8.0 database name");
  auto* opt_mtls = app.add_flag("--mysql-require-tls", cli_mysql_require_tls,
                                "Enforce TLS for MySQL 8.0 transport (env: TELENEKO_MYSQL_REQUIRE_TLS)");
  auto* opt_mca = app.add_option("--mysql-ssl-ca", cli_mysql_ssl_ca,
                                 "Optional PEM CA bundle for MySQL 8.0 server verification");
  auto* opt_mcert = app.add_option("--mysql-ssl-cert", cli_mysql_ssl_cert,
                                   "Optional PEM client certificate for MySQL 8.0 mTLS");
  auto* opt_mkey = app.add_option("--mysql-ssl-key", cli_mysql_ssl_key,
                                  "Optional PEM client private key for MySQL 8.0 mTLS");
  auto* opt_media = app.add_option("--media-root", cli_media_root, "Track A CAS media root directory");
  auto* opt_tbind = app.add_option("--tls-bind", cli_tls_bind, "TLS 1.3 binary gateway bind address");
  auto* opt_tport = app.add_option("--tls-port", cli_tls_port, "TLS 1.3 binary gateway port");
  auto* opt_tcert = app.add_option("--tls-cert", cli_tls_cert, "Server TLS certificate chain PEM path");
  auto* opt_tkey = app.add_option("--tls-key", cli_tls_key, "Server TLS private key PEM path");
  auto* opt_cbind = app.add_option("--control-bind", cli_control_bind, "Control-plane HTTP bind address");
  auto* opt_cport = app.add_option("--control-port", cli_control_port, "Control-plane HTTP port");
  auto* opt_ctoken = app.add_option("--control-token", cli_control_token,
                                    "Control-plane legacy shared Bearer token (prefer --control-token-file)");
  auto* opt_ctoken_file = app.add_option(
      "--control-token-file", cli_control_token_file,
      "Read legacy shared control-plane Bearer token from 0600 file (env: TELENEKO_CONTROL_TOKEN_FILE)");
  auto* opt_crtoken = app.add_option("--control-review-token", cli_control_review_token,
                                     "Control-plane Bearer token scoped to /v1/review/* (prefer *-file)");
  auto* opt_crtoken_file = app.add_option(
      "--control-review-token-file", cli_control_review_token_file,
      "Read /v1/review/* Bearer token from 0600 file (env: TELENEKO_CONTROL_REVIEW_TOKEN_FILE)");
  auto* opt_cmtoken = app.add_option("--control-mcp-token", cli_control_mcp_token,
                                     "Control-plane Bearer token scoped to /mcp (prefer *-file)");
  auto* opt_cmtoken_file = app.add_option(
      "--control-mcp-token-file", cli_control_mcp_token_file,
      "Read /mcp Bearer token from 0600 file (env: TELENEKO_CONTROL_MCP_TOKEN_FILE)");
  auto* opt_catoken = app.add_option("--control-admin-token", cli_control_admin_token,
                                     "Control-plane Bearer token scoped to /v1/admin/* (prefer *-file)");
  auto* opt_catoken_file = app.add_option(
      "--control-admin-token-file", cli_control_admin_token_file,
      "Read /v1/admin/* Bearer token from 0600 file (env: TELENEKO_CONTROL_ADMIN_TOKEN_FILE)");
  auto* opt_ccert = app.add_option("--control-tls-cert", cli_control_tls_cert,
                                   "Optional control-plane HTTPS certificate chain PEM path");
  auto* opt_ckey = app.add_option("--control-tls-key", cli_control_tls_key,
                                  "Optional control-plane HTTPS private key PEM path");
  auto* opt_cca = app.add_option("--control-tls-client-ca", cli_control_tls_client_ca,
                                 "Optional PEM CA bundle enabling mandatory mTLS client cert auth on control plane");
  auto* opt_ckpt = app.add_option("--checkpoint-key", cli_checkpoint_key,
                                  "Persistent Ed25519 checkpoint signing key file (env: TELENEKO_CHECKPOINT_KEY)");
  auto* opt_tkek = app.add_option("--totp-kek-file", cli_totp_kek,
                                  "Persistent 32-byte TOTP at-rest KEK file (env: TELENEKO_TOTP_KEK_FILE)");
  auto* opt_anchor = app.add_option(
      "--audit-anchor-file", cli_audit_anchor_file,
      "Optional append-only JSONL file receiving external audit_logs anchors (env: TELENEKO_AUDIT_ANCHOR_FILE)");
  auto* opt_lfmt = app.add_option("--log-format", cli_log_format, "Log format: jsonl (default) | text");
  auto* opt_llvl = app.add_option("--log-level", cli_log_level, "Log level: debug | info | warn | error");
  auto* opt_lfile = app.add_option("--log-file", cli_log_file, "Rotating log file path (default: stderr)");
  app.add_flag("--mcp-stdio", mcp_stdio_mode, "Run MCP JSON-RPC 2.0 adapter over stdio and exit");
  app.add_flag("--check-config", check_config_only,
               "Validate configuration and secret files without binding ports, then exit");
  auto* opt_unh = app.add_flag("--allow-unhardened-dev", cli_allow_unhardened,
                               "Do not exit if Linux RLIMIT_CORE/PR_SET_DUMPABLE hardening fails");

  CLI11_PARSE(app, argc, argv);

  // Precedence: CLI flags > TELENEKO_* env vars > TOML config > defaults.
  teleneko::server::config::ServerRuntimeConfig cfg;
  if (!config_path.empty()) {
    std::string err;
    if (!teleneko::server::config::load_server_config_toml(config_path, cfg, &err)) {
      std::cerr << "{\"level\":\"fatal\",\"component\":\"config\",\"event\":\"toml_load_failed\",\"fields\":{\"error\":"
                << nlohmann::json(err).dump() << "}}\n";
      return 2;
    }
  }
  teleneko::server::config::apply_server_config_env(cfg);

  auto load_cli_secret_file = [](const std::string& path, std::string& dst,
                                 const char* flag_name) -> bool {
    std::string s_err;
    auto sec = read_secret_file_strict(path, &s_err);
    if (!sec.has_value()) {
      std::cerr << "{\"level\":\"fatal\",\"component\":\"config\",\"event\":\"secret_file_failed\",\"fields\":{\"flag\":"
                << nlohmann::json(flag_name).dump() << ",\"error\":" << nlohmann::json(s_err).dump()
                << "}}\n";
      return false;
    }
    dst = std::move(*sec);
    return true;
  };

  if (opt_db->count() > 0) cfg.sqlite_db_path = cli_db_path;
  if (opt_mhost->count() > 0) cfg.mysql_host = cli_mysql_host;
  if (opt_mport->count() > 0) cfg.mysql_port = cli_mysql_port;
  if (opt_muser->count() > 0) cfg.mysql_user = cli_mysql_user;
  if (opt_mpass->count() > 0) cfg.mysql_password = cli_mysql_password;
  if (opt_mpass_file->count() > 0 &&
      !load_cli_secret_file(cli_mysql_password_file, cfg.mysql_password, "--mysql-password-file")) {
    return 2;
  }
  if (opt_mdb->count() > 0) cfg.mysql_db = cli_mysql_db;
  if (opt_mtls->count() > 0) cfg.mysql_require_tls = cli_mysql_require_tls;
  if (opt_mca->count() > 0) cfg.mysql_ssl_ca_pem = cli_mysql_ssl_ca;
  if (opt_mcert->count() > 0) cfg.mysql_ssl_cert_pem = cli_mysql_ssl_cert;
  if (opt_mkey->count() > 0) cfg.mysql_ssl_key_pem = cli_mysql_ssl_key;
  if (opt_media->count() > 0) cfg.media_root = cli_media_root;
  if (opt_tbind->count() > 0) cfg.tls_bind = cli_tls_bind;
  if (opt_tport->count() > 0) cfg.tls_port = cli_tls_port;
  if (opt_tcert->count() > 0) cfg.tls_cert_pem = cli_tls_cert;
  if (opt_tkey->count() > 0) cfg.tls_key_pem = cli_tls_key;
  if (opt_cbind->count() > 0) cfg.control_bind = cli_control_bind;
  if (opt_cport->count() > 0) cfg.control_port = cli_control_port;
  if (opt_ctoken->count() > 0) cfg.control_bearer_token = cli_control_token;
  if (opt_ctoken_file->count() > 0 &&
      !load_cli_secret_file(cli_control_token_file, cfg.control_bearer_token, "--control-token-file")) {
    return 2;
  }
  if (opt_crtoken->count() > 0) cfg.control_review_bearer_token = cli_control_review_token;
  if (opt_crtoken_file->count() > 0 &&
      !load_cli_secret_file(cli_control_review_token_file, cfg.control_review_bearer_token,
                            "--control-review-token-file")) {
    return 2;
  }
  if (opt_cmtoken->count() > 0) cfg.control_mcp_bearer_token = cli_control_mcp_token;
  if (opt_cmtoken_file->count() > 0 &&
      !load_cli_secret_file(cli_control_mcp_token_file, cfg.control_mcp_bearer_token,
                            "--control-mcp-token-file")) {
    return 2;
  }
  if (opt_catoken->count() > 0) cfg.control_admin_bearer_token = cli_control_admin_token;
  if (opt_catoken_file->count() > 0 &&
      !load_cli_secret_file(cli_control_admin_token_file, cfg.control_admin_bearer_token,
                            "--control-admin-token-file")) {
    return 2;
  }
  if (opt_ccert->count() > 0) cfg.control_tls_cert_pem = cli_control_tls_cert;
  if (opt_ckey->count() > 0) cfg.control_tls_key_pem = cli_control_tls_key;
  if (opt_cca->count() > 0) cfg.control_tls_client_ca_pem = cli_control_tls_client_ca;
  if (opt_ckpt->count() > 0) cfg.checkpoint_key_path = cli_checkpoint_key;
  if (opt_tkek->count() > 0) cfg.totp_kek_path = cli_totp_kek;
  if (opt_anchor->count() > 0) cfg.maintenance_audit_anchor_file = cli_audit_anchor_file;
  if (opt_lfmt->count() > 0) {
    cfg.logging.format = teleneko::server::logging::StructuredJsonlLogger::parse_format(cli_log_format);
  }
  if (opt_llvl->count() > 0) {
    cfg.logging.level = teleneko::server::logging::StructuredJsonlLogger::parse_level(cli_log_level);
  }
  if (opt_lfile->count() > 0) cfg.logging.file_path = cli_log_file;
  if (opt_unh->count() > 0) cfg.allow_unhardened_dev = cli_allow_unhardened;

  // Optional pre-flight configuration check (`--check-config`): validates storage backend
  // selection and TLS certificate/key file readability without binding sockets or creating keys.
  if (check_config_only) {
    std::vector<std::string> errors;
    if (cfg.mysql_host.empty() && cfg.sqlite_db_path.empty()) {
      errors.emplace_back("either storage.db_path or storage.mysql_host must be configured");
    }
    if (!mcp_stdio_mode) {
      if (cfg.tls_cert_pem.empty() || cfg.tls_key_pem.empty()) {
        errors.emplace_back("tls.cert_pem and tls.key_pem are required");
      } else {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(cfg.tls_cert_pem, ec)) {
          errors.emplace_back("tls.cert_pem file not found: " + cfg.tls_cert_pem);
        }
        if (!std::filesystem::is_regular_file(cfg.tls_key_pem, ec)) {
          errors.emplace_back("tls.key_pem file not found: " + cfg.tls_key_pem);
        }
      }
      if (cfg.control_tls_cert_pem.empty() != cfg.control_tls_key_pem.empty()) {
        errors.emplace_back("control_plane.tls_cert_pem and control_plane.tls_key_pem must be set together");
      }
      if (!cfg.control_tls_cert_pem.empty()) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(cfg.control_tls_cert_pem, ec)) {
          errors.emplace_back("control_plane.tls_cert_pem file not found: " + cfg.control_tls_cert_pem);
        }
        if (!std::filesystem::is_regular_file(cfg.control_tls_key_pem, ec)) {
          errors.emplace_back("control_plane.tls_key_pem file not found: " + cfg.control_tls_key_pem);
        }
      }
    }
    if (!errors.empty()) {
      std::cerr << nlohmann::json{{"status", "invalid"},
                                  {"version", TELENEKO_VERSION},
                                  {"errors", errors}}
                       .dump()
                << "\n";
      return 2;
    }
    std::cout << nlohmann::json{{"status", "ok"},
                                {"version", TELENEKO_VERSION},
                                {"backend", cfg.mysql_host.empty() ? "sqlite" : "mysql"},
                                {"tls_bind", cfg.tls_bind},
                                {"tls_port", cfg.tls_port},
                                {"control_bind", cfg.control_bind},
                                {"control_port", cfg.control_port}}
                     .dump()
              << "\n";
    return 0;
  }

  teleneko::server::logging::StructuredJsonlLogger logger(cfg.logging);

  // Enforce Linux process hardening for RAM-only Track B zero-trace posture.
  const auto harden = teleneko::server::hardening::apply_linux_process_hardening(true);
  if ((!harden.core_dump_disabled || !harden.dumpable_cleared) && !cfg.allow_unhardened_dev) {
    logger.fatal("hardening", "linux_hardening_failed", {{"diagnostic", harden.diagnostic}});
    return 1;
  }
  logger.info("hardening", "linux_hardening_applied",
              {{"core_dump_disabled", harden.core_dump_disabled},
               {"dumpable_cleared", harden.dumpable_cleared},
               {"no_new_privs_enabled", harden.no_new_privs_enabled}});

  // Initialize Track A persistent backend: MySQL 8.0+ when mysql_host is configured, else SQLite3.
  std::unique_ptr<teleneko::server::storage::ITrackAStore> store;
  if (!cfg.mysql_host.empty()) {
    teleneko::server::storage::MysqlConnectionConfig mcfg;
    mcfg.host = cfg.mysql_host;
    mcfg.port = cfg.mysql_port;
    mcfg.user = cfg.mysql_user;
    mcfg.password = cfg.mysql_password;
    mcfg.database = cfg.mysql_db;
    mcfg.require_tls = cfg.mysql_require_tls;
    mcfg.ssl_ca_pem = cfg.mysql_ssl_ca_pem;
    mcfg.ssl_cert_pem = cfg.mysql_ssl_cert_pem;
    mcfg.ssl_key_pem = cfg.mysql_ssl_key_pem;
    mcfg.ssl_verify_server_cert = cfg.mysql_ssl_verify_server_cert;
    auto mysql_store = std::make_unique<teleneko::server::storage::MysqlTrackAStore>(mcfg);
    if (!mysql_store->is_connected()) {
      logger.fatal("storage", "mysql_connect_failed",
                   {{"host", cfg.mysql_host}, {"error", mysql_store->last_connect_error()}});
      return 1;
    }
    logger.info("storage", "mysql_connected",
                {{"host", cfg.mysql_host}, {"port", cfg.mysql_port}, {"database", cfg.mysql_db}});
    store = std::move(mysql_store);
  } else {
    auto sqlite_store = std::make_unique<teleneko::server::storage::SqliteTrackAStore>(cfg.sqlite_db_path);
    if (!sqlite_store->is_open()) {
      logger.fatal("storage", "sqlite_open_failed", {{"db_path", cfg.sqlite_db_path}});
      return 1;
    }
    logger.info("storage", "sqlite_opened", {{"db_path", cfg.sqlite_db_path}});
    store = std::move(sqlite_store);
  }

  // Load or generate persistent Ed25519 signing key for Track A Merkle checkpoints & recall tombstones.
  auto checkpoint_kp = load_or_create_checkpoint_key(cfg.checkpoint_key_path, logger);
  if (!checkpoint_kp.has_value()) {
    return 1;
  }

  teleneko::server::track_a::TrackAChatService track_a(*store, std::move(*checkpoint_kp));
  teleneko::server::api::McpServerAdapter mcp_adapter(*store, track_a);

  // Optional stdio-only mode for direct MCP client integration (no TLS/HTTP sockets opened).
  if (mcp_stdio_mode) {
    logger.info("mcp", "stdio_mode_started");
    teleneko::server::api::run_mcp_stdio_loop(mcp_adapter, "mcp_stdio_client", std::cin, std::cout);
    return 0;
  }

  if (cfg.tls_cert_pem.empty() || cfg.tls_key_pem.empty()) {
    logger.fatal("tls", "missing_tls_credentials",
                 {{"hint", "provide --tls-cert/--tls-key or [tls] in TOML config"}});
    return 2;
  }

  // Load or generate persistent 256-bit KEK used to encrypt/decrypt at-rest TOTP secrets ("TKT1").
  std::optional<std::array<uint8_t, 32>> totp_kek;
  if (!cfg.totp_kek_path.empty()) {
    totp_kek = load_or_create_totp_kek(cfg.totp_kek_path, logger);
    if (!totp_kek.has_value()) {
      return 1;
    }
  }

  // Assemble Track A services, RAM-only Track B forwarder, dual-track router, and Review API.
  teleneko::server::auth::AuthenticationService auth_svc(*store, totp_kek);
  teleneko::server::track_a::CasMediaStorage cas(cfg.media_root, *store);
  teleneko::server::track_b::RamOnlyFrameForwarder track_b;
  teleneko::server::network::TrackIsolationRouter router(track_a, track_b, &cas);
  teleneko::server::api::ReviewHttpApi review_api(*store, track_a);

  asio::io_context io_ctx;
  teleneko::server::network::TlsGatewayConfig gcfg;
  gcfg.bind_address = cfg.tls_bind;
  gcfg.port = cfg.tls_port;
  gcfg.cert_chain_pem_path = cfg.tls_cert_pem;
  gcfg.private_key_pem_path = cfg.tls_key_pem;
  gcfg.auth_timeout_sec = cfg.tls_auth_timeout_sec;
  gcfg.idle_timeout_sec = cfg.tls_idle_timeout_sec;
  gcfg.max_connections = cfg.tls_max_connections;
  gcfg.max_messages_per_minute = cfg.tls_max_messages_per_minute;
  gcfg.auth_worker_threads = cfg.tls_auth_worker_threads;
  teleneko::server::network::TlsFrameGateway gateway(
      io_ctx, gcfg, *store, auth_svc, track_a, track_b, router);

  std::atomic<uint64_t> maint_cycles_total{0};
  std::atomic<uint64_t> maint_pruned_messages_total{0};
  std::atomic<uint64_t> maint_pruned_media_total{0};

  teleneko::server::api::ControlPlaneHttpConfig hcfg;
  hcfg.bind_address = cfg.control_bind;
  hcfg.port = cfg.control_port;
  hcfg.bearer_token = cfg.control_bearer_token;
  hcfg.review_bearer_token = cfg.control_review_bearer_token;
  hcfg.mcp_bearer_token = cfg.control_mcp_bearer_token;
  hcfg.admin_bearer_token = cfg.control_admin_bearer_token;
  hcfg.tls_cert_pem_path = cfg.control_tls_cert_pem;
  hcfg.tls_key_pem_path = cfg.control_tls_key_pem;
  hcfg.tls_client_ca_pem_path = cfg.control_tls_client_ca_pem;
  // Wire BD-1 admin session eviction and Prometheus metrics exporter (strictly zero Track B metrics).
  hcfg.session_invalidate_callback = [&](std::string_view uid, std::string_view did) -> size_t {
    return gateway.invalidate_sessions(uid, did);
  };
  hcfg.extra_metrics_provider = [&]() -> std::string {
    std::ostringstream oss;
    oss << "# HELP teleneko_tls_active_connections Current active TLS 1.3 gateway connections.\n"
        << "# TYPE teleneko_tls_active_connections gauge\n"
        << "teleneko_tls_active_connections " << gateway.active_connection_count() << "\n"
        << "# HELP teleneko_maintenance_cycles_total Completed Track A maintenance cycles.\n"
        << "# TYPE teleneko_maintenance_cycles_total counter\n"
        << "teleneko_maintenance_cycles_total " << maint_cycles_total.load(std::memory_order_relaxed)
        << "\n"
        << "# HELP teleneko_maintenance_pruned_messages_total Expired Track A messages pruned.\n"
        << "# TYPE teleneko_maintenance_pruned_messages_total counter\n"
        << "teleneko_maintenance_pruned_messages_total "
        << maint_pruned_messages_total.load(std::memory_order_relaxed) << "\n"
        << "# HELP teleneko_maintenance_pruned_media_blobs_total Unreferenced CAS blobs pruned.\n"
        << "# TYPE teleneko_maintenance_pruned_media_blobs_total counter\n"
        << "teleneko_maintenance_pruned_media_blobs_total "
        << maint_pruned_media_total.load(std::memory_order_relaxed) << "\n";
    return oss.str();
  };
  teleneko::server::api::ControlPlaneHttpServer control_http(io_ctx, hcfg, review_api, mcp_adapter);

  // Optional periodic Track A background maintenance (retention prune + CAS GC + Merkle checkpoints).
  // Offloaded onto a dedicated worker thread so DB/disk maintenance never stalls TLS/HTTP I/O.
  teleneko::server::track_a::TrackAMaintenanceRunner maintenance(*store, track_a, cas);
  if (!cfg.maintenance_audit_anchor_file.empty()) {
    maintenance.set_audit_anchor_file(cfg.maintenance_audit_anchor_file);
  }
  asio::thread_pool maint_pool(1);
  std::atomic<bool> maint_in_flight{false};
  asio::steady_timer maint_timer(io_ctx);
  std::atomic<bool> maint_running{cfg.maintenance_enabled && cfg.maintenance_interval_sec > 0};
  std::function<void()> schedule_maintenance;
  schedule_maintenance = [&]() {
    if (!maint_running.load(std::memory_order_acquire)) return;
    maint_timer.expires_after(std::chrono::seconds(cfg.maintenance_interval_sec));
    maint_timer.async_wait([&](const asio::error_code& ec) {
      if (ec || !maint_running.load(std::memory_order_acquire)) return;
      // Non-overlapping guard: skip posting if a previous maintenance pass is still running.
      if (!maint_in_flight.exchange(true, std::memory_order_acq_rel)) {
        asio::post(maint_pool, [&]() {
          struct InFlightGuard {
            std::atomic<bool>& flag;
            ~InFlightGuard() { flag.store(false, std::memory_order_release); }
          } guard{maint_in_flight};
          if (!maint_running.load(std::memory_order_acquire)) return;
          const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count();
          const auto rep = maintenance.run_once(now);
          maint_cycles_total.fetch_add(1, std::memory_order_relaxed);
          maint_pruned_messages_total.fetch_add(rep.pruned_messages, std::memory_order_relaxed);
          maint_pruned_media_total.fetch_add(rep.pruned_media_blobs, std::memory_order_relaxed);
          logger.info("maintenance", "cycle_completed",
                      {{"chats_scanned", rep.chats_scanned},
                       {"pruned_messages", rep.pruned_messages},
                       {"pruned_media_blobs", rep.pruned_media_blobs},
                       {"checkpoints_created", rep.checkpoints_created}});
        });
      }
      schedule_maintenance();
    });
  };
  if (maint_running.load(std::memory_order_acquire)) {
    schedule_maintenance();
  }

  // Wire SIGINT/SIGTERM handler to broadcast TrackBShutdownWipe and allow a brief async drain
  // window (250 ms) so queued wipe frames flush over live TLS sockets before stopping io_ctx.
  asio::steady_timer shutdown_drain_timer(io_ctx);
  asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
  signals.async_wait([&](const asio::error_code&, int signo) {
    logger.info("daemon", "graceful_shutdown_started", {{"signal", signo}});
    maint_running.store(false, std::memory_order_release);
    maint_timer.cancel();
    gateway.stop();  // Broadcasts TrackBShutdownWipe to all online Track B peers
    control_http.stop();
    shutdown_drain_timer.expires_after(std::chrono::milliseconds(250));
    shutdown_drain_timer.async_wait([&](const asio::error_code&) { io_ctx.stop(); });
  });

  gateway.start();
  control_http.start();
  logger.info("daemon", "server_listening",
              {{"tls_bind", cfg.tls_bind},
               {"tls_port", gateway.bound_port()},
               {"control_bind", cfg.control_bind},
               {"control_port", control_http.bound_port()}});
  io_ctx.run();
  maint_pool.join();
  logger.info("daemon", "server_stopped");
  return 0;
}

int main(int argc, char** argv) {
  try {
    return run_server_daemon_main(argc, argv);
  } catch (const std::exception& e) {
    std::cerr << "teleneko-server fatal error: " << e.what() << "\n";
    return 1;
  } catch (...) {
    std::cerr << "teleneko-server fatal error: unknown exception\n";
    return 1;
  }
}
