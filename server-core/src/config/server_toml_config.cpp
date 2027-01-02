/**
 * @file server_toml_config.cpp
 * @brief Implementation of TOML server configuration loading, `TELENEKO_*` env overrides,
 *        and `*_FILE` file-based secret loading.
 *
 * Precedence within `apply_server_config_env()`:
 *   1. Direct environment variable (`TELENEKO_<SECRET>`), if non-empty.
 *   2. Secret file path (`TELENEKO_<SECRET>_FILE`), if readable and non-empty (overrides inline env).
 *   File-based secret loading prevents credentials from leaking into `/proc/<pid>/environ`
 *   or process listings when deployed via systemd `LoadCredential` or Kubernetes/Docker secrets.
 */
#include "teleneko/server/config/server_toml_config.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

#include "teleneko/shared/config/toml_config_parser.hpp"

namespace teleneko::server::config {

namespace {

// Returns the value of an environment variable, or an empty string if unset.
std::string env_str(const char* name) {
  const char* v = std::getenv(name);
  return v != nullptr ? std::string(v) : std::string();
}

// Reads a single secret from a 0600 file (e.g. systemd LoadCredential), trimming trailing CR/LF.
// Best-effort: returns empty string if the path is unset, unreadable, or empty so the caller
// retains any previously configured value rather than clobbering it with an empty secret.
std::string read_secret_file_best_effort(const std::string& path) {
  if (path.empty()) return {};
  std::ifstream ifs(path);
  if (!ifs) return {};
  std::ostringstream oss;
  oss << ifs.rdbuf();
  std::string s = oss.str();
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) {
    s.pop_back();
  }
  return s;
}

}  // namespace

bool load_server_config_toml(const std::filesystem::path& path,
                             ServerRuntimeConfig& out_cfg,
                             std::string* error_out) {
  const auto parsed = shared::config::TomlConfigParser::parse_file(path);
  if (!parsed.ok) {
    if (error_out) *error_out = parsed.error;
    return false;
  }

  // [storage] section (SQLite default; MySQL activated when mysql_host is non-empty).
  if (auto v = parsed.get_string("storage.db_path")) out_cfg.sqlite_db_path = *v;
  if (auto v = parsed.get_string("storage.media_root")) out_cfg.media_root = *v;
  if (auto v = parsed.get_string("storage.mysql_host")) out_cfg.mysql_host = *v;
  if (auto v = parsed.get_u16("storage.mysql_port")) out_cfg.mysql_port = *v;
  if (auto v = parsed.get_string("storage.mysql_user")) out_cfg.mysql_user = *v;
  if (auto v = parsed.get_string("storage.mysql_password")) out_cfg.mysql_password = *v;
  if (auto v = parsed.get_string("storage.mysql_db")) out_cfg.mysql_db = *v;
  if (auto v = parsed.get_bool("storage.mysql_require_tls")) out_cfg.mysql_require_tls = *v;
  if (auto v = parsed.get_string("storage.mysql_ssl_ca_pem")) out_cfg.mysql_ssl_ca_pem = *v;
  if (auto v = parsed.get_string("storage.mysql_ssl_cert_pem")) out_cfg.mysql_ssl_cert_pem = *v;
  if (auto v = parsed.get_string("storage.mysql_ssl_key_pem")) out_cfg.mysql_ssl_key_pem = *v;
  if (auto v = parsed.get_bool("storage.mysql_ssl_verify_server_cert")) {
    out_cfg.mysql_ssl_verify_server_cert = *v;
  }

  // [tls] section for the TLS 1.3 binary frame gateway.
  if (auto v = parsed.get_string("tls.bind")) out_cfg.tls_bind = *v;
  if (auto v = parsed.get_u16("tls.port")) out_cfg.tls_port = *v;
  if (auto v = parsed.get_string("tls.cert_pem")) out_cfg.tls_cert_pem = *v;
  if (auto v = parsed.get_string("tls.key_pem")) out_cfg.tls_key_pem = *v;
  if (auto v = parsed.get_u32("tls.auth_timeout_sec")) out_cfg.tls_auth_timeout_sec = *v;
  if (auto v = parsed.get_u32("tls.idle_timeout_sec")) out_cfg.tls_idle_timeout_sec = *v;
  if (auto v = parsed.get_u32("tls.max_connections")) out_cfg.tls_max_connections = *v;
  if (auto v = parsed.get_u32("tls.max_messages_per_minute")) {
    out_cfg.tls_max_messages_per_minute = *v;
  }
  if (auto v = parsed.get_u32("tls.auth_worker_threads")) {
    out_cfg.tls_auth_worker_threads = *v;
  }

  // [maintenance] section for automated Track A retention pruning & Merkle checkpoints.
  if (auto v = parsed.get_bool("maintenance.enabled")) out_cfg.maintenance_enabled = *v;
  if (auto v = parsed.get_u32("maintenance.interval_sec")) out_cfg.maintenance_interval_sec = *v;
  if (auto v = parsed.get_string("maintenance.audit_anchor_file")) {
    out_cfg.maintenance_audit_anchor_file = *v;
  }

  // [control_plane] section for the HTTP/1.1 review & MCP server.
  if (auto v = parsed.get_string("control_plane.bind")) out_cfg.control_bind = *v;
  if (auto v = parsed.get_u16("control_plane.port")) out_cfg.control_port = *v;
  if (auto v = parsed.get_string("control_plane.bearer_token")) out_cfg.control_bearer_token = *v;
  if (auto v = parsed.get_string("control_plane.review_bearer_token")) {
    out_cfg.control_review_bearer_token = *v;
  }
  if (auto v = parsed.get_string("control_plane.mcp_bearer_token")) {
    out_cfg.control_mcp_bearer_token = *v;
  }
  if (auto v = parsed.get_string("control_plane.admin_bearer_token")) {
    out_cfg.control_admin_bearer_token = *v;
  }
  if (auto v = parsed.get_string("control_plane.tls_cert_pem")) out_cfg.control_tls_cert_pem = *v;
  if (auto v = parsed.get_string("control_plane.tls_key_pem")) out_cfg.control_tls_key_pem = *v;
  if (auto v = parsed.get_string("control_plane.tls_client_ca_pem")) {
    out_cfg.control_tls_client_ca_pem = *v;
  }

  // [keys] section for persistent server signing & at-rest KEK files.
  if (auto v = parsed.get_string("keys.checkpoint_key_file")) out_cfg.checkpoint_key_path = *v;
  if (auto v = parsed.get_string("keys.totp_kek_file")) out_cfg.totp_kek_path = *v;

  // [logging] section for structured JSONL / text logger.
  if (auto v = parsed.get_string("logging.format")) {
    out_cfg.logging.format = logging::StructuredJsonlLogger::parse_format(*v);
  }
  if (auto v = parsed.get_string("logging.level")) {
    out_cfg.logging.level = logging::StructuredJsonlLogger::parse_level(*v);
  }
  if (auto v = parsed.get_string("logging.file")) out_cfg.logging.file_path = *v;
  if (auto v = parsed.get_u32("logging.max_size_mb")) out_cfg.logging.max_size_mb = *v;
  if (auto v = parsed.get_u32("logging.max_files")) out_cfg.logging.max_files = *v;

  // [hardening] section (production defaults to false).
  if (auto v = parsed.get_bool("hardening.allow_unhardened_dev")) {
    out_cfg.allow_unhardened_dev = *v;
  }

  return true;
}

void apply_server_config_env(ServerRuntimeConfig& cfg) {
  // Environment variables override TOML defaults; invalid numeric values are ignored safely.
  // For every secret that has both an inline var and a `*_FILE` var, the `*_FILE` lookup
  // runs second so mounted secret files cleanly supersede inline environment values.
  if (auto v = env_str("TELENEKO_DB"); !v.empty()) cfg.sqlite_db_path = v;
  if (auto v = env_str("TELENEKO_MEDIA_ROOT"); !v.empty()) cfg.media_root = v;
  if (auto v = env_str("TELENEKO_MYSQL_HOST"); !v.empty()) cfg.mysql_host = v;
  if (auto v = env_str("TELENEKO_MYSQL_PORT"); !v.empty()) {
    try { cfg.mysql_port = static_cast<uint16_t>(std::stoul(v)); } catch (...) {}
  }
  if (auto v = env_str("TELENEKO_MYSQL_USER"); !v.empty()) cfg.mysql_user = v;
  if (auto v = env_str("TELENEKO_MYSQL_PASSWORD"); !v.empty()) cfg.mysql_password = v;
  // File-based MySQL password overrides inline TELENEKO_MYSQL_PASSWORD when present.
  if (auto v = read_secret_file_best_effort(env_str("TELENEKO_MYSQL_PASSWORD_FILE")); !v.empty()) {
    cfg.mysql_password = v;
  }
  if (auto v = env_str("TELENEKO_MYSQL_DB"); !v.empty()) cfg.mysql_db = v;
  if (auto v = env_str("TELENEKO_MYSQL_REQUIRE_TLS"); !v.empty()) {
    cfg.mysql_require_tls = (v == "1" || v == "true" || v == "TRUE" || v == "yes");
  }
  if (auto v = env_str("TELENEKO_MYSQL_SSL_CA"); !v.empty()) cfg.mysql_ssl_ca_pem = v;
  if (auto v = env_str("TELENEKO_MYSQL_SSL_CERT"); !v.empty()) cfg.mysql_ssl_cert_pem = v;
  if (auto v = env_str("TELENEKO_MYSQL_SSL_KEY"); !v.empty()) cfg.mysql_ssl_key_pem = v;
  if (auto v = env_str("TELENEKO_TLS_CERT"); !v.empty()) cfg.tls_cert_pem = v;
  if (auto v = env_str("TELENEKO_TLS_KEY"); !v.empty()) cfg.tls_key_pem = v;
  if (auto v = env_str("TELENEKO_MAX_CONNECTIONS"); !v.empty()) {
    try { cfg.tls_max_connections = static_cast<uint32_t>(std::stoul(v)); } catch (...) {}
  }
  if (auto v = env_str("TELENEKO_MAX_MESSAGES_PER_MINUTE"); !v.empty()) {
    try { cfg.tls_max_messages_per_minute = static_cast<uint32_t>(std::stoul(v)); } catch (...) {}
  }
  // Control-plane Bearer tokens: legacy shared fallback + route-scoped (review/mcp/admin)
  // tokens, each supporting `*_FILE` secret loading.
  if (auto v = env_str("TELENEKO_CONTROL_TOKEN"); !v.empty()) cfg.control_bearer_token = v;
  if (auto v = read_secret_file_best_effort(env_str("TELENEKO_CONTROL_TOKEN_FILE")); !v.empty()) {
    cfg.control_bearer_token = v;
  }
  if (auto v = env_str("TELENEKO_CONTROL_REVIEW_TOKEN"); !v.empty()) {
    cfg.control_review_bearer_token = v;
  }
  if (auto v = read_secret_file_best_effort(env_str("TELENEKO_CONTROL_REVIEW_TOKEN_FILE"));
      !v.empty()) {
    cfg.control_review_bearer_token = v;
  }
  if (auto v = env_str("TELENEKO_CONTROL_MCP_TOKEN"); !v.empty()) {
    cfg.control_mcp_bearer_token = v;
  }
  if (auto v = read_secret_file_best_effort(env_str("TELENEKO_CONTROL_MCP_TOKEN_FILE"));
      !v.empty()) {
    cfg.control_mcp_bearer_token = v;
  }
  if (auto v = env_str("TELENEKO_CONTROL_ADMIN_TOKEN"); !v.empty()) {
    cfg.control_admin_bearer_token = v;
  }
  if (auto v = read_secret_file_best_effort(env_str("TELENEKO_CONTROL_ADMIN_TOKEN_FILE"));
      !v.empty()) {
    cfg.control_admin_bearer_token = v;
  }
  // Maintenance external audit anchor, control-plane HTTPS/mTLS certs, persistent keys, and logging.
  if (auto v = env_str("TELENEKO_AUDIT_ANCHOR_FILE"); !v.empty()) {
    cfg.maintenance_audit_anchor_file = v;
  }
  if (auto v = env_str("TELENEKO_CONTROL_TLS_CERT"); !v.empty()) cfg.control_tls_cert_pem = v;
  if (auto v = env_str("TELENEKO_CONTROL_TLS_KEY"); !v.empty()) cfg.control_tls_key_pem = v;
  if (auto v = env_str("TELENEKO_CONTROL_TLS_CLIENT_CA"); !v.empty()) {
    cfg.control_tls_client_ca_pem = v;
  }
  if (auto v = env_str("TELENEKO_CHECKPOINT_KEY"); !v.empty()) cfg.checkpoint_key_path = v;
  if (auto v = env_str("TELENEKO_TOTP_KEK_FILE"); !v.empty()) cfg.totp_kek_path = v;
  if (auto v = env_str("TELENEKO_LOG_FORMAT"); !v.empty()) {
    cfg.logging.format = logging::StructuredJsonlLogger::parse_format(v);
  }
  if (auto v = env_str("TELENEKO_LOG_LEVEL"); !v.empty()) {
    cfg.logging.level = logging::StructuredJsonlLogger::parse_level(v);
  }
  if (auto v = env_str("TELENEKO_LOG_FILE"); !v.empty()) cfg.logging.file_path = v;
}

}  // namespace teleneko::server::config
