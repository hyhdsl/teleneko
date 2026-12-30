/**
 * @file cli_context.cpp
 * @brief Implementation of CLI configuration precedence resolution, hex/time
 *        utilities, TTY detection, and Track A store factory.
 */

#include "cli_context.hpp"

#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>

#include "teleneko/server/storage/mysql/mysql_track_a_store.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/shared/config/toml_config_parser.hpp"

namespace teleneko::cli {

namespace {

/** @brief Null-safe environment variable lookup returning empty string if unset. */
std::string env_or_empty(const char* name) {
  const char* val = std::getenv(name);
  return val != nullptr ? std::string(val) : std::string();
}

}  // namespace

bool StoreConnectionConfig::apply_config_and_env_defaults(std::string* error_out) {
  // Remember whether the caller explicitly selected SQLite (--db) without --mysql-host.
  // An explicit CLI --db flag must NEVER be silently overridden by TELENEKO_MYSQL_HOST or TOML.
  const bool explicit_sqlite_cli = !sqlite_db_path.empty() && mysql_host.empty();

  // Apply environment defaults first so env vars take precedence over TOML values.
  apply_env_defaults();
  if (config_toml_path.empty()) {
    const auto v = env_or_empty("TELENEKO_CONFIG");
    if (!v.empty()) config_toml_path = v;
  }
  if (!config_toml_path.empty()) {
    const auto parsed = shared::config::TomlConfigParser::parse_file(config_toml_path);
    if (!parsed.ok) {
      if (error_out) *error_out = parsed.error;
      return false;
    }
    // Only backfill fields that were not already supplied by CLI flags or env vars.
    if (sqlite_db_path.empty()) {
      if (auto v = parsed.get_string("storage.db_path"); v && !v->empty()) sqlite_db_path = *v;
    }
    if (media_root.empty()) {
      if (auto v = parsed.get_string("storage.media_root"); v && !v->empty()) media_root = *v;
    }
    if (!explicit_sqlite_cli && mysql_host.empty()) {
      if (auto v = parsed.get_string("storage.mysql_host"); v && !v->empty()) mysql_host = *v;
    }
    if (mysql_port == 3306) {
      if (auto v = parsed.get_u16("storage.mysql_port")) mysql_port = *v;
    }
    if (mysql_user == "teleneko") {
      if (auto v = parsed.get_string("storage.mysql_user"); v && !v->empty()) mysql_user = *v;
    }
    if (mysql_password.empty()) {
      if (auto v = parsed.get_string("storage.mysql_password"); v && !v->empty()) mysql_password = *v;
    }
    if (mysql_db == "teleneko") {
      if (auto v = parsed.get_string("storage.mysql_db"); v && !v->empty()) mysql_db = *v;
    }
    if (!mysql_require_tls) {
      if (auto v = parsed.get_bool("storage.mysql_require_tls")) mysql_require_tls = *v;
    }
    if (mysql_ssl_ca_pem.empty()) {
      if (auto v = parsed.get_string("storage.mysql_ssl_ca_pem"); v && !v->empty()) {
        mysql_ssl_ca_pem = *v;
      }
    }
    if (mysql_ssl_cert_pem.empty()) {
      if (auto v = parsed.get_string("storage.mysql_ssl_cert_pem"); v && !v->empty()) {
        mysql_ssl_cert_pem = *v;
      }
    }
    if (mysql_ssl_key_pem.empty()) {
      if (auto v = parsed.get_string("storage.mysql_ssl_key_pem"); v && !v->empty()) {
        mysql_ssl_key_pem = *v;
      }
    }
    if (auto v = parsed.get_bool("storage.mysql_ssl_verify_server_cert")) {
      mysql_ssl_verify_server_cert = *v;
    }
    if (totp_kek_file.empty()) {
      if (auto v = parsed.get_string("keys.totp_kek_file"); v && !v->empty()) totp_kek_file = *v;
    }
    if (!require_totp_kek) {
      if (auto v = parsed.get_bool("keys.require_totp_kek"); v && *v) require_totp_kek = true;
    }
  }
  return true;
}

void StoreConnectionConfig::apply_env_defaults() {
  const bool explicit_sqlite_cli = !sqlite_db_path.empty() && mysql_host.empty();
  if (sqlite_db_path.empty()) {
    const auto v = env_or_empty("TELENEKO_DB");
    if (!v.empty()) sqlite_db_path = v;
  }
  if (media_root.empty()) {
    const auto v = env_or_empty("TELENEKO_MEDIA_ROOT");
    if (!v.empty()) media_root = v;
  }
  if (!explicit_sqlite_cli && mysql_host.empty()) {
    mysql_host = env_or_empty("TELENEKO_MYSQL_HOST");
  }
  if (const auto v = env_or_empty("TELENEKO_MYSQL_PORT"); !v.empty()) {
    try {
      mysql_port = static_cast<uint16_t>(std::stoul(v));
    } catch (...) {
    }
  }
  if (const auto v = env_or_empty("TELENEKO_MYSQL_USER"); !v.empty() && mysql_user == "teleneko") {
    mysql_user = v;
  }
  if (mysql_password.empty()) {
    mysql_password = env_or_empty("TELENEKO_MYSQL_PASSWORD");
  }
  if (const auto v = env_or_empty("TELENEKO_MYSQL_DB"); !v.empty() && mysql_db == "teleneko") {
    mysql_db = v;
  }
  if (!mysql_require_tls) {
    if (const auto v = env_or_empty("TELENEKO_MYSQL_REQUIRE_TLS"); !v.empty()) {
      mysql_require_tls = (v == "1" || v == "true" || v == "TRUE" || v == "yes");
    }
  }
  if (mysql_ssl_ca_pem.empty()) {
    mysql_ssl_ca_pem = env_or_empty("TELENEKO_MYSQL_SSL_CA");
  }
  if (mysql_ssl_cert_pem.empty()) {
    mysql_ssl_cert_pem = env_or_empty("TELENEKO_MYSQL_SSL_CERT");
  }
  if (mysql_ssl_key_pem.empty()) {
    mysql_ssl_key_pem = env_or_empty("TELENEKO_MYSQL_SSL_KEY");
  }
  if (totp_kek_file.empty()) {
    const auto v = env_or_empty("TELENEKO_TOTP_KEK_FILE");
    if (!v.empty()) totp_kek_file = v;
  }
  if (!require_totp_kek) {
    if (const auto v = env_or_empty("TELENEKO_REQUIRE_TOTP_KEK"); !v.empty()) {
      require_totp_kek = (v == "1" || v == "true" || v == "TRUE" || v == "yes");
    }
  }
}

bool detect_ansi_enabled() noexcept {
  if (std::getenv("NO_COLOR") != nullptr) {
    return false;
  }
  return isatty(STDOUT_FILENO) == 1;
}

int64_t current_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string load_text_file(const std::filesystem::path& path) {
  std::ifstream ifs(path);
  if (!ifs) return {};
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::string bytes_to_hex(std::span<const uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

std::optional<shared::crypto::SecureByteBuffer> hex_to_secure_bytes(std::string_view hex) {
  // Strip trailing CR/LF/spaces commonly present in key files (e.g., offline TAK_priv).
  while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r' || hex.back() == ' ')) {
    hex.remove_suffix(1);
  }
  if ((hex.size() % 2) != 0 || hex.empty()) return std::nullopt;
  // Decode directly into a SecureByteBuffer so secret key bytes are wiped on destruction.
  shared::crypto::SecureByteBuffer buf(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < buf.size(); ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    buf.data()[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return buf;
}

std::optional<shared::identity::ChatRole> parse_chat_role(std::string_view role_str) {
  using shared::identity::ChatRole;
  if (role_str == "owner") return ChatRole::Owner;
  if (role_str == "admin") return ChatRole::Admin;
  if (role_str == "moderator") return ChatRole::Moderator;
  if (role_str == "member") return ChatRole::Member;
  if (role_str == "guest") return ChatRole::Guest;
  return std::nullopt;
}

std::unique_ptr<server::storage::ITrackAStore> open_track_a_store(
    const StoreConnectionConfig& cfg,
    std::string* error_out) {
  // Prefer MySQL 8.0 when --mysql-host / TELENEKO_MYSQL_HOST / [storage].mysql_host is set.
  if (cfg.uses_mysql()) {
    server::storage::MysqlConnectionConfig mcfg;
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
    auto store = std::make_unique<server::storage::MysqlTrackAStore>(mcfg);
    if (!store->is_connected()) {
      if (error_out) *error_out = "MySQL connection failed: " + store->last_connect_error();
      return nullptr;
    }
    return store;
  }

  // Otherwise open the local SQLite3 Track A store.
  if (cfg.sqlite_db_path.empty()) {
    if (error_out) *error_out = "database path required (--db or --mysql-host / TELENEKO_DB)";
    return nullptr;
  }
  auto store = std::make_unique<server::storage::SqliteTrackAStore>(cfg.sqlite_db_path.string());
  if (!store->is_open()) {
    if (error_out) *error_out = "failed to open SQLite database: " + cfg.sqlite_db_path.string();
    return nullptr;
  }
  return store;
}

}  // namespace teleneko::cli
