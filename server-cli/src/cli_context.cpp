/**
 * @file cli_context.cpp
 * @brief Implementation of CLI configuration precedence resolution, secret I/O,
 *        atomic `0600` writes, SHA-256 hashing, TTY/ANSI detection, live daemon
 *        control-plane session invalidation (`BD-1`), and Track A store factory.
 *
 * Configuration precedence invariant (highest to lowest):
 *   explicit CLI flags > `TELENEKO_*` environment variables > TOML file > defaults
 *
 * Secret-file overrides (`--mysql-password-file` / `TELENEKO_MYSQL_PASSWORD_FILE`
 * and `--control-admin-token-file` / `TELENEKO_CONTROL_ADMIN_TOKEN_FILE`) are
 * loaded after config/env resolution so operators can keep credentials out of
 * shell history and process argument lists.
 */

#include "cli_context.hpp"

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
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
    if (control_admin_token.empty()) {
      // Prefer the dedicated admin Bearer token; fall back to legacy shared control token.
      if (auto v = parsed.get_string("control_plane.admin_bearer_token"); v && !v->empty()) {
        control_admin_token = *v;
      } else if (auto v2 = parsed.get_string("control_plane.bearer_token"); v2 && !v2->empty()) {
        control_admin_token = *v2;
      }
    }
  }
  // Resolve file-backed credentials last so `*_file` flags/env vars securely
  // populate the in-memory password/token without requiring inline CLI args.
  if (!mysql_password_file.empty()) {
    std::string s_err;
    auto pw = read_secret_file_trimmed(mysql_password_file, &s_err);
    if (!pw.has_value()) {
      if (error_out) *error_out = s_err;
      return false;
    }
    mysql_password = std::move(*pw);
  }
  if (!control_admin_token_file.empty()) {
    std::string s_err;
    auto tok = read_secret_file_trimmed(control_admin_token_file, &s_err);
    if (!tok.has_value()) {
      if (error_out) *error_out = s_err;
      return false;
    }
    control_admin_token = std::move(*tok);
  }
  return true;
}

void StoreConnectionConfig::apply_env_defaults() {
  // Mirror the explicit-SQLite guard here so direct callers of `apply_env_defaults()`
  // also preserve an explicit CLI `--db` over `TELENEKO_MYSQL_HOST`.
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
      // Ignore malformed port strings; leave default 3306 or CLI override intact.
    }
  }
  if (const auto v = env_or_empty("TELENEKO_MYSQL_USER"); !v.empty() && mysql_user == "teleneko") {
    mysql_user = v;
  }
  if (mysql_password.empty()) {
    mysql_password = env_or_empty("TELENEKO_MYSQL_PASSWORD");
  }
  if (mysql_password_file.empty()) {
    const auto v = env_or_empty("TELENEKO_MYSQL_PASSWORD_FILE");
    if (!v.empty()) mysql_password_file = v;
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
  if (operator_id == "cli_operator") {
    if (const auto v = env_or_empty("TELENEKO_OPERATOR_ID"); !v.empty()) {
      operator_id = v;
    }
  }
  if (control_url.empty()) {
    control_url = env_or_empty("TELENEKO_CONTROL_URL");
  }
  if (control_admin_token.empty()) {
    control_admin_token = env_or_empty("TELENEKO_CONTROL_ADMIN_TOKEN");
    if (control_admin_token.empty()) {
      control_admin_token = env_or_empty("TELENEKO_CONTROL_TOKEN");
    }
  }
  if (control_admin_token_file.empty()) {
    const auto v = env_or_empty("TELENEKO_CONTROL_ADMIN_TOKEN_FILE");
    if (!v.empty()) control_admin_token_file = v;
  }
  if (control_tls_ca_pem.empty()) {
    control_tls_ca_pem = env_or_empty("TELENEKO_CONTROL_TLS_CA");
  }
}

bool detect_ansi_enabled() noexcept {
  // Honor the NO_COLOR convention (https://no-color.org/) regardless of TTY state.
  if (std::getenv("NO_COLOR") != nullptr) {
    return false;
  }
  // Automatically strip ANSI escape codes when stdout is piped or redirected to a file.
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

std::optional<std::string> read_secret_file_trimmed(const std::filesystem::path& path,
                                                    std::string* error_out) {
  std::ifstream ifs(path);
  if (!ifs) {
    if (error_out) *error_out = "failed to open secret file: " + path.string();
    return std::nullopt;
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  std::string val = oss.str();
  // Strip trailing line endings (`\r` / `\n`) commonly added by editors or `echo`.
  while (!val.empty() && (val.back() == '\n' || val.back() == '\r')) {
    val.pop_back();
  }
  if (val.empty()) {
    if (error_out) *error_out = "secret file is empty: " + path.string();
    return std::nullopt;
  }
  return val;
}

std::optional<std::string> read_secret_line_trimmed(std::istream& in, std::string* error_out) {
  // Read a single line from stdin/pipe so scripted `--password-stdin` /
  // `--passphrase-stdin` invocations never expose secrets in argv.
  std::string line;
  if (!std::getline(in, line)) {
    if (error_out) *error_out = "failed to read secret from stdin";
    return std::nullopt;
  }
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
    line.pop_back();
  }
  if (line.empty()) {
    if (error_out) *error_out = "secret read from stdin is empty";
    return std::nullopt;
  }
  return line;
}

bool write_bytes_atomic_0600(const std::filesystem::path& path,
                             std::span<const uint8_t> data,
                             std::string* error_out) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) {
      if (error_out) *error_out = "failed to create parent directories: " + ec.message();
      return false;
    }
  }
  // Stage into a PID-scoped sibling temp file so rename() stays within the same
  // filesystem (atomic on POSIX) and partial writes never corrupt existing keys.
  const std::filesystem::path tmp_path =
      path.string() + ".tmp." + std::to_string(static_cast<long>(::getpid()));
  const int fd = ::open(tmp_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) {
    if (error_out) *error_out = "failed to open temporary file for writing: " + tmp_path.string();
    return false;
  }
  // Explicitly enforce 0600 on the open descriptor regardless of process umask or reuse.
  (void)::fchmod(fd, 0600);
  size_t written_total = 0;
  while (written_total < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + written_total, data.size() - written_total);
    if (n <= 0) {
      ::close(fd);
      std::filesystem::remove(tmp_path, ec);
      if (error_out) *error_out = "write failed for " + path.string();
      return false;
    }
    written_total += static_cast<size_t>(n);
  }
  // Flush file contents to disk before publishing the path via atomic rename.
  const bool synced = (::fsync(fd) == 0);
  ::close(fd);
  if (!synced) {
    std::filesystem::remove(tmp_path, ec);
    if (error_out) *error_out = "fsync failed for " + path.string();
    return false;
  }
  std::filesystem::rename(tmp_path, path, ec);
  if (ec) {
    std::filesystem::remove(tmp_path, ec);
    if (error_out) *error_out = "atomic rename failed: " + ec.message();
    return false;
  }
  (void)::chmod(path.c_str(), 0600);
  return true;
}

std::optional<std::string> sha256_file_hex(const std::filesystem::path& path,
                                           uint64_t* size_out,
                                           std::string* error_out) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    if (error_out) *error_out = "failed to open file for SHA-256: " + path.string();
    return std::nullopt;
  }
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) {
    if (error_out) *error_out = "EVP_MD_CTX_new failed";
    return std::nullopt;
  }
  bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
  uint64_t total = 0;
  // Stream in 16 KiB blocks to bound RAM usage on large SQLite DBs and media blobs.
  std::array<char, 16384> buf{};
  while (ok && ifs) {
    ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const std::streamsize got = ifs.gcount();
    if (got > 0) {
      total += static_cast<uint64_t>(got);
      ok = (EVP_DigestUpdate(ctx, buf.data(), static_cast<size_t>(got)) == 1);
    }
  }
  std::array<uint8_t, 32> digest{};
  unsigned int dlen = 0;
  if (ok) {
    ok = (EVP_DigestFinal_ex(ctx, digest.data(), &dlen) == 1 && dlen == 32U);
  }
  EVP_MD_CTX_free(ctx);
  if (!ok) {
    if (error_out) *error_out = "SHA-256 hashing failed for " + path.string();
    return std::nullopt;
  }
  if (size_out) *size_out = total;
  return bytes_to_hex(digest);
}

bool notify_control_plane_invalidate_session(const StoreConnectionConfig& cfg,
                                             std::string_view user_id,
                                             std::string_view device_id,
                                             size_t* invalidated_out,
                                             std::string* error_out) {
  if (invalidated_out) *invalidated_out = 0U;
  // Offline mode: skip daemon notification cleanly when no control-plane URL is set.
  if (cfg.control_url.empty()) {
    return true;
  }

  // Parse `http://host:port` or `https://host:port` (discarding any trailing path).
  std::string_view url = cfg.control_url;
  bool use_tls = false;
  if (url.rfind("https://", 0) == 0) {
    use_tls = true;
    url.remove_prefix(8);
  } else if (url.rfind("http://", 0) == 0) {
    url.remove_prefix(7);
  } else {
    if (error_out) *error_out = "control_url must start with http:// or https://";
    return false;
  }
  if (const auto slash = url.find('/'); slash != std::string_view::npos) {
    url = url.substr(0, slash);
  }
  std::string host;
  std::string port = use_tls ? "443" : "80";
  if (const auto colon = url.rfind(':'); colon != std::string_view::npos) {
    host = std::string(url.substr(0, colon));
    port = std::string(url.substr(colon + 1));
  } else {
    host = std::string(url);
  }
  if (host.empty() || port.empty()) {
    if (error_out) *error_out = "invalid --control-url host/port";
    return false;
  }

  // Omit `device_id` when empty to request full-user session invalidation across all devices.
  nlohmann::json body_json = {{"user_id", std::string(user_id)}};
  if (!device_id.empty()) {
    body_json["device_id"] = std::string(device_id);
  }
  const std::string body = body_json.dump();

  // Construct minimal HTTP/1.1 POST with `Connection: close` so reading until EOF
  // captures the full response without requiring chunked-encoding or keep-alive state.
  std::ostringstream req;
  req << "POST /v1/admin/sessions/invalidate HTTP/1.1\r\n"
      << "Host: " << host << ":" << port << "\r\n"
      << "Content-Type: application/json\r\n"
      << "Content-Length: " << body.size() << "\r\n";
  if (!cfg.control_admin_token.empty()) {
    req << "Authorization: Bearer " << cfg.control_admin_token << "\r\n";
  }
  req << "Connection: close\r\n\r\n" << body;
  const std::string req_str = req.str();

  try {
    asio::io_context io;
    asio::ip::tcp::resolver resolver(io);
    const auto endpoints = resolver.resolve(host, port);
    std::string raw_resp;

    auto read_all = [&](auto& stream) {
      asio::write(stream, asio::buffer(req_str));
      asio::error_code ec;
      std::array<char, 4096> buf{};
      while (true) {
        const size_t n = stream.read_some(asio::buffer(buf), ec);
        if (n > 0) raw_resp.append(buf.data(), n);
        if (ec) break;
      }
    };

    if (use_tls) {
      // Enforce TLS 1.3 for HTTPS control-plane calls; verify against custom CA if supplied.
      asio::ssl::context ssl_ctx(asio::ssl::context::tlsv13_client);
      if (!cfg.control_tls_ca_pem.empty()) {
        ssl_ctx.load_verify_file(cfg.control_tls_ca_pem);
        ssl_ctx.set_verify_mode(asio::ssl::verify_peer);
      } else {
        ssl_ctx.set_default_verify_paths();
      }
      asio::ssl::stream<asio::ip::tcp::socket> tls_sock(io, ssl_ctx);
      asio::connect(tls_sock.lowest_layer(), endpoints);
      tls_sock.handshake(asio::ssl::stream_base::client);
      read_all(tls_sock);
    } else {
      asio::ip::tcp::socket sock(io);
      asio::connect(sock, endpoints);
      read_all(sock);
    }

    // Split HTTP headers from JSON response body and validate status code == 200.
    const auto hdr_end = raw_resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
      if (error_out) *error_out = "malformed HTTP response from control plane";
      return false;
    }
    const std::string status_line = raw_resp.substr(0, raw_resp.find("\r\n"));
    int http_code = 0;
    {
      std::istringstream iss(status_line);
      std::string http_ver;
      iss >> http_ver >> http_code;
    }
    const std::string resp_body = raw_resp.substr(hdr_end + 4);
    if (http_code != 200) {
      if (error_out) {
        *error_out = "control plane returned HTTP " + std::to_string(http_code) + ": " + resp_body;
      }
      return false;
    }
    const auto parsed = nlohmann::json::parse(resp_body, nullptr, false);
    if (parsed.is_object() && parsed.contains("invalidated_sessions") &&
        parsed["invalidated_sessions"].is_number_unsigned()) {
      if (invalidated_out) *invalidated_out = parsed["invalidated_sessions"].get<size_t>();
    }
    return true;
  } catch (const std::exception& ex) {
    if (error_out) *error_out = std::string("control-plane request failed: ") + ex.what();
    return false;
  }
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
