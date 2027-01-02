/**
 * @file client_runtime_config.cpp
 * @brief Implementation of `ClientRuntimeConfig` TOML loading, strict field validation,
 *        canonical serialization, atomic `0600` saving, and OS-standard default paths.
 */

#include "teleneko/client/config/client_runtime_config.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "teleneko/client/network/proxy_tunnel_dialer.hpp"
#include "teleneko/shared/config/toml_config_parser.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::client::config {

namespace {

using shared::config::TomlConfigParser;
using shared::protocol::MessageContentCodec;

/** @brief Helper writing a diagnostic message to @p out (if non-null) and returning `false`. */
bool set_err(std::string* out, std::string msg) {
  if (out != nullptr) *out = std::move(msg);
  return false;
}

/** @brief Checks whether @p mode matches one of the supported TUI inline media renderers. */
bool is_valid_media_render_mode(std::string_view mode) noexcept {
  return mode == "auto" || mode == "kitty" || mode == "iterm2" || mode == "sixel" ||
         mode == "halfblock" || mode == "ascii" || mode == "off";
}

/** @brief Escapes control characters and quotes into a valid basic TOML double-quoted string. */
std::string escape_toml_string(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 2U);
  out.push_back('"');
  for (const char c : value) {
    switch (c) {
      case '\\': out += "\\\\"; break;
      case '"':  out += "\\\""; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:   out.push_back(c); break;
    }
  }
  out.push_back('"');
  return out;
}

/** @brief Reads an environment variable, returning an empty string if unset or empty. */
std::string get_env_non_empty(const char* name) {
  const char* val = std::getenv(name);
  if (val == nullptr || val[0] == '\0') return {};
  return std::string(val);
}

/** @brief Validates that @p pin is an exact 64-character hexadecimal SHA-256 SPKI digest. */
bool is_valid_spki_hex(std::string_view pin) noexcept {
  if (pin.size() != 64U) return false;
  for (char c : pin) {
    const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!is_hex) return false;
  }
  return true;
}

/**
 * @brief Splits a comma-separated list of SPKI SHA-256 pins (`KEY-6`), trimming
 *        surrounding ASCII spaces/tabs and dropping empty tokens.
 */
std::vector<std::string> parse_csv_pins(std::string_view csv) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos < csv.size()) {
    const size_t comma = csv.find(',', pos);
    const size_t end = (comma == std::string_view::npos) ? csv.size() : comma;
    size_t s = pos;
    size_t e = end;
    while (s < e && (csv[s] == ' ' || csv[s] == '\t')) ++s;
    while (e > s && (csv[e - 1] == ' ' || csv[e - 1] == '\t')) --e;
    if (e > s) {
      out.emplace_back(csv.substr(s, e - s));
    }
    if (comma == std::string_view::npos) break;
    pos = comma + 1U;
  }
  return out;
}

/** @brief Serializes a multi-SPKI pin list into a comma-separated TOML string value. */
std::string join_csv_pins(const std::vector<std::string>& pins) {
  std::string out;
  for (size_t i = 0; i < pins.size(); ++i) {
    if (i > 0) out.push_back(',');
    out += pins[i];
  }
  return out;
}

}  // namespace

session::ClientSessionConfig ClientRuntimeConfig::to_session_config() const {
  session::ClientSessionConfig sc;
  sc.host = server_host;
  sc.port = server_port;
  sc.tls.ca_bundle_pem_path = ca_bundle_pem_path;
  sc.tls.pinned_server_spki_sha256 = pinned_server_spki_sha256;
  sc.tls.pinned_server_spki_sha256s = pinned_server_spki_sha256s;
  sc.tls.proxy_url = proxy_url;
  sc.tls.verify_peer = verify_peer;
  sc.heartbeat_interval_sec = heartbeat_interval_sec;
  sc.auto_reconnect = auto_reconnect;
  sc.reconnect_base_delay_ms = reconnect_base_delay_ms;
  sc.reconnect_max_delay_ms = reconnect_max_delay_ms;
  return sc;
}

bool ClientRuntimeConfigLoader::validate(const ClientRuntimeConfig& cfg,
                                         std::string* error_out) noexcept {
  if (cfg.server_host.empty()) {
    if (error_out != nullptr) *error_out = "server.host cannot be empty";
    return false;
  }
  if (cfg.server_port == 0) {
    if (error_out != nullptr) *error_out = "server.port must be in range 1..65535";
    return false;
  }
  if (cfg.reconnect_base_delay_ms == 0 || cfg.reconnect_max_delay_ms < cfg.reconnect_base_delay_ms) {
    if (error_out != nullptr) {
      *error_out = "server.reconnect_max_delay_ms must be >= server.reconnect_base_delay_ms > 0";
    }
    return false;
  }
  if (cfg.auto_sync_window_days < 1U || cfg.auto_sync_window_days > 3650U) {
    if (error_out != nullptr) *error_out = "sync.auto_sync_window_days must be in range 1..3650";
    return false;
  }
  if (cfg.page_size < 1U || cfg.page_size > 200U) {
    if (error_out != nullptr) *error_out = "sync.page_size must be in range 1..200";
    return false;
  }
  if (!is_valid_media_render_mode(cfg.media_render_mode)) {
    if (error_out != nullptr) {
      *error_out = "ui.media_render_mode must be auto|kitty|iterm2|sixel|halfblock|ascii|off";
    }
    return false;
  }
  // Validate both legacy single-SPKI pin and KEY-6 multi-SPKI rotation pin set.
  if (!cfg.pinned_server_spki_sha256.empty() && !is_valid_spki_hex(cfg.pinned_server_spki_sha256)) {
    if (error_out != nullptr) {
      *error_out = "server.pinned_server_spki_sha256 must be a 64-char hex SHA-256 digest";
    }
    return false;
  }
  for (const auto& pin : cfg.pinned_server_spki_sha256s) {
    if (!is_valid_spki_hex(pin)) {
      if (error_out != nullptr) {
        *error_out = "server.pinned_server_spki_sha256s entries must be 64-char hex SHA-256 digests";
      }
      return false;
    }
  }
  // Parse proxy_url eagerly at config load/save time so malformed schemes or
  // embedded CRLF/NUL characters fail fast before any dial attempt.
  if (!cfg.proxy_url.empty()) {
    std::string proxy_err;
    if (!network::parse_proxy_url(cfg.proxy_url, &proxy_err).has_value()) {
      if (error_out != nullptr) {
        *error_out = "server.proxy_url invalid: " + proxy_err;
      }
      return false;
    }
  }
  // Enforce canonical 40-hex (OpenPGP v4) or 64-hex (v5/v6) fingerprint format.
  if (!cfg.gpg_key_fingerprint.empty() &&
      !MessageContentCodec::is_valid_gpg_fingerprint(cfg.gpg_key_fingerprint)) {
    if (error_out != nullptr) {
      *error_out = "security.gpg_key_fingerprint must be a valid 40-hex or 64-hex OpenPGP fingerprint";
    }
    return false;
  }
  return true;
}

bool ClientRuntimeConfigLoader::load_from_string(std::string_view toml_text,
                                                 ClientRuntimeConfig& out,
                                                 std::string* error_out) {
  const auto parsed = TomlConfigParser::parse_string(toml_text);
  if (!parsed.ok) {
    return set_err(error_out, parsed.error);
  }

  ClientRuntimeConfig cfg;
  if (const auto v = parsed.get_string("server.host")) cfg.server_host = *v;
  if (const auto v = parsed.get_u16("server.port")) cfg.server_port = *v;
  if (const auto v = parsed.get_string("server.ca_bundle_pem_path")) cfg.ca_bundle_pem_path = *v;
  if (const auto v = parsed.get_string("server.pinned_server_spki_sha256")) {
    cfg.pinned_server_spki_sha256 = *v;
  }
  if (const auto v = parsed.get_string("server.pinned_server_spki_sha256s")) {
    cfg.pinned_server_spki_sha256s = parse_csv_pins(*v);
  }
  if (const auto v = parsed.get_string("server.proxy_url")) cfg.proxy_url = *v;
  if (const auto v = parsed.get_bool("server.verify_peer")) cfg.verify_peer = *v;
  if (const auto v = parsed.get_u32("server.heartbeat_interval_sec")) {
    cfg.heartbeat_interval_sec = *v;
  }
  if (const auto v = parsed.get_bool("server.auto_reconnect")) cfg.auto_reconnect = *v;
  if (const auto v = parsed.get_u32("server.reconnect_base_delay_ms")) {
    cfg.reconnect_base_delay_ms = *v;
  }
  if (const auto v = parsed.get_u32("server.reconnect_max_delay_ms")) {
    cfg.reconnect_max_delay_ms = *v;
  }

  if (const auto v = parsed.get_u32("sync.auto_sync_window_days")) cfg.auto_sync_window_days = *v;
  if (const auto v = parsed.get_u32("sync.page_size")) cfg.page_size = *v;

  if (const auto v = parsed.get_string("ui.theme")) cfg.theme = *v;
  if (const auto v = parsed.get_string("ui.media_render_mode")) cfg.media_render_mode = *v;
  if (const auto v = parsed.get_bool("ui.show_timestamps")) cfg.show_timestamps = *v;
  if (const auto v = parsed.get_bool("ui.enable_notifications")) cfg.enable_notifications = *v;

  if (const auto v = parsed.get_string("security.vault_path")) cfg.vault_path = *v;
  if (const auto v = parsed.get_string("security.gpg_key_fingerprint")) {
    cfg.gpg_key_fingerprint = *v;
  }
  if (const auto v = parsed.get_bool("security.gpg_auto_sign_messages")) {
    cfg.gpg_auto_sign_messages = *v;
  }

  if (!validate(cfg, error_out)) {
    return false;
  }
  out = std::move(cfg);
  return true;
}

bool ClientRuntimeConfigLoader::load_from_file(const std::filesystem::path& path,
                                               ClientRuntimeConfig& out,
                                               std::string* error_out) {
  std::ifstream ifs(path);
  if (!ifs) {
    return set_err(error_out, "failed to open client config file: " + path.string());
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return load_from_string(oss.str(), out, error_out);
}

std::string ClientRuntimeConfigLoader::serialize_to_toml(const ClientRuntimeConfig& cfg) {
  std::ostringstream oss;
  oss << "# Teleneko Client Configuration\n\n"
      << "[server]\n"
      << "host = " << escape_toml_string(cfg.server_host) << "\n"
      << "port = " << cfg.server_port << "\n"
      << "ca_bundle_pem_path = " << escape_toml_string(cfg.ca_bundle_pem_path) << "\n"
      << "pinned_server_spki_sha256 = " << escape_toml_string(cfg.pinned_server_spki_sha256) << "\n"
      << "pinned_server_spki_sha256s = "
      << escape_toml_string(join_csv_pins(cfg.pinned_server_spki_sha256s)) << "\n"
      << "proxy_url = " << escape_toml_string(cfg.proxy_url) << "\n"
      << "verify_peer = " << (cfg.verify_peer ? "true" : "false") << "\n"
      << "heartbeat_interval_sec = " << cfg.heartbeat_interval_sec << "\n"
      << "auto_reconnect = " << (cfg.auto_reconnect ? "true" : "false") << "\n"
      << "reconnect_base_delay_ms = " << cfg.reconnect_base_delay_ms << "\n"
      << "reconnect_max_delay_ms = " << cfg.reconnect_max_delay_ms << "\n\n"
      << "[sync]\n"
      << "auto_sync_window_days = " << cfg.auto_sync_window_days << "\n"
      << "page_size = " << cfg.page_size << "\n\n"
      << "[ui]\n"
      << "theme = " << escape_toml_string(cfg.theme) << "\n"
      << "media_render_mode = " << escape_toml_string(cfg.media_render_mode) << "\n"
      << "show_timestamps = " << (cfg.show_timestamps ? "true" : "false") << "\n"
      << "enable_notifications = " << (cfg.enable_notifications ? "true" : "false") << "\n\n"
      << "[security]\n"
      << "vault_path = " << escape_toml_string(cfg.vault_path) << "\n"
      << "gpg_key_fingerprint = " << escape_toml_string(cfg.gpg_key_fingerprint) << "\n"
      << "gpg_auto_sign_messages = " << (cfg.gpg_auto_sign_messages ? "true" : "false") << "\n";
  return oss.str();
}

bool ClientRuntimeConfigLoader::save_to_file(const std::filesystem::path& path,
                                             const ClientRuntimeConfig& cfg,
                                             std::string* error_out) {
  if (!validate(cfg, error_out)) {
    return false;
  }

  // Stage the serialized TOML into a sibling `.tmp` file, tighten permissions
  // to owner-only (0600 on POSIX, protecting proxy credentials or paths), and
  // atomically rename over the target so crashes never leave a truncated config.
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  auto tmp_path = path;
  tmp_path += ".tmp";

  const std::string content = serialize_to_toml(cfg);
  {
    std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
      return set_err(error_out, "failed to open temporary client config file for writing");
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ofs.flush();
    if (!ofs.good()) {
      return set_err(error_out, "failed to write client config file");
    }
  }

#if !defined(_WIN32)
  // Restrict config file permissions before publishing via rename.
  (void)::chmod(tmp_path.c_str(), 0600);
#endif

  std::filesystem::rename(tmp_path, path, ec);
  if (ec) {
    // Clean up orphaned staging file on failed replace.
    std::filesystem::remove(tmp_path, ec);
    return set_err(error_out, "failed to atomically replace client config file");
  }
  return true;
}

std::filesystem::path ClientRuntimeConfigLoader::default_config_path() {
#if defined(_WIN32)
  if (const auto appdata = get_env_non_empty("APPDATA"); !appdata.empty()) {
    return std::filesystem::path(appdata) / "teleneko" / "client.toml";
  }
  if (const auto profile = get_env_non_empty("USERPROFILE"); !profile.empty()) {
    return std::filesystem::path(profile) / ".teleneko" / "client.toml";
  }
  return std::filesystem::path("client.toml");
#else
  if (const auto xdg = get_env_non_empty("XDG_CONFIG_HOME"); !xdg.empty()) {
    return std::filesystem::path(xdg) / "teleneko" / "client.toml";
  }
  if (const auto home = get_env_non_empty("HOME"); !home.empty()) {
    return std::filesystem::path(home) / ".config" / "teleneko" / "client.toml";
  }
  return std::filesystem::path("client.toml");
#endif
}

std::filesystem::path ClientRuntimeConfigLoader::default_vault_path() {
#if defined(_WIN32)
  if (const auto local_appdata = get_env_non_empty("LOCALAPPDATA"); !local_appdata.empty()) {
    return std::filesystem::path(local_appdata) / "teleneko" / "vault.tkv1";
  }
  if (const auto profile = get_env_non_empty("USERPROFILE"); !profile.empty()) {
    return std::filesystem::path(profile) / ".teleneko" / "vault.tkv1";
  }
  return std::filesystem::path("vault.tkv1");
#else
  if (const auto xdg = get_env_non_empty("XDG_DATA_HOME"); !xdg.empty()) {
    return std::filesystem::path(xdg) / "teleneko" / "vault.tkv1";
  }
  if (const auto home = get_env_non_empty("HOME"); !home.empty()) {
    return std::filesystem::path(home) / ".local" / "share" / "teleneko" / "vault.tkv1";
  }
  return std::filesystem::path("vault.tkv1");
#endif
}

}  // namespace teleneko::client::config
