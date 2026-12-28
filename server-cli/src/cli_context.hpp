#pragma once

#include <cstdint>
#include <filesystem>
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

// Standard process exit codes for one-shot scripting & pipelines.
enum class CliExitCode : int {
  Ok = 0,
  RuntimeError = 1,
  InvalidArguments = 2,
  PolicyOrTrackViolation = 3,
};

struct OutputStyle {
  bool enable_ansi = false;
  bool json_output = false;

  std::string ok_tag() const { return enable_ansi ? "\x1b[32m[OK]\x1b[0m " : "[OK] "; }
  std::string err_tag() const { return enable_ansi ? "\x1b[31m[ERR]\x1b[0m " : "[ERR] "; }
  std::string warn_tag() const { return enable_ansi ? "\x1b[33m[WARN]\x1b[0m " : "[WARN] "; }
};

struct StoreConnectionConfig {
  std::filesystem::path config_toml_path;
  std::filesystem::path sqlite_db_path;
  std::filesystem::path media_root;
  std::string mysql_host;
  uint16_t mysql_port = 3306;
  std::string mysql_user = "teleneko";
  std::string mysql_password;
  std::string mysql_db = "teleneko";

  bool uses_mysql() const noexcept { return !mysql_host.empty(); }

  // Populates unset fields from TOML [storage] (if provided) and TELENEKO_* env vars.
  // Precedence: explicit CLI flags > env vars > TOML file > defaults.
  bool apply_config_and_env_defaults(std::string* error_out = nullptr);
  void apply_env_defaults();
};

// Detects whether stdout is an interactive TTY and NO_COLOR is unset.
bool detect_ansi_enabled() noexcept;

int64_t current_utc_ms();
std::string load_text_file(const std::filesystem::path& path);
std::string bytes_to_hex(std::span<const uint8_t> data);
std::optional<shared::crypto::SecureByteBuffer> hex_to_secure_bytes(std::string_view hex);

std::optional<shared::identity::ChatRole> parse_chat_role(std::string_view role_str);

// Opens either SQLite3 or MySQL 8.0 Track A store according to connection config.
std::unique_ptr<server::storage::ITrackAStore> open_track_a_store(
    const StoreConnectionConfig& cfg,
    std::string* error_out);

}  // namespace teleneko::cli
