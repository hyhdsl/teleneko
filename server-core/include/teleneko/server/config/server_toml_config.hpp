#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

#include "teleneko/server/logging/structured_jsonl_logger.hpp"

namespace teleneko::server::config {

struct ServerRuntimeConfig {
  // [storage]
  std::string sqlite_db_path = "./data/track_a.db";
  std::string media_root = "./data/media";
  std::string mysql_host;
  uint16_t mysql_port = 3306;
  std::string mysql_user = "teleneko";
  std::string mysql_password;
  std::string mysql_db = "teleneko";

  // [tls]
  std::string tls_bind = "0.0.0.0";
  uint16_t tls_port = 9443;
  std::string tls_cert_pem;
  std::string tls_key_pem;

  // [control_plane]
  std::string control_bind = "127.0.0.1";
  uint16_t control_port = 8443;

  // [logging]
  logging::LoggerConfig logging;

  // [hardening]
  bool allow_unhardened_dev = false;
};

// Loads ServerRuntimeConfig from a TOML file; returns false with diagnostic on syntax/IO error.
bool load_server_config_toml(const std::filesystem::path& path,
                             ServerRuntimeConfig& out_cfg,
                             std::string* error_out = nullptr);

// Applies TELENEKO_* environment variable overrides onto an existing config.
void apply_server_config_env(ServerRuntimeConfig& cfg);

}  // namespace teleneko::server::config
