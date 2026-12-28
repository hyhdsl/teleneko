#pragma once

#include <cstdint>
#include <filesystem>
#include <ostream>
#include <string>

#include "cli_context.hpp"

namespace teleneko::cli {

struct InitOptions {
  StoreConnectionConfig conn;
  std::filesystem::path db_path;
  std::filesystem::path media_root;
  std::filesystem::path offline_tak_priv_out;
  bool guest_enabled = false;
  uint32_t guest_ttl_sec = 3600;
  uint32_t default_retention_days = 90;
  uint32_t max_retention_days = 365;
};

struct BackupOptions {
  StoreConnectionConfig conn;
  std::filesystem::path db_path;
  std::filesystem::path media_root;
  std::filesystem::path output_dir;
};

struct PruneOptions {
  StoreConnectionConfig conn;
  std::filesystem::path db_path;
  std::filesystem::path media_root;
  std::string chat_id;  // c_<uuidv7>
  int64_t now_ms = 0;   // 0 => current wall-clock UTC ms
};

struct AuditDecryptOptions {
  StoreConnectionConfig conn;
  std::filesystem::path db_path;
  std::filesystem::path offline_tak_priv_path;
  std::string chat_id;     // c_<uuidv7> (s_<uuidv7> rejected with PolicyOrTrackViolation)
  std::string message_id;  // m_<uuidv7>
  std::string operator_id = "u_cli_operator";
};

CliExitCode run_cmd_init(const InitOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_backup(const BackupOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_prune(const PruneOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);
CliExitCode run_cmd_audit_decrypt(const AuditDecryptOptions& opts, const OutputStyle& style, std::ostream& out, std::ostream& err);

// Executes a full argv invocation (shared between main() and REPL / unit tests).
int run_cli_argv(int argc, const char* const* argv, const OutputStyle& style, std::ostream& out, std::ostream& err);

}  // namespace teleneko::cli
