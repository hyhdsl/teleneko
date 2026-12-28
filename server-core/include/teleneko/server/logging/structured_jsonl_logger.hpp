#pragma once

#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace teleneko::server::logging {

enum class LogFormat {
  Jsonl,  // Default: one compact JSON object per line
  Text,   // Human-readable single-line text for local development
};

enum class LogLevel {
  Debug,
  Info,
  Warn,
  Error,
  Fatal,
};

struct LoggerConfig {
  LogFormat format = LogFormat::Jsonl;
  LogLevel level = LogLevel::Info;
  std::string file_path;       // Empty => stderr (never pollutes stdout / MCP stdio)
  uint32_t max_size_mb = 50;   // Rotating file max size when file_path is set
  uint32_t max_files = 5;      // Rotating file retention count
};

// Production structured JSONL logger backed by spdlog.
// Enforces Track B zero-trace redaction: any Track B session ID (s_<uuidv7>) or
// sensitive key (password, secret, priv, dek, ciphertext, totp, recovery) is
// automatically redacted before serialization.
class StructuredJsonlLogger {
 public:
  explicit StructuredJsonlLogger(const LoggerConfig& cfg);
  ~StructuredJsonlLogger();

  StructuredJsonlLogger(const StructuredJsonlLogger&) = delete;
  StructuredJsonlLogger& operator=(const StructuredJsonlLogger&) = delete;

  void log(LogLevel level,
           std::string_view component,
           std::string_view event,
           const nlohmann::json& fields = nlohmann::json::object());

  void debug(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Debug, component, event, fields);
  }
  void info(std::string_view component, std::string_view event,
            const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Info, component, event, fields);
  }
  void warn(std::string_view component, std::string_view event,
            const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Warn, component, event, fields);
  }
  void error(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Error, component, event, fields);
  }
  void fatal(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Fatal, component, event, fields);
  }

  void flush();

  // Exposed for unit testing redaction and formatting invariants.
  static std::string format_record(LogFormat format,
                                   int64_t ts_ms,
                                   LogLevel level,
                                   std::string_view component,
                                   std::string_view event,
                                   const nlohmann::json& fields);
  static nlohmann::json sanitize_fields(const nlohmann::json& fields);
  static std::string redact_string(std::string_view text);
  static LogFormat parse_format(std::string_view s);
  static LogLevel parse_level(std::string_view s);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace teleneko::server::logging
