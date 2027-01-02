/**
 * @file structured_jsonl_logger.hpp
 * @brief Structured JSONL/text production logger with automatic Track B & secret redaction.
 *
 * Architectural role:
 *   Central observability sink for `teleneko-server`, backed by thread-safe spdlog
 *   sinks (`stderr_sink_mt` or `rotating_file_sink_mt`, intentionally avoiding `stdout`
 *   so MCP JSON-RPC stdio transport stays uncorrupted). Enforces mandatory zero-trace
 *   Track B session-ID redaction and recursive sensitive-key scrubbing before any
 *   record is serialized.
 *
 * Thread-safety:
 *   All `log()` / convenience methods and `flush()` delegate to multi-threaded spdlog
 *   sinks (`*_mt`) and immutable config after construction; safe for concurrent use
 *   across all server threads.
 */
#pragma once

#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace teleneko::server::logging {

/**
 * @brief Output serialization format for log entries.
 */
enum class LogFormat {
  Jsonl,  ///< Default production format: one compact JSON object per line.
  Text,   ///< Human-readable single-line text format for local development.
};

/**
 * @brief Severity levels supported by `StructuredJsonlLogger`.
 */
enum class LogLevel {
  Debug,  ///< Verbose diagnostic events.
  Info,   ///< Normal operational milestones.
  Warn,   ///< Recoverable anomalies or security rejections.
  Error,  ///< Operation failures requiring attention.
  Fatal,  ///< Unrecoverable startup or invariant failures.
};

/**
 * @brief Configuration for `StructuredJsonlLogger` output format, filtering, and sink rotation.
 */
struct LoggerConfig {
  LogFormat format = LogFormat::Jsonl;  ///< Output format (`Jsonl` or `Text`).
  LogLevel level = LogLevel::Info;      ///< Minimum severity level emitted.
  std::string file_path;                ///< Rotating log file path; empty routes to `stderr` (never pollutes `stdout` / MCP stdio).
  uint32_t max_size_mb = 50;            ///< Maximum size per rotated log file in MiB when `file_path` is set.
  uint32_t max_files = 5;               ///< Maximum number of rotated log files to retain.
};

/**
 * @brief Thread-safe structured JSONL logger backed by spdlog with mandatory Track B redaction.
 *
 * Security & Redaction Invariants:
 * - Every string value and event name is scanned for Track B session IDs (`s_<uuidv7>`)
 *   and replaced with `[REDACTED_TRACK_B]` prior to serialization.
 * - Any JSON field whose key contains sensitive substrings (`password`, `secret`, `priv`,
 *   `dek`, `ciphertext`, `totp`, `recovery`, `token`, `key`, etc.) has its entire value
 *   redacted to `[REDACTED]`.
 * - Never writes to `stdout` so MCP stdio JSON-RPC framing cannot be corrupted.
 */
class StructuredJsonlLogger {
 public:
  /**
   * @brief Constructs and initializes the underlying spdlog sink (stderr or rotating file).
   *
   * @param cfg  Logger format, level, and sink configuration.
   */
  explicit StructuredJsonlLogger(const LoggerConfig& cfg);

  /**
   * @brief Flushes buffered log entries and releases spdlog resources.
   */
  ~StructuredJsonlLogger();

  StructuredJsonlLogger(const StructuredJsonlLogger&) = delete;
  StructuredJsonlLogger& operator=(const StructuredJsonlLogger&) = delete;

  /**
   * @brief Emits a structured log record after redacting Track B IDs and sensitive fields.
   *
   * Thread-safe; records below the configured `LoggerConfig::level` are discarded cheaply.
   *
   * @param level      Severity level of the event.
   * @param component  Subsystem name (e.g., `"tls_gateway"`, `"track_a"`, `"daemon"`).
   * @param event      Short machine-readable event identifier (e.g., `"server_started"`).
   * @param fields     Optional JSON object of structured key/value metadata (redacted automatically).
   */
  void log(LogLevel level,
           std::string_view component,
           std::string_view event,
           const nlohmann::json& fields = nlohmann::json::object());

  /// @brief Convenience wrapper for `LogLevel::Debug`.
  void debug(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Debug, component, event, fields);
  }
  /// @brief Convenience wrapper for `LogLevel::Info`.
  void info(std::string_view component, std::string_view event,
            const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Info, component, event, fields);
  }
  /// @brief Convenience wrapper for `LogLevel::Warn`.
  void warn(std::string_view component, std::string_view event,
            const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Warn, component, event, fields);
  }
  /// @brief Convenience wrapper for `LogLevel::Error`.
  void error(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Error, component, event, fields);
  }
  /// @brief Convenience wrapper for `LogLevel::Fatal`.
  void fatal(std::string_view component, std::string_view event,
             const nlohmann::json& fields = nlohmann::json::object()) {
    log(LogLevel::Fatal, component, event, fields);
  }

  /**
   * @brief Flushes the underlying spdlog sink to disk or stderr.
   */
  void flush();

  /**
   * @brief Formats and redacts a log record into a single-line string (exposed for unit tests).
   *
   * @param format     Target output format (`Jsonl` or `Text`).
   * @param ts_ms      Event timestamp in milliseconds since Unix epoch.
   * @param level      Severity level.
   * @param component  Subsystem name.
   * @param event      Event identifier.
   * @param fields     Structured metadata object (sanitized before formatting).
   * @return Single-line formatted log record without trailing newline.
   */
  static std::string format_record(LogFormat format,
                                   int64_t ts_ms,
                                   LogLevel level,
                                   std::string_view component,
                                   std::string_view event,
                                   const nlohmann::json& fields);

  /**
   * @brief Recursively redacts sensitive keys and Track B session IDs in a JSON value.
   *
   * @param fields  Input JSON object, array, or scalar.
   * @return Redacted copy safe for persistence in logs.
   */
  static nlohmann::json sanitize_fields(const nlohmann::json& fields);

  /**
   * @brief Redacts any Track B session identifier (`s_<uuidv7>`) occurrences in free text.
   *
   * @param text  Input string to scan.
   * @return Copy with all Track B session IDs replaced by a redaction marker.
   */
  static std::string redact_string(std::string_view text);

  /**
   * @brief Parses a case-insensitive format name (`"jsonl"` or `"text"`).
   *
   * @param s  Format string from config or environment.
   * @return Parsed `LogFormat` (defaults to `LogFormat::Jsonl` on unknown values).
   */
  static LogFormat parse_format(std::string_view s);

  /**
   * @brief Parses a case-insensitive severity level name (`"debug"` .. `"fatal"`).
   *
   * @param s  Level string from config or environment.
   * @return Parsed `LogLevel` (defaults to `LogLevel::Info` on unknown values).
   */
  static LogLevel parse_level(std::string_view s);

 private:
  struct Impl;                   ///< PIMPL holding spdlog logger instance and active config.
  std::unique_ptr<Impl> impl_;   ///< Owned implementation state.
};

}  // namespace teleneko::server::logging
