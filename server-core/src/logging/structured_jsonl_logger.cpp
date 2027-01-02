/**
 * @file structured_jsonl_logger.cpp
 * @brief Implementation of the spdlog-backed JSONL/text logger with Track B & secret redaction.
 *
 * Redacts embedded Track B session IDs (`s_<36-char UUIDv7>`) from all strings and
 * scrubs values under sensitive JSON keys before formatting and writing to `stderr`
 * or a size-bounded rotating log file.
 */
#include "teleneko/server/logging/structured_jsonl_logger.hpp"

#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>

namespace teleneko::server::logging {

namespace {

/// Returns current wall-clock UTC time in milliseconds since Unix epoch for `ts_ms`.
int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

/// Maps `LogLevel` to its canonical lowercase wire label for JSONL and text records.
std::string_view level_to_string(LogLevel lv) {
  switch (lv) {
    case LogLevel::Debug: return "debug";
    case LogLevel::Info: return "info";
    case LogLevel::Warn: return "warn";
    case LogLevel::Error: return "error";
    case LogLevel::Fatal: return "fatal";
  }
  return "info";
}

/// Translates `LogLevel` into the corresponding spdlog severity enum.
spdlog::level::level_enum to_spdlog_level(LogLevel lv) {
  switch (lv) {
    case LogLevel::Debug: return spdlog::level::debug;
    case LogLevel::Info: return spdlog::level::info;
    case LogLevel::Warn: return spdlog::level::warn;
    case LogLevel::Error: return spdlog::level::err;
    case LogLevel::Fatal: return spdlog::level::critical;
  }
  return spdlog::level::info;
}

/// Lowercases ASCII text for case-insensitive keyword and config parsing.
std::string to_lower_ascii(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

// Returns true if a JSON key name contains any sensitive substring that must never be logged.
// Matching is case-insensitive substring-based so compound names like `audit_dek_b64` or
// `bearer_token` are caught automatically.
bool is_sensitive_key(std::string_view key) {
  const std::string lower = to_lower_ascii(key);
  static constexpr std::string_view kForbiddenKeys[] = {
      "password", "passwd", "secret", "priv", "dek", "ciphertext",
      "plaintext", "totp", "recovery", "token", "session_b", "track_b",
  };
  for (const auto& kw : kForbiddenKeys) {
    if (lower.find(kw) != std::string::npos) {
      return true;
    }
  }
  return false;
}

/// Returns true for hexadecimal digits or UUID hyphen delimiters.
bool is_hex_or_dash(char c) {
  return std::isxdigit(static_cast<unsigned char>(c)) || c == '-';
}

}  // namespace

/// PIMPL state encapsulating immutable config and the underlying thread-safe spdlog logger.
struct StructuredJsonlLogger::Impl {
  LoggerConfig cfg;
  std::shared_ptr<spdlog::logger> logger;
};

StructuredJsonlLogger::StructuredJsonlLogger(const LoggerConfig& cfg)
    : impl_(std::make_unique<Impl>()) {
  impl_->cfg = cfg;
  std::shared_ptr<spdlog::sinks::sink> sink;
  // Select rotating file sink if configured; otherwise stderr (never stdout, preserving MCP stdio).
  if (!cfg.file_path.empty()) {
    const std::filesystem::path p(cfg.file_path);
    if (p.has_parent_path()) {
      std::error_code ec;
      std::filesystem::create_directories(p.parent_path(), ec);
    }
    const size_t max_bytes = static_cast<size_t>(std::max<uint32_t>(cfg.max_size_mb, 1U)) * 1024U * 1024U;
    const size_t max_files = static_cast<size_t>(std::max<uint32_t>(cfg.max_files, 1U));
    sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(cfg.file_path, max_bytes, max_files);
  } else {
    sink = std::make_shared<spdlog::sinks::stderr_sink_mt>();
  }
  // Emit exact pre-formatted JSONL/text payload with zero extra spdlog prefix.
  sink->set_pattern("%v");
  impl_->logger = std::make_shared<spdlog::logger>("teleneko_jsonl", sink);
  impl_->logger->set_level(to_spdlog_level(cfg.level));
  // Auto-flush errors and fatals immediately so crash/failure diagnostics survive sudden exit.
  impl_->logger->flush_on(spdlog::level::err);
}

StructuredJsonlLogger::~StructuredJsonlLogger() {
  // Best-effort final flush before sink teardown.
  if (impl_ && impl_->logger) {
    impl_->logger->flush();
  }
}

void StructuredJsonlLogger::log(LogLevel level,
                                std::string_view component,
                                std::string_view event,
                                const nlohmann::json& fields) {
  if (!impl_ || !impl_->logger) return;
  const auto sp_lv = to_spdlog_level(level);
  // Short-circuit before running JSON sanitization/serialization when below configured level.
  if (!impl_->logger->should_log(sp_lv)) return;
  const std::string line = format_record(impl_->cfg.format, now_utc_ms(), level, component, event, fields);
  impl_->logger->log(sp_lv, line);
}

void StructuredJsonlLogger::flush() {
  if (impl_ && impl_->logger) {
    impl_->logger->flush();
  }
}

std::string StructuredJsonlLogger::redact_string(std::string_view text) {
  // Redact any embedded Track B session ID pattern: s_<36-char UUIDv7> (total 38 chars).
  // Require a non-alphanumeric boundary before "s_" to avoid false positives inside words.
  std::string out(text);
  size_t pos = 0;
  while ((pos = out.find("s_", pos)) != std::string::npos) {
    const bool boundary_ok = (pos == 0 || !std::isalnum(static_cast<unsigned char>(out[pos - 1])));
    if (boundary_ok && pos + 38 <= out.size()) {
      bool looks_like_uuid = true;
      for (size_t i = pos + 2; i < pos + 38; ++i) {
        if (!is_hex_or_dash(out[i])) {
          looks_like_uuid = false;
          break;
        }
      }
      if (looks_like_uuid) {
        out.replace(pos, 38, "[REDACTED_TRACK_B]");
        pos += 18;
        continue;
      }
    }
    pos += 2;
  }
  return out;
}

nlohmann::json StructuredJsonlLogger::sanitize_fields(const nlohmann::json& fields) {
  // Recursively traverse JSON objects/arrays, scrubbing sensitive keys and Track B IDs.
  if (fields.is_object()) {
    nlohmann::json clean = nlohmann::json::object();
    for (auto it = fields.begin(); it != fields.end(); ++it) {
      if (is_sensitive_key(it.key())) {
        clean[it.key()] = "[REDACTED]";
      } else {
        clean[it.key()] = sanitize_fields(it.value());
      }
    }
    return clean;
  }
  if (fields.is_array()) {
    nlohmann::json clean = nlohmann::json::array();
    for (const auto& el : fields) {
      clean.push_back(sanitize_fields(el));
    }
    return clean;
  }
  if (fields.is_string()) {
    return redact_string(fields.get<std::string>());
  }
  return fields;
}

std::string StructuredJsonlLogger::format_record(LogFormat format,
                                                 int64_t ts_ms,
                                                 LogLevel level,
                                                 std::string_view component,
                                                 std::string_view event,
                                                 const nlohmann::json& fields) {
  // Always apply Track B and secret redaction regardless of JSONL vs text output mode.
  const std::string safe_event = redact_string(event);
  const nlohmann::json safe_fields = sanitize_fields(fields);

  if (format == LogFormat::Jsonl) {
    nlohmann::json rec = {
        {"ts_ms", ts_ms},
        {"level", std::string(level_to_string(level))},
        {"component", std::string(component)},
        {"event", safe_event},
    };
    // Omit empty `fields` objects to keep routine log lines compact.
    if (!safe_fields.is_null() && (!safe_fields.is_object() || !safe_fields.empty())) {
      rec["fields"] = safe_fields;
    }
    return rec.dump();
  }

  // Human-readable single-line fallback for local development.
  std::string line = "[" + std::string(level_to_string(level)) + "] [" +
                     std::string(component) + "] " + safe_event;
  if (!safe_fields.is_null() && (!safe_fields.is_object() || !safe_fields.empty())) {
    line += " " + safe_fields.dump();
  }
  return line;
}

LogFormat StructuredJsonlLogger::parse_format(std::string_view s) {
  const std::string lower = to_lower_ascii(s);
  if (lower == "text") return LogFormat::Text;
  return LogFormat::Jsonl;
}

LogLevel StructuredJsonlLogger::parse_level(std::string_view s) {
  const std::string lower = to_lower_ascii(s);
  if (lower == "debug") return LogLevel::Debug;
  if (lower == "warn" || lower == "warning") return LogLevel::Warn;
  if (lower == "error" || lower == "err") return LogLevel::Error;
  if (lower == "fatal" || lower == "critical") return LogLevel::Fatal;
  return LogLevel::Info;
}

}  // namespace teleneko::server::logging
