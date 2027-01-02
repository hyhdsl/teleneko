/**
 * @file toml_config_parser.hpp
 * @brief Lightweight zero-dependency TOML v1.0 subset parser for Teleneko configuration files.
 *
 * Parses flat and sectioned (`[section]` / `[section.sub]`) TOML configuration documents
 * into a flat dotted-key lookup map. Intentionally avoids third-party dependencies so
 * both server and client binaries can load configuration early in startup without extra
 * runtime requirements.
 *
 * @note Security & fuzzing invariant: All parsing is single-pass, non-recursive, and
 *       strictly bounded; malformed escapes, integer overflows, duplicate keys, or
 *       unsupported TOML constructs fail deterministically with a line-numbered error.
 * @note Thread-safety: TomlConfigParser static methods are stateless and thread-safe.
 *       TomlParseResult instances are safe for concurrent read-only access after parsing.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>

namespace teleneko::shared::config {

/**
 * @brief Supported scalar value types produced by TomlConfigParser.
 *
 * Represents a parsed TOML string, signed 64-bit integer, or boolean literal.
 */
using TomlValue = std::variant<std::string, int64_t, bool>;

/**
 * @brief Result bundle returned by TomlConfigParser::parse_string() and parse_file().
 *
 * On success, @ref ok is `true` and @ref values contains all parsed entries keyed by
 * their full dotted path (for example, `"server.listen_port"`). On failure, @ref ok is
 * `false` and @ref error contains a human-readable diagnostic including the 1-based line
 * number where parsing stopped.
 */
struct TomlParseResult {
  /// Indicates whether the entire TOML document parsed without syntax or I/O errors.
  bool ok = false;
  /// Human-readable error message when @ref ok is `false`; empty on success.
  std::string error;
  /// Flattened map from full dotted TOML key (e.g., `"section.key"`) to typed value.
  std::unordered_map<std::string, TomlValue> values;

  /**
   * @brief Retrieves a string value by its full dotted key.
   * @param key Full dotted TOML key (e.g., `"logging.level"`).
   * @return The string value if present and of type `std::string`, otherwise `std::nullopt`.
   */
  std::optional<std::string> get_string(std::string_view key) const;

  /**
   * @brief Retrieves a signed 64-bit integer value by its full dotted key.
   * @param key Full dotted TOML key.
   * @return The integer value if present and of type `int64_t`, otherwise `std::nullopt`.
   */
  std::optional<int64_t> get_int(std::string_view key) const;

  /**
   * @brief Retrieves a range-checked unsigned 16-bit integer value (0..65535).
   * @param key Full dotted TOML key (commonly used for TCP/UDP port numbers).
   * @return The narrowed `uint16_t` if present and in range, otherwise `std::nullopt`.
   */
  std::optional<uint16_t> get_u16(std::string_view key) const;

  /**
   * @brief Retrieves a range-checked unsigned 32-bit integer value (0..4294967295).
   * @param key Full dotted TOML key.
   * @return The narrowed `uint32_t` if present and in range, otherwise `std::nullopt`.
   */
  std::optional<uint32_t> get_u32(std::string_view key) const;

  /**
   * @brief Retrieves a boolean value by its full dotted key.
   * @param key Full dotted TOML key.
   * @return The boolean value if present and of type `bool`, otherwise `std::nullopt`.
   */
  std::optional<bool> get_bool(std::string_view key) const;
};

/**
 * @brief Stateless, thread-safe TOML v1.0 subset parser for Teleneko server and client configs.
 *
 * Supported syntax:
 * - Table headers: `[section]` and dotted `[section.sub]` headers.
 * - Comments: `#` outside single- or double-quoted string literals.
 * - Strings: double-quoted basic strings (escapes `\"`, `\\`, `\n`, `\r`, `\t`) and
 *   single-quoted literal strings (no escape processing).
 * - Integers: base-10 signed 64-bit integers with optional interior `_` digit separators.
 * - Booleans: `true` and `false`.
 *
 * Unsupported TOML features (arrays, inline tables, multi-line strings, floats, datetimes)
 * are rejected with a line-numbered parse error.
 */
class TomlConfigParser {
 public:
  /**
   * @brief Parses a TOML document from an in-memory string view.
   * @param content UTF-8/ASCII TOML document text (supports LF and CRLF line endings).
   * @return Populated TomlParseResult; check `result.ok` before reading `result.values`.
   */
  static TomlParseResult parse_string(std::string_view content);

  /**
   * @brief Reads and parses a TOML document from disk.
   * @param path Filesystem path to the `.toml` configuration file.
   * @return Populated TomlParseResult; sets `ok = false` if the file cannot be opened
   *         or contains a syntax error.
   */
  static TomlParseResult parse_file(const std::filesystem::path& path);
};

}  // namespace teleneko::shared::config
