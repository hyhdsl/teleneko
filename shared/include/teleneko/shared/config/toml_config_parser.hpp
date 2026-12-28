#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>

namespace teleneko::shared::config {

using TomlValue = std::variant<std::string, int64_t, bool>;

struct TomlParseResult {
  bool ok = false;
  std::string error;
  std::unordered_map<std::string, TomlValue> values;

  std::optional<std::string> get_string(std::string_view key) const;
  std::optional<int64_t> get_int(std::string_view key) const;
  std::optional<uint16_t> get_u16(std::string_view key) const;
  std::optional<uint32_t> get_u32(std::string_view key) const;
  std::optional<bool> get_bool(std::string_view key) const;
};

// Lightweight zero-dependency TOML v1.0 subset parser for teleneko server/client configs.
// Supports [section] / [section.sub] headers, # comments, double/single quoted strings,
// signed integers (with '_' separators), and booleans.
class TomlConfigParser {
 public:
  static TomlParseResult parse_string(std::string_view content);
  static TomlParseResult parse_file(const std::filesystem::path& path);
};

}  // namespace teleneko::shared::config
