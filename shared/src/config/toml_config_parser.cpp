/**
 * @file toml_config_parser.cpp
 * @brief Implementation of the zero-dependency TOML v1.0 subset parser.
 *
 * Parses flat and sectioned TOML documents in a single linear pass over lines,
 * normalizing CRLF endings, stripping unquoted `#` comments, rejecting
 * unsupported escape sequences or malformed numeric tokens, and enforcing
 * integer range bounds on narrowed accessors (`get_u16`, `get_u32`).
 */

#include "teleneko/shared/config/toml_config_parser.hpp"

#include <cctype>
#include <fstream>
#include <limits>
#include <sstream>

namespace teleneko::shared::config {

namespace {

/**
 * @brief Trims leading and trailing ASCII whitespace from a string view.
 */
std::string_view trim_sv(std::string_view sv) {
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
    sv.remove_suffix(1);
  }
  return sv;
}

/**
 * @brief Strips trailing '#' comments outside of quoted string literals.
 *
 * Tracks quote state and backslash escapes inside double-quoted strings so that
 * `#` characters embedded inside string values are preserved verbatim.
 */
std::string_view strip_comment(std::string_view line) {
  bool in_double = false;
  bool in_single = false;
  bool escaped = false;
  for (size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (in_double) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        in_double = false;
      }
    } else if (in_single) {
      if (c == '\'') {
        in_single = false;
      }
    } else {
      if (c == '"') {
        in_double = true;
      } else if (c == '\'') {
        in_single = true;
      } else if (c == '#') {
        return line.substr(0, i);
      }
    }
  }
  return line;
}

/**
 * @brief Checks whether a character is allowed in bare TOML keys or section headers.
 */
bool is_valid_key_char(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.';
}

/**
 * @brief Parses either a single-quoted literal string or a double-quoted basic string.
 *
 * Single-quoted strings are copied verbatim without escape interpretation.
 * Double-quoted strings decode the subset `\"`, `\\`, `\n`, `\r`, and `\t`.
 */
bool parse_quoted_string(std::string_view raw, std::string& out, std::string& err) {
  if (raw.size() < 2) {
    err = "unterminated string literal";
    return false;
  }
  if (raw.front() == '\'' && raw.back() == '\'') {
    // Literal single-quoted string: copy inner bytes verbatim without escape handling.
    out.assign(raw.substr(1, raw.size() - 2));
    return true;
  }
  if (raw.front() != '"' || raw.back() != '"') {
    err = "unterminated quoted string";
    return false;
  }
  out.clear();
  out.reserve(raw.size() - 2);
  // Basic double-quoted string: decode only the supported 5-escape subset; reject unknown escapes.
  for (size_t i = 1; i + 1 < raw.size(); ++i) {
    const char c = raw[i];
    if (c == '\\') {
      if (i + 2 >= raw.size()) {
        err = "dangling escape in string";
        return false;
      }
      const char next = raw[++i];
      switch (next) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        default:
          err = std::string("unsupported escape sequence \\") + next;
          return false;
      }
    } else {
      out.push_back(c);
    }
  }
  return true;
}

/**
 * @brief Parses a base-10 signed 64-bit integer with optional interior '_' separators.
 *
 * Rejects leading/trailing underscores and trailing garbage after the numeric token.
 */
bool parse_int_value(std::string_view raw, int64_t& out) {
  if (raw.empty()) return false;
  std::string cleaned;
  cleaned.reserve(raw.size());
  for (size_t i = 0; i < raw.size(); ++i) {
    const char c = raw[i];
    if (c == '_') {
      // TOML forbids leading or trailing numeric underscores.
      if (i == 0 || i + 1 == raw.size()) return false;
      continue;
    }
    cleaned.push_back(c);
  }
  try {
    size_t consumed = 0;
    const long long val = std::stoll(cleaned, &consumed, 10);
    // Reject partial parses such as "123abc" or floating-point "12.34".
    if (consumed != cleaned.size()) return false;
    out = static_cast<int64_t>(val);
    return true;
  } catch (...) {
    // Catch std::invalid_argument and std::out_of_range (64-bit overflow).
    return false;
  }
}

}  // namespace

std::optional<std::string> TomlParseResult::get_string(std::string_view key) const {
  const auto it = values.find(std::string(key));
  if (it == values.end()) return std::nullopt;
  if (const auto* s = std::get_if<std::string>(&it->second)) return *s;
  return std::nullopt;
}

std::optional<int64_t> TomlParseResult::get_int(std::string_view key) const {
  const auto it = values.find(std::string(key));
  if (it == values.end()) return std::nullopt;
  if (const auto* n = std::get_if<int64_t>(&it->second)) return *n;
  return std::nullopt;
}

std::optional<uint16_t> TomlParseResult::get_u16(std::string_view key) const {
  const auto v = get_int(key);
  if (!v.has_value() || *v < 0 || *v > std::numeric_limits<uint16_t>::max()) return std::nullopt;
  return static_cast<uint16_t>(*v);
}

std::optional<uint32_t> TomlParseResult::get_u32(std::string_view key) const {
  const auto v = get_int(key);
  if (!v.has_value() || *v < 0 || *v > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(*v);
}

std::optional<bool> TomlParseResult::get_bool(std::string_view key) const {
  const auto it = values.find(std::string(key));
  if (it == values.end()) return std::nullopt;
  if (const auto* b = std::get_if<bool>(&it->second)) return *b;
  return std::nullopt;
}

TomlParseResult TomlConfigParser::parse_string(std::string_view content) {
  TomlParseResult res;
  std::string current_section;
  size_t line_no = 0;

  size_t start = 0;
  while (start <= content.size()) {
    ++line_no;
    size_t end = content.find('\n', start);
    if (end == std::string_view::npos) end = content.size();
    std::string_view line = content.substr(start, end - start);
    // Normalize CRLF endings on Windows-edited configuration files.
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    start = end + 1;

    line = trim_sv(strip_comment(line));
    if (line.empty()) continue;

    // Parse `[section]` or `[section.subsection]` table headers.
    if (line.front() == '[') {
      if (line.back() != ']' || line.size() < 3) {
        res.error = "TOML line " + std::to_string(line_no) + ": malformed section header";
        return res;
      }
      const std::string_view sec = trim_sv(line.substr(1, line.size() - 2));
      if (sec.empty()) {
        res.error = "TOML line " + std::to_string(line_no) + ": empty section name";
        return res;
      }
      for (char c : sec) {
        if (!is_valid_key_char(c)) {
          res.error = "TOML line " + std::to_string(line_no) + ": invalid section character";
          return res;
        }
      }
      current_section.assign(sec);
      continue;
    }

    const size_t eq = line.find('=');
    if (eq == std::string_view::npos) {
      res.error = "TOML line " + std::to_string(line_no) + ": expected key = value";
      return res;
    }

    const std::string_view key = trim_sv(line.substr(0, eq));
    const std::string_view raw_val = trim_sv(line.substr(eq + 1));
    if (key.empty() || raw_val.empty()) {
      res.error = "TOML line " + std::to_string(line_no) + ": empty key or value";
      return res;
    }
    for (char c : key) {
      if (!is_valid_key_char(c)) {
        res.error = "TOML line " + std::to_string(line_no) + ": invalid key character";
        return res;
      }
    }

    // Flatten nested sections into a single dotted key namespace.
    const std::string full_key =
        current_section.empty() ? std::string(key) : (current_section + "." + std::string(key));

    // Dispatch value parsing by leading delimiter or literal keyword.
    if (raw_val.front() == '"' || raw_val.front() == '\'') {
      std::string parsed_str;
      std::string str_err;
      if (!parse_quoted_string(raw_val, parsed_str, str_err)) {
        res.error = "TOML line " + std::to_string(line_no) + ": " + str_err;
        return res;
      }
      res.values[full_key] = std::move(parsed_str);
    } else if (raw_val == "true") {
      res.values[full_key] = true;
    } else if (raw_val == "false") {
      res.values[full_key] = false;
    } else {
      int64_t parsed_int = 0;
      if (!parse_int_value(raw_val, parsed_int)) {
        res.error = "TOML line " + std::to_string(line_no) + ": invalid value '" +
                    std::string(raw_val) + "'";
        return res;
      }
      res.values[full_key] = parsed_int;
    }
  }

  res.ok = true;
  return res;
}

TomlParseResult TomlConfigParser::parse_file(const std::filesystem::path& path) {
  std::ifstream ifs(path);
  if (!ifs) {
    TomlParseResult res;
    res.error = "failed to open TOML config file: " + path.string();
    return res;
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return parse_string(oss.str());
}

}  // namespace teleneko::shared::config
