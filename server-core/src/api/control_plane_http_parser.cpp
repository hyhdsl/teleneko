/**
 * @file control_plane_http_parser.cpp
 * @brief Implementation of the stateless HTTP/1.1 request-head parser.
 */
#include "teleneko/server/api/control_plane_http_parser.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <sstream>

namespace teleneko::server::api {

namespace {

std::string to_lower_ascii(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool is_safe_request_id(std::string_view s) noexcept {
  if (s.empty() || s.size() > 128U) return false;
  for (char ch : s) {
    const unsigned char u = static_cast<unsigned char>(ch);
    const bool ok = std::isalnum(u) != 0 || ch == '-' || ch == '_' || ch == '.';
    if (!ok) return false;
  }
  return true;
}

bool parse_strict_content_length(std::string_view s, size_t& out) noexcept {
  if (s.empty()) return false;
  size_t acc = 0;
  for (char ch : s) {
    if (ch < '0' || ch > '9') return false;
    const size_t digit = static_cast<size_t>(ch - '0');
    if (acc > (std::numeric_limits<size_t>::max() - digit) / 10U) return false;
    acc = acc * 10U + digit;
  }
  out = acc;
  return true;
}

}  // namespace

ParsedHttpRequestHead parse_control_plane_http_head(std::string_view raw_headers) {
  ParsedHttpRequestHead parsed;
  std::istringstream iss{std::string(raw_headers)};
  iss >> parsed.method >> parsed.target >> parsed.http_version;
  std::string line;
  std::getline(iss, line);  // consume CRLF

  while (std::getline(iss, line) && !line.empty() && line != "\r") {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    const std::string key = to_lower_ascii(std::string_view(line).substr(0, colon));
    std::string val = line.substr(colon + 1);
    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(val.begin());
    while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
    if (key == "content-length") {
      size_t parsed_len = 0;
      if (parsed.has_content_length || !parse_strict_content_length(val, parsed_len)) {
        parsed.bad_content_length = true;
      } else {
        parsed.content_length = parsed_len;
        parsed.has_content_length = true;
      }
    } else if (key == "transfer-encoding") {
      parsed.has_transfer_encoding = true;
    } else if (key == "authorization") {
      parsed.auth_header = val;
    } else if (key == "x-teleneko-reviewer") {
      parsed.reviewer_header = val;
    } else if (key == "x-teleneko-actor" || key == "x-teleneko-mcp-actor") {
      parsed.actor_header = val;
    } else if (key == "x-request-id") {
      if (is_safe_request_id(val)) parsed.request_id_header = val;
    }
  }
  return parsed;
}

}  // namespace teleneko::server::api
