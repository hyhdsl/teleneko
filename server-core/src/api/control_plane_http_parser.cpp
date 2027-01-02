/**
 * @file control_plane_http_parser.cpp
 * @brief Implementation of the stateless HTTP/1.1 request-head parser.
 *
 * Enforces strict framing and header validation rules to mitigate HTTP request
 * smuggling (duplicate/malformed Content-Length, Transfer-Encoding rejection) and
 * response-splitting/log-injection via untrusted `X-Request-Id` values.
 */
#include "teleneko/server/api/control_plane_http_parser.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <sstream>

namespace teleneko::server::api {

namespace {

/// Converts an ASCII string view to lowercase for case-insensitive HTTP header matching.
std::string to_lower_ascii(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

/// Validates `X-Request-Id` against a strict allowlist (`[A-Za-z0-9._-]`, max 128 chars)
/// so untrusted correlation IDs cannot inject CRLF headers or corrupt JSONL logs.
bool is_safe_request_id(std::string_view s) noexcept {
  if (s.empty() || s.size() > 128U) return false;
  for (char ch : s) {
    const unsigned char u = static_cast<unsigned char>(ch);
    const bool ok = std::isalnum(u) != 0 || ch == '-' || ch == '_' || ch == '.';
    if (!ok) return false;
  }
  return true;
}

/// Parses a strictly unsigned base-10 decimal integer with overflow detection.
/// Rejects signs (`+`/`-`), whitespace, hex prefixes, or values exceeding `size_t::max`.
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
  // Extract the three whitespace-delimited tokens of the HTTP/1.1 request line
  // (`METHOD SP REQUEST-TARGET SP HTTP-VERSION CRLF`).
  std::istringstream iss{std::string(raw_headers)};
  iss >> parsed.method >> parsed.target >> parsed.http_version;
  std::string line;
  std::getline(iss, line);  // consume trailing CRLF after the request line

  // Iterate over header lines until EOF or the empty separator line (`\r\n`).
  while (std::getline(iss, line) && !line.empty() && line != "\r") {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const size_t colon = line.find(':');
    if (colon == std::string::npos) continue;

    // Normalize header field name to lowercase and strip optional whitespace (OWS: SP / HTAB).
    const std::string key = to_lower_ascii(std::string_view(line).substr(0, colon));
    std::string val = line.substr(colon + 1);
    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(val.begin());
    while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();

    if (key == "content-length") {
      // Any duplicate Content-Length header or non-decimal value marks the request
      // framing as invalid so the caller rejects it with HTTP 400 (anti-smuggling).
      size_t parsed_len = 0;
      if (parsed.has_content_length || !parse_strict_content_length(val, parsed_len)) {
        parsed.bad_content_length = true;
      } else {
        parsed.content_length = parsed_len;
        parsed.has_content_length = true;
      }
    } else if (key == "transfer-encoding") {
      // Flag Transfer-Encoding (e.g., chunked) so the server can reject it uniformly
      // and avoid TE/CL desynchronization behind reverse proxies.
      parsed.has_transfer_encoding = true;
    } else if (key == "authorization") {
      parsed.auth_header = val;
    } else if (key == "x-teleneko-reviewer") {
      parsed.reviewer_header = val;
    } else if (key == "x-teleneko-actor" || key == "x-teleneko-mcp-actor") {
      // Accept both generic actor and MCP-specific actor headers for audit attribution.
      parsed.actor_header = val;
    } else if (key == "x-request-id") {
      // Drop unsafe client-supplied request IDs so the server falls back to generating one.
      if (is_safe_request_id(val)) parsed.request_id_header = val;
    }
  }
  return parsed;
}

}  // namespace teleneko::server::api
