/**
 * @file control_plane_http_parser.hpp
 * @brief Stateless HTTP/1.1 request-line and header parser for the control-plane server.
 */
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace teleneko::server::api {

/**
 * @brief Parsed HTTP/1.1 request head produced by `parse_control_plane_http_head()`.
 */
struct ParsedHttpRequestHead {
  std::string method;
  std::string target;
  std::string http_version;
  size_t content_length = 0;
  bool has_content_length = false;
  bool bad_content_length = false;
  bool has_transfer_encoding = false;
  std::string auth_header;
  std::string reviewer_header;
  std::string actor_header;
  std::string request_id_header;
};

/**
 * @brief Parses an HTTP/1.1 request line and headers with strict security invariants.
 *
 * Strictly validates single unsigned base-10 `Content-Length`, flags unsupported
 * `Transfer-Encoding`, and sanitizes `X-Request-Id` against header-injection characters.
 */
ParsedHttpRequestHead parse_control_plane_http_head(std::string_view raw_headers);

}  // namespace teleneko::server::api
