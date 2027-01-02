/**
 * @file control_plane_http_parser.hpp
 * @brief Stateless HTTP/1.1 request-line and header parser for the control-plane server.
 *
 * Architectural role:
 *   Compiled into the standalone `teleneko_http_head_parser` static library with
 *   zero networking, OpenSSL, or storage dependencies so both the production
 *   `ControlPlaneHttpServer` and LibFuzzer harnesses share identical parsing logic.
 *
 * Thread-safety:
 *   Pure stateless function operating exclusively on caller-provided `std::string_view`;
 *   fully re-entrant and safe to invoke concurrently from any thread.
 */
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace teleneko::server::api {

/**
 * @brief Parsed HTTP/1.1 request head produced by `parse_control_plane_http_head()`.
 *
 * Captures only the request line and the specific security-relevant headers needed
 * by the control-plane router (body framing, Bearer auth, reviewer/actor identity,
 * and sanitized correlation ID). All unrecognized headers are intentionally ignored.
 */
struct ParsedHttpRequestHead {
  std::string method;                 ///< HTTP method token (e.g., "GET", "POST").
  std::string target;                 ///< Raw request target (path + optional query string).
  std::string http_version;           ///< HTTP version token (e.g., "HTTP/1.1").
  size_t content_length = 0;          ///< Validated unsigned base-10 Content-Length value.
  bool has_content_length = false;    ///< True if a valid Content-Length header was seen.
  bool bad_content_length = false;    ///< True on duplicate, non-numeric, or overflowing Content-Length (request-smuggling defense).
  bool has_transfer_encoding = false; ///< True if Transfer-Encoding is present (rejected with 501/400 to prevent TE/CL smuggling).
  std::string auth_header;            ///< Raw `Authorization` header value (trimmed of OWS).
  std::string reviewer_header;        ///< Value of `X-Teleneko-Reviewer` audit attribution header.
  std::string actor_header;           ///< Value of `X-Teleneko-Actor` or `X-Teleneko-MCP-Actor`.
  std::string request_id_header;      ///< Sanitized `X-Request-Id` (`[A-Za-z0-9._-]`, <=128 bytes); empty if absent or unsafe.
};

/**
 * @brief Parses an HTTP/1.1 request line and headers with strict security invariants.
 *
 * Strictly validates a single unsigned base-10 `Content-Length` (detecting
 * duplicates and `size_t` overflow), flags unsupported `Transfer-Encoding` headers
 * to defend against HTTP request smuggling, performs case-insensitive ASCII header
 * name matching, and sanitizes `X-Request-Id` against CRLF/log/header-injection
 * characters.
 *
 * @param raw_headers Request-head bytes up to (and optionally including) the blank line.
 * @return Structured representation of the parsed request line and recognized headers.
 */
ParsedHttpRequestHead parse_control_plane_http_head(std::string_view raw_headers);

}  // namespace teleneko::server::api
