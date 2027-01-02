/**
 * @file control_plane_http_server.hpp
 * @brief Lightweight HTTP/1.1 control-plane server and MCP stdio transport loop.
 *
 * Architectural role:
 *   Exposes operator-facing Track A audit review endpoints (`/v1/review/...`), admin
 *   session invalidation (`/v1/admin/sessions/invalidate`), Prometheus metrics
 *   (`/metrics`), a liveness probe (`/healthz`), and a Streamable HTTP JSON-RPC 2.0
 *   MCP endpoint (`/mcp`) over Standalone Asio coroutines. Supports optional TLS 1.3
 *   HTTPS with mandatory mTLS client verification, route-scoped constant-time Bearer
 *   authentication, and Slowloris/header/body-size defenses. Compiled inside
 *   `teleneko_server_api`, which is link-time isolated from `teleneko_server_track_b`.
 *
 * Thread-safety:
 *   Asynchronous I/O coroutines run on the caller-supplied `asio::io_context`.
 *   Connection counters (`active_connections_`) and Prometheus counters
 *   (`requests_total_`, `auth_failures_total_`) use `std::atomic`. Calls to `start()`
 *   and `stop()` must be serialized with the `io_context` lifecycle.
 */
#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <atomic>
#include <cstdint>
#include <functional>
#include <istream>
#include <memory>
#include <ostream>
#include <string>
#include <string_view>

#include "teleneko/server/api/control_plane_http_parser.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"

namespace teleneko::server::api {

/**
 * @brief Network binding configuration for the control-plane HTTP server.
 */
struct ControlPlaneHttpConfig {
  std::string bind_address = "127.0.0.1";  ///< Local interface IP to bind (defaults to loopback).
  uint16_t port = 0;                       ///< TCP listening port; `0` requests an ephemeral OS-assigned port.
  std::string bearer_token;                ///< Optional legacy shared Bearer token fallback for `/v1/review/*`, `/v1/admin/*`, and `/mcp`.
  std::string review_bearer_token;         ///< Optional least-privilege Bearer token scoped exclusively to `/v1/review/*`.
  std::string mcp_bearer_token;            ///< Optional least-privilege Bearer token scoped exclusively to `/mcp`.
  std::string admin_bearer_token;          ///< Optional least-privilege Bearer token scoped exclusively to `/v1/admin/*`.
  std::string tls_cert_pem_path;           ///< Optional PEM certificate chain to enable HTTPS (TLS 1.3) on control plane.
  std::string tls_key_pem_path;            ///< Optional PEM private key paired with `tls_cert_pem_path`.
  std::string tls_client_ca_pem_path;      ///< Optional PEM CA bundle enabling mandatory mTLS client certificate auth.
  uint32_t request_timeout_sec = 15;       ///< Max seconds to receive & respond to an HTTP/HTTPS request (anti-Slowloris).
  uint32_t max_connections = 128;          ///< Max simultaneous active control-plane connections (`0` = unlimited).
  std::function<std::string()> extra_metrics_provider; ///< Optional callback appending Prometheus text metrics on `GET /metrics`.
  /// Optional callback invoked by `POST /v1/admin/sessions/invalidate` to disconnect live sessions (`BD-1`).
  std::function<size_t(std::string_view user_id, std::string_view device_id)>
      session_invalidate_callback;
};

/**
 * @brief Lightweight Standalone Asio HTTP/1.1 control-plane server.
 *
 * Exposes the following routes:
 * - `GET  /healthz` — Unauthenticated liveness probe returning service status.
 * - `GET  /metrics` — Authenticated Prometheus text exposition (strictly zero Track B metadata).
 * - `POST /v1/admin/sessions/invalidate` — Admin-scoped live session eviction (`BD-1`).
 * - `GET  /v1/review/chats/<chat_id>/retained/<message_id>` — Track A audit review (`s_*` -> HTTP 403).
 * - `GET  /v1/review/chats/<chat_id>/checkpoints/latest` — Latest Track A checkpoint (`s_*` -> HTTP 403).
 * - `POST /mcp` — Streamable HTTP JSON-RPC 2.0 MCP endpoint (hard-filters `s_*` sessions).
 *
 * @note All asynchronous I/O runs on the caller-supplied `asio::io_context`.
 *       Calls to `start()` and `stop()` should be serialized with the `io_context` lifecycle.
 */
class ControlPlaneHttpServer {
 public:
  /**
   * @brief Constructs the HTTP server and binds its TCP acceptor.
   *
   * @param io_ctx       Asio execution context driving accept and connection coroutines.
   * @param cfg          Bind address and TCP port configuration.
   * @param review_api   Track A review API handler (must outlive the server).
   * @param mcp_adapter  Track A MCP JSON-RPC adapter (must outlive the server).
   */
  ControlPlaneHttpServer(asio::io_context& io_ctx,
                         const ControlPlaneHttpConfig& cfg,
                         ReviewHttpApi& review_api,
                         McpServerAdapter& mcp_adapter);

  /**
   * @brief Begins accepting incoming TCP connections on the configured endpoint.
   *
   * Idempotent if the server is already running.
   */
  void start();

  /**
   * @brief Stops accepting new connections and closes the listening acceptor.
   */
  void stop();

  /**
   * @brief Returns the actual local TCP port bound by the acceptor.
   *
   * Useful when `ControlPlaneHttpConfig::port` was set to `0` (ephemeral port).
   *
   * @return Bound TCP port number in host byte order.
   */
  uint16_t bound_port() const;

 private:
  /**
   * @brief Coroutine loop that accepts TCP sockets and spawns per-connection handlers.
   */
  asio::awaitable<void> accept_loop();

  /**
   * @brief Coroutine that handles a single accepted client connection (plain HTTP or TLS 1.3 HTTPS).
   *
   * @param socket Accepted client TCP socket.
   */
  asio::awaitable<void> handle_connection(asio::ip::tcp::socket socket);

  /**
   * @brief Parses a single HTTP/1.1 request over @p stream, enforces Bearer auth, routes it, and writes the response.
   */
  template <typename AsyncStream>
  asio::awaitable<void> handle_http_stream(AsyncStream& stream);

  /**
   * @brief Constant-time verification of `Authorization: Bearer <token>` against an expected token.
   */
  static bool verify_bearer_token(std::string_view authorization_header,
                                  std::string_view expected_token) noexcept;

  /**
   * @brief Dispatches a parsed HTTP request to healthz, admin, review API, or MCP handlers.
   *
   * @param method           HTTP method (e.g., `"GET"`, `"POST"`).
   * @param target           Request target path (query string stripped or ignored as appropriate).
   * @param auth_header      Value of `Authorization` header for route-scoped Bearer token auth.
   * @param reviewer_header  Value of `X-Teleneko-Reviewer` header for audit attribution.
   * @param actor_header     Value of `X-Teleneko-Actor` / `X-Teleneko-Mcp-Actor` header for MCP attribution.
   * @param request_id       Sanitized or generated correlation ID echoed in responses/errors.
   * @param body             Raw HTTP request body (already bounded to <= 1 MiB).
   * @return Structured HTTP status code and JSON response payload.
   */
  HttpApiResponse route_request(std::string_view method,
                                std::string_view target,
                                std::string_view auth_header,
                                std::string_view reviewer_header,
                                std::string_view actor_header,
                                std::string_view request_id,
                                std::string_view body);

  asio::io_context& io_ctx_;                    ///< Execution context for async accept and socket I/O.
  asio::ip::tcp::acceptor acceptor_;            ///< Listening TCP acceptor.
  ReviewHttpApi& review_api_;                   ///< Track A controlled review API service.
  McpServerAdapter& mcp_adapter_;               ///< Track A MCP JSON-RPC 2.0 adapter.
  std::string bearer_token_;                    ///< Optional legacy shared Bearer token fallback.
  std::string review_bearer_token_;             ///< Optional Bearer token scoped exclusively to `/v1/review/*`.
  std::string mcp_bearer_token_;                ///< Optional Bearer token scoped exclusively to `/mcp`.
  std::string admin_bearer_token_;              ///< Optional Bearer token scoped exclusively to `/v1/admin/*`.
  std::unique_ptr<asio::ssl::context> ssl_ctx_; ///< Optional TLS 1.3 (or mTLS) context when HTTPS is configured.
  uint32_t request_timeout_sec_ = 15;           ///< Per-connection HTTP request timeout in seconds.
  uint32_t max_connections_ = 128;              ///< Max concurrent control-plane connections (`0` = unlimited).
  std::shared_ptr<std::atomic<size_t>> active_connections_; ///< Active connection counter for cap enforcement.
  std::function<std::string()> extra_metrics_provider_; ///< Optional Prometheus metrics exporter callback.
  std::function<size_t(std::string_view user_id, std::string_view device_id)>
      session_invalidate_callback_;             ///< Live session invalidation callback (`BD-1`).
  std::atomic<uint64_t> requests_total_{0};     ///< Total control-plane HTTP requests served.
  std::atomic<uint64_t> auth_failures_total_{0};///< Total 401 Bearer authentication failures.
  bool running_ = false;                        ///< True while `accept_loop()` is active.
};

/**
 * @brief Runs a newline-delimited JSON-RPC 2.0 stdio transport loop for MCP clients.
 *
 * Reads one JSON-RPC request per line from @p in, dispatches it through @p mcp_adapter,
 * and writes compact single-line JSON-RPC responses to @p out. Strictly scoped to
 * Track A via `McpServerAdapter` with zero Track B visibility.
 *
 * @param mcp_adapter   Track A MCP JSON-RPC adapter.
 * @param mcp_actor_id  Identifier recorded in `audit_logs` as the acting MCP principal.
 * @param in            Input stream supplying newline-delimited JSON-RPC requests.
 * @param out           Output stream receiving newline-delimited JSON-RPC responses.
 */
void run_mcp_stdio_loop(McpServerAdapter& mcp_adapter,
                        std::string_view mcp_actor_id,
                        std::istream& in,
                        std::ostream& out);

}  // namespace teleneko::server::api
