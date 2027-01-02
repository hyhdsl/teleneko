/**
 * @file control_plane_http_server.cpp
 * @brief Implementation of the Standalone Asio HTTP/1.1 control-plane server and MCP stdio loop.
 *
 * Security & operational guarantees:
 * - Optional TLS 1.3-only HTTPS with zero session tickets/resumption and optional mandatory mTLS.
 * - Route-scoped least-privilege Bearer token auth (`/v1/review/...`, `/v1/admin/...`, `/mcp`)
 *   verified with constant-time `sodium_memcmp` and fail-closed semantics when any token is set.
 * - Anti-Slowloris defenses: per-connection deadline timer (using `weak_ptr` to guarantee UAF-free
 *   cancellation), `max_connections_` cap, 16 KiB header limit (HTTP 431), 1 MiB body limit (HTTP 413),
 *   and `Transfer-Encoding` rejection (HTTP 501).
 * - Prometheus `GET /metrics` exposes only control-plane and gateway counters with ZERO Track B metadata.
 * - Single-request `Connection: close` semantics for predictable lifecycle and zero keep-alive smuggling.
 */
#include "teleneko/server/api/control_plane_http_server.hpp"

#include <openssl/ssl.h>
#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace teleneko::server::api {

namespace {

// Returns current wall-clock time in UTC milliseconds since Unix epoch.
int64_t current_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// Maps control-plane HTTP status codes to standard HTTP/1.1 reason phrases.
std::string status_reason(int code) {
  switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    default: return "Internal Server Error";
  }
}

// Generates a compact 16-hex-char fallback request correlation ID when `X-Request-Id` is absent.
std::string generate_request_id() {
  uint8_t raw[8]{};
  randombytes_buf(raw, sizeof(raw));
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out = "req_";
  out.reserve(20);
  for (uint8_t b : raw) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

// Constructs an optional TLS 1.3 server context (with optional mandatory mTLS client cert
// verification) when cert+key paths are configured; returns nullptr for plain HTTP mode.
std::unique_ptr<asio::ssl::context> maybe_create_control_tls_context(
    const ControlPlaneHttpConfig& cfg) {
  if (cfg.tls_cert_pem_path.empty() || cfg.tls_key_pem_path.empty()) {
    // Fail fast if an operator configured a client CA for mTLS without server TLS cert/key.
    if (!cfg.tls_client_ca_pem_path.empty()) {
      throw std::runtime_error(
          "control-plane mTLS (tls_client_ca_pem_path) requires tls_cert_pem_path and tls_key_pem_path");
    }
    return nullptr;
  }
  auto ctx = std::make_unique<asio::ssl::context>(asio::ssl::context::tls_server);
  // Disable all legacy TLS/SSL protocol versions; enforce TLS 1.3 minimum explicitly via OpenSSL.
  ctx->set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                   asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                   asio::ssl::context::no_tlsv1_1 | asio::ssl::context::no_tlsv1_2 |
                   asio::ssl::context::single_dh_use);
  if (SSL_CTX_set_min_proto_version(ctx->native_handle(), TLS1_3_VERSION) != 1) {
    throw std::runtime_error("failed to enforce TLS 1.3 on control-plane HTTP server");
  }
  // Disable TLS 1.3 session tickets & server-side session cache so every connection
  // negotiates a fresh ephemeral ECDHE handshake (strict transport forward secrecy).
  SSL_CTX_set_options(ctx->native_handle(), SSL_OP_NO_TICKET);
  SSL_CTX_set_num_tickets(ctx->native_handle(), 0);
  SSL_CTX_set_session_cache_mode(ctx->native_handle(), SSL_SESS_CACHE_OFF);
  ctx->use_certificate_chain_file(cfg.tls_cert_pem_path);
  ctx->use_private_key_file(cfg.tls_key_pem_path, asio::ssl::context::pem);
  // When a client CA bundle is supplied, enforce strict mutual TLS (reject peers without valid certs).
  if (!cfg.tls_client_ca_pem_path.empty()) {
    ctx->load_verify_file(cfg.tls_client_ca_pem_path);
    ctx->set_verify_mode(asio::ssl::verify_peer | asio::ssl::verify_fail_if_no_peer_cert);
  }
  return ctx;
}

// Splits a URL target path on '/' while discarding any trailing '?query' component.
std::vector<std::string_view> split_path(std::string_view path) {
  std::vector<std::string_view> parts;
  size_t i = 0;
  while (i < path.size()) {
    while (i < path.size() && path[i] == '/') ++i;
    const size_t start = i;
    while (i < path.size() && path[i] != '/' && path[i] != '?') ++i;
    if (i > start) parts.push_back(path.substr(start, i - start));
    if (i < path.size() && path[i] == '?') break;
  }
  return parts;
}

}  // namespace

ControlPlaneHttpServer::ControlPlaneHttpServer(asio::io_context& io_ctx,
                                               const ControlPlaneHttpConfig& cfg,
                                               ReviewHttpApi& review_api,
                                               McpServerAdapter& mcp_adapter)
    : io_ctx_(io_ctx),
      acceptor_(io_ctx_,
                asio::ip::tcp::endpoint(asio::ip::make_address(cfg.bind_address), cfg.port)),
      review_api_(review_api),
      mcp_adapter_(mcp_adapter),
      bearer_token_(cfg.bearer_token),
      review_bearer_token_(cfg.review_bearer_token),
      mcp_bearer_token_(cfg.mcp_bearer_token),
      admin_bearer_token_(cfg.admin_bearer_token),
      ssl_ctx_(maybe_create_control_tls_context(cfg)),
      request_timeout_sec_(cfg.request_timeout_sec),
      max_connections_(cfg.max_connections),
      active_connections_(std::make_shared<std::atomic<size_t>>(0)),
      extra_metrics_provider_(cfg.extra_metrics_provider),
      session_invalidate_callback_(cfg.session_invalidate_callback) {}

bool ControlPlaneHttpServer::verify_bearer_token(std::string_view authorization_header,
                                                 std::string_view expected_token) noexcept {
  // Empty expected_token signifies open/unauthenticated local mode (caller enforces
  // fail-closed behavior whenever any route-scoped token is configured).
  if (expected_token.empty()) {
    return true;
  }
  static constexpr std::string_view kPrefix = "Bearer ";
  if (authorization_header.size() <= kPrefix.size()) {
    return false;
  }
  // Case-insensitive RFC 6750 "Bearer " scheme prefix check.
  for (size_t i = 0; i < kPrefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(authorization_header[i])) !=
        std::tolower(static_cast<unsigned char>(kPrefix[i]))) {
      return false;
    }
  }
  const std::string_view supplied = authorization_header.substr(kPrefix.size());
  if (supplied.size() != expected_token.size()) {
    return false;
  }
  // Constant-time byte comparison via libsodium to eliminate secret timing side channels.
  return sodium_memcmp(supplied.data(), expected_token.data(), expected_token.size()) == 0;
}

void ControlPlaneHttpServer::start() {
  if (running_) return;
  running_ = true;
  asio::co_spawn(io_ctx_, accept_loop(), asio::detached);
}

void ControlPlaneHttpServer::stop() {
  running_ = false;
  asio::error_code ec;
  acceptor_.close(ec);
}

uint16_t ControlPlaneHttpServer::bound_port() const { return acceptor_.local_endpoint().port(); }

asio::awaitable<void> ControlPlaneHttpServer::accept_loop() {
  while (running_) {
    asio::error_code ec;
    asio::ip::tcp::socket sock = co_await acceptor_.async_accept(
        asio::redirect_error(asio::use_awaitable, ec));
    // Exit loop cleanly when acceptor_.close() cancels the pending accept in stop().
    if (ec) break;
    // Enforce global concurrent connection cap (anti-Slowloris / FD exhaustion defense)
    // before spawning a per-connection coroutine or allocating a TLS handshake buffer.
    const size_t prev = active_connections_->fetch_add(1, std::memory_order_relaxed);
    if (max_connections_ > 0 && prev >= max_connections_) {
      active_connections_->fetch_sub(1, std::memory_order_relaxed);
      asio::error_code close_ec;
      sock.close(close_ec);
      continue;
    }
    // Disable Nagle's algorithm so small control-plane JSON responses flush immediately.
    asio::error_code nodelay_ec;
    sock.set_option(asio::ip::tcp::no_delay(true), nodelay_ec);
    asio::co_spawn(io_ctx_, handle_connection(std::move(sock)), asio::detached);
  }
  co_return;
}

HttpApiResponse ControlPlaneHttpServer::route_request(std::string_view method,
                                                      std::string_view target,
                                                      std::string_view auth_header,
                                                      std::string_view reviewer_header,
                                                      std::string_view actor_header,
                                                      std::string_view request_id,
                                                      std::string_view body) {
  const int64_t now = current_utc_ms();
  requests_total_.fetch_add(1, std::memory_order_relaxed);

  // Lightweight liveness probe (unauthenticated, no storage dependency).
  if (method == "GET" && target == "/healthz") {
    return HttpApiResponse{200, {{"status", "ok"}}};
  }

  // Enforce route-scoped least-privilege Bearer token authentication when configured:
  // - `/mcp` requires `mcp_bearer_token_` (falling back to legacy `bearer_token_`).
  // - `/v1/review/*` requires `review_bearer_token_` (falling back to legacy `bearer_token_`).
  // - If ANY control token is configured, a route whose effective token is empty fails closed
  //   with 401 rather than allowing unauthenticated access.
  // - Unknown routes reject unauthenticated callers when any control token is configured.
  const auto segs = split_path(target);
  const bool is_mcp_route = (method == "POST" && target == "/mcp");
  const bool is_review_route =
      (segs.size() >= 2 && segs[0] == "v1" && segs[1] == "review");
  const bool is_admin_route =
      (segs.size() >= 2 && segs[0] == "v1" && segs[1] == "admin");
  const bool any_token_configured = !bearer_token_.empty() || !review_bearer_token_.empty() ||
                                    !mcp_bearer_token_.empty() || !admin_bearer_token_.empty();

  if (is_mcp_route) {
    const std::string_view expected =
        !mcp_bearer_token_.empty() ? std::string_view(mcp_bearer_token_)
                                   : std::string_view(bearer_token_);
    if ((any_token_configured && expected.empty()) ||
        !verify_bearer_token(auth_header, expected)) {
      auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
      return make_http_error(401, "UNAUTHORIZED", "missing or invalid MCP bearer token", request_id);
    }
  } else if (is_review_route) {
    const std::string_view expected =
        !review_bearer_token_.empty() ? std::string_view(review_bearer_token_)
                                      : std::string_view(bearer_token_);
    if ((any_token_configured && expected.empty()) ||
        !verify_bearer_token(auth_header, expected)) {
      auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
      return make_http_error(401, "UNAUTHORIZED", "missing or invalid review bearer token",
                             request_id);
    }
  } else if (is_admin_route) {
    const std::string_view expected =
        !admin_bearer_token_.empty() ? std::string_view(admin_bearer_token_)
                                     : std::string_view(bearer_token_);
    if ((any_token_configured && expected.empty()) ||
        !verify_bearer_token(auth_header, expected)) {
      auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
      return make_http_error(401, "UNAUTHORIZED", "missing or invalid admin bearer token",
                             request_id);
    }
  } else if (any_token_configured) {
    const bool ok_any =
        (!bearer_token_.empty() && verify_bearer_token(auth_header, bearer_token_)) ||
        (!review_bearer_token_.empty() && verify_bearer_token(auth_header, review_bearer_token_)) ||
        (!mcp_bearer_token_.empty() && verify_bearer_token(auth_header, mcp_bearer_token_)) ||
        (!admin_bearer_token_.empty() && verify_bearer_token(auth_header, admin_bearer_token_));
    if (!ok_any) {
      auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
      return make_http_error(401, "UNAUTHORIZED", "missing or invalid bearer token", request_id);
    }
  }

  // Admin session invalidation route (`BD-1`): POST /v1/admin/sessions/invalidate
  if (method == "POST" && segs.size() == 4 && segs[0] == "v1" && segs[1] == "admin" &&
      segs[2] == "sessions" && segs[3] == "invalidate") {
    try {
      const auto req_json = nlohmann::json::parse(body.begin(), body.end());
      if (!req_json.is_object()) {
        return make_http_error(400, "BAD_REQUEST", "request body must be a JSON object", request_id);
      }
      const std::string user_id = req_json.value("user_id", std::string{});
      const std::string device_id = req_json.value("device_id", std::string{});
      if (user_id.empty() && device_id.empty()) {
        return make_http_error(400, "BAD_REQUEST",
                               "at least one of user_id or device_id is required", request_id);
      }
      if (!user_id.empty() && user_id.rfind("u_", 0) != 0) {
        return make_http_error(400, "BAD_REQUEST", "user_id must start with u_", request_id);
      }
      if (!device_id.empty() && device_id.rfind("d_", 0) != 0) {
        return make_http_error(400, "BAD_REQUEST", "device_id must start with d_", request_id);
      }
      const size_t kicked =
          session_invalidate_callback_ ? session_invalidate_callback_(user_id, device_id) : 0U;
      return HttpApiResponse{
          200,
          {{"invalidated_sessions", kicked},
           {"user_id", user_id},
           {"device_id", device_id},
           {"request_id", std::string(request_id)}},
      };
    } catch (const std::exception&) {
      return make_http_error(400, "BAD_REQUEST", "malformed JSON request body", request_id);
    }
  }

  // Streamable HTTP JSON-RPC 2.0 MCP endpoint (Track A only; Track B hard-filtered).
  if (is_mcp_route) {
    try {
      const auto req_json = nlohmann::json::parse(body.begin(), body.end());
      const std::string_view actor = actor_header.empty() ? "mcp_http_client" : actor_header;
      const auto mcp_resp = mcp_adapter_.handle_jsonrpc_request(actor, req_json, now);
      if (mcp_resp.is_null()) {
        // MCP Streamable HTTP spec: JSON-RPC notifications receive 202 Accepted with empty body.
        return HttpApiResponse{202, nullptr};
      }
      return HttpApiResponse{200, mcp_resp};
    } catch (const std::exception&) {
      // Return standard JSON-RPC 2.0 Parse Error (-32700) on malformed JSON body.
      return HttpApiResponse{
          400,
          {{"jsonrpc", "2.0"},
           {"id", nullptr},
           {"error", {{"code", -32700}, {"message", "Parse error"}}}},
      };
    }
  }

  // Controlled Track A audit review routes (ReviewHttpApi enforces s_* -> 403).
  // GET /v1/review/chats/<chat_id>/retained/<message_id>
  if (method == "GET" && segs.size() == 6 && segs[0] == "v1" && segs[1] == "review" &&
      segs[2] == "chats" && segs[4] == "retained") {
    return review_api_.handle_get_retained_message(reviewer_header, segs[3], segs[5], now,
                                                   request_id);
  }

  // GET /v1/review/chats/<chat_id>/checkpoints/latest
  if (method == "GET" && segs.size() == 6 && segs[0] == "v1" && segs[1] == "review" &&
      segs[2] == "chats" && segs[4] == "checkpoints" && segs[5] == "latest") {
    return review_api_.handle_get_latest_checkpoint(reviewer_header, segs[3], now, request_id);
  }

  return make_http_error(404, "NOT_FOUND", "route not found", request_id);
}

template <typename AsyncStream>
asio::awaitable<void> ControlPlaneHttpServer::handle_http_stream(AsyncStream& stream) {
  static constexpr size_t kMaxHeaderBytes = 16U * 1024U;
  static constexpr size_t kMaxBodyBytes = 1U * 1024U * 1024U;

  // 1. Read up through the HTTP header terminator (\r\n\r\n) with a strict 16 KiB header cap.
  asio::streambuf buf(kMaxHeaderBytes);
  asio::error_code ec;
  const size_t header_bytes = co_await asio::async_read_until(
      stream, buf, "\r\n\r\n", asio::redirect_error(asio::use_awaitable, ec));
  if (ec == asio::error::not_found) {
    const std::string req_id = generate_request_id();
    const auto err_resp = make_http_error(
        431, "HEADER_TOO_LARGE", "HTTP request headers exceed 16 KiB limit", req_id);
    const std::string json_str = err_resp.body.dump();
    const std::string http_431 =
        "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: application/json\r\n"
        "X-Request-Id: " + req_id + "\r\nContent-Length: " + std::to_string(json_str.size()) +
        "\r\nConnection: close\r\n\r\n" + json_str;
    co_await asio::async_write(stream, asio::buffer(http_431),
                               asio::redirect_error(asio::use_awaitable, ec));
    co_return;
  }
  if (ec || header_bytes == 0) {
    co_return;
  }

  std::string raw_headers(asio::buffers_begin(buf.data()),
                          asio::buffers_begin(buf.data()) + static_cast<std::ptrdiff_t>(header_bytes));
  buf.consume(header_bytes);

  // 2. Parse request line ("METHOD /target HTTP/1.1") and relevant headers.
  const ParsedHttpRequestHead head = parse_control_plane_http_head(raw_headers);
  const std::string& method = head.method;
  const std::string& target = head.target;
  const size_t content_length = head.content_length;
  const bool bad_content_length = head.bad_content_length;
  const bool has_transfer_encoding = head.has_transfer_encoding;
  const std::string& auth_header = head.auth_header;
  const std::string& reviewer_header = head.reviewer_header;
  const std::string& actor_header = head.actor_header;
  const std::string req_id =
      head.request_id_header.empty() ? generate_request_id() : head.request_id_header;

  auto send_immediate_error = [&](int status, std::string_view code,
                                  std::string_view msg) -> asio::awaitable<void> {
    const auto err_resp = make_http_error(status, code, msg, req_id);
    const std::string json_str = err_resp.body.dump();
    const std::string http_err =
        "HTTP/1.1 " + std::to_string(status) + " " + status_reason(status) +
        "\r\nContent-Type: application/json\r\nX-Request-Id: " + req_id +
        "\r\nContent-Length: " + std::to_string(json_str.size()) +
        "\r\nConnection: close\r\n\r\n" + json_str;
    co_await asio::async_write(stream, asio::buffer(http_err),
                               asio::redirect_error(asio::use_awaitable, ec));
  };

  if (has_transfer_encoding) {
    co_await send_immediate_error(501, "NOT_IMPLEMENTED",
                                  "Transfer-Encoding is not supported on control-plane HTTP");
    co_return;
  }
  if (bad_content_length || method.empty() || target.empty()) {
    co_await send_immediate_error(400, "BAD_REQUEST",
                                  "malformed HTTP request line or duplicate/invalid Content-Length");
    co_return;
  }

  // 3. Cap control-plane HTTP body at 1 MiB and return standard 413 Payload Too Large.
  if (content_length > kMaxBodyBytes) {
    co_await send_immediate_error(413, "PAYLOAD_TOO_LARGE",
                                  "control-plane request body exceeds 1 MiB limit");
    co_return;
  }

  // 4. Read any remaining body bytes directly into a dedicated buffer (supports up to 1 MiB
  //    independently of the 16 KiB header streambuf limit).
  std::string body;
  if (content_length > 0) {
    body.resize(content_length);
    const size_t already = std::min(buf.size(), content_length);
    if (already > 0) {
      std::copy_n(asio::buffers_begin(buf.data()), already, body.begin());
      buf.consume(already);
    }
    if (already < content_length) {
      co_await asio::async_read(
          stream, asio::buffer(body.data() + already, content_length - already),
          asio::redirect_error(asio::use_awaitable, ec));
      if (ec) co_return;
    }
  }

  // 5. Handle Prometheus text exposition `GET /metrics` (authenticated; zero Track B metadata).
  //    Accepts legacy, review, or MCP Bearer tokens (or unauthenticated when no tokens are set).
  //    Strict invariant: neither built-in counters nor `extra_metrics_provider_` may ever emit
  //    Track B session IDs, counts, or labels.
  if (method == "GET" && target == "/metrics") {
    requests_total_.fetch_add(1, std::memory_order_relaxed);
    const bool any_token_set =
        !bearer_token_.empty() || !review_bearer_token_.empty() || !mcp_bearer_token_.empty();
    const bool authed =
        !any_token_set ||
        (!bearer_token_.empty() && verify_bearer_token(auth_header, bearer_token_)) ||
        (!review_bearer_token_.empty() && verify_bearer_token(auth_header, review_bearer_token_)) ||
        (!mcp_bearer_token_.empty() && verify_bearer_token(auth_header, mcp_bearer_token_));
    if (!authed) {
      auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
      const auto err_resp =
          make_http_error(401, "UNAUTHORIZED", "missing or invalid bearer token", req_id);
      const std::string json_str = err_resp.body.dump();
      const std::string http_401 =
          "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nX-Request-Id: " +
          req_id + "\r\nWWW-Authenticate: Bearer\r\nContent-Length: " +
          std::to_string(json_str.size()) + "\r\nConnection: close\r\n\r\n" + json_str;
      co_await asio::async_write(stream, asio::buffer(http_401),
                                 asio::redirect_error(asio::use_awaitable, ec));
      co_return;
    }

    std::ostringstream prom;
    prom << "# HELP teleneko_control_requests_total Total control-plane HTTP requests served.\n"
         << "# TYPE teleneko_control_requests_total counter\n"
         << "teleneko_control_requests_total " << requests_total_.load(std::memory_order_relaxed)
         << "\n"
         << "# HELP teleneko_control_auth_failures_total Total control-plane Bearer auth failures.\n"
         << "# TYPE teleneko_control_auth_failures_total counter\n"
         << "teleneko_control_auth_failures_total "
         << auth_failures_total_.load(std::memory_order_relaxed) << "\n";
    if (extra_metrics_provider_) {
      prom << extra_metrics_provider_();
    }
    const std::string prom_body = prom.str();
    const std::string http_metrics =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
        "X-Request-Id: " +
        req_id + "\r\nContent-Length: " + std::to_string(prom_body.size()) +
        "\r\nConnection: close\r\n\r\n" + prom_body;
    co_await asio::async_write(stream, asio::buffer(http_metrics),
                               asio::redirect_error(asio::use_awaitable, ec));
    co_return;
  }

  // 6. Dispatch request and write a single HTTP/1.1 response with X-Request-Id and Connection: close.
  const auto resp =
      route_request(method, target, auth_header, reviewer_header, actor_header, req_id, body);
  const std::string json_str = resp.body.is_null() ? std::string{} : resp.body.dump();
  std::string extra_headers = "X-Request-Id: " + req_id + "\r\n";
  if (resp.status_code == 401) {
    extra_headers += "WWW-Authenticate: Bearer\r\n";
  }
  const std::string content_type_hdr =
      json_str.empty() ? std::string{} : "Content-Type: application/json\r\n";
  const std::string http_resp =
      "HTTP/1.1 " + std::to_string(resp.status_code) + " " + status_reason(resp.status_code) +
      "\r\n" + content_type_hdr + extra_headers +
      "Content-Length: " + std::to_string(json_str.size()) +
      "\r\nConnection: close\r\n\r\n" + json_str;

  co_await asio::async_write(stream, asio::buffer(http_resp),
                             asio::redirect_error(asio::use_awaitable, ec));
}

asio::awaitable<void> ControlPlaneHttpServer::handle_connection(asio::ip::tcp::socket socket) {
  // RAII guard ensures `active_connections_` is decremented on every exit path (normal,
  // timeout, TLS handshake failure, or coroutine cancellation).
  struct ConnCountGuard {
    std::shared_ptr<std::atomic<size_t>> counter;
    ~ConnCountGuard() {
      if (counter) counter->fetch_sub(1, std::memory_order_relaxed);
    }
  } conn_guard{active_connections_};

  asio::error_code ec;
  asio::steady_timer req_timer(socket.get_executor());
  // Own the socket/TLS stream via shared_ptr and capture weak_ptr in the timeout handler so
  // a racing timer completion can NEVER dereference a destroyed coroutine stack object (UAF-free).
  // When the deadline fires, closing the underlying socket aborts any stalled TLS handshake or
  // Slowloris read/write in `handle_http_stream()`.
  if (ssl_ctx_) {
    auto tls_stream =
        std::make_shared<asio::ssl::stream<asio::ip::tcp::socket>>(std::move(socket), *ssl_ctx_);
    if (request_timeout_sec_ > 0) {
      req_timer.expires_after(std::chrono::seconds(request_timeout_sec_));
      std::weak_ptr<asio::ssl::stream<asio::ip::tcp::socket>> weak_tls = tls_stream;
      req_timer.async_wait([weak_tls](const asio::error_code& tec) {
        if (tec == asio::error::operation_aborted) return;
        if (auto locked = weak_tls.lock()) {
          asio::error_code close_ec;
          locked->lowest_layer().close(close_ec);
        }
      });
    }
    co_await tls_stream->async_handshake(asio::ssl::stream_base::server,
                                         asio::redirect_error(asio::use_awaitable, ec));
    if (!ec) {
      co_await handle_http_stream(*tls_stream);
      co_await tls_stream->async_shutdown(asio::redirect_error(asio::use_awaitable, ec));
    }
    req_timer.cancel();
    tls_stream->lowest_layer().close(ec);
  } else {
    auto raw_sock = std::make_shared<asio::ip::tcp::socket>(std::move(socket));
    if (request_timeout_sec_ > 0) {
      req_timer.expires_after(std::chrono::seconds(request_timeout_sec_));
      std::weak_ptr<asio::ip::tcp::socket> weak_sock = raw_sock;
      req_timer.async_wait([weak_sock](const asio::error_code& tec) {
        if (tec == asio::error::operation_aborted) return;
        if (auto locked = weak_sock.lock()) {
          asio::error_code close_ec;
          locked->close(close_ec);
        }
      });
    }
    co_await handle_http_stream(*raw_sock);
    req_timer.cancel();
    raw_sock->shutdown(asio::ip::tcp::socket::shutdown_both, ec);
    raw_sock->close(ec);
  }
}

void run_mcp_stdio_loop(McpServerAdapter& mcp_adapter,
                        std::string_view mcp_actor_id,
                        std::istream& in,
                        std::ostream& out) {
  // Process newline-delimited JSON-RPC 2.0 frames until EOF, flushing each response immediately.
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    try {
      const auto req = nlohmann::json::parse(line);
      const auto resp = mcp_adapter.handle_jsonrpc_request(mcp_actor_id, req, current_utc_ms());
      if (!resp.is_null()) {
        out << resp.dump() << "\n";
        out.flush();
      }
    } catch (const std::exception&) {
      // Emit JSON-RPC 2.0 Parse Error (-32700) without terminating the stdio transport loop.
      out << nlohmann::json{{"jsonrpc", "2.0"},
                            {"id", nullptr},
                            {"error", {{"code", -32700}, {"message", "Parse error"}}}}
                 .dump()
          << "\n";
      out.flush();
    }
  }
}

}  // namespace teleneko::server::api
