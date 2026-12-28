/**
 * @file control_plane_http_server.cpp
 * @brief Implementation of the Standalone Asio HTTP/1.1 control-plane server and MCP stdio loop.
 *
 * Parses single-request HTTP/1.1 connections (bounded to 1 MiB request bodies),
 * routes `/healthz`, `/mcp`, and `/v1/review/chats/...` endpoints, and enforces
 * `Connection: close` semantics for simplicity and predictable resource release.
 */
#include "teleneko/server/api/control_plane_http_server.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <sstream>
#include <vector>

namespace teleneko::server::api {

namespace {

// Returns current wall-clock time in UTC milliseconds since Unix epoch.
int64_t current_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// ASCII-lowercases a string for case-insensitive HTTP header name matching.
std::string to_lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

// Maps control-plane HTTP status codes to standard HTTP/1.1 reason phrases.
std::string status_reason(int code) {
  switch (code) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    default: return "Internal Server Error";
  }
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
      mcp_adapter_(mcp_adapter) {}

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
    asio::co_spawn(io_ctx_, handle_connection(std::move(sock)), asio::detached);
  }
  co_return;
}

HttpApiResponse ControlPlaneHttpServer::route_request(std::string_view method,
                                                      std::string_view target,
                                                      std::string_view reviewer_header,
                                                      std::string_view actor_header,
                                                      std::string_view body) {
  const int64_t now = current_utc_ms();

  // Lightweight liveness probe (no storage dependency).
  if (method == "GET" && target == "/healthz") {
    return HttpApiResponse{200, {{"status", "ok"}}};
  }

  // Streamable HTTP JSON-RPC 2.0 MCP endpoint (Track A only; Track B hard-filtered).
  if (method == "POST" && target == "/mcp") {
    try {
      const auto req_json = nlohmann::json::parse(body.begin(), body.end());
      const std::string_view actor = actor_header.empty() ? "mcp_http_client" : actor_header;
      return HttpApiResponse{200, mcp_adapter_.handle_jsonrpc_request(actor, req_json, now)};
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
  const auto segs = split_path(target);
  // GET /v1/review/chats/<chat_id>/retained/<message_id>
  if (method == "GET" && segs.size() == 6 && segs[0] == "v1" && segs[1] == "review" &&
      segs[2] == "chats" && segs[4] == "retained") {
    return review_api_.handle_get_retained_message(reviewer_header, segs[3], segs[5], now);
  }

  // GET /v1/review/chats/<chat_id>/checkpoints/latest
  if (method == "GET" && segs.size() == 6 && segs[0] == "v1" && segs[1] == "review" &&
      segs[2] == "chats" && segs[4] == "checkpoints" && segs[5] == "latest") {
    return review_api_.handle_get_latest_checkpoint(reviewer_header, segs[3], now);
  }

  return HttpApiResponse{404, {{"error", "route not found"}}};
}

asio::awaitable<void> ControlPlaneHttpServer::handle_connection(asio::ip::tcp::socket socket) {
  // 1. Read up through the HTTP header terminator (\r\n\r\n).
  asio::streambuf buf;
  asio::error_code ec;
  const size_t header_bytes = co_await asio::async_read_until(
      socket, buf, "\r\n\r\n", asio::redirect_error(asio::use_awaitable, ec));
  if (ec || header_bytes == 0) {
    co_return;
  }

  std::string raw_headers(asio::buffers_begin(buf.data()),
                          asio::buffers_begin(buf.data()) + static_cast<std::ptrdiff_t>(header_bytes));
  buf.consume(header_bytes);

  // 2. Parse request line ("METHOD /target HTTP/1.1") and relevant headers.
  std::istringstream iss(raw_headers);
  std::string method, target, http_ver;
  iss >> method >> target >> http_ver;
  std::string line;
  std::getline(iss, line);  // consume CRLF

  size_t content_length = 0;
  std::string reviewer_header;
  std::string actor_header;
  while (std::getline(iss, line) && !line.empty() && line != "\r") {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    const std::string key = to_lower(std::string_view(line).substr(0, colon));
    std::string val = line.substr(colon + 1);
    while (!val.empty() && val.front() == ' ') val.erase(val.begin());
    if (key == "content-length") {
      try {
        content_length = static_cast<size_t>(std::stoul(val));
      } catch (...) {
        content_length = 0;
      }
    } else if (key == "x-teleneko-reviewer") {
      reviewer_header = val;
    } else if (key == "x-teleneko-actor") {
      actor_header = val;
    }
  }

  // 3. Cap control-plane HTTP body at 1 MiB to prevent unbounded memory allocation.
  if (content_length > 1U * 1024U * 1024U) {
    co_return;
  }

  // 4. Read any remaining body bytes not already buffered by async_read_until().
  std::string body;
  if (content_length > 0) {
    const size_t already = buf.size();
    if (already < content_length) {
      co_await asio::async_read(socket, buf, asio::transfer_exactly(content_length - already),
                                asio::redirect_error(asio::use_awaitable, ec));
      if (ec) co_return;
    }
    body.assign(asio::buffers_begin(buf.data()),
                asio::buffers_begin(buf.data()) + static_cast<std::ptrdiff_t>(content_length));
  }

  // 5. Dispatch request and write a single HTTP/1.1 JSON response with Connection: close.
  const auto resp = route_request(method, target, reviewer_header, actor_header, body);
  const std::string json_str = resp.body.dump();
  const std::string http_resp =
      "HTTP/1.1 " + std::to_string(resp.status_code) + " " + status_reason(resp.status_code) +
      "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(json_str.size()) +
      "\r\nConnection: close\r\n\r\n" + json_str;

  co_await asio::async_write(socket, asio::buffer(http_resp),
                             asio::redirect_error(asio::use_awaitable, ec));
  socket.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
  socket.close(ec);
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
      out << resp.dump() << "\n";
      out.flush();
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
