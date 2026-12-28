#pragma once

#include <asio.hpp>
#include <cstdint>
#include <istream>
#include <ostream>
#include <string>
#include <string_view>

#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"

namespace teleneko::server::api {

struct ControlPlaneHttpConfig {
  std::string bind_address = "127.0.0.1";
  uint16_t port = 0;  // 0 => ephemeral OS port
};

// Lightweight Standalone Asio HTTP/1.1 control-plane server exposing:
//   - GET  /healthz
//   - GET  /v1/review/chats/<chat_id>/retained/<message_id>  (s_* -> 403)
//   - GET  /v1/review/chats/<chat_id>/checkpoints/latest     (s_* -> 403)
//   - POST /mcp  (Streamable HTTP JSON-RPC 2.0 MCP; hard-filters s_*)
class ControlPlaneHttpServer {
 public:
  ControlPlaneHttpServer(asio::io_context& io_ctx,
                         const ControlPlaneHttpConfig& cfg,
                         ReviewHttpApi& review_api,
                         McpServerAdapter& mcp_adapter);

  void start();
  void stop();
  uint16_t bound_port() const;

 private:
  asio::awaitable<void> accept_loop();
  asio::awaitable<void> handle_connection(asio::ip::tcp::socket socket);
  HttpApiResponse route_request(std::string_view method,
                                std::string_view target,
                                std::string_view reviewer_header,
                                std::string_view actor_header,
                                std::string_view body);

  asio::io_context& io_ctx_;
  asio::ip::tcp::acceptor acceptor_;
  ReviewHttpApi& review_api_;
  McpServerAdapter& mcp_adapter_;
  bool running_ = false;
};

// Newline-delimited JSON-RPC 2.0 stdio transport loop for MCP clients.
// Strictly scoped to Track A via McpServerAdapter (zero Track B visibility).
void run_mcp_stdio_loop(McpServerAdapter& mcp_adapter,
                        std::string_view mcp_actor_id,
                        std::istream& in,
                        std::ostream& out);

}  // namespace teleneko::server::api
