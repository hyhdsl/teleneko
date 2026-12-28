#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string_view>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"

namespace teleneko::server::api {

// MCP (Model Context Protocol) JSON-RPC 2.0 adapter for stdio & Streamable HTTP transports.
// Hard isolation invariants:
//   - Hard-filters ALL Track B (s_<uuidv7>) sessions with ZERO metadata visibility.
//   - Any Bot/MCP operation is restricted to Track A (c_<uuidv7>) and unconditionally
//     appends an audit_logs entry with actor_kind = "mcp".
class McpServerAdapter {
 public:
  McpServerAdapter(storage::ITrackAStore& store, track_a::TrackAChatService& track_a);

  nlohmann::json handle_jsonrpc_request(std::string_view mcp_actor_id,
                                        const nlohmann::json& request,
                                        int64_t now_ms);

 private:
  storage::ITrackAStore& store_;
  track_a::TrackAChatService& track_a_;
};

}  // namespace teleneko::server::api
