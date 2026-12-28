/**
 * @file mcp_server_adapter.cpp
 * @brief Implementation of the Track A-only MCP JSON-RPC 2.0 adapter.
 *
 * Implements `initialize`, `tools/list`, and `tools/call` while enforcing
 * indistinguishable non-existence for Track B (`s_<uuidv7>`) identifiers and
 * recording mandatory `actor_kind = "mcp"` audit entries on every successful tool call.
 */
#include "teleneko/server/api/mcp_server_adapter.hpp"

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::server::api {

using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

McpServerAdapter::McpServerAdapter(storage::ITrackAStore& store,
                                   track_a::TrackAChatService& track_a)
    : store_(store), track_a_(track_a) {}

nlohmann::json McpServerAdapter::handle_jsonrpc_request(std::string_view mcp_actor_id,
                                                        const nlohmann::json& request,
                                                        int64_t now_ms) {
  const auto id = request.contains("id") ? request["id"] : nlohmann::json(nullptr);
  const std::string method = request.value("method", "");

  // MCP handshake advertising server identity and tool capabilities.
  if (method == "initialize") {
    return {
        {"jsonrpc", "2.0"},
        {"id", id},
        {"result",
         {
             {"protocolVersion", "2025-03-26"},
             {"serverInfo", {{"name", "teleneko-mcp"}, {"version", "0.1.0"}}},
             {"capabilities", {{"tools", nlohmann::json::object()}}},
         }},
    };
  }

  // Expose only Track A read-only metadata tools; Track B is never advertised.
  if (method == "tools/list") {
    return {
        {"jsonrpc", "2.0"},
        {"id", id},
        {"result",
         {{"tools",
           nlohmann::json::array({
               {{"name", "track_a_get_chat_info"},
                {"description", "Fetch Track A (c_<uuidv7>) chat metadata. Track B is invisible."}},
               {{"name", "track_a_latest_checkpoint"},
                {"description", "Fetch latest Merkle checkpoint for a Track A (c_<uuidv7>) chat."}},
           })}}},
    };
  }

  if (method == "tools/call") {
    const auto params = request.value("params", nlohmann::json::object());
    const std::string tool_name = params.value("name", "");
    const auto args = params.value("arguments", nlohmann::json::object());
    const std::string chat_id = args.value("chat_id", "");

    // Hard-filter: s_<uuidv7> has ZERO metadata visibility (indistinguishable from non-existent).
    // Note: no audit log or DB lookup is performed on Track B IDs so s_* never reaches disk.
    if (chat_id.rfind("s_", 0) == 0 ||
        !PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
      return {
          {"jsonrpc", "2.0"},
          {"id", id},
          {"error", {{"code", -32602}, {"message", "chat not found"}}},
      };
    }

    if (tool_name == "track_a_get_chat_info") {
      const auto chat = store_.find_chat(chat_id);
      if (!chat.ok()) {
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"error", {{"code", -32004}, {"message", "chat not found"}}},
        };
      }
      // Unconditionally append an audit_logs entry attributed to actor_kind = "mcp".
      (void)track_a_.record_audit_event(
          mcp_actor_id, "mcp", "MCP_TRACK_A_GET_CHAT_INFO",
          chat_id, std::nullopt, "{}", now_ms);
      return {
          {"jsonrpc", "2.0"},
          {"id", id},
          {"result",
           {{"chat_id", chat.value->chat_id},
            {"chat_type", chat.value->chat_type},
            {"title", chat.value->title},
            {"current_epoch", chat.value->current_epoch}}},
      };
    }

    if (tool_name == "track_a_latest_checkpoint") {
      const auto ckpt = store_.latest_checkpoint(chat_id);
      if (!ckpt.ok() || !ckpt.value->has_value()) {
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"error", {{"code", -32004}, {"message", "checkpoint not found"}}},
        };
      }
      // Unconditionally append an audit_logs entry attributed to actor_kind = "mcp".
      (void)track_a_.record_audit_event(
          mcp_actor_id, "mcp", "MCP_TRACK_A_LATEST_CHECKPOINT",
          chat_id, (*ckpt.value)->checkpoint_id, "{}", now_ms);
      return {
          {"jsonrpc", "2.0"},
          {"id", id},
          {"result",
           {{"checkpoint_id", (*ckpt.value)->checkpoint_id},
            {"checkpoint_seq", (*ckpt.value)->checkpoint_seq},
            {"epoch", (*ckpt.value)->epoch}}},
      };
    }
  }

  return {
      {"jsonrpc", "2.0"},
      {"id", id},
      {"error", {{"code", -32601}, {"message", "method not found"}}},
  };
}

}  // namespace teleneko::server::api
