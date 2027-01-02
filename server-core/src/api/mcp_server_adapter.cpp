/**
 * @file mcp_server_adapter.cpp
 * @brief Implementation of the Track A-only MCP JSON-RPC 2.0 adapter.
 *
 * Implements `initialize`, `tools/list`, and `tools/call` while enforcing
 * indistinguishable non-existence for Track B (`s_<uuidv7>`) identifiers and
 * recording mandatory `actor_kind = "mcp"` audit entries on every successful tool call.
 */
#include "teleneko/server/api/mcp_server_adapter.hpp"

#include <cstdio>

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
  // Standard MCP JSON-RPC 2.0 dispatcher covering lifecycle methods (`notifications/*`,
  // `ping`, `initialize`) and read-only Track A tool discovery/invocation (`tools/list`, `tools/call`).
  const bool has_id = request.contains("id") && !request["id"].is_null();
  const auto id = has_id ? request["id"] : nlohmann::json(nullptr);
  const std::string method = request.value("method", "");

  // JSON-RPC 2.0 notifications (e.g. `notifications/initialized`) have no `id` and
  // MUST NOT produce a JSON-RPC response body (stdio skips output; HTTP returns 202).
  if (method == "notifications/initialized" ||
      (!has_id && method.rfind("notifications/", 0) == 0)) {
    return nullptr;
  }

  // MCP liveness ping -> empty result object.
  if (method == "ping") {
    return {
        {"jsonrpc", "2.0"},
        {"id", id},
        {"result", nlohmann::json::object()},
    };
  }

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

  // Expose only Track A read-only metadata tools with full JSON Schema inputSchema.
  if (method == "tools/list") {
    const nlohmann::json chat_id_schema = {
        {"type", "object"},
        {"properties",
         {{"chat_id",
           {{"type", "string"},
            {"description", "Track A chat identifier in c_<uuidv7> format."}}}}},
        {"required", nlohmann::json::array({"chat_id"})},
        {"additionalProperties", false},
    };
    return {
        {"jsonrpc", "2.0"},
        {"id", id},
        {"result",
         {{"tools",
           nlohmann::json::array({
               {{"name", "track_a_get_chat_info"},
                {"description", "Fetch Track A (c_<uuidv7>) chat metadata. Track B is invisible."},
                {"inputSchema", chat_id_schema}},
               {{"name", "track_a_latest_checkpoint"},
                {"description", "Fetch latest Merkle checkpoint for a Track A (c_<uuidv7>) chat."},
                {"inputSchema", chat_id_schema}},
           })}}},
    };
  }

  if (method == "tools/call") {
    const auto params = request.value("params", nlohmann::json::object());
    const std::string tool_name = params.value("name", "");
    const auto args = params.value("arguments", nlohmann::json::object());
    const std::string chat_id = args.value("chat_id", "");

    // Hard-filter: s_<uuidv7> has ZERO metadata visibility and MUST return the exact
    // same error code (-32004) and message as a non-existent Track A chat to eliminate
    // any existence/track-type side channel. No DB lookup or audit write is performed.
    if (chat_id.rfind("s_", 0) == 0 ||
        !PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
      return {
          {"jsonrpc", "2.0"},
          {"id", id},
          {"error", {{"code", -32004}, {"message", "chat not found"}}},
      };
    }

    // Helper wrapping structured Track A tool payloads into the MCP `tools/call` result
    // envelope carrying both a JSON-serialized text content block and `structuredContent`.
    auto make_tool_result = [&](const nlohmann::json& structured) -> nlohmann::json {
      return {
          {"jsonrpc", "2.0"},
          {"id", id},
          {"result",
           {{"content",
             nlohmann::json::array({{{"type", "text"}, {"text", structured.dump()}}})},
            {"structuredContent", structured},
            {"isError", false}}},
      };
    };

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
      if (auto audit_st = track_a_.record_audit_event(
              mcp_actor_id, "mcp", "MCP_TRACK_A_GET_CHAT_INFO",
              chat_id, std::nullopt, "{}", now_ms);
          !audit_st.ok()) {
        std::fprintf(stderr,
                     "[teleneko][warn] failed to record MCP_TRACK_A_GET_CHAT_INFO audit event: %s\n",
                     audit_st.message.c_str());
      }
      return make_tool_result({
          {"chat_id", chat.value->chat_id},
          {"chat_type", chat.value->chat_type},
          {"title", chat.value->title},
          {"current_epoch", chat.value->current_epoch},
      });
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
      if (auto audit_st = track_a_.record_audit_event(
              mcp_actor_id, "mcp", "MCP_TRACK_A_LATEST_CHECKPOINT",
              chat_id, (*ckpt.value)->checkpoint_id, "{}", now_ms);
          !audit_st.ok()) {
        std::fprintf(stderr,
                     "[teleneko][warn] failed to record MCP_TRACK_A_LATEST_CHECKPOINT audit event: %s\n",
                     audit_st.message.c_str());
      }
      return make_tool_result({
          {"checkpoint_id", (*ckpt.value)->checkpoint_id},
          {"checkpoint_seq", (*ckpt.value)->checkpoint_seq},
          {"epoch", (*ckpt.value)->epoch},
      });
    }
  }

  // Fallback for unrecognized JSON-RPC methods or unknown `tools/call` tool names.
  return {
      {"jsonrpc", "2.0"},
      {"id", id},
      {"error", {{"code", -32601}, {"message", "method not found"}}},
  };
}

}  // namespace teleneko::server::api
