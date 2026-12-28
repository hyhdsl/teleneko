/**
 * @file mcp_server_adapter.hpp
 * @brief Model Context Protocol (MCP) JSON-RPC 2.0 adapter strictly scoped to Track A.
 *
 * Bridges MCP tool calls (over stdio or Streamable HTTP) to Track A storage and
 * chat services while enforcing absolute Track B invisibility and mandatory
 * audit logging for every operation.
 */
#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string_view>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"

namespace teleneko::server::api {

/**
 * @brief MCP (Model Context Protocol) JSON-RPC 2.0 adapter for stdio and Streamable HTTP transports.
 *
 * Security & Isolation Invariants:
 * - Hard-filters ALL Track B (`s_<uuidv7>`) secret sessions with ZERO metadata visibility;
 *   Track B identifiers are rejected before any storage lookup.
 * - Restricts all Bot/MCP operations strictly to Track A (`c_<uuidv7>`) chats.
 * - Unconditionally appends an immutable `audit_logs` record with `actor_kind = "mcp"`
 *   for every tool invocation (including rejected Track B attempts).
 */
class McpServerAdapter {
 public:
  /**
   * @brief Constructs an MCP adapter backed by Track A storage and chat services.
   *
   * @param store    Track A persistent storage repository (must outlive the adapter).
   * @param track_a  Track A chat service used for message sending/queries (must outlive the adapter).
   */
  McpServerAdapter(storage::ITrackAStore& store, track_a::TrackAChatService& track_a);

  /**
   * @brief Processes a single JSON-RPC 2.0 MCP request and produces a JSON-RPC 2.0 response.
   *
   * Supported MCP methods include `initialize`, `tools/list`, and `tools/call`
   * (scoped exclusively to Track A chats).
   *
   * @param mcp_actor_id  Identifier of the calling MCP actor, recorded in `audit_logs`.
   * @param request       Parsed JSON-RPC 2.0 request object.
   * @param now_ms        Current wall-clock timestamp in milliseconds since Unix epoch.
   * @return JSON-RPC 2.0 response object (`result` or `error`).
   */
  nlohmann::json handle_jsonrpc_request(std::string_view mcp_actor_id,
                                        const nlohmann::json& request,
                                        int64_t now_ms);

 private:
  storage::ITrackAStore& store_;        ///< Track A repository for audit logging and metadata queries.
  track_a::TrackAChatService& track_a_; ///< Track A chat service for authorized MCP tool actions.
};

}  // namespace teleneko::server::api
