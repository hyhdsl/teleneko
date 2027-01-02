/**
 * @file review_http_api.hpp
 * @brief Controlled Track A audit review HTTP API handlers.
 *
 * Architectural role:
 *   Provides read-only HTTP handlers for Track A retained ciphertext envelopes and
 *   latest signed Merkle checkpoints, invoked by `ControlPlaneHttpServer` under the
 *   `/v1/review/...` route scope. Compiled inside `teleneko_server_api` (link-time
 *   isolated from Track B) and enforces an explicit Track B (`s_<uuidv7>`) HTTP 403
 *   rejection barrier plus RBAC verification and mandatory `audit_logs` recording.
 *
 * Thread-safety:
 *   Stateless facade holding non-owning references to `ITrackAStore` and
 *   `TrackAChatService`; safe for concurrent HTTP worker invocations when the
 *   backing store and service are thread-safe.
 */
#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"

namespace teleneko::server::api {

/**
 * @brief Structured HTTP response returned by control-plane API handlers.
 */
struct HttpApiResponse {
  int status_code = 200;  ///< HTTP status code (e.g., 200, 202, 400, 401, 403, 404, 413, 500).
  nlohmann::json body;    ///< JSON response body (`nullptr` for empty 202/204 responses).
};

/**
 * @brief Builds a unified structured HTTP JSON error envelope.
 *
 * Format: `{"error": {"code": "<MACHINE_CODE>", "message": "<human text>", "request_id": "<id>"}}`.
 */
inline HttpApiResponse make_http_error(int status_code,
                                       std::string_view code,
                                       std::string_view message,
                                       std::string_view request_id = {}) {
  nlohmann::json err_obj = {
      {"code", std::string(code)},
      {"message", std::string(message)},
  };
  if (!request_id.empty()) {
    err_obj["request_id"] = std::string(request_id);
  }
  return HttpApiResponse{status_code, {{"error", std::move(err_obj)}}};
}

/**
 * @brief Controlled Track A Audit Review API.
 *
 * Security & Isolation Invariants:
 * - Hard router-level invariant: ANY query referencing a Track B session (`s_<uuidv7>`)
 *   immediately returns HTTP 403 Forbidden without touching storage.
 * - Every legitimate Track A (`c_<uuidv7>`) review access unconditionally appends an
 *   immutable entry to `audit_logs` before returning ciphertext/checkpoint metadata.
 * - Runtime servers never hold `TAK_priv`; retained messages are returned encrypted for
 *   offline decryption by authorized auditors.
 */
class ReviewHttpApi {
 public:
  /**
   * @brief Constructs the review API bound to Track A storage and chat services.
   *
   * @param store    Track A persistent storage repository (must outlive this object).
   * @param track_a  Track A chat service (must outlive this object).
   */
  ReviewHttpApi(storage::ITrackAStore& store, track_a::TrackAChatService& track_a);

  /**
   * @brief Handles `GET /v1/review/chats/<chat_id>/retained/<message_id>`.
   *
   * Rejects `s_*` IDs with HTTP 403. For valid Track A `c_*` chats, logs the
   * review access in `audit_logs` and returns the encrypted retained message envelope.
   *
   * @param reviewer_user_id  Authenticated reviewer identity recorded in `audit_logs`.
   * @param chat_id           Target chat identifier (must be Track A `c_<uuidv7>`).
   * @param message_id        Target message identifier (`m_<uuidv7>`).
   * @param now_ms            Current wall-clock timestamp in milliseconds since Unix epoch.
   * @return HTTP 200 with encrypted envelope, 403 for Track B, 400/404 on invalid/missing data.
   */
  HttpApiResponse handle_get_retained_message(std::string_view reviewer_user_id,
                                              std::string_view chat_id,
                                              std::string_view message_id,
                                              int64_t now_ms,
                                              std::string_view request_id = {});

  /**
   * @brief Handles `GET /v1/review/chats/<chat_id>/checkpoints/latest`.
   *
   * Rejects `s_*` IDs with HTTP 403, enforces `TriggerAuditReview` RBAC, logs the
   * review access in `audit_logs`, and returns the latest signed audit checkpoint.
   *
   * @param reviewer_user_id  Authenticated reviewer identity recorded in `audit_logs`.
   * @param chat_id           Target chat identifier (must be Track A `c_<uuidv7>`).
   * @param now_ms            Current wall-clock timestamp in milliseconds since Unix epoch.
   * @param request_id        Optional correlation ID echoed in unified error envelopes.
   * @return HTTP 200 with checkpoint metadata, 403 for Track B / missing RBAC, 400/404 on invalid/missing data.
   */
  HttpApiResponse handle_get_latest_checkpoint(std::string_view reviewer_user_id,
                                               std::string_view chat_id,
                                               int64_t now_ms,
                                               std::string_view request_id = {});

 private:
  storage::ITrackAStore& store_;        ///< Track A repository for audit log writes and retained record lookups.
  track_a::TrackAChatService& track_a_; ///< Track A chat service for checkpoint/message access.
};

}  // namespace teleneko::server::api
