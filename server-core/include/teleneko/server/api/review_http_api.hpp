#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"

namespace teleneko::server::api {

struct HttpApiResponse {
  int status_code = 200;
  nlohmann::json body;
};

// Controlled Track A Audit Review API.
// Hard router-level invariant: ANY query referencing s_<uuidv7> returns HTTP 403 Forbidden
// immediately without touching storage. Every legitimate Track A review access appends
// an immutable entry to audit_logs.
class ReviewHttpApi {
 public:
  ReviewHttpApi(storage::ITrackAStore& store, track_a::TrackAChatService& track_a);

  // GET /v1/review/chats/<chat_id>/retained/<message_id>
  HttpApiResponse handle_get_retained_message(std::string_view reviewer_user_id,
                                              std::string_view chat_id,
                                              std::string_view message_id,
                                              int64_t now_ms);

  // GET /v1/review/chats/<chat_id>/checkpoints/latest
  HttpApiResponse handle_get_latest_checkpoint(std::string_view reviewer_user_id,
                                               std::string_view chat_id,
                                               int64_t now_ms);

 private:
  storage::ITrackAStore& store_;
  track_a::TrackAChatService& track_a_;
};

}  // namespace teleneko::server::api
