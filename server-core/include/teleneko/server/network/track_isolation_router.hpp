#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::server::network {

struct RoutedFrameResponse {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control;
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlError;
  std::vector<uint8_t> payload;
  bool should_disconnect = false;
  bool has_response = true;
};

// Central dual-track isolation gate for decoded binary frames.
// Rejects any cross-track msg_type/track mismatch or guest Track B attempt immediately.
class TrackIsolationRouter {
 public:
  TrackIsolationRouter(track_a::TrackAChatService& track_a,
                       track_b::RamOnlyFrameForwarder& track_b,
                       track_a::CasMediaStorage* cas_media = nullptr);

  RoutedFrameResponse dispatch(const auth::AuthenticatedPrincipal& principal,
                               const shared::protocol::BinaryFrameHeader& header,
                               std::span<const uint8_t> payload,
                               int64_t now_ms);

  static RoutedFrameResponse make_error(shared::protocol::ProtocolErrorCode code,
                                        std::string_view message,
                                        bool disconnect = false);

 private:
  track_a::TrackAChatService& track_a_;
  track_b::RamOnlyFrameForwarder& track_b_;
  track_a::CasMediaStorage* cas_media_ = nullptr;
};

}  // namespace teleneko::server::network
