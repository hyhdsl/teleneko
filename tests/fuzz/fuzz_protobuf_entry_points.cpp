#include <cstddef>
#include <cstdint>
#include <span>

#include "control_frames.pb.h"
#include <google/protobuf/stubs/logging.h>
#include "media_frames.pb.h"
#include "message_content.pb.h"
#include "teleneko/shared/protocol/message_content_codec.hpp"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const google::protobuf::LogSilencer kSilenceExpectedParseErrors;
  if (size == 0U || size > 131072U) {
    return 0;
  }
  const uint8_t selector = data[0] % 10U;
  const uint8_t* payload = data + 1U;
  const int payload_size = static_cast<int>(size - 1U);

  switch (selector) {
    case 0: {
      teleneko::proto::control::LoginRequest req;
      (void)req.ParseFromArray(payload, payload_size);
      break;
    }
    case 1: {
      teleneko::proto::control::RegisterWithInviteRequest req;
      (void)req.ParseFromArray(payload, payload_size);
      break;
    }
    case 2: {
      teleneko::proto::control::EndorseDeviceRequest req;
      (void)req.ParseFromArray(payload, payload_size);
      break;
    }
    case 3: {
      teleneko::proto::track_a::SendMessageRequest req;
      (void)req.ParseFromArray(payload, payload_size);
      break;
    }
    case 4: {
      teleneko::proto::track_a::CreateChatRequest req;
      (void)req.ParseFromArray(payload, payload_size);
      break;
    }
    case 5: {
      teleneko::proto::track_a::SyncPageResponse resp;
      (void)resp.ParseFromArray(payload, payload_size);
      break;
    }
    case 6: {
      teleneko::proto::track_b::SessionBindOffer offer;
      (void)offer.ParseFromArray(payload, payload_size);
      break;
    }
    case 7: {
      teleneko::proto::track_b::RatchetMessageFrame frame;
      (void)frame.ParseFromArray(payload, payload_size);
      break;
    }
    case 8: {
      teleneko::proto::media::MediaUploadChunkRequest chunk;
      (void)chunk.ParseFromArray(payload, payload_size);
      break;
    }
    case 9:
    default: {
      std::string err;
      const auto decoded = teleneko::shared::protocol::MessageContentCodec::decode(
          std::span<const uint8_t>(payload, static_cast<size_t>(payload_size)), &err);
      if (decoded.has_value()) {
        const auto reencoded =
            teleneko::shared::protocol::MessageContentCodec::encode(*decoded, &err);
        if (!reencoded.has_value()) {
          __builtin_trap();
        }
      }
      break;
    }
  }
  return 0;
}
