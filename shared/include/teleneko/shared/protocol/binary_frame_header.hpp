#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>

#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::shared::protocol {

// Fixed 16-byte network-byte-order (big-endian) frame header over TLS 1.3.
struct BinaryFrameHeader {
  static constexpr std::array<uint8_t, 4> kMagic = {'T', 'N', 'K', '1'};
  static constexpr uint8_t kCurrentVersion = 0x01;
  static constexpr size_t kEncodedSize = 16;

  uint8_t version = kCurrentVersion;
  FrameTrack track = FrameTrack::Control;
  FrameMsgType msg_type = FrameMsgType::ControlHeartbeat;
  uint16_t flags = 0;
  uint16_t reserved = 0;
  uint32_t payload_len = 0;

  // Serializes header into 16 big-endian bytes.
  std::array<uint8_t, kEncodedSize> encode() const noexcept;

  // Decodes and validates header bytes. Returns ProtocolErrorCode::Ok on success.
  static ProtocolErrorCode decode(std::span<const uint8_t, kEncodedSize> bytes,
                                  BinaryFrameHeader& out_header) noexcept;
};

}  // namespace teleneko::shared::protocol
