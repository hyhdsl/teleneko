/**
 * @file binary_frame_header.cpp
 * @brief Big-endian wire encoding and strict validation for BinaryFrameHeader.
 *
 * Wire layout (16 bytes, big-endian):
 *   [0..3]   "TNK1" magic
 *   [4]      protocol version (0x01)
 *   [5]      FrameTrack (0x00 Control | 0x01 TrackA | 0x02 TrackB)
 *   [6..7]   FrameMsgType (uint16_be; must belong to declared track)
 *   [8..9]   FrameFlags bitmask (uint16_be)
 *   [10..11] request_id (uint16_be; 0 = unsolicited server push)
 *   [12..15] payload_len (uint32_be; bounded per track/type before allocation)
 *
 * Atomic output invariant: `decode()` commits to `out_header` only after every
 * structural, version, cross-track, and payload-cap validation check passes.
 */

#include "teleneko/shared/protocol/binary_frame_header.hpp"

namespace teleneko::shared::protocol {

std::array<uint8_t, BinaryFrameHeader::kEncodedSize> BinaryFrameHeader::encode() const noexcept {
  std::array<uint8_t, kEncodedSize> out{};
  // Bytes 0..3: ASCII magic "TNK1".
  out[0] = kMagic[0];
  out[1] = kMagic[1];
  out[2] = kMagic[2];
  out[3] = kMagic[3];
  // Bytes 4..5: protocol version and track discriminator.
  out[4] = version;
  out[5] = static_cast<uint8_t>(track);

  // Bytes 6..7: big-endian 16-bit message type.
  const uint16_t raw_type = static_cast<uint16_t>(msg_type);
  out[6] = static_cast<uint8_t>((raw_type >> 8U) & 0xFFU);
  out[7] = static_cast<uint8_t>(raw_type & 0xFFU);

  // Bytes 8..9: big-endian 16-bit frame flags.
  out[8] = static_cast<uint8_t>((flags >> 8U) & 0xFFU);
  out[9] = static_cast<uint8_t>(flags & 0xFFU);

  // Bytes 10..11: big-endian 16-bit request/response correlation ID (0 = server push / unindexed).
  out[10] = static_cast<uint8_t>((request_id >> 8U) & 0xFFU);
  out[11] = static_cast<uint8_t>(request_id & 0xFFU);

  // Bytes 12..15: big-endian 32-bit payload length.
  out[12] = static_cast<uint8_t>((payload_len >> 24U) & 0xFFU);
  out[13] = static_cast<uint8_t>((payload_len >> 16U) & 0xFFU);
  out[14] = static_cast<uint8_t>((payload_len >> 8U) & 0xFFU);
  out[15] = static_cast<uint8_t>(payload_len & 0xFFU);
  return out;
}

ProtocolErrorCode BinaryFrameHeader::decode(std::span<const uint8_t, kEncodedSize> bytes,
                                            BinaryFrameHeader& out_header) noexcept {
  // Verify 4-byte magic before interpreting any remaining header fields.
  if (bytes[0] != kMagic[0] || bytes[1] != kMagic[1] || bytes[2] != kMagic[2] ||
      bytes[3] != kMagic[3]) {
    return ProtocolErrorCode::BadFrameHeader;
  }

  const uint8_t version = bytes[4];
  if (version != kCurrentVersion) {
    return ProtocolErrorCode::UnsupportedVersion;
  }

  const uint8_t raw_track = bytes[5];
  if (raw_track > static_cast<uint8_t>(FrameTrack::TrackB)) {
    return ProtocolErrorCode::TrackViolation;
  }
  const auto track = static_cast<FrameTrack>(raw_track);

  const uint16_t raw_type =
      static_cast<uint16_t>((static_cast<uint16_t>(bytes[6]) << 8U) | bytes[7]);
  const auto msg_type = static_cast<FrameMsgType>(raw_type);

  // Strict cross-track guard: reject immediately if msg_type does not belong to declared track.
  if (!is_msg_type_valid_for_track(track, msg_type)) {
    return ProtocolErrorCode::TrackViolation;
  }

  const uint16_t flags =
      static_cast<uint16_t>((static_cast<uint16_t>(bytes[8]) << 8U) | bytes[9]);
  const uint16_t request_id =
      static_cast<uint16_t>((static_cast<uint16_t>(bytes[10]) << 8U) | bytes[11]);

  const uint32_t payload_len = (static_cast<uint32_t>(bytes[12]) << 24U) |
                               (static_cast<uint32_t>(bytes[13]) << 16U) |
                               (static_cast<uint32_t>(bytes[14]) << 8U) |
                               static_cast<uint32_t>(bytes[15]);

  // Enforce per-track/per-opcode payload bounds before the caller allocates a receive buffer.
  if (payload_len > max_payload_bytes_for_track(track, msg_type)) {
    return ProtocolErrorCode::PayloadTooLarge;
  }

  // Commit decoded fields only after all validation gates succeed so out_header stays intact on error.
  out_header.version = version;
  out_header.track = track;
  out_header.msg_type = msg_type;
  out_header.flags = flags;
  out_header.request_id = request_id;
  out_header.payload_len = payload_len;
  return ProtocolErrorCode::Ok;
}

}  // namespace teleneko::shared::protocol
