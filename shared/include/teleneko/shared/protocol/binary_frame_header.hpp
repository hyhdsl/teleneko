/**
 * @file binary_frame_header.hpp
 * @brief Fixed 16-byte big-endian binary frame header for the Teleneko TLS 1.3 wire protocol.
 *
 * Wire layout (16 bytes, network byte order / big-endian):
 * - Bytes `0..3`  : ASCII magic `'T','N','K','1'` (`kMagic`)
 * - Byte  `4`     : Protocol version (`kCurrentVersion == 0x01`)
 * - Byte  `5`     : FrameTrack discriminator (`0x00` Control, `0x01` TrackA, `0x02` TrackB)
 * - Bytes `6..7`  : `uint16_t` FrameMsgType (must fall inside the declared track's namespace)
 * - Bytes `8..9`  : `uint16_t` FrameFlags bitmask
 * - Bytes `10..11`: `uint16_t` request_id (`0` for unsolicited server push / unindexed; `1..65535` for request/response correlation)
 * - Bytes `12..15`: `uint32_t` payload byte length (bounded per track/type before allocation)
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>

#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::shared::protocol {

/**
 * @brief Fixed 16-byte network-byte-order (big-endian) frame header transported over TLS 1.3.
 *
 * Enforces structural framing, cross-track isolation (`is_msg_type_valid_for_track()`),
 * request/response correlation (`request_id`), and per-track payload size caps before
 * the receiver allocates any payload buffer.
 *
 * @note Thread-safety: `encode()` and `decode()` are pure `noexcept` value functions with
 *       no shared mutable state; thread-safe across independent header instances.
 */
struct BinaryFrameHeader {
  /// 4-byte ASCII protocol magic (`"TNK1"`).
  static constexpr std::array<uint8_t, 4> kMagic = {'T', 'N', 'K', '1'};
  /// Current wire protocol version byte.
  static constexpr uint8_t kCurrentVersion = 0x01;
  /// Exact serialized size of a binary frame header in bytes.
  static constexpr size_t kEncodedSize = 16;

  uint8_t version = kCurrentVersion;                    ///< Wire protocol version (`0x01`).
  FrameTrack track = FrameTrack::Control;               ///< Logical transport track discriminator.
  FrameMsgType msg_type = FrameMsgType::ControlHeartbeat; ///< Message opcode within @ref track.
  uint16_t flags = 0;                                   ///< Bitwise OR of FrameFlags values.
  uint16_t request_id = 0;                              ///< Request/response correlation ID (`0` = server push / unindexed).
  uint32_t payload_len = 0;                             ///< Byte length of the following payload.

  /**
   * @brief Serializes this header into 16 big-endian wire bytes.
   * @return Fixed 16-byte array ready to transmit before the frame payload.
   */
  std::array<uint8_t, kEncodedSize> encode() const noexcept;

  /**
   * @brief Decodes and strictly validates 16 wire bytes into @p out_header.
   *
   * Validation order:
   * 1. Magic bytes (`BadFrameHeader`).
   * 2. Protocol version (`UnsupportedVersion`).
   * 3. Track discriminator and cross-track msg_type membership (`TrackViolation`).
   * 4. Per-track/per-type maximum payload cap (`PayloadTooLarge`).
   *
   * On any error, @p out_header is left unmodified.
   *
   * @param bytes Exact 16-byte header slice read from the transport stream.
   * @param out_header Destination struct populated only when `ProtocolErrorCode::Ok` is returned.
   * @return `ProtocolErrorCode::Ok` on success, or the corresponding protocol error code.
   */
  static ProtocolErrorCode decode(std::span<const uint8_t, kEncodedSize> bytes,
                                  BinaryFrameHeader& out_header) noexcept;
};

}  // namespace teleneko::shared::protocol
