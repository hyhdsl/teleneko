#pragma once

#include <cstdint>

namespace teleneko::shared::protocol {

// Strict track discriminator in the 16-byte binary frame header.
enum class FrameTrack : uint8_t {
  Control = 0x00,
  TrackA = 0x01,  // Persistent, policy-governed, auditable (c_<uuidv7>)
  TrackB = 0x02,  // 1:1 online-only, device-bound, RAM-only (s_<uuidv7>)
};

// Disjoint message type namespaces per track to prevent cross-track confusion.
enum class FrameMsgType : uint16_t {
  // Control (0x0001..0x00FF)
  ControlError = 0x0001,
  ControlLoginRequest = 0x0002,
  ControlLoginResponse = 0x0003,
  ControlGuestLeaseRequest = 0x0004,
  ControlGuestLeaseResponse = 0x0005,
  ControlDeviceRevoke = 0x0006,
  ControlHeartbeat = 0x0007,

  // Track A (0x0100..0x01FF)
  TrackASendMessage = 0x0100,
  TrackASendMessageAck = 0x0101,
  TrackASyncRequest = 0x0102,
  TrackASyncResponse = 0x0103,
  TrackARecallRequest = 0x0104,
  TrackARecallTombstone = 0x0105,
  TrackAEpochRotate = 0x0106,
  TrackAAnnouncementSet = 0x0107,
  TrackAPinToggle = 0x0108,
  TrackAMediaUploadChunk = 0x0109,
  TrackAMediaUploadAck = 0x010A,
  TrackAMediaDownloadRequest = 0x010B,
  TrackAMediaDownloadChunk = 0x010C,
  TrackACheckpointFetch = 0x010D,

  // Track B (0x0200..0x02FF)
  TrackBSessionOffer = 0x0200,
  TrackBSessionAccept = 0x0201,
  TrackBRatchetMessage = 0x0202,
  TrackBEphemeralMediaChunk = 0x0203,
  TrackBBurnAck = 0x0204,
  TrackBShutdownWipe = 0x0205,
};

// Bitmask flags in the 16-byte frame header.
// Note: compression is intentionally absent on encrypted payloads to avoid CRIME/BREACH oracles.
enum class FrameFlags : uint16_t {
  None = 0x0000,
  RequiresAck = 0x0001,
  IsFragment = 0x0002,
  EndOfStream = 0x0004,
  ShutdownWipe = 0x0008,
};

// Validates that msg_type belongs strictly to the declared FrameTrack.
constexpr bool is_msg_type_valid_for_track(FrameTrack track, FrameMsgType msg_type) noexcept {
  const uint16_t raw = static_cast<uint16_t>(msg_type);
  switch (track) {
    case FrameTrack::Control:
      return raw >= 0x0001 && raw <= 0x00FF;
    case FrameTrack::TrackA:
      return raw >= 0x0100 && raw <= 0x01FF;
    case FrameTrack::TrackB:
      return raw >= 0x0200 && raw <= 0x02FF;
  }
  return false;
}

// Per-track maximum payload sizes enforced before allocation.
constexpr uint32_t max_payload_bytes_for_track(FrameTrack track, FrameMsgType msg_type) noexcept {
  switch (track) {
    case FrameTrack::Control:
      return 256U * 1024U;  // 256 KiB
    case FrameTrack::TrackA:
      if (msg_type == FrameMsgType::TrackAMediaUploadChunk ||
          msg_type == FrameMsgType::TrackAMediaDownloadChunk) {
        return 8U * 1024U * 1024U;  // 8 MiB CAS media chunk
      }
      return 4U * 1024U * 1024U;  // 4 MiB Track A frame
    case FrameTrack::TrackB:
      return 1U * 1024U * 1024U;  // 1 MiB strict RAM-only cap
  }
  return 0U;
}

}  // namespace teleneko::shared::protocol
