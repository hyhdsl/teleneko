#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::media {

// Pure RAM-backed RGBA image frame.
// Zeroization boundary: pixel buffer is stored in SecureByteBuffer and automatically
// overwritten with sodium_memzero/OPENSSL_cleanse on destruction (safe for Track B).
struct InMemoryRgbaFrame {
  uint32_t width = 0;
  uint32_t height = 0;
  shared::crypto::SecureByteBuffer rgba_pixels;  // width * height * 4 bytes

  void wipe() noexcept {
    rgba_pixels.wipe();
    width = 0;
    height = 0;
  }
};

// Pure in-memory media decoder.
// NEVER writes temporary files to disk and NEVER invokes external media players.
// Supports binary PPM (P6) and raw RGBA framing natively, with optional build-time
// hooks for PNG/JPEG/FFmpeg AVIOContext memory decoding.
class InMemoryMediaDecoder {
 public:
  static constexpr uint32_t kMaxDimension = 4096;

  // Decodes a binary PPM (P6) image directly from RAM into an RGBA SecureByteBuffer.
  static std::optional<InMemoryRgbaFrame> decode_ppm_p6(std::span<const uint8_t> bytes);

  // Creates a frame from validated raw RGBA bytes in RAM.
  static std::optional<InMemoryRgbaFrame> from_rgba_buffer(uint32_t width,
                                                           uint32_t height,
                                                           std::span<const uint8_t> rgba);
};

}  // namespace teleneko::client::media
