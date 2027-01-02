/**
 * @file in_memory_media_decoder.hpp
 * @brief Zero-disk-footprint in-memory image decoder for Track A and Track B media.
 *
 * Security invariant: decrypted media bytes are decoded directly in RAM into a
 * SecureByteBuffer-backed RGBA frame so Track B ephemeral media never touches
 * temporary files, swap-friendly caches, or external OS media players.
 *
 * Thread safety:
 * - All methods on `InMemoryMediaDecoder` are stateless, pure functions safe
 *   to invoke concurrently from any thread.
 * - Individual `InMemoryRgbaFrame` instances are not internally synchronized;
 *   external synchronization is required if shared across UI and burn-timer threads.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::media {

/**
 * @brief Pure RAM-backed RGBA8888 image frame with automatic memory zeroization.
 *
 * Zeroization boundary: `rgba_pixels` is stored in a SecureByteBuffer and is
 * automatically overwritten with `sodium_memzero`/`OPENSSL_cleanse` on
 * destruction or explicit wipe() (safe for Track B ephemeral images).
 */
struct InMemoryRgbaFrame {
  uint32_t width = 0;                             ///< Image width in pixels.
  uint32_t height = 0;                            ///< Image height in pixels.
  shared::crypto::SecureByteBuffer rgba_pixels;   ///< Packed RGBA8888 buffer (`width * height * 4` bytes).

  /** @brief Securely zeroes the pixel buffer and resets dimensions to 0. */
  void wipe() noexcept {
    rgba_pixels.wipe();
    width = 0;
    height = 0;
  }
};

/**
 * @brief Pure in-memory media decoder.
 *
 * Never writes temporary files to disk and never invokes external media
 * players. Supports binary PPM (`P6`) and raw RGBA8888 framing natively, with
 * strict dimension bounds (`kMaxDimension`) to prevent memory-exhaustion attacks.
 */
class InMemoryMediaDecoder {
 public:
  /** @brief Maximum permitted image width or height in pixels (4096x4096). */
  static constexpr uint32_t kMaxDimension = 4096;

  /**
   * @brief Decodes a binary PPM (`P6`, maxval 255) image directly from RAM into
   *        an RGBA8888 SecureByteBuffer.
   *
   * @param bytes Raw PPM file bytes already resident in memory.
   * @return Decoded InMemoryRgbaFrame (alpha channel set to 255), or
   *         `std::nullopt` if the header is malformed, dimensions exceed
   *         `kMaxDimension`, or pixel data is truncated.
   */
  static std::optional<InMemoryRgbaFrame> decode_ppm_p6(std::span<const uint8_t> bytes);

  /**
   * @brief Wraps validated raw RGBA8888 bytes into a SecureByteBuffer-backed frame.
   *
   * @param width Image width in pixels (`1..kMaxDimension`).
   * @param height Image height in pixels (`1..kMaxDimension`).
   * @param rgba Raw RGBA8888 pixel span (must equal `width * height * 4` bytes).
   * @return Owned InMemoryRgbaFrame, or `std::nullopt` on invalid dimensions or size mismatch.
   */
  static std::optional<InMemoryRgbaFrame> from_rgba_buffer(uint32_t width,
                                                           uint32_t height,
                                                           std::span<const uint8_t> rgba);
};

}  // namespace teleneko::client::media
