/**
 * @file in_memory_media_decoder.cpp
 * @brief Implementation of InMemoryMediaDecoder for zero-temp-file RGBA8888 and
 *        binary PPM (`P6`) decoding directly into SecureByteBuffer frames.
 *
 * All parsing operates purely on the caller's read-only byte span without disk
 * I/O, bounding image dimensions to `kMaxDimension` (`4096x4096`, max 64 MiB
 * RGBA) to prevent decompression-bomb memory exhaustion.
 */

#include "teleneko/client/media/in_memory_media_decoder.hpp"

#include <cctype>
#include <limits>
#include <string>

namespace teleneko::client::media {

namespace {

/**
 * @brief Extracts the next whitespace-delimited ASCII token from a PPM header,
 *        skipping `# ... \n` comment lines per the Netpbm specification.
 */
bool read_token(std::span<const uint8_t> bytes, size_t& pos, std::string& out) {
  out.clear();
  while (pos < bytes.size()) {
    const unsigned char c = bytes[pos];
    if (c == '#') {
      // Discard Netpbm comment until end of line.
      while (pos < bytes.size() && bytes[pos] != '\n') ++pos;
      continue;
    }
    if (std::isspace(c) != 0) {
      ++pos;
      continue;
    }
    break;
  }
  while (pos < bytes.size() && std::isspace(bytes[pos]) == 0 && bytes[pos] != '#') {
    out.push_back(static_cast<char>(bytes[pos++]));
  }
  return !out.empty();
}

}  // namespace

std::optional<InMemoryRgbaFrame> InMemoryMediaDecoder::from_rgba_buffer(
    uint32_t width,
    uint32_t height,
    std::span<const uint8_t> rgba) {
  // Guard against zero-sized or oversized frames that could cause allocation abuse.
  if (width == 0 || height == 0 || width > kMaxDimension || height > kMaxDimension) {
    return std::nullopt;
  }
  const size_t expected = static_cast<size_t>(width) * static_cast<size_t>(height) * 4U;
  if (rgba.size() != expected) {
    return std::nullopt;
  }
  InMemoryRgbaFrame frame;
  frame.width = width;
  frame.height = height;
  // Copy into a SecureByteBuffer so pixel memory is zeroed on destruction.
  frame.rgba_pixels = shared::crypto::SecureByteBuffer(rgba);
  return frame;
}

std::optional<InMemoryRgbaFrame> InMemoryMediaDecoder::decode_ppm_p6(
    std::span<const uint8_t> bytes) {
  size_t pos = 0;
  std::string magic, w_str, h_str, maxval_str;
  // Parse required Netpbm P6 header tokens: magic, width, height, maxval.
  if (!read_token(bytes, pos, magic) || magic != "P6" ||
      !read_token(bytes, pos, w_str) || !read_token(bytes, pos, h_str) ||
      !read_token(bytes, pos, maxval_str)) {
    return std::nullopt;
  }

  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t maxval = 0;
  try {
    width = static_cast<uint32_t>(std::stoul(w_str));
    height = static_cast<uint32_t>(std::stoul(h_str));
    maxval = static_cast<uint32_t>(std::stoul(maxval_str));
  } catch (...) {
    return std::nullopt;
  }
  // Only 8-bit-per-channel RGB (maxval == 255) within kMaxDimension is accepted.
  if (width == 0 || height == 0 || width > kMaxDimension || height > kMaxDimension ||
      maxval != 255U) {
    return std::nullopt;
  }

  // Per PPM P6 spec, exactly one whitespace byte separates maxval from raw RGB data.
  if (pos >= bytes.size() || std::isspace(bytes[pos]) == 0) {
    return std::nullopt;
  }
  ++pos;

  // Verify the remaining buffer contains all RGB triplets before allocating.
  // Subtracting pos from bytes.size() avoids integer overflow on truncated inputs.
  const size_t pixel_count = static_cast<size_t>(width) * static_cast<size_t>(height);
  if (bytes.size() - pos < pixel_count * 3U) {
    return std::nullopt;
  }

  // Expand packed 24-bit RGB into 32-bit RGBA8888 (opaque alpha = 255) inside RAM.
  InMemoryRgbaFrame frame;
  frame.width = width;
  frame.height = height;
  frame.rgba_pixels = shared::crypto::SecureByteBuffer(pixel_count * 4U);
  uint8_t* dst = frame.rgba_pixels.data();
  for (size_t i = 0; i < pixel_count; ++i) {
    dst[i * 4 + 0] = bytes[pos + i * 3 + 0];
    dst[i * 4 + 1] = bytes[pos + i * 3 + 1];
    dst[i * 4 + 2] = bytes[pos + i * 3 + 2];
    dst[i * 4 + 3] = 255U;
  }
  return frame;
}

}  // namespace teleneko::client::media
