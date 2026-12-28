#include "teleneko/client/media/in_memory_media_decoder.hpp"

#include <cctype>
#include <limits>
#include <string>

namespace teleneko::client::media {

namespace {

bool read_token(std::span<const uint8_t> bytes, size_t& pos, std::string& out) {
  out.clear();
  while (pos < bytes.size()) {
    const unsigned char c = bytes[pos];
    if (c == '#') {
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
  frame.rgba_pixels = shared::crypto::SecureByteBuffer(rgba);
  return frame;
}

std::optional<InMemoryRgbaFrame> InMemoryMediaDecoder::decode_ppm_p6(
    std::span<const uint8_t> bytes) {
  size_t pos = 0;
  std::string magic, w_str, h_str, maxval_str;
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
  if (width == 0 || height == 0 || width > kMaxDimension || height > kMaxDimension ||
      maxval != 255U) {
    return std::nullopt;
  }

  // Skip single whitespace delimiter after maxval
  if (pos >= bytes.size() || std::isspace(bytes[pos]) == 0) {
    return std::nullopt;
  }
  ++pos;

  const size_t pixel_count = static_cast<size_t>(width) * static_cast<size_t>(height);
  if (bytes.size() - pos < pixel_count * 3U) {
    return std::nullopt;
  }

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
