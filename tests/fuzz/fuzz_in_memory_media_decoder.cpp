#include <cstddef>
#include <cstdint>
#include <span>

#include "teleneko/client/media/in_memory_media_decoder.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using teleneko::client::media::InMemoryMediaDecoder;

  if (size > 262144U) {
    return 0;
  }
  const std::span<const uint8_t> bytes(data, size);

  if (auto frame = InMemoryMediaDecoder::decode_ppm_p6(bytes); frame.has_value()) {
    if (frame->width == 0U || frame->height == 0U ||
        frame->width > InMemoryMediaDecoder::kMaxDimension ||
        frame->height > InMemoryMediaDecoder::kMaxDimension ||
        frame->rgba_pixels.size() !=
            static_cast<size_t>(frame->width) * static_cast<size_t>(frame->height) * 4U) {
      __builtin_trap();
    }
    frame->wipe();
  }

  if (size >= 8U) {
    const uint32_t w = (static_cast<uint32_t>(data[0]) << 8U) | data[1];
    const uint32_t h = (static_cast<uint32_t>(data[2]) << 8U) | data[3];
    if (auto raw = InMemoryMediaDecoder::from_rgba_buffer(w, h, bytes.subspan(8U)); raw.has_value()) {
      raw->wipe();
    }
  }
  return 0;
}
