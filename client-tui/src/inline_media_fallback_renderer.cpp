#include "inline_media_fallback_renderer.hpp"

#include <algorithm>
#include <cstdio>
#include <span>

namespace teleneko::tui {

namespace {

std::string base64_encode(std::span<const uint8_t> data) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  for (size_t i = 0; i < data.size(); i += 3) {
    const uint32_t b0 = data[i];
    const uint32_t b1 = (i + 1 < data.size()) ? data[i + 1] : 0U;
    const uint32_t b2 = (i + 2 < data.size()) ? data[i + 2] : 0U;
    const uint32_t triple = (b0 << 16U) | (b1 << 8U) | b2;
    out.push_back(kTable[(triple >> 18U) & 0x3FU]);
    out.push_back(kTable[(triple >> 12U) & 0x3FU]);
    out.push_back((i + 1 < data.size()) ? kTable[(triple >> 6U) & 0x3FU] : '=');
    out.push_back((i + 2 < data.size()) ? kTable[triple & 0x3FU] : '=');
  }
  return out;
}

uint8_t luminance(uint8_t r, uint8_t g, uint8_t b) noexcept {
  return static_cast<uint8_t>((77U * r + 150U * g + 29U * b) >> 8U);
}

}  // namespace

std::string InlineMediaFallbackRenderer::render_frame(
    const client::media::InMemoryRgbaFrame& frame,
    TerminalGraphicsCapability capability,
    uint32_t max_cols) {
  if (frame.width == 0 || frame.height == 0 || frame.rgba_pixels.empty()) {
    return "[empty media frame]\n";
  }

  if (capability == TerminalGraphicsCapability::KittyGraphics) {
    const std::string b64 = base64_encode(frame.rgba_pixels.span());
    return "\x1b_Ga=T,f=32,s=" + std::to_string(frame.width) +
           ",v=" + std::to_string(frame.height) + ";" + b64 + "\x1b\\\n";
  }

  if (capability == TerminalGraphicsCapability::ITerm2Inline) {
    const std::string b64 = base64_encode(frame.rgba_pixels.span());
    return "\x1b]1337;File=inline=1;width=" + std::to_string(std::min(frame.width, max_cols)) +
           "px:" + b64 + "\x07\n";
  }

  if (capability == TerminalGraphicsCapability::Sixel) {
    // Minimal Sixel monochrome/grayscale preview header + raster band
    std::string out = "\x1bPq#0;2;0;0;0#1;2;100;100;100#1";
    const uint32_t cols = std::min(frame.width, max_cols);
    for (uint32_t x = 0; x < cols; ++x) {
      const uint32_t sx = (x * frame.width) / cols;
      const size_t idx = static_cast<size_t>(sx) * 4U;
      const uint8_t l = luminance(frame.rgba_pixels.data()[idx],
                                  frame.rgba_pixels.data()[idx + 1],
                                  frame.rgba_pixels.data()[idx + 2]);
      out.push_back(l > 127 ? '~' : '?');
    }
    out.append("\x1b\\\n");
    return out;
  }

  const uint32_t cols = std::max<uint32_t>(1U, std::min(frame.width, max_cols));
  const uint32_t rows = std::max<uint32_t>(1U, (frame.height * cols) / std::max<uint32_t>(1U, frame.width));

  if (capability == TerminalGraphicsCapability::HalfBlockTrueColor) {
    std::string out;
    const uint8_t* px = frame.rgba_pixels.data();
    for (uint32_t y = 0; y < rows; y += 2) {
      const uint32_t sy0 = std::min(frame.height - 1, (y * frame.height) / rows);
      const uint32_t sy1 = std::min(frame.height - 1, ((y + 1) * frame.height) / rows);
      for (uint32_t x = 0; x < cols; ++x) {
        const uint32_t sx = (x * frame.width) / cols;
        const size_t i0 = (static_cast<size_t>(sy0) * frame.width + sx) * 4U;
        const size_t i1 = (static_cast<size_t>(sy1) * frame.width + sx) * 4U;
        char seq[64];
        std::snprintf(seq, sizeof(seq), "\x1b[38;2;%u;%u;%um\x1b[48;2;%u;%u;%um\xe2\x96\x80",
                      px[i0], px[i0 + 1], px[i0 + 2], px[i1], px[i1 + 1], px[i1 + 2]);
        out.append(seq);
      }
      out.append("\x1b[0m\n");
    }
    return out;
  }

  // AsciiArt fallback
  static constexpr char kRamp[] = " .:-=+*#%@";
  std::string out;
  const uint8_t* px = frame.rgba_pixels.data();
  for (uint32_t y = 0; y < rows; ++y) {
    const uint32_t sy = (y * frame.height) / rows;
    for (uint32_t x = 0; x < cols; ++x) {
      const uint32_t sx = (x * frame.width) / cols;
      const size_t idx = (static_cast<size_t>(sy) * frame.width + sx) * 4U;
      const uint8_t l = luminance(px[idx], px[idx + 1], px[idx + 2]);
      const size_t ramp_idx = (static_cast<size_t>(l) * 9U) / 255U;
      out.push_back(kRamp[ramp_idx]);
    }
    out.push_back('\n');
  }
  return out;
}

}  // namespace teleneko::tui
