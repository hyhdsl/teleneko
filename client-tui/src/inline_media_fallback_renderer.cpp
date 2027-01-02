/**
 * @file inline_media_fallback_renderer.cpp
 * @brief Implementation of InlineMediaFallbackRenderer across Kitty, iTerm2,
 *        Sixel, 24-bit half-block ANSI, and monochrome ASCII art tiers.
 *
 * Every tier operates strictly on the in-memory `InMemoryRgbaFrame` buffer via
 * nearest-neighbor downsampling or direct Base64 encoding, ensuring zero disk
 * I/O for Track B burn-after-read media compliance.
 */

#include "inline_media_fallback_renderer.hpp"

#include <algorithm>
#include <cstdio>
#include <span>

namespace teleneko::tui {

namespace {

/**
 * @brief Standard RFC 4648 Base64 encoder used for Kitty and iTerm2 inline
 *        graphics escape payloads.
 */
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

/**
 * @brief Computes approximate Rec. 601 perceived luminance in `[0, 255]`
 *        using integer fixed-point weights `(77*R + 150*G + 29*B) / 256`.
 */
uint8_t luminance(uint8_t r, uint8_t g, uint8_t b) noexcept {
  return static_cast<uint8_t>((77U * r + 150U * g + 29U * b) >> 8U);
}

}  // namespace

std::string InlineMediaFallbackRenderer::render_frame(
    const client::media::InMemoryRgbaFrame& frame,
    TerminalGraphicsCapability capability,
    uint32_t max_cols) {
  // Gracefully handle empty or wiped frames (e.g., post-burn Track B media).
  if (frame.width == 0 || frame.height == 0 || frame.rgba_pixels.empty()) {
    return "[empty media frame]\n";
  }

  // Tier 1: Kitty Graphics Protocol (transmit and display 32-bit RGBA directly).
  if (capability == TerminalGraphicsCapability::KittyGraphics) {
    const std::string b64 = base64_encode(frame.rgba_pixels.span());
    return "\x1b_Ga=T,f=32,s=" + std::to_string(frame.width) +
           ",v=" + std::to_string(frame.height) + ";" + b64 + "\x1b\\\n";
  }

  // Tier 2: iTerm2 / WezTerm OSC 1337 inline file protocol.
  if (capability == TerminalGraphicsCapability::ITerm2Inline) {
    const std::string b64 = base64_encode(frame.rgba_pixels.span());
    return "\x1b]1337;File=inline=1;width=" + std::to_string(std::min(frame.width, max_cols)) +
           "px:" + b64 + "\x07\n";
  }

  // Tier 3: Sixel DCS monochrome/grayscale preview band.
  // Declares color registers #0 (black) and #1 (white), then emits a single
  // 6-pixel-tall horizontal preview strip ('~' = all 6 bits lit, '?' = 0 bits).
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
    // Terminate the DCS sequence with ST (ESC \) followed by a newline.
    out.append("\x1b\\\n");
    return out;
  }

  // Compute aspect-preserving target character grid dimensions for cell-based tiers,
  // clamping both dimensions to at least 1 so narrow/short images never divide by zero.
  const uint32_t cols = std::max<uint32_t>(1U, std::min(frame.width, max_cols));
  const uint32_t rows = std::max<uint32_t>(1U, (frame.height * cols) / std::max<uint32_t>(1U, frame.width));

  // Tier 4: 24-bit TrueColor ANSI upper half-block (U+2580), packing two vertical
  // pixels per character cell (foreground = top pixel, background = bottom pixel).
  if (capability == TerminalGraphicsCapability::HalfBlockTrueColor) {
    std::string out;
    const uint8_t* px = frame.rgba_pixels.data();
    for (uint32_t y = 0; y < rows; y += 2) {
      // Sample consecutive vertical rows (clamping odd final row to frame.height - 1).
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
      // Reset SGR attributes at every row boundary to prevent background bleed.
      out.append("\x1b[0m\n");
    }
    return out;
  }

  // Tier 5: Monochrome ASCII art fallback mapped across a 10-step luminance ramp
  // (darkest ' ' at index 0 through brightest '@' at index 9).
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
