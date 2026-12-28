/**
 * @file inline_media_fallback_renderer.hpp
 * @brief Multi-tier terminal graphics and ASCII fallback renderer for RAM-only
 *        RGBA8888 frames.
 *
 * Implements a strict zero-disk-footprint rendering pipeline: decoded Track A
 * and Track B media frames are encoded directly from RAM into terminal escape
 * sequences (Kitty Graphics, iTerm2 OSC 1337, Sixel, 24-bit half-block ANSI,
 * or monochrome ASCII art) without creating temporary files or invoking
 * external media viewers.
 */

#pragma once

#include <cstdint>
#include <string>

#include "teleneko/client/media/in_memory_media_decoder.hpp"
#include "terminal_capability_probe.hpp"

namespace teleneko::tui {

/**
 * @brief Renders a RAM-only RGBA frame into terminal escape sequences or ASCII
 *        art according to the probed TerminalGraphicsCapability.
 *
 * Security invariant: never touches the filesystem or spawns external viewers
 * (Track B compliant).
 */
class InlineMediaFallbackRenderer {
 public:
  /**
   * @brief Encodes an in-memory RGBA8888 frame for the requested terminal tier.
   *
   * Fallback hierarchy:
   * 1. `KittyGraphics` — APC `ESC_Ga=T,f=32,...` with Base64 RGBA payload.
   * 2. `ITerm2Inline` — OSC 1337 inline image escape sequence.
   * 3. `Sixel` — Monochrome/grayscale DCS `ESC P q` Sixel raster band.
   * 4. `HalfBlockTrueColor` — 24-bit ANSI foreground/background upper half-block (`▀`).
   * 5. `AsciiArt` — Monochrome luminance ramp (` .:-=+*#%@`).
   *
   * @param frame Decoded in-memory RGBA8888 image frame.
   * @param capability Selected terminal graphics capability tier.
   * @param max_cols Maximum horizontal column width for scaled/fallback tiers.
   * @return Terminal-ready string containing escape sequences or ASCII lines.
   */
  static std::string render_frame(const client::media::InMemoryRgbaFrame& frame,
                                  TerminalGraphicsCapability capability,
                                  uint32_t max_cols = 40);
};

}  // namespace teleneko::tui
