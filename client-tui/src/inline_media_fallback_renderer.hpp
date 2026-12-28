#pragma once

#include <cstdint>
#include <string>

#include "teleneko/client/media/in_memory_media_decoder.hpp"
#include "terminal_capability_probe.hpp"

namespace teleneko::tui {

// Renders a RAM-only RGBA frame into terminal escape sequences or ASCII art
// according to the probed TerminalGraphicsCapability.
// Never touches the filesystem or spawns external viewers (Track B compliant).
class InlineMediaFallbackRenderer {
 public:
  static std::string render_frame(const client::media::InMemoryRgbaFrame& frame,
                                  TerminalGraphicsCapability capability,
                                  uint32_t max_cols = 40);
};

}  // namespace teleneko::tui
