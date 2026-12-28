#pragma once

#include <string>
#include <string_view>

namespace teleneko::tui {

enum class TerminalGraphicsCapability {
  KittyGraphics,      // Kitty / Ghostty / WezTerm Kitty protocol
  ITerm2Inline,       // iTerm2 / WezTerm OSC 1337 inline image
  Sixel,              // Sixel-capable terminal (xterm/mlterm/foot/Windows Terminal)
  HalfBlockTrueColor, // 24-bit ANSI upper/lower half-block pixels
  AsciiArt,           // Monochrome / basic ASCII fallback
};

struct TerminalEnvironmentSnapshot {
  std::string term;
  std::string term_program;
  std::string colorterm;
  std::string kitty_window_id;
  std::string wt_session;
  std::string sixel_support;
  bool no_color = false;
};

// Probes current process environment variables.
TerminalEnvironmentSnapshot read_terminal_environment();

// Deterministically selects the best inline media rendering tier for the given terminal snapshot.
TerminalGraphicsCapability probe_graphics_capability(const TerminalEnvironmentSnapshot& env) noexcept;

std::string_view capability_name(TerminalGraphicsCapability cap) noexcept;

}  // namespace teleneko::tui
