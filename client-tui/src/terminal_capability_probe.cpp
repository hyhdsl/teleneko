/**
 * @file terminal_capability_probe.cpp
 * @brief Implementation of terminal environment snapshotting, deterministic
 *        graphics tier selection (Kitty / iTerm2 / Sixel -> 24-bit half-block
 *        ANSI -> ASCII fallback), and cross-platform UTF-8/ANSI setup.
 */

#include "terminal_capability_probe.hpp"

#include <clocale>
#include <cstdlib>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace teleneko::tui {

namespace {

/** @brief Null-safe wrapper around `std::getenv()` returning an empty string if unset. */
std::string get_env_str(const char* name) {
  const char* v = std::getenv(name);
  return v != nullptr ? std::string(v) : std::string{};
}

}  // namespace

TerminalEnvironmentSnapshot read_terminal_environment() {
  TerminalEnvironmentSnapshot snap;
  snap.term = get_env_str("TERM");
  snap.term_program = get_env_str("TERM_PROGRAM");
  snap.colorterm = get_env_str("COLORTERM");
  snap.kitty_window_id = get_env_str("KITTY_WINDOW_ID");
  snap.wt_session = get_env_str("WT_SESSION");
  snap.sixel_support = get_env_str("TELENEKO_SIXEL");
  // Per no-color.org convention, mere presence of NO_COLOR disables ANSI/color output.
  snap.no_color = (std::getenv("NO_COLOR") != nullptr);
  return snap;
}

TerminalGraphicsCapability probe_graphics_capability(
    const TerminalEnvironmentSnapshot& env) noexcept {
  // Respect NO_COLOR unconditionally by downgrading to monochrome ASCII art.
  if (env.no_color) {
    return TerminalGraphicsCapability::AsciiArt;
  }
  // Prefer native Kitty Graphics protocol when running under Kitty or Ghostty.
  if (!env.kitty_window_id.empty() || env.term.find("kitty") != std::string::npos ||
      env.term_program == "ghostty") {
    return TerminalGraphicsCapability::KittyGraphics;
  }
  // Fall back to OSC 1337 inline images for iTerm2 and WezTerm.
  if (env.term_program == "iTerm.app" || env.term_program == "WezTerm") {
    return TerminalGraphicsCapability::ITerm2Inline;
  }
  // Detect Sixel via explicit opt-in env var or known Sixel-capable terminals.
  if (env.sixel_support == "1" || env.term.find("sixel") != std::string::npos ||
      env.term == "foot" || env.term == "mlterm") {
    return TerminalGraphicsCapability::Sixel;
  }
  // Use 24-bit half-block rendering on TrueColor, Windows Terminal, or 256-color terms.
  if (env.colorterm == "truecolor" || env.colorterm == "24bit" || !env.wt_session.empty() ||
      env.term.find("256color") != std::string::npos) {
    return TerminalGraphicsCapability::HalfBlockTrueColor;
  }
  return TerminalGraphicsCapability::AsciiArt;
}

std::string_view capability_name(TerminalGraphicsCapability cap) noexcept {
  switch (cap) {
    case TerminalGraphicsCapability::KittyGraphics: return "kitty-graphics";
    case TerminalGraphicsCapability::ITerm2Inline: return "iterm2-inline";
    case TerminalGraphicsCapability::Sixel: return "sixel";
    case TerminalGraphicsCapability::HalfBlockTrueColor: return "half-block-truecolor";
    case TerminalGraphicsCapability::AsciiArt: return "ascii-art";
  }
  return "unknown";
}

bool initialize_terminal_utf8_and_ansi() noexcept {
#if defined(_WIN32)
  // Force UTF-8 code pages on both console output and input so box-drawing
  // glyphs, half-blocks, and international chat text render without mojibake.
  (void)SetConsoleOutputCP(CP_UTF8);
  (void)SetConsoleCP(CP_UTF8);
  // Enable VT100/ANSI escape processing on modern Windows consoles; ignore
  // non-console handles (e.g., redirected pipes or CI test runners).
  HANDLE stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
  if (stdout_handle != INVALID_HANDLE_VALUE && stdout_handle != nullptr) {
    DWORD mode = 0;
    if (GetConsoleMode(stdout_handle, &mode) != 0) {
      mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
      (void)SetConsoleMode(stdout_handle, mode);
    }
  }
  return true;
#else
  // Adopt the user's POSIX locale (typically *.UTF-8) so wcwidth/wide-char
  // handling aligns with the terminal emulator's glyph width calculations.
  (void)std::setlocale(LC_ALL, "");
  return true;
#endif
}

}  // namespace teleneko::tui
