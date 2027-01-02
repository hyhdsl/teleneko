/**
 * @file main.cpp
 * @brief Entry point for the `teleneko-tui` terminal client binary.
 *
 * Startup sequence:
 * 1. Configure cross-platform UTF-8 code pages and ANSI virtual terminal
 *    processing before emitting any styled or Unicode output.
 * 2. Snapshot terminal environment variables and classify the best supported
 *    inline media rendering tier (Kitty / iTerm2 / Sixel / half-block / ASCII).
 * 3. Handle `--probe-capabilities` diagnostic mode (reporting both the graphics
 *    tier and compile-time FTXUI availability via `TELENEKO_HAS_FTXUI`), or
 *    render the Track A / Track B startup banner via `MarkdownTerminalRenderer`
 *    while honoring `NO_COLOR`.
 */

#include <iostream>
#include <string>
#include <string_view>

#include "inline_media_fallback_renderer.hpp"
#include "markdown_terminal_renderer.hpp"
#include "terminal_capability_probe.hpp"

int main(int argc, char** argv) {
  // Enable UTF-8 and ANSI escape processing on Windows/POSIX consoles prior to output.
  (void)teleneko::tui::initialize_terminal_utf8_and_ansi();

  // Probe terminal environment once at startup to choose graphics & color behavior.
  const auto env = teleneko::tui::read_terminal_environment();
  const auto cap = teleneko::tui::probe_graphics_capability(env);

  // Diagnostic flag used by scripts/tests to inspect the resolved graphics tier
  // and whether the binary was linked against FTXUI (TELENEKO_HAS_FTXUI).
  if (argc > 1 && std::string_view(argv[1]) == "--probe-capabilities") {
    std::cout << "teleneko-tui graphics capability: " << teleneko::tui::capability_name(cap)
              << "\n";
#if defined(TELENEKO_HAS_FTXUI)
    std::cout << "teleneko-tui ftxui: enabled\n";
#else
    std::cout << "teleneko-tui ftxui: disabled\n";
#endif
    return 0;
  }

  // Render the TUI client banner with ANSI styling disabled when NO_COLOR is set.
  std::cout << teleneko::tui::MarkdownTerminalRenderer::render(
      "# teleneko TUI Client\n"
      "- Graphics tier: `" + std::string(teleneko::tui::capability_name(cap)) + "`\n"
      "- Track A (`c_<uuidv7>`): persistent governed chat\n"
      "- Track B (`s_<uuidv7>`): **RAM-only** burn-after-read secret chat\n",
      !env.no_color);
  return 0;
}
