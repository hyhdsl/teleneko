#include <iostream>
#include <string>
#include <string_view>

#include "inline_media_fallback_renderer.hpp"
#include "markdown_terminal_renderer.hpp"
#include "terminal_capability_probe.hpp"

int main(int argc, char** argv) {
  const auto env = teleneko::tui::read_terminal_environment();
  const auto cap = teleneko::tui::probe_graphics_capability(env);

  if (argc > 1 && std::string_view(argv[1]) == "--probe-capabilities") {
    std::cout << "teleneko-tui graphics capability: " << teleneko::tui::capability_name(cap)
              << "\n";
    return 0;
  }

  std::cout << teleneko::tui::MarkdownTerminalRenderer::render(
      "# teleneko TUI Client\n"
      "- Graphics tier: `" + std::string(teleneko::tui::capability_name(cap)) + "`\n"
      "- Track A (`c_<uuidv7>`): persistent governed chat\n"
      "- Track B (`s_<uuidv7>`): **RAM-only** burn-after-read secret chat\n",
      !env.no_color);
  return 0;
}
