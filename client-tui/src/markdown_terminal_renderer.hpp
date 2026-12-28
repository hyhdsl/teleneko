#pragma once

#include <string>
#include <string_view>

namespace teleneko::tui {

// Renders Markdown chat messages (headings, bold, inline code, fenced code blocks,
// blockquotes, bullet lists) for terminal display, with optional ANSI styling.
class MarkdownTerminalRenderer {
 public:
  static std::string render(std::string_view markdown, bool enable_ansi = true);
};

}  // namespace teleneko::tui
