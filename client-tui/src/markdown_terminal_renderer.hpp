/**
 * @file markdown_terminal_renderer.hpp
 * @brief Lightweight Markdown-to-ANSI renderer for TUI chat transcripts.
 */

#pragma once

#include <string>
#include <string_view>

namespace teleneko::tui {

/**
 * @brief Renders Markdown chat messages (headings, bold, inline code, fenced
 *        code blocks, blockquotes, and bullet lists) for terminal display,
 *        with optional ANSI SGR styling.
 */
class MarkdownTerminalRenderer {
 public:
  /**
   * @brief Converts a Markdown string into terminal-formatted lines.
   *
   * @param markdown Input UTF-8 Markdown text.
   * @param enable_ansi When `true`, emits ANSI color/weight escape sequences;
   *                    when `false` (e.g., `NO_COLOR`), emits plain ASCII/UTF-8.
   * @return Rendered multi-line string suitable for terminal stdout.
   */
  static std::string render(std::string_view markdown, bool enable_ansi = true);
};

}  // namespace teleneko::tui
