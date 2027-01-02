/**
 * @file markdown_terminal_renderer.cpp
 * @brief Implementation of MarkdownTerminalRenderer inline (`**bold**`,
 *        `` `code` ``) and block-level (code fences, headings, blockquotes,
 *        bullet lists) terminal formatting.
 */

#include "markdown_terminal_renderer.hpp"

#include <sstream>

namespace teleneko::tui {

namespace {

/**
 * @brief Processes inline Markdown spans (`**bold**` and `` `code` ``) on a
 *        single line, closing any unterminated ANSI SGR state at line end.
 */
std::string render_inline(std::string_view line, bool ansi) {
  std::string out;
  out.reserve(line.size() + 16);
  bool in_bold = false;
  bool in_code = false;

  for (size_t i = 0; i < line.size();) {
    // Toggle bold (**...**) only outside inline code spans.
    if (!in_code && i + 1 < line.size() && line[i] == '*' && line[i + 1] == '*') {
      in_bold = !in_bold;
      if (ansi) {
        out.append(in_bold ? "\x1b[1m" : "\x1b[22m");
      }
      i += 2;
      continue;
    }
    // Toggle inline code (`...`) with yellow foreground when ANSI is enabled.
    if (line[i] == '`') {
      in_code = !in_code;
      if (ansi) {
        out.append(in_code ? "\x1b[33m" : "\x1b[39m");
      }
      ++i;
      continue;
    }
    out.push_back(line[i++]);
  }
  // Reset terminal attributes if the message left bold or code unclosed.
  if (ansi && (in_bold || in_code)) {
    out.append("\x1b[0m");
  }
  return out;
}

}  // namespace

std::string MarkdownTerminalRenderer::render(std::string_view markdown, bool enable_ansi) {
  std::istringstream iss{std::string(markdown)};
  std::ostringstream oss;
  std::string line;
  bool in_fence = false;

  while (std::getline(iss, line)) {
    // Toggle fenced code block state on triple-backtick delimiters.
    // Inline Markdown parsing is suspended while inside a fence.
    if (line.rfind("```", 0) == 0) {
      in_fence = !in_fence;
      if (enable_ansi) {
        oss << (in_fence ? "\x1b[90m--- code ---\x1b[0m\n" : "\x1b[90m------------\x1b[0m\n");
      } else {
        oss << (in_fence ? "--- code ---\n" : "------------\n");
      }
      continue;
    }

    // Inside a code fence, emit lines verbatim with two-space indentation and cyan tint.
    if (in_fence) {
      if (enable_ansi) {
        oss << "  \x1b[36m" << line << "\x1b[0m\n";
      } else {
        oss << "  " << line << "\n";
      }
      continue;
    }

    // Block-level dispatch:
    // - Headings (# / ##): rendered bold magenta without the Markdown prefix.
    // - Blockquotes (> ): prefixed with a dim vertical bar + inline formatting.
    // - Bullet items (- / * ): normalized to an indented bullet + inline formatting.
    // - Paragraphs: passed directly to inline span processing.
    if (line.rfind("# ", 0) == 0 || line.rfind("## ", 0) == 0) {
      const size_t pos = line.find(' ');
      const std::string_view heading = std::string_view(line).substr(pos + 1);
      if (enable_ansi) {
        oss << "\x1b[1;35m" << heading << "\x1b[0m\n";
      } else {
        oss << heading << "\n";
      }
    } else if (line.rfind("> ", 0) == 0) {
      const std::string_view quote = std::string_view(line).substr(2);
      if (enable_ansi) {
        oss << "\x1b[90m│ \x1b[0m" << render_inline(quote, true) << "\n";
      } else {
        oss << "| " << render_inline(quote, false) << "\n";
      }
    } else if (line.rfind("- ", 0) == 0 || line.rfind("* ", 0) == 0) {
      const std::string_view item = std::string_view(line).substr(2);
      oss << "  • " << render_inline(item, enable_ansi) << "\n";
    } else {
      oss << render_inline(line, enable_ansi) << "\n";
    }
  }
  return oss.str();
}

}  // namespace teleneko::tui
