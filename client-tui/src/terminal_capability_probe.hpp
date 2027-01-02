/**
 * @file terminal_capability_probe.hpp
 * @brief Deterministic terminal graphics capability detection from environment
 *        variables (`TERM`, `TERM_PROGRAM`, `COLORTERM`, `NO_COLOR`, etc.) and
 *        cross-platform UTF-8 / ANSI console initialization.
 *
 * Architectural role:
 * - Decouples raw process environment reads (`read_terminal_environment()`)
 *   from pure capability classification (`probe_graphics_capability()`), so
 *   inline media rendering fallback behavior can be deterministically verified
 *   in headless unit tests without mutating global environment variables.
 *
 * Thread safety:
 * - `probe_graphics_capability()` and `capability_name()` are pure, stateless,
 *   `noexcept` functions safe to call concurrently from any thread.
 * - `read_terminal_environment()` calls `std::getenv()`, and
 *   `initialize_terminal_utf8_and_ansi()` mutates process-wide console/locale
 *   state; invoke both during single-threaded startup before spawning workers.
 */

#pragma once

#include <string>
#include <string_view>

namespace teleneko::tui {

/**
 * @brief Ordered inline media rendering tiers supported by the TUI client,
 *        from highest-fidelity graphics protocols down to universal ASCII art.
 */
enum class TerminalGraphicsCapability {
  KittyGraphics,      ///< Kitty / Ghostty / WezTerm Kitty graphics protocol.
  ITerm2Inline,       ///< iTerm2 / WezTerm OSC 1337 inline image protocol.
  Sixel,              ///< Sixel-capable terminal (xterm/mlterm/foot/Windows Terminal).
  HalfBlockTrueColor, ///< 24-bit ANSI upper/lower half-block pixel rendering.
  AsciiArt,           ///< Monochrome / basic ASCII luminance fallback.
};

/**
 * @brief Captured snapshot of relevant terminal environment variables, enabling
 *        pure, deterministic unit testing of probe_graphics_capability().
 */
struct TerminalEnvironmentSnapshot {
  std::string term;            ///< Value of `TERM`.
  std::string term_program;    ///< Value of `TERM_PROGRAM`.
  std::string colorterm;       ///< Value of `COLORTERM` (e.g., `truecolor`, `24bit`).
  std::string kitty_window_id; ///< Value of `KITTY_WINDOW_ID`.
  std::string wt_session;      ///< Value of `WT_SESSION` (Windows Terminal).
  std::string sixel_support;   ///< Value of `TELENEKO_SIXEL` explicit override (`"1"`).
  bool no_color = false;       ///< `true` when `NO_COLOR` is present in the environment.
};

/**
 * @brief Probes the current process environment variables into a snapshot.
 * @return Populated TerminalEnvironmentSnapshot.
 */
TerminalEnvironmentSnapshot read_terminal_environment();

/**
 * @brief Deterministically selects the best inline media rendering tier for the
 *        given terminal environment snapshot.
 *
 * Priority order: `NO_COLOR` -> `AsciiArt`; Kitty/Ghostty -> `KittyGraphics`;
 * iTerm2/WezTerm -> `ITerm2Inline`; Sixel/foot/mlterm -> `Sixel`;
 * TrueColor/Windows Terminal/256color -> `HalfBlockTrueColor`; else `AsciiArt`.
 *
 * @param env Captured terminal environment snapshot.
 * @return Selected TerminalGraphicsCapability tier.
 */
TerminalGraphicsCapability probe_graphics_capability(const TerminalEnvironmentSnapshot& env) noexcept;

/**
 * @brief Returns a canonical kebab-case name for a TerminalGraphicsCapability.
 * @param cap Capability enum value.
 * @return Static string view (e.g., `"kitty-graphics"`, `"ascii-art"`).
 */
std::string_view capability_name(TerminalGraphicsCapability cap) noexcept;

/**
 * @brief Initializes the host terminal for UTF-8 I/O and ANSI virtual terminal escape sequences.
 *
 * On Windows, switches both console input and output code pages to UTF-8 (`CP_UTF8`) and enables
 * `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on `STD_OUTPUT_HANDLE` when attached to a console.
 * On POSIX/Linux, initializes the process locale from the environment (`LC_ALL=""`) so multi-byte
 * UTF-8 and CJK/Emoji glyphs measure and render consistently.
 *
 * @return `true` if initialization succeeded (or no console handle was attached in headless mode).
 */
bool initialize_terminal_utf8_and_ansi() noexcept;

}  // namespace teleneko::tui
