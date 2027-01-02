/**
 * @file interactive_shell_repl.hpp
 * @brief Interactive `teleneko> ` administrative REPL shell for `server-cli`.
 *
 * Maintains per-session context (`use-config`, `use-db`, `use-media`,
 * `use-totp-kek`, `use-operator`, `use-control-url`, `json on|off`) and
 * delegates command lines to `run_cli_argv()` so interactive and scripted
 * invocations share identical CLI11 parsing, `--operator-id` audit attribution,
 * optional online control-plane invalidation (`BD-1`), and Track A/B isolation.
 */

#pragma once

#include <istream>
#include <ostream>

#include "cli_commands.hpp"

namespace teleneko::cli {

/**
 * @brief Runs the interactive `teleneko> ` administrative shell until `exit`,
 *        `quit`, or EOF on `in`.
 *
 * Automatically suppresses ANSI escape codes when `style.enable_ansi` is false
 * (e.g., piped stdout or `NO_COLOR` set). Session-scoped defaults (`use-config`,
 * `use-db`, `use-media`, `use-totp-kek`, `use-operator`, `use-control-url`) are
 * automatically injected into delegated `run_cli_argv()` calls unless explicitly
 * overridden on the entered command line. Individual subcommand failures report
 * diagnostics to `err` without terminating the REPL loop.
 *
 * @param in Input stream supplying interactive commands (typically `std::cin`).
 * @param out Output stream for prompts and command results.
 * @param err Error stream for diagnostics.
 * @param style Base output style (ANSI and initial JSON mode).
 * @return Process exit code (`0` on normal REPL termination).
 */
int run_interactive_shell(std::istream& in,
                          std::ostream& out,
                          std::ostream& err,
                          const OutputStyle& style);

}  // namespace teleneko::cli
