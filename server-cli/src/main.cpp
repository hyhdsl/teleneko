/**
 * @file main.cpp
 * @brief Entry point for the `teleneko` server operations & audit CLI binary.
 *
 * Applies Linux process hardening (core-dump suppression via `PR_SET_DUMPABLE`
 * and `RLIMIT_CORE=0`) prior to touching offline TAK private keys or database
 * credentials, then dispatches either to the interactive REPL (when invoked
 * with no arguments) or to one-shot `run_cli_argv()`.
 */

#include <iostream>

#include "cli_commands.hpp"
#include "interactive_shell_repl.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"

int main(int argc, char** argv) {
  // Apply Linux core-dump hardening before touching offline keys or sensitive data.
  (void)teleneko::server::hardening::apply_linux_process_hardening(false);

  // Detect interactive TTY & NO_COLOR to control ANSI tag formatting.
  const teleneko::cli::OutputStyle style{teleneko::cli::detect_ansi_enabled()};

  // No subcommand arguments -> launch interactive `teleneko> ` administrative REPL.
  if (argc <= 1) {
    return teleneko::cli::run_interactive_shell(std::cin, std::cout, std::cerr, style);
  }
  // Otherwise execute a single scripted subcommand invocation and return its CliExitCode.
  return teleneko::cli::run_cli_argv(argc, argv, style, std::cout, std::cerr);
}
