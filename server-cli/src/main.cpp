/**
 * @file main.cpp
 * @brief Entry point for the `teleneko` server operations & audit CLI binary.
 *
 * Startup lifecycle:
 * 1. Applies Linux process hardening (`PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`)
 *    before touching offline TAK private keys, TOTP KEKs, or DB credentials.
 *    Seccomp is intentionally left disabled (`false`) because the CLI reads
 *    and writes operator-specified filesystem paths (backups, key containers,
 *    SQLite databases).
 * 2. Probes `stdout` TTY state and `NO_COLOR` to disable ANSI color escape
 *    sequences automatically when output is piped or redirected.
 * 3. Launches the interactive `teleneko> ` REPL when invoked with no arguments,
 *    or executes a single scripted subcommand via `run_cli_argv()` and returns
 *    its `CliExitCode` integer value to the OS.
 */

#include <iostream>

#include "cli_commands.hpp"
#include "interactive_shell_repl.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"

int main(int argc, char** argv) {
  // Apply Linux core-dump suppression before touching offline keys or sensitive data.
  // Passing `false` skips daemon seccomp sandboxing so arbitrary backup/key paths work.
  (void)teleneko::server::hardening::apply_linux_process_hardening(false);

  // Detect interactive TTY & NO_COLOR to strip ANSI SGR tags on pipes/CI logs.
  const teleneko::cli::OutputStyle style{teleneko::cli::detect_ansi_enabled()};

  // No subcommand arguments -> launch interactive `teleneko> ` administrative REPL.
  if (argc <= 1) {
    return teleneko::cli::run_interactive_shell(std::cin, std::cout, std::cerr, style);
  }
  // Otherwise execute a single scripted subcommand invocation and return its CliExitCode
  // (0 = Ok, 1 = RuntimeError, 2 = InvalidArguments, 3 = PolicyOrTrackViolation).
  return teleneko::cli::run_cli_argv(argc, argv, style, std::cout, std::cerr);
}
