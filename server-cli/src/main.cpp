#include <iostream>

#include "cli_commands.hpp"
#include "interactive_shell_repl.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"

int main(int argc, char** argv) {
  // Apply Linux core-dump hardening before touching offline keys or sensitive data.
  (void)teleneko::server::hardening::apply_linux_process_hardening(false);

  const teleneko::cli::OutputStyle style{teleneko::cli::detect_ansi_enabled()};

  if (argc <= 1) {
    return teleneko::cli::run_interactive_shell(std::cin, std::cout, std::cerr, style);
  }
  return teleneko::cli::run_cli_argv(argc, argv, style, std::cout, std::cerr);
}
