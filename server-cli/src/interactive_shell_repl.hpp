#pragma once

#include <istream>
#include <ostream>

#include "cli_commands.hpp"

namespace teleneko::cli {

// Runs the interactive "teleneko> " administrative shell until "exit"/"quit" or EOF.
// Automatically suppresses ANSI escape codes when stdout is piped / non-TTY.
int run_interactive_shell(std::istream& in,
                          std::ostream& out,
                          std::ostream& err,
                          const OutputStyle& style);

}  // namespace teleneko::cli
