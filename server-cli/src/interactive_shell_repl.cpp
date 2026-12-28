#include "interactive_shell_repl.hpp"

#include <sstream>
#include <string>
#include <vector>

namespace teleneko::cli {

namespace {

std::vector<std::string> split_shell_tokens(const std::string& line) {
  std::vector<std::string> tokens;
  std::string current;
  bool in_quotes = false;
  for (char c : line) {
    if (c == '"') {
      in_quotes = !in_quotes;
      continue;
    }
    if (!in_quotes && (c == ' ' || c == '\t')) {
      if (!current.empty()) {
        tokens.push_back(std::move(current));
        current.clear();
      }
    } else {
      current.push_back(c);
    }
  }
  if (!current.empty()) {
    tokens.push_back(std::move(current));
  }
  return tokens;
}

}  // namespace

int run_interactive_shell(std::istream& in,
                          std::ostream& out,
                          std::ostream& err,
                          const OutputStyle& style) {
  std::string line;
  while (true) {
    if (style.enable_ansi) {
      out << "\x1b[36mteleneko>\x1b[0m ";
    } else {
      out << "teleneko> ";
    }
    out.flush();

    if (!std::getline(in, line)) {
      break;
    }

    auto tokens = split_shell_tokens(line);
    if (tokens.empty()) {
      continue;
    }
    if (tokens[0] == "exit" || tokens[0] == "quit") {
      break;
    }
    if (tokens[0] == "help") {
      out << "Available commands: init, backup, prune, audit-decrypt, help, exit\n";
      continue;
    }

    std::vector<std::string> argv_storage;
    argv_storage.reserve(tokens.size() + 1);
    argv_storage.emplace_back("teleneko");
    for (auto& t : tokens) {
      argv_storage.push_back(std::move(t));
    }

    std::vector<const char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size());
    for (const auto& s : argv_storage) {
      argv_ptrs.push_back(s.c_str());
    }

    (void)run_cli_argv(static_cast<int>(argv_ptrs.size()), argv_ptrs.data(), style, out, err);
  }
  return 0;
}

}  // namespace teleneko::cli
