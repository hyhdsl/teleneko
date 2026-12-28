/**
 * @file interactive_shell_repl.cpp
 * @brief Implementation of the interactive `teleneko> ` REPL loop, tokenizer,
 *        and session-context flag injection.
 */

#include "interactive_shell_repl.hpp"

#include <string>
#include <vector>

namespace teleneko::cli {

namespace {

/**
 * @brief Splits a REPL input line on spaces/tabs while preserving double-quoted
 *        arguments as single tokens.
 */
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

/** @brief Returns `true` if `tokens` already contains `flag` or `flag=...`. */
bool has_flag(const std::vector<std::string>& tokens, const std::string& flag) {
  for (const auto& t : tokens) {
    if (t == flag || t.rfind(flag + "=", 0) == 0) {
      return true;
    }
  }
  return false;
}

/** @brief Prints the interactive command tree and REPL session built-ins. */
void print_repl_help(std::ostream& out) {
  out << "teleneko operations CLI command tree:\n"
      << "  Lifecycle:  init | backup | prune\n"
      << "  Users:      user create | user list | user info | user set-status | user reset-recovery-codes\n"
      << "  Devices:    device list | device revoke\n"
      << "  Chats (A):  chat create | chat info | chat members | chat add-member | chat kick | chat set-retention\n"
      << "  Policy:     policy show | policy set\n"
      << "  Audit:      audit list | audit verify-chain | audit decrypt (alias: audit-decrypt)\n"
      << "  REPL ctx:   use-db <path> | use-media <dir> | json on|off | status | help | exit\n";
}

}  // namespace

int run_interactive_shell(std::istream& in,
                          std::ostream& out,
                          std::ostream& err,
                          const OutputStyle& base_style) {
  // Mutable REPL session context persisted across commands until overwritten.
  std::string session_db;
  std::string session_media;
  OutputStyle session_style = base_style;

  std::string line;
  while (true) {
    if (session_style.enable_ansi) {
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
    // Handle REPL-local built-in commands before delegating to CLI11.
    if (tokens[0] == "exit" || tokens[0] == "quit") {
      break;
    }
    if (tokens[0] == "help") {
      print_repl_help(out);
      continue;
    }
    if (tokens[0] == "use-db" && tokens.size() >= 2) {
      session_db = tokens[1];
      out << session_style.ok_tag() << "Session DB set to " << session_db << "\n";
      continue;
    }
    if (tokens[0] == "use-media" && tokens.size() >= 2) {
      session_media = tokens[1];
      out << session_style.ok_tag() << "Session media root set to " << session_media << "\n";
      continue;
    }
    if (tokens[0] == "json" && tokens.size() >= 2) {
      session_style.json_output = (tokens[1] == "on" || tokens[1] == "true" || tokens[1] == "1");
      out << session_style.ok_tag() << "JSON output: " << (session_style.json_output ? "on" : "off") << "\n";
      continue;
    }
    if (tokens[0] == "status") {
      out << "db=" << (session_db.empty() ? "<unset>" : session_db)
          << " media=" << (session_media.empty() ? "<unset>" : session_media)
          << " json=" << (session_style.json_output ? "on" : "off") << "\n";
      continue;
    }

    // Synthesize an argv vector with session DB/media defaults injected unless
    // the user explicitly specified --db, --mysql-host, or --media-root.
    std::vector<std::string> argv_storage;
    argv_storage.reserve(tokens.size() + 6);
    argv_storage.emplace_back("teleneko");
    if (!session_db.empty() && !has_flag(tokens, "--db") && !has_flag(tokens, "--mysql-host")) {
      argv_storage.emplace_back("--db");
      argv_storage.emplace_back(session_db);
    }
    if (!session_media.empty() && !has_flag(tokens, "--media-root")) {
      argv_storage.emplace_back("--media-root");
      argv_storage.emplace_back(session_media);
    }
    for (auto& t : tokens) {
      argv_storage.push_back(std::move(t));
    }

    std::vector<const char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size());
    for (const auto& s : argv_storage) {
      argv_ptrs.push_back(s.c_str());
    }

    (void)run_cli_argv(static_cast<int>(argv_ptrs.size()), argv_ptrs.data(), session_style, out, err);
  }
  return 0;
}

}  // namespace teleneko::cli
