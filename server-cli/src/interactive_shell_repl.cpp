/**
 * @file interactive_shell_repl.cpp
 * @brief Implementation of the interactive `teleneko> ` REPL loop, shell
 *        tokenizer (single/double quotes & backslash escapes), and session
 *        context flag injection.
 */

#include "interactive_shell_repl.hpp"

#include <string>
#include <vector>

namespace teleneko::cli {

namespace {

/**
 * @brief Splits a REPL input line on ASCII spaces/tabs/CR while supporting
 *        POSIX-like single quotes (verbatim), double quotes (unescaping `\"`,
 *        `\\`, `\n`, `\t`), and unquoted backslash escapes.
 *
 * Tracks `token_started` separately from `current.empty()` so intentional empty
 * quoted arguments (`""` or `''`) are preserved as empty tokens rather than
 * silently dropped.
 */
std::vector<std::string> split_shell_tokens(const std::string& line) {
  std::vector<std::string> tokens;
  std::string current;
  bool in_double_quotes = false;
  bool in_single_quotes = false;
  bool token_started = false;

  for (size_t i = 0; i < line.size(); ++i) {
    const char c = line[i];
    if (in_single_quotes) {
      // Inside single quotes, every character is literal until the closing `'`.
      if (c == '\'') {
        in_single_quotes = false;
      } else {
        current.push_back(c);
      }
      continue;
    }
    if (in_double_quotes) {
      // Inside double quotes, interpret common backslash escapes while leaving
      // unrecognized escape sequences intact for literal paths/regexes.
      if (c == '\\' && i + 1 < line.size()) {
        const char next = line[i + 1];
        if (next == '"' || next == '\\') {
          current.push_back(next);
          ++i;
          continue;
        }
        if (next == 'n') {
          current.push_back('\n');
          ++i;
          continue;
        }
        if (next == 't') {
          current.push_back('\t');
          ++i;
          continue;
        }
      }
      if (c == '"') {
        in_double_quotes = false;
      } else {
        current.push_back(c);
      }
      continue;
    }

    // Outside quotes: backslash escapes the immediately following character.
    if (c == '\\' && i + 1 < line.size()) {
      token_started = true;
      current.push_back(line[++i]);
      continue;
    }
    if (c == '"') {
      token_started = true;
      in_double_quotes = true;
      continue;
    }
    if (c == '\'') {
      token_started = true;
      in_single_quotes = true;
      continue;
    }
    // Delimit tokens on whitespace; ignore trailing `\r` from CRLF pipes.
    if (c == ' ' || c == '\t' || c == '\r') {
      if (token_started) {
        tokens.push_back(std::move(current));
        current.clear();
        token_started = false;
      }
      continue;
    }
    token_started = true;
    current.push_back(c);
  }
  if (token_started) {
    tokens.push_back(std::move(current));
  }
  return tokens;
}

/**
 * @brief Returns `true` if `tokens` already supplies `flag` (either as a
 *        standalone `--flag` token or inline `--flag=value`), preventing
 *        session-default injection from shadowing an explicit per-command flag.
 */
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
      << "  Lifecycle:  init | backup | restore | doctor | prune | version\n"
      << "  Keys:       keys export-encrypted | keys import-encrypted\n"
      << "  Users:      user create | user list | user info | user set-status | user set-dm-policy\n"
      << "              user reset-password | user reset-recovery-codes\n"
      << "              user totp-disable | user totp-rotate-kek | user gpg list | user gpg revoke\n"
      << "  Devices:    device list | device revoke | device revoke-all\n"
      << "  Guests:     guest list | guest revoke | guest prune\n"
      << "  Chats (A):  chat create | chat list | chat info | chat members | chat add-member\n"
      << "              chat kick | chat set-role | chat rename | chat transfer-owner | chat mute-member\n"
      << "              chat policy show | chat policy set | chat archive | chat unarchive | chat purge\n"
      << "  Policy:     policy show | policy set\n"
      << "  Audit:      audit list | audit verify-chain | audit prune-retained\n"
      << "              audit keygen | audit derive-subkey | audit policy show | audit policy set\n"
      << "              audit decrypt | audit decrypt-share | audit combine-shares\n"
      << "  Invites:    invite create | invite list | invite revoke\n"
      << "  REPL ctx:   use-config <toml> | use-db <path> | use-media <dir> | use-totp-kek <file>\n"
      << "              use-operator <id> | use-control-url <url> | json on|off | status | help | exit\n";
}

}  // namespace

int run_interactive_shell(std::istream& in,
                          std::ostream& out,
                          std::ostream& err,
                          const OutputStyle& base_style) {
  // Mutable REPL session context persisted across commands until overwritten.
  std::string session_config;
  std::string session_db;
  std::string session_media;
  std::string session_totp_kek;
  std::string session_operator;
  std::string session_control_url;
  OutputStyle session_style = base_style;

  std::string line;
  while (true) {
    // Render cyan prompt only on interactive TTYs; emit plain ASCII on pipes/NO_COLOR.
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
    // Handle REPL-local built-in commands (context switching, formatting, help)
    // before delegating to the unified CLI11 argv dispatcher.
    if (tokens[0] == "exit" || tokens[0] == "quit") {
      break;
    }
    if (tokens[0] == "help") {
      print_repl_help(out);
      continue;
    }
    // Session context switchers (`use-*`) mutate only in-memory REPL defaults.
    if (tokens[0] == "use-config" && tokens.size() >= 2) {
      session_config = tokens[1];
      out << session_style.ok_tag() << "Session config set to " << session_config << "\n";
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
    if (tokens[0] == "use-totp-kek" && tokens.size() >= 2) {
      session_totp_kek = tokens[1];
      out << session_style.ok_tag() << "Session TOTP KEK file set to " << session_totp_kek << "\n";
      continue;
    }
    if (tokens[0] == "use-operator" && tokens.size() >= 2) {
      session_operator = tokens[1];
      out << session_style.ok_tag() << "Session operator ID set to " << session_operator << "\n";
      continue;
    }
    if (tokens[0] == "use-control-url" && tokens.size() >= 2) {
      session_control_url = tokens[1];
      out << session_style.ok_tag() << "Session control URL set to " << session_control_url << "\n";
      continue;
    }
    if (tokens[0] == "json" && tokens.size() >= 2) {
      session_style.json_output = (tokens[1] == "on" || tokens[1] == "true" || tokens[1] == "1");
      out << session_style.ok_tag() << "JSON output: " << (session_style.json_output ? "on" : "off") << "\n";
      continue;
    }
    if (tokens[0] == "status") {
      out << "config=" << (session_config.empty() ? "<unset>" : session_config)
          << " db=" << (session_db.empty() ? "<unset>" : session_db)
          << " media=" << (session_media.empty() ? "<unset>" : session_media)
          << " totp_kek=" << (session_totp_kek.empty() ? "<unset>" : session_totp_kek)
          << " operator=" << (session_operator.empty() ? "<default>" : session_operator)
          << " control_url=" << (session_control_url.empty() ? "<unset>" : session_control_url)
          << " json=" << (session_style.json_output ? "on" : "off") << "\n";
      continue;
    }

    // Synthesize an argv vector with session context defaults injected as
    // top-level flags unless the user explicitly specified them on the command line.
    // Note: `--mysql-host` also suppresses `session_db` injection so switching to
    // MySQL for a single command works cleanly without clearing `use-db`.
    std::vector<std::string> argv_storage;
    argv_storage.reserve(tokens.size() + 14);
    argv_storage.emplace_back("teleneko");
    if (!session_config.empty() && !has_flag(tokens, "--config") && !has_flag(tokens, "-c")) {
      argv_storage.emplace_back("--config");
      argv_storage.emplace_back(session_config);
    }
    if (!session_db.empty() && !has_flag(tokens, "--db") && !has_flag(tokens, "--mysql-host")) {
      argv_storage.emplace_back("--db");
      argv_storage.emplace_back(session_db);
    }
    if (!session_media.empty() && !has_flag(tokens, "--media-root")) {
      argv_storage.emplace_back("--media-root");
      argv_storage.emplace_back(session_media);
    }
    if (!session_totp_kek.empty() && !has_flag(tokens, "--totp-kek-file")) {
      argv_storage.emplace_back("--totp-kek-file");
      argv_storage.emplace_back(session_totp_kek);
    }
    if (!session_operator.empty() && !has_flag(tokens, "--operator-id")) {
      argv_storage.emplace_back("--operator-id");
      argv_storage.emplace_back(session_operator);
    }
    if (!session_control_url.empty() && !has_flag(tokens, "--control-url")) {
      argv_storage.emplace_back("--control-url");
      argv_storage.emplace_back(session_control_url);
    }
    for (auto& t : tokens) {
      argv_storage.push_back(std::move(t));
    }

    std::vector<const char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size());
    for (const auto& s : argv_storage) {
      argv_ptrs.push_back(s.c_str());
    }

    // Discard per-command exit code so transient errors keep the REPL interactive.
    (void)run_cli_argv(static_cast<int>(argv_ptrs.size()), argv_ptrs.data(), session_style, out, err);
  }
  return 0;
}

}  // namespace teleneko::cli
