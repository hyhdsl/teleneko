/**
 * @file gpg_detached_signer.cpp
 * @brief Cross-platform isolated `gpg` subprocess wrapper with timeout kills, safe Windows path
 *        resolution, strict `--status-fd` parsing, and public key inspection.
 *
 * Security & sandboxing invariants:
 * - Zero shell execution: invokes `CreateProcessA` (Windows) or `fork` + `execv` (POSIX) directly
 *   with an explicit absolute binary path resolved outside CWD (defends against Windows CWD hijacking).
 * - Ephemeral `0700` `GNUPGHOME`: every verification and key inspection runs in a unique RAII
 *   temporary directory removed on scope exit so untrusted keys never pollute the host keyring.
 * - Hard wall-clock timeouts: kills hung or pinentry-blocked `gpg` processes via `TerminateProcess`
 *   (Windows) or `SIGKILL` + `waitpid` (POSIX) after `timeout_ms`.
 * - Strict `--status-fd` classification: `REVKEYSIG` is rejected unconditionally in all modes;
 *   `EXPKEYSIG`/`EXPSIG` are rejected in `Live` mode and accepted only in `Historical` mode.
 */

#include "teleneko/shared/crypto/gpg_detached_signer.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace teleneko::shared::crypto {

namespace {

using protocol::MessageContentCodec;

/// RAII temporary `GNUPGHOME` directory created with mode `0700` on POSIX and wiped on destruction.
struct EphemeralGpgDir {
  std::filesystem::path dir;
  explicit EphemeralGpgDir(const char* prefix) {
    // Combine monotonic timestamp and atomic sequence so concurrent calls never collide.
    static std::atomic<uint64_t> seq{0};
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto id = seq.fetch_add(1U, std::memory_order_relaxed);
    dir = std::filesystem::temp_directory_path() /
          (std::string(prefix) + "_" + std::to_string(ts) + "_" + std::to_string(id));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
#if !defined(_WIN32)
    // Restrict permissions to owner-only so GnuPG does not warn or expose staged files.
    ::chmod(dir.c_str(), 0700);
#endif
  }
  ~EphemeralGpgDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

/// Writes raw bytes to a staged file inside the ephemeral directory in binary mode.
bool write_file_bytes(const std::filesystem::path& path, std::string_view data) {
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  if (!ofs) return false;
  if (!data.empty()) {
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  }
  ofs.close();
  return static_cast<bool>(ofs);
}

/// Splits a GnuPG `--with-colons` output line into colon-separated fields (preserving empty fields).
std::vector<std::string> split_colon_fields(std::string_view line) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= line.size()) {
    const size_t pos = line.find(':', start);
    if (pos == std::string_view::npos) {
      out.emplace_back(line.substr(start));
      break;
    }
    out.emplace_back(line.substr(start, pos - start));
    start = pos + 1;
  }
  return out;
}

/// Resolves the safe `gpg` binary path and invokes it directly with bounded timeout.
GpgSubprocessResult run_gpg(const std::vector<std::string>& args,
                            std::optional<std::string_view> stdin_payload = std::nullopt,
                            uint32_t timeout_ms = GpgDetachedSigner::kDefaultTimeoutMs) {
  const auto exe = GpgDetachedSigner::resolve_safe_gpg_executable();
  if (!exe.has_value()) {
    return GpgSubprocessResult{};
  }
  return GpgDetachedSigner::run_executable_with_timeout(*exe, args, stdin_payload, timeout_ms);
}

}  // namespace

std::optional<std::string> GpgDetachedSigner::resolve_safe_gpg_executable() {
#if defined(_WIN32)
  // Explicitly avoid CWD search hijacking: resolve only absolute directories from PATH
  // (skipping empty or relative segments such as ".") and well-known GnuPG installation dirs.
  auto is_regular_exe = [](const std::filesystem::path& p) -> bool {
    std::error_code ec;
    return p.is_absolute() && std::filesystem::is_regular_file(p, ec);
  };

  if (const char* path_env = std::getenv("PATH"); path_env != nullptr) {
    std::string_view env_sv(path_env);
    size_t start = 0;
    while (start <= env_sv.size()) {
      const size_t sep = env_sv.find(';', start);
      std::string_view seg = (sep == std::string_view::npos)
                                 ? env_sv.substr(start)
                                 : env_sv.substr(start, sep - start);
      if (sep == std::string_view::npos) {
        start = env_sv.size() + 1;
      } else {
        start = sep + 1;
      }
      while (!seg.empty() && (seg.front() == ' ' || seg.front() == '"')) seg.remove_prefix(1);
      while (!seg.empty() && (seg.back() == ' ' || seg.back() == '"')) seg.remove_suffix(1);
      if (seg.empty() || seg == ".") continue;
      std::filesystem::path dir(seg);
      if (!dir.is_absolute()) continue;
      const auto candidate = dir / "gpg.exe";
      if (is_regular_exe(candidate)) {
        return candidate.string();
      }
    }
  }

  static const char* const kKnownPaths[] = {
      "C:\\Program Files\\GnuPG\\bin\\gpg.exe",
      "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe",
      "C:\\msys64\\usr\\bin\\gpg.exe",
  };
  for (const char* raw : kKnownPaths) {
    std::filesystem::path p(raw);
    if (is_regular_exe(p)) {
      return p.string();
    }
  }
  return std::nullopt;
#else
  // Search absolute directories on PATH (never relative/CWD entries) plus standard POSIX dirs.
  auto is_exec_file = [](const std::filesystem::path& p) -> bool {
    return p.is_absolute() && ::access(p.c_str(), X_OK) == 0;
  };
  if (const char* path_env = std::getenv("PATH"); path_env != nullptr) {
    std::string_view env_sv(path_env);
    size_t start = 0;
    while (start <= env_sv.size()) {
      const size_t sep = env_sv.find(':', start);
      std::string_view seg = (sep == std::string_view::npos)
                                 ? env_sv.substr(start)
                                 : env_sv.substr(start, sep - start);
      if (sep == std::string_view::npos) {
        start = env_sv.size() + 1;
      } else {
        start = sep + 1;
      }
      if (seg.empty() || seg == ".") continue;
      std::filesystem::path dir(seg);
      if (!dir.is_absolute()) continue;
      const auto candidate = dir / "gpg";
      if (is_exec_file(candidate)) {
        return candidate.string();
      }
    }
  }
  static const char* const kKnownPaths[] = {"/usr/bin/gpg", "/usr/local/bin/gpg", "/bin/gpg"};
  for (const char* raw : kKnownPaths) {
    std::filesystem::path p(raw);
    if (is_exec_file(p)) {
      return p.string();
    }
  }
  return std::nullopt;
#endif
}

GpgSubprocessResult GpgDetachedSigner::run_executable_with_timeout(
    std::string_view executable,
    const std::vector<std::string>& args,
    std::optional<std::string_view> stdin_payload,
    uint32_t timeout_ms) {
  GpgSubprocessResult res;
  if (executable.empty()) {
    return res;
  }
  const uint32_t effective_timeout_ms = (timeout_ms == 0U) ? kDefaultTimeoutMs : timeout_ms;
#if defined(_WIN32)
  // Create inheritable stdout/stdin pipes, then clear HANDLE_FLAG_INHERIT on the parent-owned
  // ends so EOF propagates cleanly once the child closes its descriptors.
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE read_pipe = nullptr;
  HANDLE write_pipe = nullptr;
  if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
    return res;
  }
  SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

  HANDLE stdin_read = nullptr;
  HANDLE stdin_write = nullptr;
  if (stdin_payload.has_value()) {
    if (!CreatePipe(&stdin_read, &stdin_write, &sa, 0)) {
      CloseHandle(read_pipe);
      CloseHandle(write_pipe);
      return res;
    }
    SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0);
  }

  std::string app_path(executable);
  std::string cmdline = "\"" + app_path + "\"";
  for (const auto& a : args) {
    cmdline += " \"";
    for (char ch : a) {
      if (ch == '"') cmdline += '\\';
      cmdline += ch;
    }
    cmdline += '"';
  }
  STARTUPINFOA si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = write_pipe;
  si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
  si.hStdInput = stdin_payload.has_value() ? stdin_read : GetStdHandle(STD_INPUT_HANDLE);

  PROCESS_INFORMATION pi{};
  std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
  mutable_cmd.push_back('\0');
  if (!CreateProcessA(app_path.c_str(), mutable_cmd.data(), nullptr, nullptr, TRUE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    if (stdin_read != nullptr) CloseHandle(stdin_read);
    if (stdin_write != nullptr) CloseHandle(stdin_write);
    return res;
  }
  CloseHandle(write_pipe);
  if (stdin_read != nullptr) CloseHandle(stdin_read);
  res.launched = true;

  std::thread writer_thread;
  if (stdin_write != nullptr) {
    const std::string_view payload = *stdin_payload;
    writer_thread = std::thread([stdin_write, payload]() {
      size_t off = 0;
      while (off < payload.size()) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(payload.size() - off, 65536U));
        if (!WriteFile(stdin_write, payload.data() + off, chunk, &written, nullptr) || written == 0) {
          break;
        }
        off += written;
      }
      CloseHandle(stdin_write);
    });
  }

  std::string captured_out;
  std::thread reader_thread([read_pipe, &captured_out]() {
    char buf[4096];
    DWORD bytes_read = 0;
    while (ReadFile(read_pipe, buf, sizeof(buf), &bytes_read, nullptr) && bytes_read > 0) {
      captured_out.append(buf, bytes_read);
    }
    CloseHandle(read_pipe);
  });

  // Enforce hard wall-clock deadline; TerminateProcess unblocks reader/writer threads on hang.
  const DWORD wait_rc = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(effective_timeout_ms));
  if (wait_rc == WAIT_TIMEOUT) {
    res.timed_out = true;
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 2000);
  }
  if (writer_thread.joinable()) writer_thread.join();
  if (reader_thread.joinable()) reader_thread.join();
  res.stdout_text = std::move(captured_out);

  if (!res.timed_out) {
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    res.exit_code = static_cast<int>(code);
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return res;
#else
  int out_pipe[2]{-1, -1};
  if (::pipe(out_pipe) != 0) {
    return res;
  }
  int in_pipe[2]{-1, -1};
  if (stdin_payload.has_value() && ::pipe(in_pipe) != 0) {
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);
    return res;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);
    if (in_pipe[0] >= 0) ::close(in_pipe[0]);
    if (in_pipe[1] >= 0) ::close(in_pipe[1]);
    return res;
  }
  if (pid == 0) {
    // Child process: wire stdin/stdout pipes, discard stderr to /dev/null, and exec directly (no shell).
    if (in_pipe[0] >= 0) {
      ::dup2(in_pipe[0], STDIN_FILENO);
      ::close(in_pipe[0]);
      ::close(in_pipe[1]);
    }
    ::dup2(out_pipe[1], STDOUT_FILENO);
    const int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);

    std::vector<char*> argv;
    argv.reserve(args.size() + 2U);
    std::string prog(executable);
    argv.push_back(prog.data());
    std::vector<std::string> copy = args;
    for (auto& a : copy) {
      argv.push_back(a.data());
    }
    argv.push_back(nullptr);
    ::execv(prog.c_str(), argv.data());
    // Exit 127 signals execv failure to parent (distinguished from normal gpg non-zero exits).
    ::_exit(127);
  }

  ::close(out_pipe[1]);
  if (in_pipe[0] >= 0) ::close(in_pipe[0]);

  // Put stdout read end in non-blocking mode so poll()+waitpid(WNOHANG) strictly enforces timeout.
  const int fl = ::fcntl(out_pipe[0], F_GETFL, 0);
  if (fl >= 0) {
    ::fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);
  }

  std::thread writer_thread;
  if (in_pipe[1] >= 0) {
    const int write_fd = in_pipe[1];
    const std::string_view payload = *stdin_payload;
    writer_thread = std::thread([write_fd, payload]() {
      size_t off = 0;
      while (off < payload.size()) {
        const ssize_t w = ::write(write_fd, payload.data() + off, payload.size() - off);
        if (w <= 0) break;
        off += static_cast<size_t>(w);
      }
      ::close(write_fd);
    });
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(effective_timeout_ms);
  bool pipe_eof = false;
  bool child_reaped = false;
  int status = 0;
  char buf[4096];

  while (!pipe_eof || !child_reaped) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      res.timed_out = true;
      ::kill(pid, SIGKILL);
      if (!child_reaped) {
        (void)::waitpid(pid, &status, 0);
        child_reaped = true;
      }
      break;
    }

    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int poll_ms = static_cast<int>(std::min<int64_t>(std::max<int64_t>(rem_ms, 1), 25));

    if (!pipe_eof) {
      struct pollfd pfd{};
      pfd.fd = out_pipe[0];
      pfd.events = POLLIN | POLLHUP | POLLERR;
      const int prc = ::poll(&pfd, 1, poll_ms);
      if (prc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
        for (;;) {
          const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
          if (n > 0) {
            res.stdout_text.append(buf, static_cast<size_t>(n));
          } else if (n == 0) {
            pipe_eof = true;
            break;
          } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          } else {
            pipe_eof = true;
            break;
          }
        }
      }
    } else if (!child_reaped) {
      std::this_thread::sleep_for(std::chrono::milliseconds(std::min<int>(poll_ms, 10)));
    }

    if (!child_reaped) {
      const pid_t wrc = ::waitpid(pid, &status, WNOHANG);
      if (wrc == pid) {
        child_reaped = true;
      }
    }
  }

  ::close(out_pipe[0]);
  if (writer_thread.joinable()) writer_thread.join();

  if (res.timed_out) {
    res.launched = true;
    res.exit_code = -1;
  } else if (child_reaped && WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
    res.launched = (res.exit_code != 127);
  }
  return res;
#endif
}

bool GpgDetachedSigner::is_gpg_available() {
  const auto res = run_gpg({"--version"});
  return res.launched && !res.timed_out && res.exit_code == 0;
}

GpgVerifyResult GpgDetachedSigner::parse_status_output(std::string_view status_fd_output,
                                                       std::string_view expected_fingerprint,
                                                       GpgVerifyMode mode) {
  GpgVerifyResult out;
  if (!MessageContentCodec::is_valid_gpg_fingerprint(expected_fingerprint)) {
    out.status = GpgVerifyStatus::Invalid;
    out.diagnostic = "invalid expected OpenPGP key fingerprint";
    return out;
  }
  const std::string want = MessageContentCodec::normalize_gpg_fingerprint(expected_fingerprint);

  bool saw_revkeysig = false;
  bool saw_expired_sig = false;
  bool matched_validsig = false;
  std::string matched_fpr;

  std::istringstream iss{std::string(status_fd_output)};
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.rfind("[GNUPG:] REVKEYSIG", 0) == 0) {
      saw_revkeysig = true;
      continue;
    }
    if (line.rfind("[GNUPG:] EXPKEYSIG", 0) == 0 || line.rfind("[GNUPG:] EXPSIG", 0) == 0) {
      saw_expired_sig = true;
      continue;
    }
    static constexpr std::string_view kValidPrefix = "[GNUPG:] VALIDSIG ";
    if (line.rfind(kValidPrefix, 0) != 0) {
      continue;
    }
    std::istringstream fields(line.substr(kValidPrefix.size()));
    std::vector<std::string> toks;
    std::string tok;
    while (fields >> tok) {
      toks.push_back(tok);
    }
    if (toks.empty()) continue;

    // Field 0 is signing key/subkey fingerprint; field 9 (when present) is primary key fpr.
    const std::string sig_fpr = MessageContentCodec::normalize_gpg_fingerprint(toks[0]);
    if (sig_fpr == want) {
      matched_validsig = true;
      matched_fpr = sig_fpr;
    } else if (toks.size() >= 10U) {
      const std::string primary_fpr = MessageContentCodec::normalize_gpg_fingerprint(toks[9]);
      if (primary_fpr == want) {
        matched_validsig = true;
        matched_fpr = primary_fpr;
      }
    }
  }

  // Revoked keys are ALWAYS rejected unconditionally in both Live and Historical modes.
  if (saw_revkeysig) {
    out.valid = false;
    out.status = GpgVerifyStatus::RevokedKeyRejected;
    out.diagnostic = "signature rejected: OpenPGP key is revoked (REVKEYSIG)";
    return out;
  }

  if (!matched_validsig) {
    out.valid = false;
    out.status = GpgVerifyStatus::Invalid;
    out.diagnostic = "VALIDSIG fingerprint mismatch or missing";
    return out;
  }

  if (saw_expired_sig) {
    if (mode == GpgVerifyMode::Historical) {
      out.valid = true;
      out.status = GpgVerifyStatus::ValidExpiredHistorical;
      out.matched_fingerprint = std::move(matched_fpr);
      out.diagnostic = "verified (historical expired/retired key)";
      return out;
    }
    out.valid = false;
    out.status = GpgVerifyStatus::ExpiredKeyRejected;
    out.diagnostic = "signature rejected in live mode: OpenPGP key or signature expired (EXPKEYSIG/EXPSIG)";
    return out;
  }

  out.valid = true;
  out.status = GpgVerifyStatus::Valid;
  out.matched_fingerprint = std::move(matched_fpr);
  out.diagnostic = "verified";
  return out;
}

bool GpgDetachedSigner::parse_validsig_status_output(std::string_view status_fd_output,
                                                     std::string_view expected_fingerprint,
                                                     std::string* matched_fpr_out) {
  const auto res = parse_status_output(status_fd_output, expected_fingerprint, GpgVerifyMode::Live);
  if (res.valid && matched_fpr_out != nullptr) {
    *matched_fpr_out = res.matched_fingerprint;
  }
  return res.valid;
}

GpgPublicKeyInspection GpgDetachedSigner::parse_colon_public_key_listing(
    std::string_view listing_output) {
  GpgPublicKeyInspection out;
  std::istringstream iss{std::string(listing_output)};
  std::string line;
  // State machine over GnuPG --with-colons output:
  // capture ONLY the `fpr:` record immediately following a primary `pub:` record (ignore `sub:` keys).
  bool awaiting_primary_fpr = false;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) continue;
    const auto fields = split_colon_fields(line);
    if (fields.empty()) continue;
    if (fields[0] == "pub") {
      ++out.primary_key_count;
      awaiting_primary_fpr = true;
      if (fields.size() > 1U) {
        if (fields[1] == "r") out.is_revoked = true;
        if (fields[1] == "e") out.is_expired = true;
      }
    } else if (fields[0] == "sub") {
      awaiting_primary_fpr = false;
    } else if (fields[0] == "fpr" && awaiting_primary_fpr && fields.size() > 9U) {
      if (out.primary_fingerprint.empty() &&
          MessageContentCodec::is_valid_gpg_fingerprint(fields[9])) {
        out.primary_fingerprint = MessageContentCodec::normalize_gpg_fingerprint(fields[9]);
      }
      awaiting_primary_fpr = false;
    }
  }

  if (out.primary_key_count == 0U) {
    out.diagnostic = "armored block contains no OpenPGP public key";
    return out;
  }
  if (out.primary_key_count > 1U) {
    out.diagnostic = "armored block must contain strictly one primary OpenPGP public key";
    return out;
  }
  if (out.is_revoked) {
    out.diagnostic = "OpenPGP public key is revoked";
    return out;
  }
  if (out.is_expired) {
    out.diagnostic = "OpenPGP public key is expired";
    return out;
  }
  if (out.primary_fingerprint.empty()) {
    out.diagnostic = "failed to extract primary OpenPGP key fingerprint";
    return out;
  }
  out.ok = true;
  out.diagnostic = "ok";
  return out;
}

GpgPublicKeyInspection GpgDetachedSigner::inspect_public_key_armored(
    std::string_view armored_public_key,
    uint32_t timeout_ms) {
  GpgPublicKeyInspection out;
  if (!MessageContentCodec::is_valid_gpg_public_key_armored(armored_public_key)) {
    out.diagnostic = "invalid ASCII-armored PGP public key block";
    return out;
  }
  if (!is_gpg_available()) {
    out.gpg_available = false;
    out.diagnostic = "gpg binary not available";
    return out;
  }

  EphemeralGpgDir iso("teleneko_gpg_inspect");
  const auto pub_path = iso.dir / "candidate.pub.asc";
  if (!write_file_bytes(pub_path, armored_public_key)) {
    out.diagnostic = "failed to stage temporary public key file";
    return out;
  }

  const auto imp = run_gpg(
      {"--homedir", iso.dir.string(), "--batch", "--no-default-keyring",
       "--import", pub_path.string()},
      std::nullopt, timeout_ms);
  if (!imp.launched || imp.timed_out || imp.exit_code != 0) {
    out.diagnostic = imp.timed_out ? "gpg public key import timed out"
                                   : "failed to import candidate OpenPGP public key";
    return out;
  }

  const auto list = run_gpg(
      {"--homedir", iso.dir.string(), "--batch", "--no-default-keyring",
       "--with-colons", "--fingerprint", "--list-keys"},
      std::nullopt, timeout_ms);
  if (!list.launched || list.timed_out || list.exit_code != 0) {
    out.diagnostic = list.timed_out ? "gpg key inspection timed out"
                                    : "failed to list imported OpenPGP public key";
    return out;
  }
  return parse_colon_public_key_listing(list.stdout_text);
}

GpgSignResult GpgDetachedSigner::sign_detached(std::string_view payload,
                                               std::string_view key_fingerprint,
                                               std::string_view custom_gnupghome,
                                               uint32_t timeout_ms) {
  GpgSignResult out;
  if (!MessageContentCodec::is_valid_gpg_fingerprint(key_fingerprint)) {
    out.diagnostic = "invalid OpenPGP key fingerprint (must be 40 or 64 hex chars)";
    return out;
  }
  if (!is_gpg_available()) {
    out.gpg_available = false;
    out.diagnostic = "gpg binary not available on PATH";
    return out;
  }

  std::vector<std::string> args;
  if (!custom_gnupghome.empty()) {
    args.push_back("--homedir");
    args.emplace_back(custom_gnupghome);
  }
  args.push_back("--batch");
  args.push_back("--yes");
  args.push_back("--armor");
  args.push_back("--detach-sign");
  args.push_back("--local-user");
  args.push_back(MessageContentCodec::normalize_gpg_fingerprint(key_fingerprint));

  const auto proc = run_gpg(args, payload, timeout_ms);
  if (!proc.launched) {
    out.gpg_available = false;
    out.diagnostic = "failed to launch gpg binary";
    return out;
  }
  if (proc.timed_out) {
    out.diagnostic = "gpg detached signing timed out";
    return out;
  }
  if (proc.exit_code != 0) {
    out.diagnostic = "gpg detached signing failed with exit code " + std::to_string(proc.exit_code);
    return out;
  }
  if (!MessageContentCodec::is_valid_gpg_signature_armored(proc.stdout_text)) {
    out.diagnostic = "gpg produced missing or invalid armored signature block";
    return out;
  }
  out.ok = true;
  out.armored_signature = proc.stdout_text;
  out.diagnostic = "ok";
  return out;
}

GpgVerifyResult GpgDetachedSigner::verify_detached(
    std::string_view payload,
    std::string_view armored_signature,
    std::string_view expected_public_key_armored,
    std::string_view expected_fingerprint,
    GpgVerifyMode mode,
    uint32_t timeout_ms) {
  GpgVerifyResult out;
  if (!MessageContentCodec::is_valid_gpg_fingerprint(expected_fingerprint)) {
    out.diagnostic = "invalid expected OpenPGP key fingerprint";
    return out;
  }
  if (!MessageContentCodec::is_valid_gpg_public_key_armored(expected_public_key_armored)) {
    out.diagnostic = "invalid hosted OpenPGP public key block";
    return out;
  }
  if (!MessageContentCodec::is_valid_gpg_signature_armored(armored_signature)) {
    out.diagnostic = "invalid detached OpenPGP signature block";
    return out;
  }
  if (!is_gpg_available()) {
    out.gpg_available = false;
    out.status = GpgVerifyStatus::GpgUnavailable;
    out.diagnostic = "gpg binary not available on PATH";
    return out;
  }

  EphemeralGpgDir iso("teleneko_gpg_verify");
  const auto pub_path = iso.dir / "sender.pub.asc";
  const auto sig_path = iso.dir / "payload.sig.asc";
  if (!write_file_bytes(pub_path, expected_public_key_armored) ||
      !write_file_bytes(sig_path, armored_signature)) {
    out.diagnostic = "failed to stage temporary verification files";
    return out;
  }

  const auto imp = run_gpg(
      {"--homedir", iso.dir.string(), "--batch", "--no-default-keyring",
       "--import", pub_path.string()},
      std::nullopt, timeout_ms);
  if (!imp.launched || imp.timed_out || imp.exit_code != 0) {
    out.status = imp.timed_out ? GpgVerifyStatus::Timeout : GpgVerifyStatus::Invalid;
    out.diagnostic = imp.timed_out ? "gpg public key import timed out"
                                   : "failed to import hosted OpenPGP public key into isolated keyring";
    return out;
  }

  const auto ver = run_gpg(
      {"--homedir", iso.dir.string(), "--batch", "--status-fd", "1",
       "--verify", sig_path.string(), "-"},
      payload, timeout_ms);
  if (!ver.launched) {
    out.gpg_available = false;
    out.status = GpgVerifyStatus::GpgUnavailable;
    out.diagnostic = "failed to launch gpg binary for verification";
    return out;
  }
  if (ver.timed_out) {
    out.status = GpgVerifyStatus::Timeout;
    out.diagnostic = "gpg verification timed out";
    return out;
  }

  // Always inspect status-fd output so REVKEYSIG/EXPKEYSIG/EXPSIG are classified accurately
  // even when gpg exits non-zero (e.g. expired key in Historical mode).
  auto parsed = parse_status_output(ver.stdout_text, expected_fingerprint, mode);
  if (parsed.status == GpgVerifyStatus::RevokedKeyRejected ||
      parsed.status == GpgVerifyStatus::ExpiredKeyRejected) {
    return parsed;
  }
  if (parsed.status == GpgVerifyStatus::ValidExpiredHistorical && mode == GpgVerifyMode::Historical) {
    return parsed;
  }
  if (ver.exit_code != 0) {
    out.valid = false;
    out.status = GpgVerifyStatus::Invalid;
    out.diagnostic = "OpenPGP signature verification failed";
    return out;
  }
  return parsed;
}

GpgVerifyResult GpgDetachedSigner::verify_with_hosted_key_status(
    std::string_view payload,
    std::string_view armored_signature,
    std::string_view hosted_public_key_armored,
    std::string_view hosted_fingerprint,
    std::string_view key_status,
    uint32_t timeout_ms) {
  // Short-circuit immediately for database-revoked hosted keys without even invoking gpg.
  if (key_status == "revoked") {
    GpgVerifyResult out;
    out.valid = false;
    out.status = GpgVerifyStatus::RevokedKeyRejected;
    out.diagnostic = "hosted OpenPGP key is revoked";
    return out;
  }
  // Retired keys verify under Historical mode so pre-rotation messages remain verifiable.
  const GpgVerifyMode mode =
      (key_status == "retired") ? GpgVerifyMode::Historical : GpgVerifyMode::Live;
  auto res = verify_detached(payload, armored_signature, hosted_public_key_armored,
                             hosted_fingerprint, mode, timeout_ms);
  if (res.valid && key_status == "retired") {
    res.status = GpgVerifyStatus::ValidExpiredHistorical;
  }
  return res;
}

GpgSignResult GpgDetachedSigner::sign_message_content(
    protocol::StructuredMessageContent& content,
    std::string_view key_fingerprint,
    std::string_view custom_gnupghome) {
  const std::string canonical = MessageContentCodec::canonical_gpg_signable_text(content);
  auto res = sign_detached(canonical, key_fingerprint, custom_gnupghome);
  if (res.ok) {
    content.gpg_signature = protocol::GpgSignature{
        .key_fingerprint = MessageContentCodec::normalize_gpg_fingerprint(key_fingerprint),
        .armored_signature = res.armored_signature,
    };
  }
  return res;
}

GpgVerifyResult GpgDetachedSigner::verify_message_content(
    const protocol::StructuredMessageContent& content,
    std::string_view expected_public_key_armored,
    std::string_view expected_fingerprint,
    GpgVerifyMode mode) {
  GpgVerifyResult out;
  if (!content.gpg_signature.has_value()) {
    out.diagnostic = "message carries no GPG signature";
    return out;
  }
  const std::string sig_fpr =
      MessageContentCodec::normalize_gpg_fingerprint(content.gpg_signature->key_fingerprint);
  const std::string exp_fpr = MessageContentCodec::normalize_gpg_fingerprint(expected_fingerprint);
  if (sig_fpr != exp_fpr) {
    out.diagnostic = "embedded GPG fingerprint does not match sender hosted key fingerprint";
    return out;
  }
  const std::string canonical = MessageContentCodec::canonical_gpg_signable_text(content);
  return verify_detached(canonical, content.gpg_signature->armored_signature,
                         expected_public_key_armored, exp_fpr, mode);
}

GpgSignResult GpgDetachedSigner::sign_message_content_v2(
    protocol::StructuredMessageContent& content,
    const protocol::GpgSignContext& ctx,
    std::string_view key_fingerprint,
    std::string_view custom_gnupghome) {
  const std::string canonical = MessageContentCodec::canonical_gpg_signable_text_v2(content, ctx);
  auto res = sign_detached(canonical, key_fingerprint, custom_gnupghome);
  if (res.ok) {
    content.gpg_signature = protocol::GpgSignature{
        .key_fingerprint = MessageContentCodec::normalize_gpg_fingerprint(key_fingerprint),
        .armored_signature = res.armored_signature,
    };
  }
  return res;
}

GpgVerifyResult GpgDetachedSigner::verify_message_content_v2(
    const protocol::StructuredMessageContent& content,
    const protocol::GpgSignContext& ctx,
    std::string_view expected_public_key_armored,
    std::string_view expected_fingerprint,
    std::string_view key_status) {
  GpgVerifyResult out;
  if (!content.gpg_signature.has_value()) {
    out.diagnostic = "message carries no GPG signature";
    return out;
  }
  const std::string sig_fpr =
      MessageContentCodec::normalize_gpg_fingerprint(content.gpg_signature->key_fingerprint);
  const std::string exp_fpr = MessageContentCodec::normalize_gpg_fingerprint(expected_fingerprint);
  if (sig_fpr != exp_fpr) {
    out.diagnostic = "embedded GPG fingerprint does not match sender hosted key fingerprint";
    return out;
  }
  const std::string canonical = MessageContentCodec::canonical_gpg_signable_text_v2(content, ctx);
  return verify_with_hosted_key_status(canonical, content.gpg_signature->armored_signature,
                                       expected_public_key_armored, exp_fpr, key_status);
}

std::string GpgDetachedSigner::canonical_gpg_handover_text(std::string_view user_id,
                                                           std::string_view old_fingerprint,
                                                           std::string_view new_fingerprint) {
  // Domain-separated GPG-4 key rotation statement signed by the outgoing active GPG key.
  std::string out;
  out.reserve(96U + user_id.size() + old_fingerprint.size() + new_fingerprint.size());
  out += "teleneko.v1.gpg.handover\nuser_id=";
  out += user_id;
  out += "\nold_fingerprint=";
  out += MessageContentCodec::normalize_gpg_fingerprint(old_fingerprint);
  out += "\nnew_fingerprint=";
  out += MessageContentCodec::normalize_gpg_fingerprint(new_fingerprint);
  return out;
}

GpgVerifyResult GpgDetachedSigner::verify_gpg_key_handover(
    std::string_view user_id,
    std::string_view old_fingerprint,
    std::string_view old_public_key_armored,
    std::string_view new_fingerprint,
    std::string_view handover_armored_signature,
    uint32_t timeout_ms) {
  GpgVerifyResult out;
  if (!MessageContentCodec::is_valid_gpg_fingerprint(old_fingerprint) ||
      !MessageContentCodec::is_valid_gpg_fingerprint(new_fingerprint) ||
      !MessageContentCodec::is_valid_gpg_public_key_armored(old_public_key_armored) ||
      !MessageContentCodec::is_valid_gpg_signature_armored(handover_armored_signature)) {
    out.diagnostic = "invalid GPG handover proof inputs";
    return out;
  }
  const std::string statement =
      canonical_gpg_handover_text(user_id, old_fingerprint, new_fingerprint);
  return verify_detached(statement, handover_armored_signature, old_public_key_armored,
                         MessageContentCodec::normalize_gpg_fingerprint(old_fingerprint),
                         GpgVerifyMode::Live, timeout_ms);
}

}  // namespace teleneko::shared::crypto
