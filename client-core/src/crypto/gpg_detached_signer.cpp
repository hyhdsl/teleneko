/**
 * @file gpg_detached_signer.cpp
 * @brief Cross-platform isolated `gpg` subprocess wrapper for OpenPGP detached signing and verification.
 */

#include "teleneko/client/crypto/gpg_detached_signer.hpp"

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
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace teleneko::client::crypto {

namespace {

using shared::protocol::MessageContentCodec;

struct ProcessResult {
  bool launched = false;
  int exit_code = -1;
  std::string stdout_text;
};

struct EphemeralGpgDir {
  std::filesystem::path dir;
  explicit EphemeralGpgDir(const char* prefix) {
    static std::atomic<uint64_t> seq{0};
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto id = seq.fetch_add(1U, std::memory_order_relaxed);
    dir = std::filesystem::temp_directory_path() /
          (std::string(prefix) + "_" + std::to_string(ts) + "_" + std::to_string(id));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
#if !defined(_WIN32)
    ::chmod(dir.c_str(), 0700);
#endif
  }
  ~EphemeralGpgDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

bool write_file_bytes(const std::filesystem::path& path, std::string_view data) {
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  if (!ofs) return false;
  if (!data.empty()) {
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  }
  ofs.close();
  return static_cast<bool>(ofs);
}

ProcessResult run_gpg_process(const std::vector<std::string>& args,
                              std::optional<std::string_view> stdin_payload = std::nullopt) {
  ProcessResult res;
#if defined(_WIN32)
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

  std::string cmdline = "gpg";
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
  if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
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

  char buf[4096];
  DWORD bytes_read = 0;
  while (ReadFile(read_pipe, buf, sizeof(buf), &bytes_read, nullptr) && bytes_read > 0) {
    res.stdout_text.append(buf, bytes_read);
  }
  CloseHandle(read_pipe);
  if (writer_thread.joinable()) writer_thread.join();

  WaitForSingleObject(pi.hProcess, 15000);
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);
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
    // Child process: wire stdin pipe (when supplied), redirect stdout to pipe and stderr to /dev/null.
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
    std::string prog = "gpg";
    argv.push_back(prog.data());
    std::vector<std::string> copy = args;
    for (auto& a : copy) {
      argv.push_back(a.data());
    }
    argv.push_back(nullptr);
    ::execvp("gpg", argv.data());
    ::_exit(127);
  }

  ::close(out_pipe[1]);
  if (in_pipe[0] >= 0) ::close(in_pipe[0]);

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

  char buf[4096];
  ssize_t n = 0;
  while ((n = ::read(out_pipe[0], buf, sizeof(buf))) > 0) {
    res.stdout_text.append(buf, static_cast<size_t>(n));
  }
  ::close(out_pipe[0]);
  if (writer_thread.joinable()) writer_thread.join();

  int status = 0;
  if (::waitpid(pid, &status, 0) > 0 && WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
    res.launched = (res.exit_code != 127);
  }
  return res;
#endif
}

}  // namespace

bool GpgDetachedSigner::is_gpg_available() {
  const auto res = run_gpg_process({"--version"});
  return res.launched && res.exit_code == 0;
}

bool GpgDetachedSigner::parse_validsig_status_output(std::string_view status_fd_output,
                                                     std::string_view expected_fingerprint,
                                                     std::string* matched_fpr_out) {
  if (!MessageContentCodec::is_valid_gpg_fingerprint(expected_fingerprint)) {
    return false;
  }
  const std::string want = MessageContentCodec::normalize_gpg_fingerprint(expected_fingerprint);

  std::istringstream iss{std::string(status_fd_output)};
  std::string line;
  static constexpr std::string_view kPrefix = "[GNUPG:] VALIDSIG ";
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.rfind(kPrefix, 0) != 0) {
      continue;
    }
    std::istringstream fields(line.substr(kPrefix.size()));
    std::vector<std::string> toks;
    std::string tok;
    while (fields >> tok) {
      toks.push_back(tok);
    }
    if (toks.empty()) continue;

    // Field 0 is the signing key/subkey fingerprint; field 9 (when present) is the primary key fpr.
    const std::string sig_fpr = MessageContentCodec::normalize_gpg_fingerprint(toks[0]);
    if (sig_fpr == want) {
      if (matched_fpr_out != nullptr) *matched_fpr_out = sig_fpr;
      return true;
    }
    if (toks.size() >= 10U) {
      const std::string primary_fpr = MessageContentCodec::normalize_gpg_fingerprint(toks[9]);
      if (primary_fpr == want) {
        if (matched_fpr_out != nullptr) *matched_fpr_out = primary_fpr;
        return true;
      }
    }
  }
  return false;
}

GpgSignResult GpgDetachedSigner::sign_detached(std::string_view payload,
                                               std::string_view key_fingerprint,
                                               std::string_view custom_gnupghome) {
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

  // Feed message plaintext exclusively via stdin pipe so plaintext never touches disk.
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

  const auto proc = run_gpg_process(args, payload);
  if (!proc.launched) {
    out.gpg_available = false;
    out.diagnostic = "failed to launch gpg binary";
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
    std::string_view expected_fingerprint) {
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
    out.diagnostic = "gpg binary not available on PATH";
    return out;
  }

  // Run verification inside an isolated ephemeral 0700 GNUPGHOME; stream plaintext via stdin
  // (`--verify sig_path -`) so message plaintext never touches disk.
  EphemeralGpgDir iso("teleneko_gpg_verify");
  const auto pub_path = iso.dir / "sender.pub.asc";
  const auto sig_path = iso.dir / "payload.sig.asc";
  if (!write_file_bytes(pub_path, expected_public_key_armored) ||
      !write_file_bytes(sig_path, armored_signature)) {
    out.diagnostic = "failed to stage temporary verification files";
    return out;
  }

  const auto imp = run_gpg_process(
      {"--homedir", iso.dir.string(), "--batch", "--no-default-keyring",
       "--import", pub_path.string()});
  if (!imp.launched || imp.exit_code != 0) {
    out.diagnostic = "failed to import hosted OpenPGP public key into isolated keyring";
    return out;
  }

  const auto ver = run_gpg_process(
      {"--homedir", iso.dir.string(), "--batch", "--status-fd", "1",
       "--verify", sig_path.string(), "-"},
      payload);
  if (!ver.launched) {
    out.gpg_available = false;
    out.diagnostic = "failed to launch gpg binary for verification";
    return out;
  }
  if (ver.exit_code != 0) {
    out.diagnostic = "OpenPGP signature verification failed";
    return out;
  }
  if (!parse_validsig_status_output(ver.stdout_text, expected_fingerprint,
                                    &out.matched_fingerprint)) {
    out.diagnostic = "VALIDSIG fingerprint mismatch or missing";
    return out;
  }
  out.valid = true;
  out.diagnostic = "verified";
  return out;
}

GpgSignResult GpgDetachedSigner::sign_message_content(
    shared::protocol::StructuredMessageContent& content,
    std::string_view key_fingerprint,
    std::string_view custom_gnupghome) {
  const std::string canonical = MessageContentCodec::canonical_gpg_signable_text(content);
  auto res = sign_detached(canonical, key_fingerprint, custom_gnupghome);
  if (res.ok) {
    content.gpg_signature = shared::protocol::GpgSignature{
        .key_fingerprint = MessageContentCodec::normalize_gpg_fingerprint(key_fingerprint),
        .armored_signature = res.armored_signature,
    };
  }
  return res;
}

GpgVerifyResult GpgDetachedSigner::verify_message_content(
    const shared::protocol::StructuredMessageContent& content,
    std::string_view expected_public_key_armored,
    std::string_view expected_fingerprint) {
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
                         expected_public_key_armored, exp_fpr);
}

}  // namespace teleneko::client::crypto
