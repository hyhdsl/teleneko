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
#include <sstream>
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

std::optional<std::string> read_file_bytes(const std::filesystem::path& path) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return std::nullopt;
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

ProcessResult run_gpg_process(const std::vector<std::string>& args) {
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
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

  PROCESS_INFORMATION pi{};
  std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
  mutable_cmd.push_back('\0');
  if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    return res;
  }
  CloseHandle(write_pipe);
  res.launched = true;

  char buf[4096];
  DWORD bytes_read = 0;
  while (ReadFile(read_pipe, buf, sizeof(buf), &bytes_read, nullptr) && bytes_read > 0) {
    res.stdout_text.append(buf, bytes_read);
  }
  CloseHandle(read_pipe);

  WaitForSingleObject(pi.hProcess, 15000);
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return res;
#else
  int pipefd[2]{-1, -1};
  if (::pipe(pipefd) != 0) {
    return res;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return res;
  }
  if (pid == 0) {
    // Child process: redirect stdout to pipe and stderr to /dev/null; execvp("gpg", ...).
    ::dup2(pipefd[1], STDOUT_FILENO);
    const int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    ::close(pipefd[0]);
    ::close(pipefd[1]);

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

  ::close(pipefd[1]);
  char buf[4096];
  ssize_t n = 0;
  while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0) {
    res.stdout_text.append(buf, static_cast<size_t>(n));
  }
  ::close(pipefd[0]);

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

  EphemeralGpgDir work("teleneko_gpg_sign");
  const auto msg_path = work.dir / "payload.bin";
  const auto sig_path = work.dir / "payload.asc";
  if (!write_file_bytes(msg_path, payload)) {
    out.diagnostic = "failed to write temporary signing payload";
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
  args.push_back("--output");
  args.push_back(sig_path.string());
  args.push_back(msg_path.string());

  const auto proc = run_gpg_process(args);
  if (!proc.launched) {
    out.gpg_available = false;
    out.diagnostic = "failed to launch gpg binary";
    return out;
  }
  if (proc.exit_code != 0) {
    out.diagnostic = "gpg detached signing failed with exit code " + std::to_string(proc.exit_code);
    return out;
  }
  const auto sig_bytes = read_file_bytes(sig_path);
  if (!sig_bytes.has_value() ||
      !MessageContentCodec::is_valid_gpg_signature_armored(*sig_bytes)) {
    out.diagnostic = "gpg produced missing or invalid armored signature block";
    return out;
  }
  out.ok = true;
  out.armored_signature = std::move(*sig_bytes);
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

  // Run verification inside a completely isolated ephemeral 0700 GNUPGHOME.
  EphemeralGpgDir iso("teleneko_gpg_verify");
  const auto pub_path = iso.dir / "sender.pub.asc";
  const auto msg_path = iso.dir / "payload.bin";
  const auto sig_path = iso.dir / "payload.sig.asc";
  if (!write_file_bytes(pub_path, expected_public_key_armored) ||
      !write_file_bytes(msg_path, payload) ||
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
       "--verify", sig_path.string(), msg_path.string()});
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
