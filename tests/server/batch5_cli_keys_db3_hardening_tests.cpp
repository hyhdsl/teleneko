/**
 * @file batch5_cli_keys_db3_hardening_tests.cpp
 * @brief Strict boolean (PASS/FAIL) verification suite for Batch 5 hardening:
 *        CLI-1, CLI-2, CLI-3, CLI-4, CLI-5, CLI-6, KEY-1, and DB-3.
 */

#include <gtest/gtest.h>

#include <asio.hpp>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <signal.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "cli_commands.hpp"
#include "interactive_shell_repl.hpp"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/maintenance_runner.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace {

using namespace teleneko::cli;
using namespace teleneko::server::api;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::client::network;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(std::string_view tag) {
    dir = std::filesystem::temp_directory_path() /
          ("teleneko_b5_" + std::string(tag) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "_" +
           std::to_string(static_cast<long>(::getpid())));
    std::filesystem::create_directories(dir);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

int invoke_cli(const std::vector<std::string>& args,
               std::ostringstream& out,
               std::ostringstream& err,
               std::istream* stdin_stream = nullptr) {
  std::vector<const char*> argv;
  argv.reserve(args.size());
  for (const auto& s : args) argv.push_back(s.c_str());
  return run_cli_argv(static_cast<int>(argv.size()), argv.data(), OutputStyle{false, false}, out,
                      err, stdin_stream);
}

void write_file_0600(const std::filesystem::path& path, std::string_view content) {
  std::error_code ec;
  if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path(), ec);
  const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(::write(fd, content.data(), content.size()), static_cast<ssize_t>(content.size()));
  ::fchmod(fd, 0600);
  ::close(fd);
}

void generate_self_signed_pem(const std::filesystem::path& cert_path,
                              const std::filesystem::path& key_path) {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  ASSERT_NE(pctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(pctx), 1);
  ASSERT_EQ(EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048), 1);
  EVP_PKEY* pkey = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(pctx, &pkey), 1);
  EVP_PKEY_CTX_free(pctx);

  X509* x509 = X509_new();
  ASSERT_NE(x509, nullptr);
  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_get_notBefore(x509), -60);
  X509_gmtime_adj(X509_get_notAfter(x509), 3600);
  X509_set_pubkey(x509, pkey);
  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(x509, name);
  ASSERT_GT(X509_sign(x509, pkey, EVP_sha256()), 0);

  FILE* kf = std::fopen(key_path.c_str(), "wb");
  ASSERT_NE(kf, nullptr);
  ASSERT_EQ(PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr), 1);
  std::fclose(kf);
  ::chmod(key_path.c_str(), 0600);

  FILE* cf = std::fopen(cert_path.c_str(), "wb");
  ASSERT_NE(cf, nullptr);
  ASSERT_EQ(PEM_write_X509(cf, x509), 1);
  std::fclose(cf);

  X509_free(x509);
  EVP_PKEY_free(pkey);
}

struct SubprocessResult {
  int exit_code = -1;
  std::string output;
};

SubprocessResult run_binary_capture(const std::vector<std::string>& args) {
  int pipefd[2]{-1, -1};
  if (::pipe(pipefd) != 0) return {-1, ""};
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::close(pipefd[0]);
    ::dup2(pipefd[1], STDOUT_FILENO);
    ::dup2(pipefd[1], STDERR_FILENO);
    ::close(pipefd[1]);
    std::vector<char*> cargs;
    cargs.reserve(args.size() + 1);
    for (const auto& s : args) cargs.push_back(const_cast<char*>(s.c_str()));
    cargs.push_back(nullptr);
    ::execv(cargs[0], cargs.data());
    ::_exit(127);
  }
  ::close(pipefd[1]);
  std::string out;
  char buf[1024];
  while (true) {
    const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
    if (n <= 0) break;
    out.append(buf, static_cast<size_t>(n));
  }
  ::close(pipefd[0]);
  int status = 0;
  ::waitpid(pid, &status, 0);
  const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return {code, out};
}

uint16_t pick_free_loopback_port() {
  asio::io_context io;
  asio::ip::tcp::acceptor acc(io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  return acc.local_endpoint().port();
}

int http_post_mcp(uint16_t port, std::string_view token, std::string* body_out = nullptr) {
  asio::io_context io;
  asio::ip::tcp::socket sock(io);
  asio::error_code ec;
  sock.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
  if (ec) return -1;
  const std::string body = R"({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})";
  std::ostringstream req;
  req << "POST /mcp HTTP/1.1\r\n"
      << "Host: 127.0.0.1:" << port << "\r\n"
      << "Content-Type: application/json\r\n"
      << "Content-Length: " << body.size() << "\r\n"
      << "Authorization: Bearer " << token << "\r\n"
      << "Connection: close\r\n\r\n"
      << body;
  const std::string req_str = req.str();
  asio::write(sock, asio::buffer(req_str), ec);
  if (ec) return -1;
  std::string resp;
  char buf[2048];
  while (true) {
    const size_t n = sock.read_some(asio::buffer(buf), ec);
    if (n > 0) resp.append(buf, n);
    if (ec) break;
  }
  const auto hdr_end = resp.find("\r\n\r\n");
  if (hdr_end == std::string::npos) return -1;
  if (body_out) *body_out = resp.substr(hdr_end + 4);
  std::istringstream iss(resp.substr(0, resp.find("\r\n")));
  std::string ver;
  int code = -1;
  iss >> ver >> code;
  return code;
}

}  // namespace

// ---------------------------------------------------------------------------
// CLI-1: Password stdin/file & Daemon *-file secret loading (zero argv leak)
// ---------------------------------------------------------------------------
TEST(Batch5HardeningTest, Cli1SecretsViaStdinFileAndDaemonControlMcpTokenFile) {
  TempDirGuard tmp("cli1");
  const auto db_path = tmp.dir / "track_a.db";
  const auto tak_priv = tmp.dir / "tak_priv.hex";

  std::ostringstream out, err;
  ASSERT_EQ(invoke_cli({"teleneko", "init", "--db", db_path.string(), "--tak-priv-out",
                        tak_priv.string(), "--json"},
                       out, err),
            0)
      << err.str();

  // 1a. Create user via --password-stdin and verify login succeeds.
  out.str("");
  err.str("");
  std::istringstream pw_stdin("InitialSecret#2026\n");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "user", "create",
                        "--username", "alice_stdin", "--password-stdin"},
                       out, err, &pw_stdin),
            0)
      << err.str();
  const std::string user_id = nlohmann::json::parse(out.str())["user_id"].get<std::string>();

  {
    SqliteTrackAStore store(db_path.string());
    AuthenticationService auth(store);
    const auto s_kp = Ed25519KeyPair::generate();
    const auto d_kp = X25519KeyPair::generate();
    const auto login1 = auth.authenticate_user(
        "alice_stdin", "InitialSecret#2026", "", "", "cli1-dev", s_kp.public_key,
        d_kp.public_key, current_utc_ms());
    ASSERT_TRUE(login1.ok()) << login1.status.message;
  }

  // 1b. Reset password via --password-file and verify new login == Ok, old login != Ok.
  const auto pw_file = tmp.dir / "new_pass.secret";
  write_file_0600(pw_file, "RotatedSecret#2026\n");
  out.str("");
  err.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "user", "reset-password",
                        "--user-id", user_id, "--password-file", pw_file.string()},
                       out, err),
            0)
      << err.str();

  {
    SqliteTrackAStore store(db_path.string());
    AuthenticationService auth(store);
    const auto s_kp = Ed25519KeyPair::generate();
    const auto d_kp = X25519KeyPair::generate();
    EXPECT_FALSE(auth.authenticate_user(
                         "alice_stdin", "InitialSecret#2026", "", "", "dev-old",
                         s_kp.public_key, d_kp.public_key, current_utc_ms())
                     .ok());
    EXPECT_TRUE(auth.authenticate_user(
                        "alice_stdin", "RotatedSecret#2026", "", "", "dev-new",
                        s_kp.public_key, d_kp.public_key, current_utc_ms())
                    .ok());
  }

  // 2. Spawn teleneko-server with --control-mcp-token-file <0600_file>:
  //    correct Bearer -> HTTP 200, wrong Bearer -> HTTP 401, and secret absent from /proc/<pid>/cmdline.
  const auto cert_path = tmp.dir / "server.crt";
  const auto key_path = tmp.dir / "server.key";
  generate_self_signed_pem(cert_path, key_path);

  const std::string mcp_secret = "mcp_file_secret_token_99887766";
  const auto mcp_tok_file = tmp.dir / "mcp.token";
  write_file_0600(mcp_tok_file, mcp_secret + "\n");

  const uint16_t tls_port = pick_free_loopback_port();
  const uint16_t ctrl_port = pick_free_loopback_port();
  const auto ckpt_key = tmp.dir / "ckpt.key";
  const auto totp_kek = tmp.dir / "totp_kek.key";

  const pid_t child = ::fork();
  ASSERT_GE(child, 0);
  if (child == 0) {
    const int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    const std::string tls_port_s = std::to_string(tls_port);
    const std::string ctrl_port_s = std::to_string(ctrl_port);
    std::vector<std::string> argv_s = {
        TELENEKO_SERVER_BIN,
        "--allow-unhardened-dev",
        "--db", db_path.string(),
        "--media-root", (tmp.dir / "media").string(),
        "--tls-bind", "127.0.0.1",
        "--tls-port", tls_port_s,
        "--tls-cert", cert_path.string(),
        "--tls-key", key_path.string(),
        "--control-bind", "127.0.0.1",
        "--control-port", ctrl_port_s,
        "--control-mcp-token-file", mcp_tok_file.string(),
        "--checkpoint-key", ckpt_key.string(),
        "--totp-kek-file", totp_kek.string(),
    };
    std::vector<char*> cargs;
    for (auto& s : argv_s) cargs.push_back(s.data());
    cargs.push_back(nullptr);
    ::execv(cargs[0], cargs.data());
    ::_exit(127);
  }

  struct ChildKiller {
    pid_t pid;
    ~ChildKiller() {
      if (pid > 0) {
        ::kill(pid, SIGTERM);
        int st = 0;
        ::waitpid(pid, &st, 0);
      }
    }
  } killer{child};

  // Wait until /mcp accepts TCP connections (up to 5s).
  int ok_code = -1;
  for (int i = 0; i < 100; ++i) {
    ok_code = http_post_mcp(ctrl_port, mcp_secret);
    if (ok_code > 0) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_EQ(ok_code, 200);
  EXPECT_EQ(http_post_mcp(ctrl_port, "wrong_mcp_token"), 401);

  // Confirm secret NEVER appears in /proc/<pid>/cmdline.
  std::ifstream cmdline("/proc/" + std::to_string(child) + "/cmdline", std::ios::binary);
  std::string cmdline_raw((std::istreambuf_iterator<char>(cmdline)),
                          std::istreambuf_iterator<char>());
  EXPECT_EQ(cmdline_raw.find(mcp_secret), std::string::npos);
}

// ---------------------------------------------------------------------------
// CLI-2 & KEY-1: backup/restore closed loop + tamper detection, prune --all,
//                chat set-role, guest prune, doctor, keys export/import TKB1
// ---------------------------------------------------------------------------
TEST(Batch5HardeningTest, Cli2AndKey1BackupRestorePruneAllSetRoleGuestPruneAndKeysTkb1) {
  TempDirGuard tmp("cli2_key1");
  const auto db_path = tmp.dir / "track_a.db";
  const auto media_root = tmp.dir / "media";
  const auto tak_priv = tmp.dir / "tak_priv.hex";
  const auto backup_dir = tmp.dir / "backup";
  const auto totp_kek = tmp.dir / "totp_kek.key";
  const auto ckpt_key = tmp.dir / "checkpoint_ed25519.key";

  // Create valid 0600 server key files.
  const auto kek_bytes = SecureByteBuffer::random(32);
  const auto ckpt_kp = Ed25519KeyPair::generate();
  const std::string orig_kek_hex = bytes_to_hex(kek_bytes.span()) + "\n";
  const std::string orig_ckpt_hex = bytes_to_hex(ckpt_kp.secret_key.span()) + "\n";
  write_file_0600(totp_kek, orig_kek_hex);
  write_file_0600(ckpt_key, orig_ckpt_hex);

  std::ostringstream out, err;
  ASSERT_EQ(invoke_cli({"teleneko", "init", "--db", db_path.string(), "--media-root",
                        media_root.string(), "--tak-priv-out", tak_priv.string(),
                        "--default-retention-days", "7", "--max-retention-days", "30", "--json"},
                       out, err),
            0)
      << err.str();

  // Create two users.
  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "user", "create",
                        "--username", "owner_u", "--password", "OwnerPass#2026"},
                       out, err),
            0)
      << err.str();
  const std::string owner_id = nlohmann::json::parse(out.str())["user_id"].get<std::string>();

  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "user", "create",
                        "--username", "member_u", "--password", "MemberPass#2026"},
                       out, err),
            0)
      << err.str();
  const std::string member_id = nlohmann::json::parse(out.str())["user_id"].get<std::string>();

  // Create one active chat and one archived chat.
  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "chat", "create",
                        "--title", "Active-Chat", "--owner", owner_id},
                       out, err),
            0)
      << err.str();
  const std::string active_chat = nlohmann::json::parse(out.str())["chat_id"].get<std::string>();

  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "chat", "create",
                        "--title", "Archived-Chat", "--owner", owner_id},
                       out, err),
            0)
      << err.str();
  const std::string archived_chat = nlohmann::json::parse(out.str())["chat_id"].get<std::string>();

  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "chat", "add-member", "--chat-id",
                        active_chat, "--principal-id", member_id, "--role", "member"},
                       out, err),
            0)
      << err.str();

  // CLI-2 Assertion 3: `chat set-role` promotes/demotes AND strictly rejects assigning a 2nd Owner.
  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "chat", "set-role",
                        "--chat-id", active_chat, "--actor", owner_id, "--target", member_id,
                        "--role", "admin"},
                       out, err),
            0)
      << err.str();
  EXPECT_EQ(nlohmann::json::parse(out.str())["role"], "admin");

  out.str("");
  err.str("");
  EXPECT_NE(invoke_cli({"teleneko", "--db", db_path.string(), "chat", "set-role", "--chat-id",
                        active_chat, "--actor", owner_id, "--target", member_id, "--role", "owner"},
                       out, err),
            0);

  // Seed historical signed message + CAS blob + expired/active guest leases.
  const int64_t t0 = 1'700'000'000'000LL;
  std::string blob_sha;
  std::string dev_id;
  std::array<uint8_t, 32> dev_sign_pub{};
  std::vector<uint8_t> signed_msg_preimage;
  std::array<uint8_t, 64> signed_msg_sig{};
  {
    SqliteTrackAStore store(db_path.string());
    AuthenticationService auth(store);
    const auto s_kp = Ed25519KeyPair::generate();
    const auto d_kp = X25519KeyPair::generate();
    dev_sign_pub = s_kp.public_key;
    const auto login = auth.authenticate_user(
        "owner_u", "OwnerPass#2026", "", "", "laptop-1", s_kp.public_key, d_kp.public_key,
        t0);
    ASSERT_TRUE(login.ok());
    dev_id = login.value->device_id;

    CasMediaStorage cas(media_root, store);
    const auto blob = cas.store_encrypted_blob(std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF},
                                               "application/octet-stream", t0, owner_id);
    ASSERT_TRUE(blob.ok());
    blob_sha = blob.value->sha256_hex;

    const auto pol = store.get_policy();
    ASSERT_TRUE(pol.ok());
    const auto group_key = SecureByteBuffer::random(32);

    TrackAChatService svc(store, Ed25519KeyPair::generate());
    auto seed_msg = [&](const std::string& cid, int64_t ts) {
      TrackAMessageRecord m;
      m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
      m.chat_id = cid;
      m.sender_id = owner_id;
      m.sender_device_id = dev_id;
      m.epoch = 1;
      m.created_at_ms = ts;
      const std::string pt = "Batch 5 backup/restore verified payload";
      const auto env = seal_dual_key_envelope(
          DualKeyEnvelopeContext{cid, m.message_id, 1, pol.value->active_audit_key_version},
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt.data()), pt.size()),
          group_key.span(), pol.value->effective_audit_policy());
      ASSERT_TRUE(env.has_value());
      m.ciphertext = env->ciphertext;
      m.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
      m.wrapped_dek_group = env->wrapped_dek_group;
      m.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
      m.wrapped_dek_audit = env->wrapped_dek_audit;
      m.audit_key_version = pol.value->active_audit_key_version;
      m.media_sha256_refs = {blob_sha};
      const auto pre = canonical_track_a_message_payload(
          m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
          m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
          m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
      m.sig_sender = *ed25519_sign(pre, s_kp.secret_key);
      if (cid == active_chat) {
        signed_msg_preimage = pre;
        signed_msg_sig = m.sig_sender;
      }
      const auto send_res = svc.send_message(m, ts);
      ASSERT_TRUE(send_res.ok()) << send_res.status.message;
    };
    seed_msg(active_chat, t0);
    seed_msg(archived_chat, t0);

    // Seed 2 expired guest leases + 1 active guest lease.
    for (int i = 0; i < 2; ++i) {
      GuestLeaseRecord gl;
      gl.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
      gl.display_name = "expired-" + std::to_string(i);
      gl.ephemeral_ed25519_pub = Ed25519KeyPair::generate().public_key;
      gl.issued_at_ms = t0 - 10'000LL;
      gl.expires_at_ms = t0 - 1'000LL;
      ASSERT_TRUE(store.upsert_guest_lease(gl).ok());
    }
    GuestLeaseRecord gl_ok;
    gl_ok.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
    gl_ok.display_name = "active-guest";
    gl_ok.ephemeral_ed25519_pub = Ed25519KeyPair::generate().public_key;
    gl_ok.issued_at_ms = t0;
    gl_ok.expires_at_ms = t0 + 3'600'000LL;
    ASSERT_TRUE(store.upsert_guest_lease(gl_ok).ok());
  }

  // Archive archived_chat.
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "chat", "archive", "--chat-id",
                        archived_chat, "--actor", owner_id},
                       out, err),
            0)
      << err.str();

  // Plant a `.tmp.staging` file and a rogue `totp_kek.key` inside media_root/blobs to prove
  // `teleneko backup` strictly excludes both (KEY-1 Assertion 1).
  write_file_0600(media_root / "blobs" / ".tmp.staging", "temp-junk");
  write_file_0600(media_root / "blobs" / "totp_kek.key", "should-never-be-backed-up");

  // Run `teleneko backup`.
  out.str("");
  err.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "backup", "--db", db_path.string(), "--media-root",
                        media_root.string(), "--out", backup_dir.string(), "--json"},
                       out, err),
            0)
      << err.str();
  const auto backup_json = nlohmann::json::parse(out.str());
  EXPECT_FALSE(backup_json["contains_keys"].get<bool>());
  EXPECT_TRUE(std::filesystem::exists(backup_dir / "manifest.json"));

  // KEY-1 Assertion 1: Verify zero key files and zero `.tmp.*` files exist in backup_dir.
  bool contains_any_key_file = false;
  bool contains_any_tmp_file = false;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(backup_dir)) {
    if (!entry.is_regular_file()) continue;
    const std::string fn = entry.path().filename().string();
    const std::string ext = entry.path().extension().string();
    if (ext == ".key" || ext == ".pem" || ext == ".tkb" || fn.find("totp_kek") != std::string::npos ||
        fn.find("checkpoint") != std::string::npos || fn.find("tak_priv") != std::string::npos) {
      contains_any_key_file = true;
    }
    if (fn.find(".tmp.") != std::string::npos) {
      contains_any_tmp_file = true;
    }
  }
  EXPECT_FALSE(contains_any_key_file);
  EXPECT_FALSE(contains_any_tmp_file);

  // CLI-2 Assertion 1: Wipe original DB + media_root -> `restore` -> verify login & signed message.
  std::filesystem::remove(db_path);
  std::filesystem::remove_all(media_root);
  ASSERT_FALSE(std::filesystem::exists(db_path));

  out.str("");
  err.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "restore", "--in", backup_dir.string(), "--db",
                        db_path.string(), "--media-root", media_root.string(), "--json"},
                       out, err),
            0)
      << err.str();
  EXPECT_TRUE(nlohmann::json::parse(out.str())["restored"].get<bool>());

  {
    SqliteTrackAStore store(db_path.string());
    AuthenticationService auth(store);
    const auto s_kp = Ed25519KeyPair::generate();
    const auto d_kp = X25519KeyPair::generate();
    EXPECT_TRUE(auth.authenticate_user(
                        "owner_u", "OwnerPass#2026", "", "", "post-restore-dev",
                        s_kp.public_key, d_kp.public_key, t0 + 5000)
                    .ok());
    const auto page = store.fetch_sync_page(active_chat, 0, 0, 10);
    ASSERT_TRUE(page.ok());
    ASSERT_EQ(page.value->items.size(), 1U);
    EXPECT_TRUE(ed25519_verify(signed_msg_preimage, page.value->items[0].message.sig_sender,
                               dev_sign_pub));
    EXPECT_EQ(page.value->items[0].message.sig_sender, signed_msg_sig);
  }

  // Flip 1 byte in manifest.json -> `restore` MUST fail (exit_code != 0).
  {
    const auto manifest_path = backup_dir / "manifest.json";
    std::string raw = load_text_file(manifest_path);
    ASSERT_FALSE(raw.empty());
    const auto pos = raw.find("\"schema_version\"");
    ASSERT_NE(pos, std::string::npos);
    // Flip a hex digit inside manifest_sha256.
    const auto sha_pos = raw.find("\"manifest_sha256\"");
    ASSERT_NE(sha_pos, std::string::npos);
    const auto quote1 = raw.find('"', sha_pos + 17);
    ASSERT_NE(quote1, std::string::npos);
    raw[quote1 + 1] = (raw[quote1 + 1] == 'a') ? 'b' : 'a';
    write_file_0600(manifest_path, raw);

    out.str("");
    err.str("");
    EXPECT_NE(invoke_cli({"teleneko", "restore", "--in", backup_dir.string(), "--db",
                          db_path.string(), "--media-root", media_root.string()},
                         out, err),
              0);
  }

  // CLI-2 Assertion 2: `prune --all` prunes active chats and skips archived chats (archived_deleted == 0).
  {
    const int64_t future_ms = t0 + (30LL * 86'400'000LL);
    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "prune", "--db", db_path.string(), "--media-root",
                          media_root.string(), "--all", "--now-ms", std::to_string(future_ms),
                          "--json"},
                         out, err),
              0)
        << err.str();
    const auto pj = nlohmann::json::parse(out.str());
    EXPECT_EQ(pj["chats_scanned"].get<uint64_t>(), 1U);
    EXPECT_EQ(pj["archived_chats_skipped"].get<uint64_t>(), 1U);
    EXPECT_EQ(pj["pruned_messages"].get<uint64_t>(), 1U);

    // Confirm archived chat still has its original message intact (`archived_deleted == 0`).
    SqliteTrackAStore store(db_path.string());
    const auto arch_page = store.fetch_sync_page(archived_chat, 0, 0, 10);
    ASSERT_TRUE(arch_page.ok());
    EXPECT_EQ(arch_page.value->items.size(), 1U);
  }

  // CLI-2 Assertion 4: `guest prune` removes all expired leases (`expires_at_ms <= now_ms`) -> remaining expired == 0.
  {
    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "guest", "prune",
                          "--now-ms", std::to_string(t0)},
                         out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["pruned_guest_leases"].get<uint64_t>(), 2U);

    out.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "guest", "list",
                          "--include-expired", "--now-ms", std::to_string(t0)},
                         out, err),
              0)
        << err.str();
    const auto remaining = nlohmann::json::parse(out.str());
    ASSERT_EQ(remaining.size(), 1U);
    EXPECT_FALSE(remaining[0]["expired"].get<bool>());
  }

  // Doctor check on healthy store + valid 0600 keys passes.
  {
    out.str("");
    err.str("");
    EXPECT_EQ(invoke_cli({"teleneko", "doctor", "--db", db_path.string(), "--media-root",
                          media_root.string(), "--totp-kek-file", totp_kek.string(),
                          "--checkpoint-key-file", ckpt_key.string(), "--json"},
                         out, err),
              0)
        << err.str();
    EXPECT_TRUE(nlohmann::json::parse(out.str())["healthy"].get<bool>());
  }

  // KEY-1 Assertion 2: `keys export-encrypted` -> wipe keys -> `keys import-encrypted`
  //                    restores byte-for-byte with 0600; wrong passphrase or 1-byte tamper fails.
  {
    const auto tkb_path = tmp.dir / "keys_backup.tkb";
    std::istringstream pass_export("StrongVaultPass#2026!\n");
    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "keys", "export-encrypted", "--out", tkb_path.string(),
                          "--totp-kek-file", totp_kek.string(), "--checkpoint-key-file",
                          ckpt_key.string(), "--passphrase-stdin", "--json"},
                         out, err, &pass_export),
              0)
        << err.str();
    ASSERT_TRUE(std::filesystem::exists(tkb_path));

    // Delete original local keys.
    std::filesystem::remove(totp_kek);
    std::filesystem::remove(ckpt_key);
    ASSERT_FALSE(std::filesystem::exists(totp_kek));
    ASSERT_FALSE(std::filesystem::exists(ckpt_key));

    // Wrong passphrase MUST fail.
    std::istringstream pass_wrong("WrongPassphrase#2026!\n");
    out.str("");
    err.str("");
    EXPECT_NE(invoke_cli({"teleneko", "keys", "import-encrypted", "--in", tkb_path.string(),
                          "--totp-kek-out", totp_kek.string(), "--checkpoint-key-out",
                          ckpt_key.string(), "--passphrase-stdin"},
                         out, err, &pass_wrong),
              0);
    EXPECT_FALSE(std::filesystem::exists(totp_kek));

    // Correct passphrase restores byte-for-byte with 0600 permissions.
    std::istringstream pass_import("StrongVaultPass#2026!\n");
    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "keys", "import-encrypted", "--in", tkb_path.string(),
                          "--totp-kek-out", totp_kek.string(), "--checkpoint-key-out",
                          ckpt_key.string(), "--passphrase-stdin", "--json"},
                         out, err, &pass_import),
              0)
        << err.str();
    EXPECT_EQ(load_text_file(totp_kek), orig_kek_hex);
    EXPECT_EQ(load_text_file(ckpt_key), orig_ckpt_hex);

    struct stat st_kek{};
    ASSERT_EQ(::stat(totp_kek.c_str(), &st_kek), 0);
    EXPECT_EQ(st_kek.st_mode & 0777, 0600U);
    struct stat st_ckpt{};
    ASSERT_EQ(::stat(ckpt_key.c_str(), &st_ckpt), 0);
    EXPECT_EQ(st_ckpt.st_mode & 0777, 0600U);

    // Flip 1 byte in `.tkb` -> import MUST fail.
    std::ifstream ifs(tkb_path, std::ios::binary);
    std::vector<uint8_t> raw_tkb((std::istreambuf_iterator<char>(ifs)),
                                 std::istreambuf_iterator<char>());
    ASSERT_GT(raw_tkb.size(), 64U);
    raw_tkb[raw_tkb.size() - 1] ^= 0x01U;
    const auto tampered_tkb = tmp.dir / "tampered.tkb";
    std::ofstream ofs(tampered_tkb, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(raw_tkb.data()),
              static_cast<std::streamsize>(raw_tkb.size()));
    ofs.close();

    std::istringstream pass_tamper("StrongVaultPass#2026!\n");
    EXPECT_NE(invoke_cli({"teleneko", "keys", "import-encrypted", "--in", tampered_tkb.string(),
                          "--totp-kek-out", (tmp.dir / "bad_kek.key").string(),
                          "--passphrase-stdin"},
                         out, err, &pass_tamper),
              0);
  }
}

// ---------------------------------------------------------------------------
// CLI-3: Global --operator-id, +1 audit_logs on every write, live kick <= 1s
// ---------------------------------------------------------------------------
TEST(Batch5HardeningTest, Cli3GlobalOperatorAuditChainAndLiveDeviceRevokeKick) {
  TempDirGuard tmp("cli3");
  const auto db_path = tmp.dir / "track_a.db";
  const auto tak_priv = tmp.dir / "tak_priv.hex";

  std::ostringstream out, err;
  ASSERT_EQ(invoke_cli({"teleneko", "init", "--db", db_path.string(), "--tak-priv-out",
                        tak_priv.string()},
                       out, err),
            0)
      << err.str();

  auto audit_count = [&]() -> size_t {
    SqliteTrackAStore store(db_path.string());
    const auto res = store.list_audit_logs(10000);
    return res.ok() ? res.value->size() : 0U;
  };

  auto assert_write_increments_and_verifies = [&](const std::vector<std::string>& args) {
    const size_t before = audit_count();
    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli(args, out, err), 0) << err.str();
    EXPECT_EQ(audit_count(), before + 1U);

    std::ostringstream vout, verr;
    ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "audit", "verify-chain"},
                         vout, verr),
              0)
        << verr.str();
    EXPECT_TRUE(nlohmann::json::parse(vout.str())["valid"].get<bool>());
  };

  // 1. Verify every CLI write increments audit_logs by +1 with global --operator-id & intact chain.
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "--json", "user",
       "create", "--username", "bob_live", "--password", "LivePass#2026", "--enable-totp"});
  const std::string bob_id = nlohmann::json::parse(out.str())["user_id"].get<std::string>();

  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "user", "set-status",
       "--user-id", bob_id, "--status", "locked"});
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "user", "set-status",
       "--user-id", bob_id, "--status", "active"});
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "user",
       "reset-recovery-codes", "--user-id", bob_id, "--count", "4"});
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "user", "totp-disable",
       "--user-id", bob_id});
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "--json", "invite",
       "create", "--max-uses", "2"});
  const std::string inv_id = nlohmann::json::parse(out.str())["invite_id"].get<std::string>();
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "invite", "revoke",
       "--invite-id", inv_id});
  assert_write_increments_and_verifies(
      {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "policy", "set",
       "--audit-retention-days", "30"});

  // Verify `audit list --actor-id op_sre_b5 --action CLI_POLICY_UPDATED` works (CLI-2).
  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "audit", "list",
                        "--actor-id", "op_sre_b5", "--action", "CLI_POLICY_UPDATED"},
                       out, err),
            0)
      << err.str();
  const auto filtered = nlohmann::json::parse(out.str());
  ASSERT_EQ(filtered.size(), 1U);
  EXPECT_EQ(filtered[0]["actor_id"], "op_sre_b5");

  // 2. Live daemon kick assertion: device revoke with --control-url disconnects active TLS client <= 1s.
  const auto cert_path = tmp.dir / "gw.crt";
  const auto key_path = tmp.dir / "gw.key";
  generate_self_signed_pem(cert_path, key_path);

  SqliteTrackAStore store(db_path.string());
  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  CasMediaStorage cas(tmp.dir / "media", store);
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b, &cas);
  ReviewHttpApi review_api(store, track_a);
  McpServerAdapter mcp_adapter(store, track_a);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = cert_path.string();
  gcfg.private_key_pem_path = key_path.string();
  TlsFrameGateway gateway(io_ctx, gcfg, store, auth_svc, track_a, track_b, router);

  const std::string admin_tok = "cli3_admin_kick_secret_token";
  const auto admin_tok_file = tmp.dir / "admin.tok";
  write_file_0600(admin_tok_file, admin_tok + "\n");

  ControlPlaneHttpConfig hcfg;
  hcfg.bind_address = "127.0.0.1";
  hcfg.port = 0;
  hcfg.admin_bearer_token = admin_tok;
  hcfg.session_invalidate_callback = [&](std::string_view uid, std::string_view did) -> size_t {
    return gateway.invalidate_sessions(uid, did);
  };
  ControlPlaneHttpServer control_http(io_ctx, hcfg, review_api, mcp_adapter);

  gateway.start();
  control_http.start();
  const uint16_t tls_port = gateway.bound_port();
  const uint16_t http_port = control_http.bound_port();
  std::thread srv_thread([&]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = cert_path.string();
  ccfg.verify_peer = false;
  ccfg.io_timeout_sec = 2;
  TlsBinaryClient client(ccfg);
  std::string conn_err;
  ASSERT_TRUE(client.connect("127.0.0.1", tls_port, &conn_err)) << conn_err;

  const auto dev_s_kp = Ed25519KeyPair::generate();
  const auto dev_d_kp = X25519KeyPair::generate();
  const auto auth_resp = client.login(
      "bob_live", "LivePass#2026", "", "", "bob-phone", dev_s_kp.public_key, dev_d_kp.public_key);
  ASSERT_TRUE(auth_resp.has_value());
  ASSERT_FALSE(auth_resp->device_id().empty());
  ASSERT_TRUE(client.is_connected());
  const std::string live_device_id = auth_resp->device_id();

  // Spawn a background reader observing EOF on the TLS client socket.
  std::atomic<bool> read_eof{false};
  std::thread reader_thread([&]() {
    while (client.read_frame().has_value()) {
    }
    read_eof.store(true, std::memory_order_release);
  });

  // Execute `teleneko device revoke` with --control-url and --control-admin-token-file.
  const auto t_start = std::chrono::steady_clock::now();
  out.str("");
  err.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5",
                        "--control-url", "http://127.0.0.1:" + std::to_string(http_port),
                        "--control-admin-token-file", admin_tok_file.string(), "--json", "device",
                        "revoke", "--user-id", bob_id, "--device-id", live_device_id},
                       out, err),
            0)
      << err.str();
  EXPECT_EQ(nlohmann::json::parse(out.str())["invalidated_sessions"].get<size_t>(), 1U);

  // Confirm live TLS session drops within <= 1s (`is_connected() == false`).
  bool disconnected = false;
  while (std::chrono::steady_clock::now() - t_start < std::chrono::milliseconds(1000)) {
    if (!client.is_connected() && read_eof.load(std::memory_order_acquire)) {
      disconnected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_TRUE(disconnected);
  EXPECT_FALSE(client.is_connected());

  // Verify `device list --include-revoked` shows the revoked device.
  out.str("");
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "device", "list",
                        "--user-id", bob_id, "--include-revoked"},
                       out, err),
            0)
      << err.str();
  const auto devs = nlohmann::json::parse(out.str());
  ASSERT_EQ(devs.size(), 1U);
  EXPECT_TRUE(devs[0]["revoked"].get<bool>());

  // Also test `user gpg list` / `user gpg revoke` and `device revoke-all`.
  {
    UserGpgKeyRecord gpg_rec;
    gpg_rec.user_id = bob_id;
    gpg_rec.fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
    gpg_rec.public_key_armored =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\ntest\n-----END PGP PUBLIC KEY BLOCK-----\n";
    gpg_rec.status = "active";
    gpg_rec.created_at_ms = current_utc_ms();
    ASSERT_TRUE(store.upsert_user_gpg_key(gpg_rec).ok());

    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "user", "gpg", "list",
                          "--user-id", bob_id},
                         out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str()).size(), 1U);

    assert_write_increments_and_verifies(
        {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "--json", "user",
         "gpg", "revoke", "--user-id", bob_id, "--fingerprint", gpg_rec.fingerprint});
    EXPECT_EQ(store.find_user_gpg_key(bob_id, gpg_rec.fingerprint).value->status, "revoked");

    // Register 2 new active devices and test `device revoke-all`.
    for (int i = 0; i < 2; ++i) {
      DeviceRecord d;
      d.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
      d.user_id = bob_id;
      d.device_name = "dev-" + std::to_string(i);
      d.sign_ed25519_pub = Ed25519KeyPair::generate().public_key;
      d.dh_x25519_pub = X25519KeyPair::generate().public_key;
      d.last_seen_ms = current_utc_ms();
      d.created_at_ms = d.last_seen_ms;
      ASSERT_TRUE(store.register_device(d).ok());
    }
    assert_write_increments_and_verifies(
        {"teleneko", "--db", db_path.string(), "--operator-id", "op_sre_b5", "--json", "device",
         "revoke-all", "--user-id", bob_id});
    EXPECT_EQ(nlohmann::json::parse(out.str())["revoked_count"].get<size_t>(), 2U);
    EXPECT_TRUE(store.list_active_devices(bob_id).value->empty());
  }

  client.close();
  reader_thread.join();
  gateway.stop();
  control_http.stop();
  io_ctx.stop();
  srv_thread.join();
}

// ---------------------------------------------------------------------------
// CLI-4, CLI-5, CLI-6: Version parity, --check-config, help copy, REPL, aliases
// ---------------------------------------------------------------------------
TEST(Batch5HardeningTest, Cli4Cli5Cli6VersionCheckConfigHelpReplAndAliasCleanup) {
  TempDirGuard tmp("cli456");

  // CLI-4 Assertion 1: teleneko-server --version and teleneko --version report identical TELENEKO_VERSION.
  const auto cli_ver = run_binary_capture({TELENEKO_CLI_BIN, "--version"});
  const auto srv_ver = run_binary_capture({TELENEKO_SERVER_BIN, "--version"});
  ASSERT_EQ(cli_ver.exit_code, 0) << cli_ver.output;
  ASSERT_EQ(srv_ver.exit_code, 0) << srv_ver.output;
  auto extract_ver_token = [](const std::string& s) {
    std::istringstream iss(s);
    std::string prog, ver;
    iss >> prog >> ver;
    return ver;
  };
  EXPECT_EQ(extract_ver_token(cli_ver.output), std::string(TELENEKO_VERSION));
  EXPECT_EQ(extract_ver_token(srv_ver.output), std::string(TELENEKO_VERSION));
  EXPECT_EQ(extract_ver_token(cli_ver.output), extract_ver_token(srv_ver.output));

  // CLI-4 Assertion 2: `teleneko-server -c valid.toml --check-config` exits 0 without binding ports;
  //                    bad config exits != 0.
  const auto cert_path = tmp.dir / "valid.crt";
  const auto key_path = tmp.dir / "valid.key";
  generate_self_signed_pem(cert_path, key_path);

  // Bind a loopback port right now to prove --check-config does NOT bind it!
  asio::io_context io;
  asio::ip::tcp::acceptor occupied(io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  const uint16_t occupied_port = occupied.local_endpoint().port();

  const auto valid_toml = tmp.dir / "valid.toml";
  write_file_0600(
      valid_toml,
      "[storage]\ndb_path = \"" + (tmp.dir / "check.db").string() + "\"\n"
      "[tls]\nbind = \"127.0.0.1\"\nport = " + std::to_string(occupied_port) + "\n"
      "cert_pem = \"" + cert_path.string() + "\"\nkey_pem = \"" + key_path.string() + "\"\n"
      "[control_plane]\nbind = \"127.0.0.1\"\nport = " + std::to_string(occupied_port) + "\n");

  const auto ok_check =
      run_binary_capture({TELENEKO_SERVER_BIN, "-c", valid_toml.string(), "--check-config"});
  EXPECT_EQ(ok_check.exit_code, 0) << ok_check.output;

  const auto bad_toml = tmp.dir / "bad.toml";
  write_file_0600(bad_toml, "[tls]\nport = not_a_number\n");
  const auto bad_check =
      run_binary_capture({TELENEKO_SERVER_BIN, "-c", bad_toml.string(), "--check-config"});
  EXPECT_NE(bad_check.exit_code, 0);

  // CLI-4 Assertion 3: `teleneko chat policy set --help` contains "Admin/Owner" and NOT "Moderator/Admin/Owner".
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_cli({"teleneko", "chat", "policy", "set", "--help"}, out, err), 0);
    EXPECT_NE(out.str().find("Admin/Owner"), std::string::npos);
    EXPECT_EQ(out.str().find("Moderator/Admin/Owner"), std::string::npos);
  }

  // CLI-6 Assertion 1: All 3 removed legacy hidden aliases MUST fail (exit_code != 0)
  //                    and help output matches supported commands 1:1.
  {
    std::ostringstream out, err;
    EXPECT_NE(invoke_cli({"teleneko", "audit-decrypt"}, out, err), 0);
    EXPECT_NE(invoke_cli({"teleneko", "chat", "set-retention"}, out, err), 0);
    EXPECT_NE(invoke_cli({"teleneko", "chat", "set-slow-mode"}, out, err), 0);

    out.str("");
    err.str("");
    ASSERT_EQ(invoke_cli({"teleneko", "--help"}, out, err), 0);
    const std::string help_text = out.str();
    for (const char* expected_cmd :
         {"init", "backup", "restore", "doctor", "prune", "keys", "user", "device", "guest", "chat",
          "policy", "audit", "invite", "version"}) {
      EXPECT_NE(help_text.find(expected_cmd), std::string::npos) << "Missing: " << expected_cmd;
    }
    EXPECT_EQ(help_text.find("audit-decrypt"), std::string::npos);

    const auto srv_help = run_binary_capture({TELENEKO_SERVER_BIN, "--help"});
    ASSERT_EQ(srv_help.exit_code, 0);
    EXPECT_NE(srv_help.output.find("TELENEKO_*"), std::string::npos);
    EXPECT_NE(srv_help.output.find("--check-config"), std::string::npos);
  }

  // CLI-5 Assertions 1 & 2: REPL escaped quotes `"Team \"Alpha\""` & `use-totp-kek` -> TKT1 encrypted secret.
  {
    const auto db_path = tmp.dir / "repl.db";
    const auto tak_priv = tmp.dir / "repl_tak.hex";
    const auto kek_file = tmp.dir / "repl_kek.key";
    write_file_0600(kek_file, bytes_to_hex(SecureByteBuffer::random(32).span()) + "\n");

    std::ostringstream init_out, init_err;
    ASSERT_EQ(invoke_cli({"teleneko", "init", "--db", db_path.string(), "--tak-priv-out",
                          tak_priv.string()},
                         init_out, init_err),
              0);

    std::istringstream repl_in(
        "help\n"
        "use-db " + db_path.string() + "\n"
        "use-totp-kek " + kek_file.string() + "\n"
        "chat create --title \"Team \\\"Alpha\\\"\"\n"
        "chat create --title 'Ops Core'\n"
        "user create --username totp_repl_user --password ReplPass#2026 --enable-totp\n"
        "exit\n");
    std::ostringstream repl_out, repl_err;
    ASSERT_EQ(run_interactive_shell(repl_in, repl_out, repl_err, OutputStyle{false, false}), 0)
        << repl_err.str();

    // REPL help synced with new commands.
    EXPECT_NE(repl_out.str().find("user set-dm-policy"), std::string::npos);
    EXPECT_NE(repl_out.str().find("use-totp-kek"), std::string::npos);
    EXPECT_NE(repl_out.str().find("keys export-encrypted"), std::string::npos);

    SqliteTrackAStore store(db_path.string());
    const auto chats = store.list_all_chats(10);
    ASSERT_TRUE(chats.ok());
    bool found_quoted_title = false;
    bool found_single_quoted = false;
    for (const auto& c : *chats.value) {
      if (c.title == "Team \"Alpha\"") found_quoted_title = true;
      if (c.title == "Ops Core") found_single_quoted = true;
    }
    EXPECT_TRUE(found_quoted_title);
    EXPECT_TRUE(found_single_quoted);

    const auto u = store.find_user_by_username("totp_repl_user");
    ASSERT_TRUE(u.ok());
    EXPECT_TRUE(u.value->totp_enabled);
    EXPECT_TRUE(TotpAuthenticator::is_encrypted_totp_secret(u.value->totp_secret_enc));
  }
}

// ---------------------------------------------------------------------------
// DB-3: External audit anchor + DBA full-chain rewrite detection
// ---------------------------------------------------------------------------
TEST(Batch5HardeningTest, Db3ExternalAuditAnchorDefeatsFullChainDbaRewrite) {
  TempDirGuard tmp("db3");
  const auto db_path = tmp.dir / "audit_anchor.db";
  const auto media_root = tmp.dir / "media";
  const auto tak_priv = tmp.dir / "tak_priv.hex";
  const auto anchor_file = tmp.dir / "external_audit_anchors.jsonl";

  std::ostringstream out, err;
  ASSERT_EQ(invoke_cli({"teleneko", "init", "--db", db_path.string(), "--media-root",
                        media_root.string(), "--tak-priv-out", tak_priv.string()},
                       out, err),
            0)
      << err.str();

  // Generate 3 audit log entries via CLI writes.
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "user", "create", "--username",
                        "aud_u1", "--password", "Pass#123456"},
                       out, err),
            0);
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "user", "create", "--username",
                        "aud_u2", "--password", "Pass#123456"},
                       out, err),
            0);
  ASSERT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "policy", "set", "--guest-enabled"},
                       out, err),
            0);

  // Run TrackAMaintenanceRunner::run_once() with external append-only audit anchor file.
  std::string external_anchor_hash;
  {
    SqliteTrackAStore store(db_path.string());
    TrackAChatService track_a(store, Ed25519KeyPair::generate());
    CasMediaStorage cas(media_root, store);
    TrackAMaintenanceRunner runner(store, track_a, cas);
    runner.set_audit_anchor_file(anchor_file);
    runner.set_audit_anchor_callback([&](const AuditAnchorRecord& rec) {
      external_anchor_hash = rec.entry_hash_hex;
    });
    const auto rep = runner.run_once(current_utc_ms());
    EXPECT_EQ(rep.audit_anchors_emitted, 1U);
  }
  ASSERT_EQ(external_anchor_hash.size(), 64U);
  ASSERT_TRUE(std::filesystem::exists(anchor_file));

  // Intact chain passes both `--anchor` and `--anchor-file` verification.
  out.str("");
  err.str("");
  EXPECT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "audit", "verify-chain",
                        "--anchor", external_anchor_hash},
                       out, err),
            0)
      << err.str();
  EXPECT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "--json", "audit", "verify-chain",
                        "--anchor-file", anchor_file.string()},
                       out, err),
            0)
      << err.str();

  // Simulate rogue DBA altering the earliest audit_logs row AND recomputing the ENTIRE chain!
  {
    SqliteTrackAStore store(db_path.string());
    const auto logs_res = store.list_audit_logs(100);
    ASSERT_TRUE(logs_res.ok());
    ASSERT_GE(logs_res.value->size(), 3U);
    std::vector<AuditLogRecord> asc(logs_res.value->rbegin(), logs_res.value->rend());

    // Tamper row 0 metadata and recompute prev_log_hash + entry_hash for ALL rows.
    asc[0].metadata_json = R"({"tampered_by_dba":true})";
    std::array<uint8_t, 32> prev{};
    for (auto& rec : asc) {
      rec.prev_log_hash = prev;
      CanonicalSerializer ser("teleneko.v1.audit.log");
      ser.write_string(rec.audit_id);
      ser.write_string(rec.actor_id);
      ser.write_string(rec.actor_kind);
      ser.write_string(rec.action_type);
      ser.write_string(rec.target_chat_id.value_or(""));
      ser.write_string(rec.target_entity_id.value_or(""));
      ser.write_string(rec.metadata_json);
      ser.write_fixed_bytes(rec.prev_log_hash);
      ser.write_i64(rec.created_at_ms);
      rec.entry_hash = sha256_digest(ser.span());
      prev = rec.entry_hash;
    }

    // Write the forged, internally consistent chain directly into SQLite as DBA.
    sqlite3* raw_db = nullptr;
    ASSERT_EQ(sqlite3_open(db_path.c_str(), &raw_db), SQLITE_OK);
    for (const auto& rec : asc) {
      sqlite3_stmt* stmt = nullptr;
      ASSERT_EQ(sqlite3_prepare_v2(
                    raw_db,
                    "UPDATE audit_logs SET metadata_json=?, prev_log_hash=?, entry_hash=? "
                    "WHERE audit_id=?",
                    -1, &stmt, nullptr),
                SQLITE_OK);
      sqlite3_bind_text(stmt, 1, rec.metadata_json.c_str(),
                        static_cast<int>(rec.metadata_json.size()), SQLITE_TRANSIENT);
      sqlite3_bind_blob(stmt, 2, rec.prev_log_hash.data(), 32, SQLITE_TRANSIENT);
      sqlite3_bind_blob(stmt, 3, rec.entry_hash.data(), 32, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 4, rec.audit_id.c_str(), static_cast<int>(rec.audit_id.size()),
                        SQLITE_TRANSIENT);
      ASSERT_EQ(sqlite3_step(stmt), SQLITE_DONE);
      sqlite3_finalize(stmt);
    }
    sqlite3_close(raw_db);
  }

  // Without external anchor, DBA's forged chain looks locally self-consistent...
  EXPECT_EQ(invoke_cli({"teleneko", "--db", db_path.string(), "audit", "verify-chain"}, out, err),
            0);
  // ...but WITH `--anchor <external_anchor_hash>` or `--anchor-file`, verification STRICTLY FAILS!
  EXPECT_NE(invoke_cli({"teleneko", "--db", db_path.string(), "audit", "verify-chain", "--anchor",
                        external_anchor_hash},
                       out, err),
            0);
  EXPECT_NE(invoke_cli({"teleneko", "--db", db_path.string(), "audit", "verify-chain",
                        "--anchor-file", anchor_file.string()},
                       out, err),
            0);
}
