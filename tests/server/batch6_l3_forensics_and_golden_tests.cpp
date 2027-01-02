/**
 * @file batch6_l3_forensics_and_golden_tests.cpp
 * @brief Batch 6 L3 black-box TLS 1.3/zero-ticket/SPKI forensics, Track B active-session
 *        SIGKILL zero-disk Canary audit, frozen legacy golden-vector regression (TKV1, v1
 *        DualKeyEnvelope, TNK1/CanonicalSerializer/MerkleHashTree, v1 SQLite schema), and
 *        targeted L1 crypto/storage edge-case assertions.
 */

#include <gtest/gtest.h>

#include <asio.hpp>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/encrypted_announcement.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::client::network;
using namespace teleneko::client::storage;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(std::string_view tag) {
    dir = std::filesystem::temp_directory_path() /
          ("teleneko_b6_" + std::string(tag) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "_" +
           std::to_string(static_cast<long>(::getpid())));
    std::filesystem::create_directories(dir);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

std::string load_sqlite_schema() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::vector<uint8_t> decode_hex(std::string_view hex) {
  auto nib = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
    return 0;
  };
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2U);
  for (size_t i = 0; i + 1U < hex.size(); i += 2U) {
    out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4U) | nib(hex[i + 1U])));
  }
  return out;
}

std::string encode_hex(std::span<const uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

struct EphemeralPkiWithSpki {
  std::filesystem::path ca_cert_pem;
  std::filesystem::path server_cert_pem;
  std::filesystem::path server_key_pem;
  std::string server_spki_sha256;
};

bool generate_ephemeral_pki_with_spki(const std::filesystem::path& dir,
                                      EphemeralPkiWithSpki& out) {
  auto gen_ec_key = []() -> EVP_PKEY* {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!kctx) return nullptr;
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1) {
      EVP_PKEY_keygen(kctx, &pkey);
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
  };

  auto add_ext = [](X509* cert, X509* issuer, int nid, const char* value) -> bool {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ex) return false;
    const bool ok = (X509_add_ext(cert, ex, -1) == 1);
    X509_EXTENSION_free(ex);
    return ok;
  };

  EVP_PKEY* ca_key = gen_ec_key();
  EVP_PKEY* srv_key = gen_ec_key();
  if (!ca_key || !srv_key) return false;

  X509* ca_cert = X509_new();
  X509_set_version(ca_cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(ca_cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(ca_cert), 86400);
  X509_set_pubkey(ca_cert, ca_key);
  X509_NAME* ca_name = X509_get_subject_name(ca_cert);
  X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Teleneko L3 Test CA"),
                             -1, -1, 0);
  X509_set_issuer_name(ca_cert, ca_name);
  add_ext(ca_cert, ca_cert, NID_basic_constraints, "critical,CA:TRUE");
  add_ext(ca_cert, ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign");
  const bool ca_signed = (X509_sign(ca_cert, ca_key, EVP_sha256()) > 0);

  X509* srv_cert = X509_new();
  X509_set_version(srv_cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(srv_cert), 2);
  X509_gmtime_adj(X509_getm_notBefore(srv_cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(srv_cert), 86400);
  X509_set_pubkey(srv_cert, srv_key);
  X509_NAME* srv_name = X509_get_subject_name(srv_cert);
  X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  const bool srv_signed = (X509_sign(srv_cert, ca_key, EVP_sha256()) > 0);

  // Compute canonical leaf SPKI SHA-256 fingerprint.
  const X509_PUBKEY* pub = X509_get_X509_PUBKEY(srv_cert);
  const int der_len = i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pub), nullptr);
  std::vector<uint8_t> spki_der(static_cast<size_t>(std::max(0, der_len)));
  unsigned char* ptr = spki_der.data();
  const bool spki_ok = (der_len > 0 &&
                        i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pub), &ptr) == der_len);
  out.server_spki_sha256 = spki_ok ? sha256_hex(spki_der) : "";

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "server.pem";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* c) {
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_key = [](const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    ::chmod(p.c_str(), 0600);
    return ok;
  };

  const bool ok = ca_signed && srv_signed && spki_ok &&
                  write_x509(out.ca_cert_pem, ca_cert) &&
                  write_x509(out.server_cert_pem, srv_cert) &&
                  write_key(out.server_key_pem, srv_key);

  X509_free(srv_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
  return ok;
}

uint16_t reserve_free_tcp_port() {
  asio::io_context io;
  asio::ip::tcp::acceptor acc(io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  return acc.local_endpoint().port();
}

struct SubprocessOutput {
  int exit_code = -1;
  std::string output;
};

SubprocessOutput run_command_capture(const std::vector<std::string>& args) {
  int pipefd[2]{-1, -1};
  if (::pipe(pipefd) != 0) return {-1, ""};
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::close(pipefd[0]);
    ::dup2(pipefd[1], STDOUT_FILENO);
    ::dup2(pipefd[1], STDERR_FILENO);
    ::close(pipefd[1]);
    std::vector<char*> cargs;
    cargs.reserve(args.size() + 1U);
    for (const auto& s : args) cargs.push_back(const_cast<char*>(s.c_str()));
    cargs.push_back(nullptr);
    ::execvp(cargs[0], cargs.data());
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
  return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, std::move(out)};
}

// =============================================================================
// L3-1: External Black-Box TLS 1.3 / Zero NewSessionTicket / SPKI Verification
// =============================================================================
TEST(Batch6L3ForensicsTest, ExternalBlackBoxTls13ZeroTicketAndSpkiPinning) {
  TempDirGuard tmp("l3_tls");
  EphemeralPkiWithSpki pki;
  ASSERT_TRUE(generate_ephemeral_pki_with_spki(tmp.dir, pki));
  ASSERT_EQ(pki.server_spki_sha256.size(), 64U);

  SqliteTrackAStore store((tmp.dir / "tls.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = 1'735'000'000'000LL;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  AuthenticationService auth(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  ASSERT_GT(port, 0U);

  std::thread io_thread([&]() { io_ctx.run(); });

  // 1) Run external Python + OpenSSL black-box probe script against the live TLS gateway.
  const auto script_path =
      (std::filesystem::path(TELENEKO_SOURCE_DIR) / "scripts/verify_l3_tls_blackbox.py").string();
  const auto res = run_command_capture({
      "python3",
      script_path,
      "--host",
      "127.0.0.1",
      "--port",
      std::to_string(port),
      "--expected-spki",
      pki.server_spki_sha256,
  });

  EXPECT_EQ(res.exit_code, 0) << res.output;
  EXPECT_NE(res.output.find("tls12_rejected=true"), std::string::npos) << res.output;
  EXPECT_NE(res.output.find("tls13_accepted=true"), std::string::npos) << res.output;
  EXPECT_NE(res.output.find("new_session_ticket_count=0"), std::string::npos) << res.output;
  EXPECT_NE(res.output.find("spki_pin_match=true"), std::string::npos) << res.output;

  // 2) Verify TlsBinaryClient SPKI pin enforcement (exact match == true, 1-char mismatch == false).
  {
    TlsClientConfig good_cfg;
    good_cfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
    good_cfg.pinned_server_spki_sha256 = pki.server_spki_sha256;
    TlsBinaryClient good_cli(good_cfg);
    std::string err;
    EXPECT_TRUE(good_cli.connect("127.0.0.1", port, &err)) << err;
    good_cli.close();
  }
  {
    TlsClientConfig bad_cfg;
    bad_cfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
    bad_cfg.pinned_server_spki_sha256 = pki.server_spki_sha256;
    bad_cfg.pinned_server_spki_sha256[0] =
        (bad_cfg.pinned_server_spki_sha256[0] == 'a') ? 'b' : 'a';
    TlsBinaryClient bad_cli(bad_cfg);
    std::string err;
    EXPECT_FALSE(bad_cli.connect("127.0.0.1", port, &err));
  }

  gateway.stop();
  io_ctx.stop();
  io_thread.join();
}

// =============================================================================
// L3-2: Track B Active Session + SIGKILL Zero-Disk / DB / WAL / Log Canary Audit
// =============================================================================
TEST(Batch6L3ForensicsTest, TrackBActiveSessionSigkillLeavesZeroCanaryHitsOnDisk) {
  const std::filesystem::path server_bin(TELENEKO_SERVER_BIN);
  ASSERT_TRUE(std::filesystem::exists(server_bin)) << "Missing binary: " << server_bin;

  TempDirGuard tmp("l3_sigkill");
  EphemeralPkiWithSpki pki;
  ASSERT_TRUE(generate_ephemeral_pki_with_spki(tmp.dir, pki));

  const auto db_path = tmp.dir / "daemon.db";
  const auto media_dir = tmp.dir / "media";
  const auto toml_path = tmp.dir / "server.toml";
  const auto log_path = tmp.dir / "server_jsonl.log";

  std::string alice_uid;
  std::string bob_uid;
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    ServerPolicyRecord pol;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = X25519KeyPair::generate().public_key;
    pol.updated_at_ms = 1'735'000'000'000LL;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    UserRecord a;
    a.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    a.username = "l3_alice";
    a.password_hash = *TotpAuthenticator::hash_secret_argon2id("Alice#L3Pass2026");
    a.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    a.created_at_ms = 1'735'000'000'000LL;
    ASSERT_TRUE(store.create_user(a).ok());
    alice_uid = a.user_id;

    UserRecord b;
    b.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    b.username = "l3_bob";
    b.password_hash = *TotpAuthenticator::hash_secret_argon2id("Bob#L3Pass2026");
    b.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    b.created_at_ms = 1'735'000'000'000LL;
    ASSERT_TRUE(store.create_user(b).ok());
    bob_uid = b.user_id;
  }

  const uint16_t tls_port = reserve_free_tcp_port();
  const uint16_t http_port = reserve_free_tcp_port();
  {
    std::ofstream ofs(toml_path);
    ofs << "[tls]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << tls_port << "\n"
        << "cert_pem = \"" << pki.server_cert_pem.string() << "\"\n"
        << "key_pem = \"" << pki.server_key_pem.string() << "\"\n"
        << "[storage]\n"
        << "db_path = \"" << db_path.string() << "\"\n"
        << "media_root = \"" << media_dir.string() << "\"\n"
        << "[control_plane]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << http_port << "\n"
        << "bearer_token = \"l3-forensic-token\"\n"
        << "[keys]\n"
        << "checkpoint_key_file = \"" << (tmp.dir / "checkpoint_ed25519.key").string() << "\"\n"
        << "totp_kek_file = \"" << (tmp.dir / "totp_kek.key").string() << "\"\n"
        << "[logging]\n"
        << "format = \"jsonl\"\n"
        << "level = \"debug\"\n";
  }

  const pid_t pid = ::fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    const int log_fd = ::open(log_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (log_fd >= 0) {
      ::dup2(log_fd, STDOUT_FILENO);
      ::dup2(log_fd, STDERR_FILENO);
      ::close(log_fd);
    }
    if (::chdir(tmp.dir.c_str()) != 0) {
      ::_exit(126);
    }
    ::execl(server_bin.string().c_str(), server_bin.string().c_str(),
            "--config", toml_path.string().c_str(), static_cast<char*>(nullptr));
    ::_exit(127);
  }
  struct ChildGuard {
    pid_t child = -1;
    ~ChildGuard() {
      if (child > 0) {
        ::kill(child, SIGKILL);
        int st = 0;
        (void)::waitpid(child, &st, 0);
      }
    }
  } child_guard{pid};

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  ccfg.io_timeout_sec = 5;
  TlsBinaryClient alice_cli(ccfg);
  TlsBinaryClient bob_cli(ccfg);

  bool connected = false;
  std::string err;
  for (int i = 0; i < 100; ++i) {
    if (alice_cli.connect("127.0.0.1", tls_port, &err)) {
      connected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(connected) << err;
  ASSERT_TRUE(bob_cli.connect("127.0.0.1", tls_port, &err)) << err;

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();

  const auto alice_login = alice_cli.login("l3_alice", "Alice#L3Pass2026", "", "", "alice-l3",
                                           alice_sign.public_key, alice_dh.public_key);
  ASSERT_TRUE(alice_login.has_value());
  const auto bob_login = bob_cli.login("l3_bob", "Bob#L3Pass2026", "", "", "bob-l3",
                                       bob_sign.public_key, bob_dh.public_key);
  ASSERT_TRUE(bob_login.has_value());

  // Establish a live Track B session (s_<uuidv7>) and transmit high-entropy Canary payloads.
  const std::string track_b_session_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string canary_ratchet = "CANARY_TRACK_B_RATCHET_9F8E7D6C5B4A3210";
  const std::string canary_media = "CANARY_TRACK_B_MEDIA_A1B2C3D4E5F60718";
  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  const auto alice_eph = X25519KeyPair::generate();
  const auto bob_eph = X25519KeyPair::generate();

  teleneko::proto::track_b::SessionBindOffer offer;
  offer.set_session_id(track_b_session_id);
  offer.set_initiator_user_id(alice_uid);
  offer.set_initiator_device_id(alice_login->device_id());
  offer.set_peer_user_id(bob_uid);
  offer.set_peer_device_id(bob_login->device_id());
  offer.set_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  offer.set_created_at_ms(now_ms);
  const auto offer_pre = canonical_track_b_bind_offer_payload(
      track_b_session_id, alice_uid, alice_login->device_id(),
      bob_uid, bob_login->device_id(), alice_eph.public_key, now_ms);
  const auto offer_sig = ed25519_sign(offer_pre, alice_sign.secret_key);
  ASSERT_TRUE(offer_sig.has_value());
  offer.set_bind_sig(offer_sig->data(), offer_sig->size());
  std::string offer_wire;
  ASSERT_TRUE(offer.SerializeToString(&offer_wire));
  ASSERT_TRUE(alice_cli.send_frame(
      FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(offer_wire.data()),
                               offer_wire.size()),
      0, 1));

  const auto alice_offer_ack = alice_cli.read_frame();
  ASSERT_TRUE(alice_offer_ack.has_value());
  ASSERT_EQ(alice_offer_ack->header.msg_type, FrameMsgType::ControlAck);

  const auto bob_got_offer = bob_cli.read_frame();
  ASSERT_TRUE(bob_got_offer.has_value());
  EXPECT_EQ(bob_got_offer->header.track, FrameTrack::TrackB);
  EXPECT_EQ(bob_got_offer->header.msg_type, FrameMsgType::TrackBSessionOffer);

  teleneko::proto::track_b::SessionBindAccept accept;
  accept.set_session_id(track_b_session_id);
  accept.set_peer_user_id(bob_uid);
  accept.set_peer_device_id(bob_login->device_id());
  accept.set_ephemeral_x25519_pub(bob_eph.public_key.data(), bob_eph.public_key.size());
  accept.set_accepted_at_ms(now_ms);
  accept.set_initiator_user_id(alice_uid);
  accept.set_initiator_device_id(alice_login->device_id());
  accept.set_initiator_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  const auto accept_pre = canonical_track_b_bind_accept_payload(
      track_b_session_id, alice_uid, alice_login->device_id(), alice_eph.public_key,
      bob_uid, bob_login->device_id(), bob_eph.public_key, now_ms);
  const auto accept_sig = ed25519_sign(accept_pre, bob_sign.secret_key);
  ASSERT_TRUE(accept_sig.has_value());
  accept.set_bind_sig(accept_sig->data(), accept_sig->size());
  std::string accept_wire;
  ASSERT_TRUE(accept.SerializeToString(&accept_wire));
  ASSERT_TRUE(bob_cli.send_frame(
      FrameTrack::TrackB, FrameMsgType::TrackBSessionAccept,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(accept_wire.data()),
                               accept_wire.size()),
      0, 2));

  const auto bob_accept_ack = bob_cli.read_frame();
  ASSERT_TRUE(bob_accept_ack.has_value());
  ASSERT_EQ(bob_accept_ack->header.msg_type, FrameMsgType::ControlAck);

  const auto alice_got_accept = alice_cli.read_frame();
  ASSERT_TRUE(alice_got_accept.has_value());
  EXPECT_EQ(alice_got_accept->header.msg_type, FrameMsgType::TrackBSessionAccept);

  // Send Track B RatchetMessageFrame + EphemeralMediaChunkFrame carrying Canaries.
  teleneko::proto::track_b::RatchetMessageFrame rmsg;
  rmsg.set_session_id(track_b_session_id);
  rmsg.set_ratchet_dh_pub(std::string(32, '\x5E'));
  rmsg.set_prev_chain_len(0);
  rmsg.set_msg_num(1);
  rmsg.set_nonce(std::string(24, '\x6F'));
  rmsg.set_ciphertext(canary_ratchet);
  std::string rmsg_wire;
  ASSERT_TRUE(rmsg.SerializeToString(&rmsg_wire));
  ASSERT_TRUE(alice_cli.send_frame(
      FrameTrack::TrackB, FrameMsgType::TrackBRatchetMessage,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rmsg_wire.data()),
                               rmsg_wire.size()),
      0, 3));

  const auto alice_msg_ack = alice_cli.read_frame();
  ASSERT_TRUE(alice_msg_ack.has_value());
  ASSERT_EQ(alice_msg_ack->header.msg_type, FrameMsgType::ControlAck);

  const auto bob_got_msg = bob_cli.read_frame();
  ASSERT_TRUE(bob_got_msg.has_value());
  EXPECT_EQ(bob_got_msg->header.msg_type, FrameMsgType::TrackBRatchetMessage);
  teleneko::proto::track_b::RatchetMessageFrame recv_rmsg;
  ASSERT_TRUE(recv_rmsg.ParseFromArray(bob_got_msg->payload.data(),
                                       static_cast<int>(bob_got_msg->payload.size())));
  EXPECT_EQ(recv_rmsg.ciphertext(), canary_ratchet);

  teleneko::proto::track_b::EphemeralMediaChunkFrame mchunk;
  mchunk.set_session_id(track_b_session_id);
  mchunk.set_stream_id("stream_l3_canary_01");
  mchunk.set_chunk_index(0);
  mchunk.set_nonce(std::string(24, '\x7A'));
  mchunk.set_ciphertext(canary_media);
  std::string mchunk_wire;
  ASSERT_TRUE(mchunk.SerializeToString(&mchunk_wire));
  ASSERT_TRUE(alice_cli.send_frame(
      FrameTrack::TrackB, FrameMsgType::TrackBEphemeralMediaChunk,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(mchunk_wire.data()),
                               mchunk_wire.size()),
      0, 4));

  const auto alice_media_ack = alice_cli.read_frame();
  ASSERT_TRUE(alice_media_ack.has_value());
  ASSERT_EQ(alice_media_ack->header.msg_type, FrameMsgType::ControlAck);

  const auto bob_got_media = bob_cli.read_frame();
  ASSERT_TRUE(bob_got_media.has_value());
  EXPECT_EQ(bob_got_media->header.msg_type, FrameMsgType::TrackBEphemeralMediaChunk);

  // Abruptly SIGKILL `teleneko-server` while Track B session is hot in RAM (no graceful wipe).
  ASSERT_EQ(::kill(pid, SIGKILL), 0);
  int status = 0;
  ASSERT_EQ(::waitpid(pid, &status, 0), pid);
  child_guard.child = -1;
  EXPECT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGKILL);

  alice_cli.close();
  bob_cli.close();

  // Forensic scan: every single file under tmp.dir (DB, WAL, SHM, media, JSONL log, keys)
  // MUST contain ZERO occurrences of Track B session_id or either Canary payload.
  const std::vector<std::string> canaries = {
      track_b_session_id,
      canary_ratchet,
      canary_media,
      "stream_l3_canary_01",
  };
  size_t total_canary_hits = 0;
  size_t files_scanned = 0;
  size_t core_files_found = 0;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(tmp.dir)) {
    if (!entry.is_regular_file()) continue;
    ++files_scanned;
    const std::string fname = entry.path().filename().string();
    if (fname == "core" || fname.rfind("core.", 0) == 0) {
      ++core_files_found;
    }
    std::ifstream ifs(entry.path(), std::ios::binary);
    const std::string raw((std::istreambuf_iterator<char>(ifs)),
                          std::istreambuf_iterator<char>());
    for (const auto& needle : canaries) {
      if (raw.find(needle) != std::string::npos) {
        ++total_canary_hits;
        ADD_FAILURE() << "Canary '" << needle << "' leaked on disk in " << entry.path();
      }
    }
  }
  EXPECT_GT(files_scanned, 0U);
  EXPECT_EQ(core_files_found, 0U);
  EXPECT_EQ(total_canary_hits, 0U);

  // Confirm SQLite database has zero Track B tables and zero s_% references.
  sqlite3* db = nullptr;
  ASSERT_EQ(sqlite3_open(db_path.c_str(), &db), SQLITE_OK);
  auto count_query = [&](const char* sql) -> int64_t {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return -1;
    int64_t v = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return v;
  };
  EXPECT_EQ(count_query("SELECT COUNT(*) FROM sqlite_master WHERE lower(name) LIKE '%track_b%'"), 0);
  EXPECT_EQ(count_query("SELECT COUNT(*) FROM chats WHERE chat_id LIKE 's_%'"), 0);
  EXPECT_EQ(count_query("SELECT COUNT(*) FROM audit_logs WHERE target_chat_id LIKE 's_%' "
                        "OR target_entity_id LIKE 's_%' OR metadata_json LIKE '%s_%'"),
            0);
  sqlite3_close(db);
}

// =============================================================================
// L3-3: Frozen Legacy Golden Vectors (TKV1, v1 DualKeyEnvelope, Wire/Merkle, v1 Schema)
// =============================================================================
TEST(Batch6L3ForensicsTest, FrozenGoldenVectorsLegacyTkv1V1EnvelopeWireAndSchemaRegression) {
  // 1) Frozen legacy pre-EXT1/EXT2/EXT3 "TKV1" vault blob (immutable hex vector).
  static constexpr std::string_view kFrozenLegacyTkv1Hex =
      "544b5631017de3d4abd965e61025427695dbd5b7c0c6e1a95f3804d3ed469f59"
      "dd4cb0915f11d8bbf23806b597f33694f39d9db004ac0e96a9b4e0408ad988f1"
      "19ebc4b459e921c3fbff4cc393dfa3b2447e889079fbf963f81ebcdb6f17cc35"
      "f3e927182cc07fee3caebacf3a22be9be77d98374d694d7f16f45e84868c52d6"
      "35f07972ea4d3dc348260839f98e6cf595391449c60f6cbab8fcf57c758fd690"
      "c631a39fc4a08bb287d63f21516a5a9ee6374d9d2b2a9282d2a6992103813204"
      "f392e3e22b4f06ec47ac3a5bda536e620570c604daea519c6381222a003b53f3"
      "edcccc001400a3f2224516a0c5cc7ead68b0d2258332295e9acfe642c71b39e3"
      "f508005c0c3a10fa7be19fbb0a4c8ce074423a767bfc6b08608ebbae94e301bc"
      "6d8a4ed07c383d4dfd52821f81d64e935bb38bf221a8db9efe26c0e95673056c"
      "ef45dcde2d46073a6ec60994af64b068476fbf73e0b30573b12a7bdc7d26fd87"
      "1665ef61b48db862b22b3d8448b12a9ce83c9cc1697d3bfd32d6b7d39e5d194b"
      "82f59d126d8a940378";

  const auto tkv1_bytes = decode_hex(kFrozenLegacyTkv1Hex);
  std::string err;
  const auto opened_vault = EncryptedLocalVault::open_bytes("golden-v1-passphrase", tkv1_bytes, &err);
  ASSERT_TRUE(opened_vault.has_value()) << err;
  EXPECT_EQ(opened_vault->server_host, "chat.golden.example");
  EXPECT_EQ(opened_vault->server_port, 8443U);
  EXPECT_EQ(opened_vault->user_id, "u_01950000-0000-7000-8000-000000000011");
  EXPECT_EQ(opened_vault->username, "golden_alice");
  EXPECT_EQ(opened_vault->device_id, "d_01950000-0000-7000-8000-000000000022");
  EXPECT_EQ(opened_vault->device_name, "golden-laptop");
  ASSERT_EQ(opened_vault->track_a_chats.size(), 1U);
  EXPECT_EQ(opened_vault->track_a_chats[0].chat_id, "c_01950000-0000-7000-8000-000000000033");
  EXPECT_EQ(opened_vault->track_a_chats[0].epoch, 2U);
  EXPECT_EQ(opened_vault->track_a_chats[0].last_synced_seq, 77U);
  EXPECT_FALSE(opened_vault->pinned_audit_policy.has_value());
  EXPECT_TRUE(opened_vault->pinned_merkle_checkpoints.empty());

  // Tampered frozen vault (1 bit flipped) & wrong passphrase MUST both fail.
  EXPECT_FALSE(EncryptedLocalVault::open_bytes("wrong-passphrase", tkv1_bytes, &err).has_value());
  auto tampered_tkv1 = tkv1_bytes;
  tampered_tkv1.back() ^= 0x01U;
  EXPECT_FALSE(EncryptedLocalVault::open_bytes("golden-v1-passphrase", tampered_tkv1, &err).has_value());

  // 2) Frozen legacy v1 DualKeyEnvelope (Single auditor, 92-byte wrapped_dek_audit).
  static constexpr std::string_view kTakSkHex =
      "80a1d851a056758c0cb1204f7b65b97ceb0e24c6326bd99cd077e1accd7cca34";
  static constexpr std::string_view kEnvCtHex =
      "339cce7941dac795cf86b94b121b1dbba1d213121d4d17aa43a1b5e5b4b87a86"
      "6152ff744fcd499957fab5e42bdddb2e2f8934";
  static constexpr std::string_view kEnvCnHex =
      "929aa92f0cc89ebfee3bcd7eac01dfe70179ed7bf794d996";
  static constexpr std::string_view kEnvWdgHex =
      "d7efa0ecb3a56e08b38d595343a19bf086d027a8780173c692157a287a1678f0"
      "1d6e800ea84c422294e99fa8ca0cd982";
  static constexpr std::string_view kEnvGwnHex =
      "5ea5763624fd00ad45cb39164c111810f2bce63aca16093f";
  static constexpr std::string_view kEnvWdaHex =
      "b198cbc679191c04b4f40bb5eceb7b108b03eecb9ba2dfa96dc28b8a41f50b4b"
      "0d14a18867daa5911d79e2471fdf0239471b5da3501e3a8808dd6de40b2adc2c"
      "442d6dc31cb0837a1961d762c9c752cd865d0de67146e3bd2a30e614";

  DualKeyEnvelope frozen_env;
  frozen_env.audit_key_version = 1;
  frozen_env.ciphertext = decode_hex(kEnvCtHex);
  const auto cn = decode_hex(kEnvCnHex);
  const auto gwn = decode_hex(kEnvGwnHex);
  ASSERT_EQ(cn.size(), 24U);
  ASSERT_EQ(gwn.size(), 24U);
  std::copy(cn.begin(), cn.end(), frozen_env.content_nonce.begin());
  std::copy(gwn.begin(), gwn.end(), frozen_env.group_wrap_nonce.begin());
  frozen_env.wrapped_dek_group = decode_hex(kEnvWdgHex);
  frozen_env.wrapped_dek_audit = decode_hex(kEnvWdaHex);
  ASSERT_EQ(frozen_env.wrapped_dek_audit.size(), 92U);

  const DualKeyEnvelopeContext ctx{"c_01950000-0000-7000-8000-000000000033",
                                   "m_01950000-0000-7000-8000-000000000044", 2, 1};
  std::array<uint8_t, 32> grp_key{};
  grp_key.fill(0x55U);
  const auto tak_sk_vec = decode_hex(kTakSkHex);
  SecureByteBuffer tak_sk(tak_sk_vec);

  EXPECT_EQ(inspect_envelope_audit_mode(frozen_env), AuditPolicyMode::Single);
  const auto pt_member = open_dual_key_envelope_as_member(ctx, frozen_env, grp_key);
  ASSERT_TRUE(pt_member.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(pt_member->data()), pt_member->size()),
            "frozen-v1-dual-key-golden-plaintext");

  const auto pt_audit = open_dual_key_envelope_for_audit(ctx, frozen_env, tak_sk);
  ASSERT_TRUE(pt_audit.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(pt_audit->data()), pt_audit->size()),
            "frozen-v1-dual-key-golden-plaintext");

  // 3) Frozen BinaryFrameHeader ("TNK1"), CanonicalSerializer, and MerkleHashTree golden vectors.
  const auto hdr_bytes = decode_hex("544e4b31010101000003002a00000400");
  ASSERT_EQ(hdr_bytes.size(), BinaryFrameHeader::kEncodedSize);
  std::array<uint8_t, BinaryFrameHeader::kEncodedSize> hdr_arr{};
  std::copy(hdr_bytes.begin(), hdr_bytes.end(), hdr_arr.begin());
  BinaryFrameHeader decoded_hdr;
  ASSERT_EQ(BinaryFrameHeader::decode(hdr_arr, decoded_hdr), ProtocolErrorCode::Ok);
  EXPECT_EQ(decoded_hdr.track, FrameTrack::TrackA);
  EXPECT_EQ(decoded_hdr.msg_type, FrameMsgType::TrackASendMessage);
  EXPECT_EQ(decoded_hdr.flags, 0x0003U);
  EXPECT_EQ(decoded_hdr.request_id, 42U);
  EXPECT_EQ(decoded_hdr.payload_len, 1024U);
  EXPECT_EQ(encode_hex(decoded_hdr.encode()), "544e4b31010101000003002a00000400");

  CanonicalSerializer cs("teleneko.golden.v1");
  cs.write_u8(0xABU);
  cs.write_u32(0x01020304U);
  cs.write_u64(0x1122334455667788ULL);
  cs.write_string("hello-golden");
  cs.write_sorted_string_list({"zeta", "alpha", "mu"});
  EXPECT_EQ(sha256_hex(cs.span()),
            "58e94369b6ecc6821a53100c3129f0024dee2fcacf348fafe20829e7321ee6ab");

  std::array<uint8_t, 32> d1{}, d2{};
  d1.fill(0xA1U);
  d2.fill(0xB2U);
  std::array<uint8_t, 64> s1{}, s2{};
  s1.fill(0xC3U);
  s2.fill(0xD4U);
  const auto leaf1 = MerkleHashTree::compute_leaf_hash(
      ctx.chat_id, 1, MerkleLeafKind::TrackAMessage,
      "m_01950000-0000-7000-8000-000000000044", d1, s1);
  const auto leaf2 = MerkleHashTree::compute_leaf_hash(
      ctx.chat_id, 2, MerkleLeafKind::TrackARecallTombstone,
      "r_01950000-0000-7000-8000-000000000045", d2, s2);
  const auto root = MerkleHashTree::compute_root({leaf1, leaf2});
  EXPECT_EQ(encode_hex(leaf1),
            "05ad02b05133e897b6f269328d3d5cf36fecf384e38bd4efd231357a5fcd1a65");
  EXPECT_EQ(encode_hex(leaf2),
            "f3950895d98c6d6f6bd557e9c02a84201c4a33e089d64a580ece3585c55f88a2");
  EXPECT_EQ(encode_hex(root),
            "34d2b9b2c0eaba91bb0477aaaeb5b5bafa8704a21f1d597b4e252eb13409f51f");
  const auto proof0 = MerkleHashTree::generate_inclusion_proof({leaf1, leaf2}, 0);
  ASSERT_TRUE(proof0.has_value());
  EXPECT_TRUE(MerkleHashTree::verify_inclusion_proof(leaf1, *proof0, root));

  // 4) Frozen v1 SQLite Schema migration idempotency + tamper checksum rejection + v1 row read.
  TempDirGuard tmp("l3_schema");
  SqliteTrackAStore store((tmp.dir / "v1_golden.db").string());
  ASSERT_TRUE(store.is_open());
  const std::string v1_sql = load_sqlite_schema();
  ASSERT_TRUE(store.apply_versioned_migration("0001_initial_track_a_schema", v1_sql, 1'735'000'000'000LL).ok());
  // Re-applying identical version + checksum MUST be idempotent.
  EXPECT_TRUE(store.apply_versioned_migration("0001_initial_track_a_schema", v1_sql, 1'735'000'000'100LL).ok());
  // Applying altered SQL under the same version MUST be rejected with InvalidSignature.
  EXPECT_EQ(store.apply_versioned_migration("0001_initial_track_a_schema", v1_sql + "\n-- tampered",
                                            1'735'000'000'200LL).code,
            ProtocolErrorCode::InvalidSignature);

  // Persist and read back a v1 Single-auditor message backed by the frozen DualKeyEnvelope.
  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  const auto tak_pk = decode_hex("a3c353c00367eef3fb473d3dd63e9265bcf9308d6ae449a38eeae75b04ef997b");
  std::copy(tak_pk.begin(), tak_pk.end(), pol.active_tak_pub.begin());
  pol.updated_at_ms = 1'735'000'000'000LL;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  UserRecord u;
  u.user_id = "u_01950000-0000-7000-8000-000000000011";
  u.username = "golden_v1_user";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Golden#Pass2026");
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.created_at_ms = 1'735'000'000'000LL;
  ASSERT_TRUE(store.create_user(u).ok());

  ChatRecord chat;
  chat.chat_id = ctx.chat_id;
  chat.chat_type = "group";
  chat.title = "Golden V1 Chat";
  chat.current_epoch = 2;
  chat.created_at_ms = 1'735'000'000'000LL;
  ASSERT_TRUE(store.create_chat(chat).ok());

  TrackAMessageRecord msg;
  msg.message_id = ctx.message_id;
  msg.chat_id = ctx.chat_id;
  msg.sender_id = u.user_id;
  msg.epoch = 2;
  msg.created_at_ms = 1'735'000'000'500LL;
  msg.ciphertext = frozen_env.ciphertext;
  msg.content_nonce.assign(frozen_env.content_nonce.begin(), frozen_env.content_nonce.end());
  msg.wrapped_dek_group = frozen_env.wrapped_dek_group;
  msg.group_wrap_nonce.assign(frozen_env.group_wrap_nonce.begin(), frozen_env.group_wrap_nonce.end());
  msg.wrapped_dek_audit = frozen_env.wrapped_dek_audit;
  msg.audit_key_version = 1;
  msg.sig_sender = s1;
  msg.merkle_leaf_hash = leaf1;
  ASSERT_TRUE(store.append_message(msg).ok());

  const auto loaded = store.fetch_sync_page(ctx.chat_id, 0, 1'734'999'000'000LL, 10, 1);
  ASSERT_TRUE(loaded.ok());
  ASSERT_EQ(loaded.value->items.size(), 1U);
  EXPECT_EQ(loaded.value->items[0].message.wrapped_dek_audit.size(), 92U);
  EXPECT_EQ(loaded.value->items[0].message.ciphertext, frozen_env.ciphertext);
}

// =============================================================================
// L1 Coverage Reinforcement: Crypto & SQLite Store Edge/Negative Paths (>= 85%)
// =============================================================================
TEST(Batch6L3ForensicsTest, L1CryptoAndSqliteStoreEdgePathsAndAuditHistoryCoverage) {
  // 1) SecureByteBuffer: constant_time_equals, empty, wipe_memory(nullptr, 0), move-assign.
  wipe_memory(nullptr, 0);
  const std::vector<uint8_t> raw_a = {1, 2, 3, 4};
  const std::vector<uint8_t> raw_b = {1, 2, 3, 5};
  SecureByteBuffer buf_a(raw_a);
  SecureByteBuffer buf_empty;
  EXPECT_TRUE(buf_a.constant_time_equals(raw_a));
  EXPECT_FALSE(buf_a.constant_time_equals(raw_b));
  EXPECT_FALSE(buf_a.constant_time_equals(std::span<const uint8_t>{}));
  EXPECT_TRUE(buf_empty.constant_time_equals(std::span<const uint8_t>{}));
  SecureByteBuffer moved_buf;
  moved_buf = std::move(buf_a);
  EXPECT_TRUE(moved_buf.constant_time_equals(raw_a));

  // 2) AEAD invalid key/nonce/ciphertext length rejection & empty plaintext roundtrip.
  const std::array<uint8_t, 32> key{};
  const std::array<uint8_t, 24> xnonce{};
  const std::array<uint8_t, 12> gnonce{};
  const std::array<uint8_t, 4> short_buf{};
  EXPECT_FALSE(XChaCha20Poly1305Cipher::encrypt(short_buf, xnonce, short_buf, {}).has_value());
  EXPECT_FALSE(XChaCha20Poly1305Cipher::encrypt(key, short_buf, short_buf, {}).has_value());
  EXPECT_FALSE(XChaCha20Poly1305Cipher::decrypt(short_buf, xnonce, short_buf, {}).has_value());
  EXPECT_FALSE(XChaCha20Poly1305Cipher::decrypt(key, short_buf, short_buf, {}).has_value());
  EXPECT_FALSE(XChaCha20Poly1305Cipher::decrypt(key, xnonce, short_buf, {}).has_value());
  const auto x_empty_ct = XChaCha20Poly1305Cipher::encrypt(key, xnonce, {}, short_buf);
  ASSERT_TRUE(x_empty_ct.has_value());
  const auto x_empty_pt = XChaCha20Poly1305Cipher::decrypt(key, xnonce, *x_empty_ct, short_buf);
  ASSERT_TRUE(x_empty_pt.has_value());
  EXPECT_EQ(x_empty_pt->size(), 0U);

  EXPECT_FALSE(Aes256GcmCipher::encrypt(short_buf, gnonce, short_buf, {}).has_value());
  EXPECT_FALSE(Aes256GcmCipher::encrypt(key, short_buf, short_buf, {}).has_value());
  EXPECT_FALSE(Aes256GcmCipher::decrypt(short_buf, gnonce, short_buf, {}).has_value());
  EXPECT_FALSE(Aes256GcmCipher::decrypt(key, short_buf, short_buf, {}).has_value());
  EXPECT_FALSE(Aes256GcmCipher::decrypt(key, gnonce, short_buf, {}).has_value());
  const auto g_empty_ct = Aes256GcmCipher::encrypt(key, gnonce, {}, short_buf);
  ASSERT_TRUE(g_empty_ct.has_value());
  const auto g_empty_pt = Aes256GcmCipher::decrypt(key, gnonce, *g_empty_ct, short_buf);
  ASSERT_TRUE(g_empty_pt.has_value());
  EXPECT_EQ(g_empty_pt->size(), 0U);

  // 3) EncryptedAnnouncementCodec with optional GpgSignature + malformed/tamper paths.
  const auto kp = Ed25519KeyPair::generate();
  const std::string cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string aid = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string did = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  GpgSignature gsig;
  gsig.key_fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
  gsig.armored_signature = "-----BEGIN PGP SIGNATURE-----\nfake-test-block\n-----END PGP SIGNATURE-----";

  EXPECT_FALSE(EncryptedAnnouncementCodec::seal(
      "", aid, 1, uid, did, 1000, "body", key, kp.secret_key).has_value());
  const auto sealed_ann = EncryptedAnnouncementCodec::seal(
      cid, aid, 1, uid, did, 1000, "Signed announcement", key, kp.secret_key, gsig);
  ASSERT_TRUE(sealed_ann.has_value());
  const auto peeked = EncryptedAnnouncementCodec::peek_metadata(sealed_ann->blob);
  ASSERT_TRUE(peeked.has_value());
  EXPECT_EQ(peeked->epoch, 1U);
  EXPECT_FALSE(EncryptedAnnouncementCodec::peek_metadata(short_buf).has_value());
  std::vector<uint8_t> trunc_ann(sealed_ann->blob.begin(), sealed_ann->blob.begin() + 12);
  EXPECT_FALSE(EncryptedAnnouncementCodec::peek_metadata(trunc_ann).has_value());

  const auto opened_ann = EncryptedAnnouncementCodec::open_and_verify(
      cid, aid, sealed_ann->blob, sealed_ann->sig, key, kp.public_key);
  ASSERT_TRUE(opened_ann.has_value());
  ASSERT_TRUE(opened_ann->gpg_signature.has_value());
  EXPECT_EQ(opened_ann->gpg_signature->key_fingerprint, gsig.key_fingerprint);

  std::array<uint8_t, 32> wrong_key{};
  wrong_key.fill(0x99U);
  EXPECT_FALSE(EncryptedAnnouncementCodec::open_and_verify(
      cid, aid, sealed_ann->blob, sealed_ann->sig, wrong_key, kp.public_key).has_value());
  EXPECT_FALSE(EncryptedAnnouncementCodec::open_and_verify(
      "", aid, sealed_ann->blob, sealed_ann->sig, key, kp.public_key).has_value());

  // 4) SqliteTrackAStore edge paths: record_audit_key_history, guest leases, retention override,
  //    invite tokens listing, and fetch_sync_page multi-reaction aggregation.
  TempDirGuard tmp("l1_sqlite_cov");
  SqliteTrackAStore store((tmp.dir / "cov.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
  const int64_t t0 = 1'735'000'000'000LL;

  AuditKeyHistoryRecord akh;
  akh.audit_key_version = 7;
  akh.mode = AuditPolicyMode::AnyOfN;
  akh.auditors = {AuditorPublicKey{"a1", X25519KeyPair::generate().public_key}};
  akh.activated_at_ms = t0;
  ASSERT_TRUE(store.record_audit_key_history(akh).ok());
  const auto found_akh = store.find_audit_key_history(7);
  ASSERT_TRUE(found_akh.ok());
  EXPECT_EQ(found_akh.value->mode, AuditPolicyMode::AnyOfN);
  const auto all_akh = store.list_audit_key_history();
  ASSERT_TRUE(all_akh.ok());
  EXPECT_GE(all_akh.value->size(), 1U);

  UserRecord u1;
  u1.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u1.username = "cov_u1";
  u1.password_hash = *TotpAuthenticator::hash_secret_argon2id("Cov#Pass2026");
  u1.identity_ed25519_pub = kp.public_key;
  u1.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u1).ok());

  UserRecord u2 = u1;
  u2.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u2.username = "cov_u2";
  ASSERT_TRUE(store.create_user(u2).ok());

  GuestLeaseRecord gl;
  gl.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
  gl.display_name = "CovGuest";
  gl.ephemeral_ed25519_pub = kp.public_key;
  gl.ephemeral_x25519_pub = X25519KeyPair::generate().public_key;
  gl.issued_at_ms = t0;
  gl.expires_at_ms = t0 + 3600'000LL;
  ASSERT_TRUE(store.upsert_guest_lease(gl).ok());
  const auto gl_list = store.list_guest_leases(true, t0 + 1000LL, 20);
  ASSERT_TRUE(gl_list.ok());
  EXPECT_EQ(gl_list.value->size(), 1U);
  EXPECT_TRUE(store.revoke_guest_lease(gl.guest_id, t0 + 2000LL).ok());
  EXPECT_EQ(store.revoke_guest_lease("g_01950000-0000-7000-8000-000000009999", t0 + 2000LL).code,
            ProtocolErrorCode::NotFound);

  ChatRecord chat;
  chat.chat_id = cid;
  chat.chat_type = "group";
  chat.title = "CovChat";
  chat.current_epoch = 1;
  chat.created_at_ms = t0;
  ASSERT_TRUE(store.create_chat(chat).ok());
  EXPECT_TRUE(store.update_chat_retention_override(cid, 30U).ok());
  EXPECT_TRUE(store.update_chat_retention_override(cid, std::nullopt).ok());
  EXPECT_EQ(store.update_chat_retention_override("c_01950000-0000-7000-8000-000000009999", 30U).code,
            ProtocolErrorCode::NotFound);

  InviteTokenRecord inv;
  inv.invite_id = "inv_cov_001";
  inv.token_hash_sha256 = sha256_hex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>("cov-token"), 9));
  inv.created_by = u1.user_id;
  inv.max_uses = 3;
  inv.expires_at_ms = t0 + 86'400'000LL;
  inv.note = "coverage-invite";
  inv.created_at_ms = t0;
  ASSERT_TRUE(store.create_invite_token(inv).ok());
  const auto invs = store.list_invite_tokens(10);
  ASSERT_TRUE(invs.ok());
  EXPECT_EQ(invs.value->size(), 1U);

  // Append a message, attach reactions from two users (same & distinct emoji), and verify sync aggregation.
  TrackAMessageRecord msg;
  msg.message_id = aid;
  msg.chat_id = cid;
  msg.sender_id = u1.user_id;
  msg.epoch = 1;
  msg.created_at_ms = t0 + 500LL;
  msg.ciphertext = {'o', 'k'};
  msg.content_nonce.assign(24, 0x01U);
  msg.wrapped_dek_group.assign(48, 0x02U);
  msg.group_wrap_nonce.assign(24, 0x03U);
  msg.wrapped_dek_audit.assign(92, 0x04U);
  msg.audit_key_version = 1;
  msg.sig_sender.fill(0x05U);
  msg.merkle_leaf_hash.fill(0x06U);
  ASSERT_TRUE(store.append_message(msg).ok());
  ASSERT_TRUE(store.toggle_message_reaction(cid, aid, u1.user_id, "+1", true, t0 + 600LL).ok());
  ASSERT_TRUE(store.toggle_message_reaction(cid, aid, u2.user_id, "+1", true, t0 + 700LL).ok());
  ASSERT_TRUE(store.toggle_message_reaction(cid, aid, u2.user_id, "heart", true, t0 + 800LL).ok());

  const auto page = store.fetch_sync_page(cid, 0, t0 - 1000LL, 20, 1);
  ASSERT_TRUE(page.ok());
  ASSERT_EQ(page.value->items.size(), 1U);
  ASSERT_EQ(page.value->items[0].message.reactions.size(), 2U);
  EXPECT_EQ(page.value->items[0].message.reactions[0].principal_ids.size(), 2U);
}

}  // namespace
