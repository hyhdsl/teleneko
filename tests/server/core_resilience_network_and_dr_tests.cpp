/**
 * @file core_resilience_network_and_dr_tests.cpp
 * @brief P0 resilience, network adversarial, disaster-recovery, 16-auditor max-capacity,
 *        large-media boundary, and FD-leak soak tests for `teleneko-server` core.
 *
 * Every test enforces deterministic strict boolean pass/fail assertions and runs cleanly
 * under Release (`-O3 -Werror`), ASan+UBSan, and ThreadSanitizer.
 */

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "cli_commands.hpp"
#include "control_frames.pb.h"
#include "media_frames.pb.h"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/config/server_toml_config.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"
#include "teleneko/server/network/auth_rate_limiter.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/config/toml_config_parser.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::client::network;
using namespace teleneko::server::api;
using namespace teleneko::server::audit;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

std::string load_sqlite_schema() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

struct EphemeralTestPki {
  std::filesystem::path ca_cert_pem;
  std::filesystem::path server_cert_pem;
  std::filesystem::path server_key_pem;
};

bool generate_ephemeral_pki(const std::filesystem::path& dir, EphemeralTestPki& out) {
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
                             reinterpret_cast<const unsigned char*>("TelenekoResilienceCA"), -1, -1,
                             0);
  X509_set_issuer_name(ca_cert, ca_name);
  add_ext(ca_cert, ca_cert, NID_basic_constraints, "critical,CA:TRUE");
  add_ext(ca_cert, ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign");
  X509_sign(ca_cert, ca_key, EVP_sha256());

  X509* srv_cert = X509_new();
  X509_set_version(srv_cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(srv_cert), 2);
  X509_gmtime_adj(X509_getm_notBefore(srv_cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(srv_cert), 86400);
  X509_set_pubkey(srv_cert, srv_key);
  X509_NAME* srv_name = X509_get_subject_name(srv_cert);
  X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.crt";
  out.server_cert_pem = dir / "server.crt";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* c) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pkey = [](const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    return ok;
  };

  const bool ok = write_x509(out.ca_cert_pem, ca_cert) &&
                  write_x509(out.server_cert_pem, srv_cert) &&
                  write_pkey(out.server_key_pem, srv_key);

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

size_t count_open_fds() {
  size_t count = 0;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd", ec)) {
    (void)entry;
    ++count;
  }
  return count;
}

/// Sends a raw HTTPS (TLS 1.3) request and returns the full HTTP response buffer.
std::string send_https_request(uint16_t port,
                               const std::filesystem::path& ca_cert_pem,
                               const std::string& raw_http) {
  asio::io_context io;
  asio::ssl::context ctx(asio::ssl::context::tls_client);
  SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
  ctx.load_verify_file(ca_cert_pem.string());

  asio::ssl::stream<asio::ip::tcp::socket> stream(io, ctx);
  stream.set_verify_mode(asio::ssl::verify_peer);
  stream.lowest_layer().connect(
      asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  stream.handshake(asio::ssl::stream_base::client);

  asio::write(stream, asio::buffer(raw_http));

  std::string response;
  char buf[4096];
  asio::error_code ec;
  for (;;) {
    const size_t n = stream.read_some(asio::buffer(buf), ec);
    if (n > 0) response.append(buf, n);
    if (ec) break;
  }
  return response;
}

/// Helper: waits for a non-push frame matching correlation/opcode from `TlsBinaryClient`.
std::optional<ReceivedWireFrame> read_response_skipping_pushes(TlsBinaryClient& cli) {
  for (int i = 0; i < 32; ++i) {
    auto f = cli.read_frame();
    if (!f.has_value()) return std::nullopt;
    if (f->header.msg_type == FrameMsgType::TrackAMessagePush ||
        f->header.msg_type == FrameMsgType::TrackAReactionPush ||
        f->header.msg_type == FrameMsgType::TrackATypingIndicator) {
      continue;
    }
    return f;
  }
  return std::nullopt;
}

// =============================================================================
// 1. Network & TLS Adversarial: TLS 1.2 Downgrade, Slowloris, Half-Frame, Cap
// =============================================================================
TEST(CoreResilienceNetworkTest, Tls12DowngradeSlowlorisHalfFrameAndMaxConnections) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_net_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "net.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'726'000'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = "net_user";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("net-pass-123");
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u).ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp / "media", store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  gcfg.auth_timeout_sec = 1;
  gcfg.idle_timeout_sec = 1;
  gcfg.max_connections = 3;

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  ASSERT_NE(port, 0U);
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  // (a) TLS 1.2 downgrade attempt MUST fail handshake strictly.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    ASSERT_EQ(SSL_CTX_set_max_proto_version(cctx.native_handle(), TLS1_2_VERSION), 1);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    asio::error_code ec;
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port),
                             ec);
    ASSERT_FALSE(ec);
    s.handshake(asio::ssl::stream_base::client, ec);
    EXPECT_TRUE(ec) << "TLS 1.2 downgrade MUST be rejected by TLS 1.3-only gateway";
  }

  // (b) Slowloris: complete TLS 1.3 handshake but send 0 auth bytes -> server closes within ~1s.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
    s.handshake(asio::ssl::stream_base::client);

    const auto start = std::chrono::steady_clock::now();
    char b = 0;
    asio::error_code ec;
    const size_t n = s.read_some(asio::buffer(&b, 1), ec);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    EXPECT_EQ(n, 0U);
    EXPECT_TRUE(ec);
    EXPECT_GE(elapsed_ms, 700);
    EXPECT_LE(elapsed_ms, 4000);
  }

  // (c) Half-frame header trickle: send 8 bytes of a 16-byte BinaryFrameHeader and stall.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
    s.handshake(asio::ssl::stream_base::client);

    const std::array<uint8_t, 8> half_hdr = {0x54, 0x4E, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00};
    asio::write(s, asio::buffer(half_hdr));

    const auto start = std::chrono::steady_clock::now();
    char b = 0;
    asio::error_code ec;
    const size_t n = s.read_some(asio::buffer(&b, 1), ec);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    EXPECT_EQ(n, 0U);
    EXPECT_TRUE(ec);
    EXPECT_LE(elapsed_ms, 4000);
  }

  for (int i = 0; i < 40 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_EQ(gateway.active_connection_count(), 0U);

  // (d) max_connections = 3 cap enforcement: 3 live connections occupy all slots, 4th is dropped.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
    cctx.load_verify_file(pki.ca_cert_pem.string());

    std::vector<std::unique_ptr<asio::ssl::stream<asio::ip::tcp::socket>>> conns;
    for (int i = 0; i < 3; ++i) {
      auto st = std::make_unique<asio::ssl::stream<asio::ip::tcp::socket>>(cio, cctx);
      st->lowest_layer().connect(
          asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
      st->handshake(asio::ssl::stream_base::client);
      conns.push_back(std::move(st));
    }
    for (int i = 0; i < 20 && gateway.active_connection_count() < 3; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    EXPECT_EQ(gateway.active_connection_count(), 3U);

    // 4th connection MUST be rejected/closed immediately before handshake completes.
    asio::ssl::stream<asio::ip::tcp::socket> fourth(cio, cctx);
    asio::error_code ec4;
    fourth.lowest_layer().connect(
        asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec4);
    if (!ec4) {
      fourth.handshake(asio::ssl::stream_base::client, ec4);
    }
    EXPECT_TRUE(ec4) << "4th connection exceeding max_connections=3 MUST be rejected";
    EXPECT_LE(gateway.active_connection_count(), 3U);

    conns.clear();
  }

  for (int i = 0; i < 40 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_EQ(gateway.active_connection_count(), 0U);

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 2. HTTPS Control Plane Adversarial: TLS 1.2 Reject, 401, 413, 200, Slowloris
// =============================================================================
TEST(CoreResilienceNetworkTest, HttpControlPlaneHttps413MalformedAuthAndSlowloris) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_https_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "https.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  ReviewHttpApi review_api(store, track_a);
  McpServerAdapter mcp_adapter(store, track_a);

  asio::io_context io_ctx;
  ControlPlaneHttpConfig hcfg;
  hcfg.bind_address = "127.0.0.1";
  hcfg.port = 0;
  hcfg.bearer_token = "strict-control-token-42";
  hcfg.tls_cert_pem_path = pki.server_cert_pem.string();
  hcfg.tls_key_pem_path = pki.server_key_pem.string();
  hcfg.request_timeout_sec = 1;

  ControlPlaneHttpServer http_srv(io_ctx, hcfg, review_api, mcp_adapter);
  http_srv.start();
  const uint16_t port = http_srv.bound_port();
  ASSERT_NE(port, 0U);
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  // (a) TLS 1.2 downgrade against HTTPS control plane MUST fail handshake.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    ASSERT_EQ(SSL_CTX_set_max_proto_version(cctx.native_handle(), TLS1_2_VERSION), 1);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    asio::error_code ec;
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port),
                             ec);
    ASSERT_FALSE(ec);
    s.handshake(asio::ssl::stream_base::client, ec);
    EXPECT_TRUE(ec) << "HTTPS control plane MUST reject TLS 1.2 downgrade";
  }

  // (b) Valid TLS 1.3 HTTPS GET /healthz -> 200 OK.
  {
    const std::string resp = send_https_request(
        port, pki.ca_cert_pem,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Request-Id: req-health-1\r\n\r\n");
    EXPECT_NE(resp.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(resp.find("X-Request-Id: req-health-1"), std::string::npos);
    EXPECT_NE(resp.find("\"status\":\"ok\""), std::string::npos);
  }

  // (c) Wrong Bearer token on POST /mcp -> 401 Unauthorized + WWW-Authenticate: Bearer.
  {
    const std::string body = R"({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})";
    const std::string req =
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong-token\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    const std::string resp = send_https_request(port, pki.ca_cert_pem, req);
    EXPECT_NE(resp.find("HTTP/1.1 401 Unauthorized"), std::string::npos);
    EXPECT_NE(resp.find("WWW-Authenticate: Bearer"), std::string::npos);
  }

  // (d) Oversize Content-Length (> 1 MiB) -> 413 Payload Too Large with PAYLOAD_TOO_LARGE.
  {
    const std::string req =
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer strict-control-token-42\r\n"
        "X-Request-Id: req-413-check\r\n"
        "Content-Length: 2097152\r\n\r\n";
    const std::string resp = send_https_request(port, pki.ca_cert_pem, req);
    EXPECT_NE(resp.find("HTTP/1.1 413 Payload Too Large"), std::string::npos);
    EXPECT_NE(resp.find("PAYLOAD_TOO_LARGE"), std::string::npos);
    EXPECT_NE(resp.find("X-Request-Id: req-413-check"), std::string::npos);
  }

  // (e) Valid HTTPS POST /mcp tools/list -> 200 OK with JSON-RPC tools list.
  {
    const std::string body = R"({"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}})";
    const std::string req =
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Bearer strict-control-token-42\r\n"
        "X-Request-Id: req-mcp-ok\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    const std::string resp = send_https_request(port, pki.ca_cert_pem, req);
    EXPECT_NE(resp.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(resp.find("X-Request-Id: req-mcp-ok"), std::string::npos);
    EXPECT_NE(resp.find("\"tools\""), std::string::npos);
  }

  // (f) HTTPS Slowloris: partial header without \r\n\r\n -> closed by request_timeout_sec=1.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
    s.handshake(asio::ssl::stream_base::client);

    const std::string partial = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    asio::write(s, asio::buffer(partial));

    const auto start = std::chrono::steady_clock::now();
    char b = 0;
    asio::error_code ec;
    const size_t n = s.read_some(asio::buffer(&b, 1), ec);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    EXPECT_EQ(n, 0U);
    EXPECT_TRUE(ec);
    EXPECT_LE(elapsed_ms, 4000);
  }

  asio::post(io_ctx, [&http_srv]() { http_srv.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 3. 16-Auditor Max Capacity (`kMaxAuditAuditors`) AllOfN Full E2E
// =============================================================================
TEST(CoreResilienceScaleTest, SixteenAuditorMaxCapacityAllOfNFullEndToEnd) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_16aud_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "aud16.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'726'100'000'000LL;
  std::vector<X25519KeyPair> auditor_kps;
  auditor_kps.reserve(kMaxAuditAuditors);
  std::vector<AuditorPublicKey> auditor_pubs;
  auditor_pubs.reserve(kMaxAuditAuditors);
  for (size_t i = 0; i < kMaxAuditAuditors; ++i) {
    auditor_kps.push_back(X25519KeyPair::generate());
    auditor_pubs.push_back(
        AuditorPublicKey{"auditor-" + std::to_string(i), auditor_kps.back().public_key});
  }

  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.self_recall_window_sec = 300;
  pol.active_audit_key_version = 7;
  pol.active_tak_pub = auditor_kps[0].public_key;
  pol.audit_policy_mode = AuditPolicyMode::AllOfN;
  pol.active_audit_auditors = auditor_pubs;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  UserRecord u;
  u.user_id = uid;
  u.username = "aud16_sender";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("aud16-pass-123");
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u).ok());
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "FairAudit16", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, uid, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1,
                      "active", {}, t0})
                  .ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp / "media", store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  TlsBinaryClient cli(ccfg);
  std::string err;
  ASSERT_TRUE(cli.connect("127.0.0.1", port, &err)) << err;

  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto login = cli.login("aud16_sender", "aud16-pass-123", "", "", "aud16-dev",
                               sign_kp.public_key, dh_kp.public_key);
  ASSERT_TRUE(login.has_value());
  ASSERT_EQ(login->audit_policy_mode(), "all_of_n");
  ASSERT_EQ(static_cast<size_t>(login->active_audit_auditors_size()), kMaxAuditAuditors);

  // Build AuditPolicyConfig directly from the wire LoginResponse.
  AuditPolicyConfig wire_policy;
  wire_policy.mode = AuditPolicyMode::AllOfN;
  for (int i = 0; i < login->active_audit_auditors_size(); ++i) {
    const auto& entry = login->active_audit_auditors(i);
    ASSERT_EQ(entry.tak_x25519_pub().size(), 32U);
    AuditorPublicKey pk;
    pk.auditor_id = entry.auditor_id();
    std::memcpy(pk.public_key.data(), entry.tak_x25519_pub().data(), 32);
    wire_policy.auditors.push_back(std::move(pk));
  }

  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  const std::string secret_text = "sixteen-party joint-control fair audit payload";
  std::array<uint8_t, 32> group_wrap_key{};
  group_wrap_key.fill(0x7C);

  DualKeyEnvelopeContext ectx{chat_id, msg_id, 1, 7};
  const auto env = seal_dual_key_envelope(
      ectx,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_text.data()),
                               secret_text.size()),
      group_wrap_key, wire_policy);
  ASSERT_TRUE(env.has_value());

  teleneko::proto::track_a::SendMessageRequest sreq;
  sreq.set_message_id(msg_id);
  sreq.set_chat_id(chat_id);
  sreq.set_epoch(1);
  sreq.set_created_at_ms(now_ms);
  auto* pe = sreq.mutable_envelope();
  pe->set_ciphertext(env->ciphertext.data(), env->ciphertext.size());
  pe->set_content_nonce(env->content_nonce.data(), env->content_nonce.size());
  pe->set_wrapped_dek_group(env->wrapped_dek_group.data(), env->wrapped_dek_group.size());
  pe->set_group_wrap_nonce(env->group_wrap_nonce.data(), env->group_wrap_nonce.size());
  pe->set_wrapped_dek_audit(env->wrapped_dek_audit.data(), env->wrapped_dek_audit.size());
  pe->set_audit_key_version(7);

  const auto pre = canonical_track_a_message_payload(
      chat_id, msg_id, login->user_id(), login->device_id(), 1, now_ms, env->ciphertext,
      env->content_nonce, env->wrapped_dek_group, env->group_wrap_nonce, env->wrapped_dek_audit, 7,
      {});
  const auto sig = *ed25519_sign(pre, sign_kp.secret_key);
  sreq.set_sig_sender(sig.data(), sig.size());

  std::string wire;
  sreq.SerializeToString(&wire);
  ASSERT_TRUE(cli.send_frame(
      FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
      701));
  const auto ack = read_response_skipping_pushes(cli);
  ASSERT_TRUE(ack.has_value());
  ASSERT_EQ(ack->header.msg_type, FrameMsgType::TrackASendMessageAck);

  // Recall the message so it transitions to RECALLED_RETAINED.
  teleneko::proto::track_a::RecallMessageRequest rreq;
  rreq.set_chat_id(chat_id);
  rreq.set_target_message_id(msg_id);
  rreq.set_reason_code(1);
  std::string rwire;
  rreq.SerializeToString(&rwire);
  ASSERT_TRUE(cli.send_frame(
      FrameTrack::TrackA, FrameMsgType::TrackARecallRequest,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rwire.data()), rwire.size()), 0,
      702));
  const auto rack = read_response_skipping_pushes(cli);
  ASSERT_TRUE(rack.has_value());
  ASSERT_EQ(rack->header.msg_type, FrameMsgType::TrackARecallTombstone);
  cli.close();

  // Retrieve retained record and verify strict 16-of-16 AllOfN cryptographic enforcement.
  const auto retained = store.fetch_retained_message(chat_id, msg_id);
  ASSERT_TRUE(retained.ok());

  // 1-of-16 MUST fail.
  EXPECT_FALSE(decrypt_retained_message_offline(*retained.value, auditor_kps[0].secret_key).has_value());

  // Unwrap all 16 air-gapped shares independently.
  std::vector<AuditDecryptedShare> shares;
  shares.reserve(kMaxAuditAuditors);
  for (size_t i = 0; i < kMaxAuditAuditors; ++i) {
    auto sh = decrypt_retained_audit_share_offline(*retained.value, auditor_kps[i].secret_key);
    ASSERT_TRUE(sh.has_value()) << "Share decrypt failed for auditor " << i;
    shares.push_back(std::move(*sh));
  }

  // 15-of-16 MUST fail.
  EXPECT_FALSE(decrypt_retained_message_from_shares_offline(
                   *retained.value, std::span<const AuditDecryptedShare>(shares.data(), 15))
                   .has_value());

  // 15 distinct + 1 duplicate (total 16) MUST fail.
  std::vector<AuditDecryptedShare> dup_shares;
  dup_shares.reserve(kMaxAuditAuditors);
  for (size_t i = 0; i < 15; ++i) {
    dup_shares.push_back(AuditDecryptedShare{shares[i].slot_index, shares[i].total_slots,
                                             shares[i].mode,
                                             SecureByteBuffer(shares[i].share_bytes.span())});
  }
  dup_shares.push_back(AuditDecryptedShare{shares[0].slot_index, shares[0].total_slots,
                                           shares[0].mode,
                                           SecureByteBuffer(shares[0].share_bytes.span())});
  EXPECT_FALSE(decrypt_retained_message_from_shares_offline(*retained.value, dup_shares).has_value());

  // All 16 distinct shares MUST succeed and match plaintext byte-for-byte.
  const auto plain = decrypt_retained_message_from_shares_offline(*retained.value, shares);
  ASSERT_TRUE(plain.has_value());
  const std::string recovered(reinterpret_cast<const char*>(plain->data()), plain->size());
  EXPECT_EQ(recovered, secret_text);

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 4. SIGKILL Power-Loss Recovery + CLI Backup -> Delete -> Restore Closed Loop
// =============================================================================
TEST(CoreResilienceDrTest, SigkillPowerLossRecoveryAndCliBackupRestoreClosedLoop) {
  const std::filesystem::path server_bin(TELENEKO_SERVER_BIN);
  ASSERT_TRUE(std::filesystem::exists(server_bin)) << "Missing binary: " << server_bin;

  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_dr_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  const auto db_path = tmp / "primary.db";
  const auto media_dir = tmp / "primary_media";
  const auto backup_dir = tmp / "backup";
  const auto restored_dir = tmp / "restored";
  const auto toml_primary = tmp / "primary.toml";
  const auto toml_restored = tmp / "restored.toml";

  const auto aud_a = X25519KeyPair::generate();
  const auto aud_b = X25519KeyPair::generate();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const int64_t t0 = 1'726'200'000'000LL;

  // Pre-seed primary SQLite DB with 2-party AllOfN policy, user, and chat.
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    ServerPolicyRecord pol;
    pol.guest_enabled = false;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.self_recall_window_sec = 300;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = aud_a.public_key;
    pol.audit_policy_mode = AuditPolicyMode::AllOfN;
    pol.active_audit_auditors = {{"party-a", aud_a.public_key}, {"party-b", aud_b.public_key}};
    pol.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    UserRecord u;
    u.user_id = uid;
    u.username = "dr_owner";
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("dr-pass-123");
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    ASSERT_TRUE(store
                    .create_chat(ChatRecord{chat_id, "group", "DrGroup", 1, std::nullopt,
                                            std::nullopt, {}, {}, t0})
                    .ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, uid, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1,
                        "active", {}, t0})
                    .ok());
  }

  auto write_toml = [&](const std::filesystem::path& path,
                        uint16_t tls_port,
                        uint16_t http_port,
                        const std::filesystem::path& db,
                        const std::filesystem::path& media) {
    std::ofstream ofs(path);
    ofs << "[tls]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << tls_port << "\n"
        << "cert_pem = \"" << pki.server_cert_pem.string() << "\"\n"
        << "key_pem = \"" << pki.server_key_pem.string() << "\"\n"
        << "[storage]\n"
        << "db_path = \"" << db.string() << "\"\n"
        << "media_root = \"" << media.string() << "\"\n"
        << "[control_plane]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << http_port << "\n"
        << "bearer_token = \"dr-token\"\n"
        << "[keys]\n"
        << "checkpoint_key_file = \"" << (tmp / "ckpt.key").string() << "\"\n"
        << "totp_kek_file = \"" << (tmp / "kek.key").string() << "\"\n";
  };

  auto spawn_daemon = [&](const std::filesystem::path& cfg_path) -> pid_t {
    const pid_t pid = ::fork();
    if (pid == 0) {
      ::execl(server_bin.string().c_str(), server_bin.string().c_str(), "--config",
              cfg_path.string().c_str(), static_cast<char*>(nullptr));
      ::_exit(127);
    }
    return pid;
  };

  const uint16_t tls_port_1 = reserve_free_tcp_port();
  const uint16_t http_port_1 = reserve_free_tcp_port();
  write_toml(toml_primary, tls_port_1, http_port_1, db_path, media_dir);

  const pid_t pid1 = spawn_daemon(toml_primary);
  ASSERT_GE(pid1, 0);

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  TlsBinaryClient cli(ccfg);
  bool connected = false;
  std::string err;
  for (int i = 0; i < 100; ++i) {
    if (cli.connect("127.0.0.1", tls_port_1, &err)) {
      connected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(connected) << "Primary daemon failed to start: " << err;

  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto login = cli.login("dr_owner", "dr-pass-123", "", "", "dr-dev", sign_kp.public_key,
                               dh_kp.public_key);
  ASSERT_TRUE(login.has_value());

  // Upload a CAS media blob over TLS.
  const std::vector<uint8_t> media_bytes(4096, 0xCC);
  std::string uploaded_sha;
  {
    teleneko::proto::media::MediaUploadChunkRequest ureq;
    ureq.set_chat_id(chat_id);
    ureq.set_epoch(1);
    ureq.set_sha256_hex(sha256_hex(media_bytes));
    ureq.set_total_size_bytes(media_bytes.size());
    ureq.set_chunk_offset(0);
    ureq.set_mime_hint("application/octet-stream");
    ureq.set_chunk_data(media_bytes.data(), media_bytes.size());
    std::string wire;
    ureq.SerializeToString(&wire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        800));
    const auto ack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::TrackAMediaUploadAck);
    teleneko::proto::media::MediaUploadChunkAck resp;
    ASSERT_TRUE(resp.ParseFromArray(ack->payload.data(), static_cast<int>(ack->payload.size())));
    uploaded_sha = resp.sha256_hex();
    ASSERT_EQ(uploaded_sha.size(), 64U);
  }

  // Send 10 AllOfN signed messages, attaching media to msg #1 and recalling msg #10.
  AuditPolicyConfig two_party_policy;
  two_party_policy.mode = AuditPolicyMode::AllOfN;
  two_party_policy.auditors = {{"party-a", aud_a.public_key}, {"party-b", aud_b.public_key}};
  std::array<uint8_t, 32> group_key{};
  group_key.fill(0x55);

  std::string recalled_msg_id;
  const std::string recalled_plaintext = "dr-recalled-message-must-survive-sigkill-and-backup";
  for (int i = 1; i <= 10; ++i) {
    const std::string mid = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    if (i == 10) recalled_msg_id = mid;
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    const std::string pt = (i == 10) ? recalled_plaintext : ("dr-msg-" + std::to_string(i));
    DualKeyEnvelopeContext ectx{chat_id, mid, 1, 1};
    const auto env = seal_dual_key_envelope(
        ectx, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt.data()), pt.size()),
        group_key, two_party_policy);
    ASSERT_TRUE(env.has_value());

    std::vector<std::string> refs;
    if (i == 1) refs.push_back(uploaded_sha);

    teleneko::proto::track_a::SendMessageRequest sreq;
    sreq.set_message_id(mid);
    sreq.set_chat_id(chat_id);
    sreq.set_epoch(1);
    sreq.set_created_at_ms(now_ms);
    if (i == 1) sreq.add_media_sha256_refs(uploaded_sha);
    auto* pe = sreq.mutable_envelope();
    pe->set_ciphertext(env->ciphertext.data(), env->ciphertext.size());
    pe->set_content_nonce(env->content_nonce.data(), env->content_nonce.size());
    pe->set_wrapped_dek_group(env->wrapped_dek_group.data(), env->wrapped_dek_group.size());
    pe->set_group_wrap_nonce(env->group_wrap_nonce.data(), env->group_wrap_nonce.size());
    pe->set_wrapped_dek_audit(env->wrapped_dek_audit.data(), env->wrapped_dek_audit.size());
    pe->set_audit_key_version(1);

    const auto pre = canonical_track_a_message_payload(
        chat_id, mid, login->user_id(), login->device_id(), 1, now_ms, env->ciphertext,
        env->content_nonce, env->wrapped_dek_group, env->group_wrap_nonce, env->wrapped_dek_audit,
        1, refs);
    const auto sig = *ed25519_sign(pre, sign_kp.secret_key);
    sreq.set_sig_sender(sig.data(), sig.size());

    std::string wire;
    sreq.SerializeToString(&wire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        static_cast<uint16_t>(810 + i)));
    const auto ack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::TrackASendMessageAck);
  }

  // Recall message #10.
  {
    teleneko::proto::track_a::RecallMessageRequest rreq;
    rreq.set_chat_id(chat_id);
    rreq.set_target_message_id(recalled_msg_id);
    rreq.set_reason_code(1);
    std::string rwire;
    rreq.SerializeToString(&rwire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackARecallRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rwire.data()), rwire.size()), 0,
        830));
    const auto rack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(rack.has_value());
    ASSERT_EQ(rack->header.msg_type, FrameMsgType::TrackARecallTombstone);
  }
  cli.close();

  // Simulate sudden power loss with SIGKILL while daemon is running.
  ASSERT_EQ(::kill(pid1, SIGKILL), 0);
  int status1 = 0;
  ASSERT_EQ(::waitpid(pid1, &status1, 0), pid1);
  ASSERT_TRUE(WIFSIGNALED(status1));
  EXPECT_EQ(WTERMSIG(status1), SIGKILL);

  // Execute CLI online backup against the post-crash WAL DB + CAS media directory.
  {
    teleneko::cli::BackupOptions bopts;
    bopts.db_path = db_path;
    bopts.media_root = media_dir;
    bopts.output_dir = backup_dir;
    teleneko::cli::OutputStyle style;
    style.json_output = true;
    std::ostringstream bout, berr;
    const auto rc = teleneko::cli::run_cmd_backup(bopts, style, bout, berr);
    ASSERT_EQ(rc, teleneko::cli::CliExitCode::Ok) << berr.str();
    ASSERT_TRUE(std::filesystem::exists(backup_dir / "track_a_backup.db"));
  }

  // Completely destroy the primary DB, WAL/SHM, and media directory.
  std::error_code ec;
  std::filesystem::remove(db_path, ec);
  std::filesystem::remove(db_path.string() + "-wal", ec);
  std::filesystem::remove(db_path.string() + "-shm", ec);
  std::filesystem::remove_all(media_dir, ec);
  ASSERT_FALSE(std::filesystem::exists(db_path));
  ASSERT_FALSE(std::filesystem::exists(media_dir));

  // Restore from backup into fresh restored_dir/.
  std::filesystem::create_directories(restored_dir / "media");
  const auto restored_db = restored_dir / "restored.db";
  std::filesystem::copy_file(backup_dir / "track_a_backup.db", restored_db);
  if (std::filesystem::exists(backup_dir / "blobs")) {
    std::filesystem::copy(backup_dir / "blobs", restored_dir / "media" / "blobs",
                          std::filesystem::copy_options::recursive);
  }

  // Launch a brand-new daemon from the restored state and verify full continuity.
  const uint16_t tls_port_2 = reserve_free_tcp_port();
  const uint16_t http_port_2 = reserve_free_tcp_port();
  write_toml(toml_restored, tls_port_2, http_port_2, restored_db, restored_dir / "media");

  const pid_t pid2 = spawn_daemon(toml_restored);
  ASSERT_GE(pid2, 0);

  TlsBinaryClient cli2(ccfg);
  connected = false;
  for (int i = 0; i < 100; ++i) {
    if (cli2.connect("127.0.0.1", tls_port_2, &err)) {
      connected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(connected) << "Restored daemon failed to start: " << err;

  const auto login2 = cli2.login("dr_owner", "dr-pass-123", "", "", "dr-dev-2",
                                 Ed25519KeyPair::generate().public_key,
                                 X25519KeyPair::generate().public_key);
  ASSERT_TRUE(login2.has_value());
  EXPECT_EQ(login2->audit_policy_mode(), "all_of_n");
  EXPECT_EQ(login2->active_audit_auditors_size(), 2);

  // Pull messages from restored daemon: expect 1..9 active + #10 tombstoned.
  {
    teleneko::proto::track_a::SyncPageRequest preq;
    preq.set_chat_id(chat_id);
    preq.set_after_chat_seq(0);
    preq.set_limit(50);
    std::string wire;
    preq.SerializeToString(&wire);
    ASSERT_TRUE(cli2.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        850));
    const auto presp_frame = read_response_skipping_pushes(cli2);
    ASSERT_TRUE(presp_frame.has_value());
    ASSERT_EQ(presp_frame->header.msg_type, FrameMsgType::TrackASyncResponse);
    teleneko::proto::track_a::SyncPageResponse presp;
    ASSERT_TRUE(presp.ParseFromArray(presp_frame->payload.data(),
                                     static_cast<int>(presp_frame->payload.size())));
    ASSERT_GE(presp.items_size(), 9);
    for (int i = 0; i < 9; ++i) {
      EXPECT_EQ(presp.items(i).chat_seq(), static_cast<uint64_t>(i + 1));
    }
  }

  // Download restored CAS blob over TLS and verify byte-for-byte identity.
  {
    teleneko::proto::media::MediaDownloadRequest dreq;
    dreq.set_chat_id(chat_id);
    dreq.set_sha256_hex(uploaded_sha);
    dreq.set_offset(0);
    dreq.set_max_bytes(65536);
    std::string wire;
    dreq.SerializeToString(&wire);
    ASSERT_TRUE(cli2.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        851));
    const auto dresp_frame = read_response_skipping_pushes(cli2);
    ASSERT_TRUE(dresp_frame.has_value());
    ASSERT_EQ(dresp_frame->header.msg_type, FrameMsgType::TrackAMediaDownloadChunk);
    teleneko::proto::media::MediaDownloadChunkResponse dresp;
    ASSERT_TRUE(dresp.ParseFromArray(dresp_frame->payload.data(),
                                     static_cast<int>(dresp_frame->payload.size())));
    ASSERT_EQ(dresp.chunk_data().size(), media_bytes.size());
    EXPECT_EQ(std::memcmp(dresp.chunk_data().data(), media_bytes.data(), media_bytes.size()), 0);
  }
  cli2.close();

  // Clean SIGTERM exit on restored daemon.
  ASSERT_EQ(::kill(pid2, SIGTERM), 0);
  int status2 = 0;
  ASSERT_EQ(::waitpid(pid2, &status2, 0), pid2);
  ASSERT_TRUE(WIFEXITED(status2));
  EXPECT_EQ(WEXITSTATUS(status2), 0);

  // Offline verify retained message #10 decryption and unbroken audit chain in restored DB.
  {
    SqliteTrackAStore rstore(restored_db.string());
    ASSERT_TRUE(rstore.is_open());
    const auto retained = rstore.fetch_retained_message(chat_id, recalled_msg_id);
    ASSERT_TRUE(retained.ok());
    std::vector<SecureByteBuffer> keys;
    keys.emplace_back(aud_a.secret_key.span());
    keys.emplace_back(aud_b.secret_key.span());
    const auto plain = decrypt_retained_message_multi_offline(*retained.value, keys);
    ASSERT_TRUE(plain.has_value());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain->data()), plain->size()),
              recalled_plaintext);

    const auto logs = rstore.list_audit_logs(500);
    ASSERT_TRUE(logs.ok());
    std::map<std::array<uint8_t, 32>, std::array<uint8_t, 32>> chain;
    for (const auto& entry : *logs.value) {
      const auto [it, ok] = chain.emplace(entry.prev_log_hash, entry.entry_hash);
      EXPECT_TRUE(ok) << "Audit chain fork detected after SIGKILL + backup/restore!";
    }
  }

  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 5. Large Media Frame Near 8 MiB Limit & Abrupt Disconnect Zero-Orphan Check
// =============================================================================
TEST(CoreResilienceScaleTest, LargeMediaFrameNearLimitAndAbruptDisconnectNoOrphanTmp) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_media_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  const auto media_dir = tmp / "media";
  SqliteTrackAStore store((tmp / "media.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'726'300'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  UserRecord u;
  u.user_id = uid;
  u.username = "media_user";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("media-pass-123");
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u).ok());
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "BigMedia", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, uid, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1,
                      "active", {}, t0})
                  .ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(media_dir, store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();

  // (a) Upload & download a 6 MiB blob (near kMaxChunkBytes = 7 MiB / kMaxFramePayloadBytes = 8 MiB).
  constexpr size_t kSixMiB = 6U * 1024U * 1024U;
  std::vector<uint8_t> large_blob(kSixMiB);
  for (size_t i = 0; i < kSixMiB; ++i) {
    large_blob[i] = static_cast<uint8_t>((i * 131U + 17U) & 0xFFU);
  }
  const std::string expected_sha = sha256_hex(large_blob);

  {
    TlsBinaryClient cli(ccfg);
    std::string err;
    ASSERT_TRUE(cli.connect("127.0.0.1", port, &err)) << err;
    const auto sign_kp = Ed25519KeyPair::generate();
    const auto login = cli.login("media_user", "media-pass-123", "", "", "media-dev",
                                 sign_kp.public_key, X25519KeyPair::generate().public_key);
    ASSERT_TRUE(login.has_value());

    teleneko::proto::media::MediaUploadChunkRequest ureq;
    ureq.set_chat_id(chat_id);
    ureq.set_epoch(1);
    ureq.set_sha256_hex(expected_sha);
    ureq.set_total_size_bytes(large_blob.size());
    ureq.set_chunk_offset(0);
    ureq.set_mime_hint("application/octet-stream");
    ureq.set_chunk_data(large_blob.data(), large_blob.size());
    std::string uwire;
    ureq.SerializeToString(&uwire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(uwire.data()), uwire.size()), 0,
        901));
    const auto uack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(uack.has_value());
    ASSERT_EQ(uack->header.msg_type, FrameMsgType::TrackAMediaUploadAck);
    teleneko::proto::media::MediaUploadChunkAck uresp;
    ASSERT_TRUE(uresp.ParseFromArray(uack->payload.data(), static_cast<int>(uack->payload.size())));
    EXPECT_EQ(uresp.sha256_hex(), expected_sha);

    // Attach sha to a valid message so authorized download is permitted.
    const std::string mid = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    teleneko::proto::track_a::SendMessageRequest sreq;
    sreq.set_message_id(mid);
    sreq.set_chat_id(chat_id);
    sreq.set_epoch(1);
    sreq.set_created_at_ms(now_ms);
    sreq.add_media_sha256_refs(expected_sha);
    auto* pe = sreq.mutable_envelope();
    pe->set_ciphertext("big-media-ref");
    pe->set_content_nonce(std::string(24, '\x01'));
    pe->set_wrapped_dek_group(std::string(48, '\x02'));
    pe->set_group_wrap_nonce(std::string(24, '\x03'));
    pe->set_wrapped_dek_audit(std::string(92, '\x04'));
    pe->set_audit_key_version(1);
    const auto pre = canonical_track_a_message_payload(
        chat_id, mid, login->user_id(), login->device_id(), 1, now_ms,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->ciphertext().data()),
                                 pe->ciphertext().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->content_nonce().data()),
                                 pe->content_nonce().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->wrapped_dek_group().data()),
                                 pe->wrapped_dek_group().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->group_wrap_nonce().data()),
                                 pe->group_wrap_nonce().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->wrapped_dek_audit().data()),
                                 pe->wrapped_dek_audit().size()),
        1, {expected_sha});
    const auto sig = *ed25519_sign(pre, sign_kp.secret_key);
    sreq.set_sig_sender(sig.data(), sig.size());
    std::string swire;
    sreq.SerializeToString(&swire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(swire.data()), swire.size()), 0,
        902));
    const auto sack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(sack.has_value());
    ASSERT_EQ(sack->header.msg_type, FrameMsgType::TrackASendMessageAck);

    // Download the full 6 MiB blob back and verify exact SHA-256 and content equality.
    teleneko::proto::media::MediaDownloadRequest dreq;
    dreq.set_chat_id(chat_id);
    dreq.set_sha256_hex(expected_sha);
    dreq.set_offset(0);
    dreq.set_max_bytes(static_cast<uint32_t>(kSixMiB));
    std::string dwire;
    dreq.SerializeToString(&dwire);
    ASSERT_TRUE(cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(dwire.data()), dwire.size()), 0,
        903));
    const auto dack = read_response_skipping_pushes(cli);
    ASSERT_TRUE(dack.has_value());
    ASSERT_EQ(dack->header.msg_type, FrameMsgType::TrackAMediaDownloadChunk);
    teleneko::proto::media::MediaDownloadChunkResponse dresp;
    ASSERT_TRUE(dresp.ParseFromArray(dack->payload.data(), static_cast<int>(dack->payload.size())));
    ASSERT_EQ(dresp.chunk_data().size(), kSixMiB);
    EXPECT_EQ(std::memcmp(dresp.chunk_data().data(), large_blob.data(), kSixMiB), 0);
    cli.close();
  }

  // (b) Abruptly drop a raw TLS connection halfway through a declared 4 MiB frame.
  {
    asio::io_context cio;
    asio::ssl::context cctx(asio::ssl::context::tls_client);
    SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
    cctx.load_verify_file(pki.ca_cert_pem.string());
    asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
    s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
    s.handshake(asio::ssl::stream_base::client);

    BinaryFrameHeader hdr;
    hdr.version = BinaryFrameHeader::kCurrentVersion;
    hdr.track = FrameTrack::TrackA;
    hdr.msg_type = FrameMsgType::TrackAMediaUploadChunk;
    hdr.payload_len = 4U * 1024U * 1024U;
    hdr.request_id = 904;
    const auto raw_hdr = hdr.encode();
    asio::write(s, asio::buffer(raw_hdr));
    std::vector<uint8_t> partial(65536, 0xEE);
    asio::write(s, asio::buffer(partial));
    asio::error_code cec;
    s.lowest_layer().close(cec);
  }

  for (int i = 0; i < 40 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_EQ(gateway.active_connection_count(), 0U);

  // Verify zero `.tmp` staging files left anywhere under media_dir.
  size_t orphan_tmp_count = 0;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(media_dir)) {
    if (entry.is_regular_file() &&
        entry.path().filename().string().find(".tmp") != std::string::npos) {
      ++orphan_tmp_count;
    }
  }
  EXPECT_EQ(orphan_tmp_count, 0U);

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 6. Endurance Soak: Zero File-Descriptor & Session Leak Across 50 Cycles
// =============================================================================
TEST(CoreResilienceSoakTest, EnduranceSoakZeroFdLeakAcrossTrackAAndTrackBCycles) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_soak_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "soak.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'726'400'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "SoakGroup", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());

  const std::string pwd_hash = *TotpAuthenticator::hash_secret_argon2id("soak-pass-123");
  std::string uid_a = PrefixedUuidV7::generate(EntityPrefix::User).str();
  std::string uid_b = PrefixedUuidV7::generate(EntityPrefix::User).str();
  for (const auto& [uid, uname] :
       std::vector<std::pair<std::string, std::string>>{{uid_a, "soak_a"}, {uid_b, "soak_b"}}) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.password_hash = pwd_hash;
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, uid, ChatRole::Member, default_permission_mask(ChatRole::Member),
                        1, "active", {}, t0})
                    .ok());
  }

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp / "media", store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  gcfg.max_messages_per_minute = 0;  // Disable burst cap during high-frequency soak.

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();

  const auto sign_kp_a = Ed25519KeyPair::generate();
  const auto dh_kp_a = X25519KeyPair::generate();
  const auto sign_kp_b = Ed25519KeyPair::generate();
  const auto dh_kp_b = X25519KeyPair::generate();

  auto run_one_cycle = [&](int cycle) {
    TlsBinaryClient ca(ccfg);
    TlsBinaryClient cb(ccfg);
    std::string err;
    ASSERT_TRUE(ca.connect("127.0.0.1", port, &err)) << "cycle=" << cycle << " " << err;
    ASSERT_TRUE(cb.connect("127.0.0.1", port, &err)) << "cycle=" << cycle << " " << err;

    const auto la = ca.login("soak_a", "soak-pass-123", "", "", "soak-dev-a",
                             sign_kp_a.public_key, dh_kp_a.public_key);
    const auto lb = cb.login("soak_b", "soak-pass-123", "", "", "soak-dev-b",
                             sign_kp_b.public_key, dh_kp_b.public_key);
    ASSERT_TRUE(la.has_value()) << "cycle=" << cycle;
    ASSERT_TRUE(lb.has_value()) << "cycle=" << cycle;

    // Track A read-cursor update (ControlAck).
    teleneko::proto::track_a::ReadCursorUpdateRequest rc;
    rc.set_chat_id(chat_id);
    rc.set_last_read_seq(static_cast<uint64_t>(cycle + 1));
    std::string wire;
    rc.SerializeToString(&wire);
    ASSERT_TRUE(ca.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        static_cast<uint16_t>(1000 + cycle)));
    const auto ack = read_response_skipping_pushes(ca);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::ControlAck);

    // Track B RAM-only session offer from A -> B (properly Ed25519 signed).
    const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
    std::array<uint8_t, 32> eph_pub{};
    eph_pub.fill(0x42);
    teleneko::proto::track_b::SessionBindOffer offer;
    offer.set_session_id(sid);
    offer.set_initiator_user_id(la->user_id());
    offer.set_initiator_device_id(la->device_id());
    offer.set_peer_user_id(lb->user_id());
    offer.set_peer_device_id(lb->device_id());
    offer.set_ephemeral_x25519_pub(eph_pub.data(), eph_pub.size());
    const int64_t offer_now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count();
    offer.set_created_at_ms(offer_now_ms);
    const auto bpre = canonical_track_b_bind_offer_payload(
        sid, la->user_id(), la->device_id(), lb->user_id(), lb->device_id(), eph_pub, offer_now_ms);
    const auto bsig = *ed25519_sign(bpre, sign_kp_a.secret_key);
    offer.set_bind_sig(bsig.data(), bsig.size());
    std::string owire;
    offer.SerializeToString(&owire);
    ASSERT_TRUE(ca.send_frame(
        FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(owire.data()), owire.size()), 0,
        static_cast<uint16_t>(2000 + cycle)));
    const auto ca_ack = read_response_skipping_pushes(ca);
    ASSERT_TRUE(ca_ack.has_value());
    ASSERT_EQ(ca_ack->header.msg_type, FrameMsgType::ControlAck);
    const auto pushed = cb.read_frame();
    ASSERT_TRUE(pushed.has_value());
    ASSERT_EQ(pushed->header.msg_type, FrameMsgType::TrackBSessionOffer);

    ca.close();
    cb.close();
  };

  // Warmup cycle so OpenSSL/SQLite/Asio internal FDs stabilize.
  run_one_cycle(0);
  for (int i = 0; i < 40 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  ASSERT_EQ(gateway.active_connection_count(), 0U);

  const size_t fds_before = count_open_fds();
  ASSERT_GT(fds_before, 0U);

  // Execute 40 full dual-client Track A + Track B cycles (80 TLS 1.3 sessions).
  for (int c = 1; c <= 40; ++c) {
    run_one_cycle(c);
  }

  for (int i = 0; i < 80 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  EXPECT_EQ(gateway.active_connection_count(), 0U);

  const size_t fds_after = count_open_fds();
  EXPECT_LE(fds_after, fds_before)
      << "File descriptor leak detected! before=" << fds_before << " after=" << fds_after;

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 7. Coverage-Audit Gap Closure: AuthRateLimiter, MCP Checkpoint/Errors,
//    CAS Missing/Invalid Paths, and TOML Parser Escapes & Rejections
// =============================================================================
TEST(CoreResilienceCoverageGapTest, CoverageGapAuthLimiterMcpCasAndTomlEdgeCases) {
  // (a) AuthRateLimiter: disabled (max_failures=0), lockout expiry, eviction & max_tracked_keys cap.
  {
    AuthRateLimitConfig disabled_cfg;
    disabled_cfg.max_failures = 0;
    AuthRateLimiter disabled(disabled_cfg);
    disabled.record_failure("ip1", 1000);
    EXPECT_FALSE(disabled.is_blocked("ip1", 1000));

    AuthRateLimitConfig bounded_cfg;
    bounded_cfg.max_failures = 2;
    bounded_cfg.window_ms = 1000;
    bounded_cfg.lockout_ms = 500;
    bounded_cfg.max_tracked_keys = 2;
    AuthRateLimiter lim(bounded_cfg);
    lim.record_failure("k1", 1000);
    lim.record_failure("k1", 1050);
    EXPECT_TRUE(lim.is_blocked("k1", 1200));
    // After lockout + window expire, k1 is evicted on check.
    EXPECT_FALSE(lim.is_blocked("k1", 3000));

    // Fill to max_tracked_keys=2 and trigger eviction of expired + hard-cap eviction.
    lim.record_failure("a", 5000);
    lim.record_failure("b", 5000);
    lim.record_failure("c", 5100);  // Triggers hard-cap eviction since neither a nor b expired.
    lim.record_failure("d", 9000);  // Triggers evict_expired_unlocked on expired entries.
    EXPECT_FALSE(lim.is_blocked("d", 9000));
  }

  // (b) McpServerAdapter: track_a_latest_checkpoint (found & not-found), unknown chat, unknown method.
  {
    const auto tmp = std::filesystem::temp_directory_path() /
                     ("teleneko_res_gap_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
    std::filesystem::create_directories(tmp);
    SqliteTrackAStore store((tmp / "gap.db").string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

    const int64_t t0 = 1'726'500'000'000LL;
    ServerPolicyRecord pol;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = X25519KeyPair::generate().public_key;
    pol.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    const std::string missing_chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    ASSERT_TRUE(store
                    .create_chat(ChatRecord{chat_id, "group", "McpGap", 1, std::nullopt,
                                            std::nullopt, {}, {}, t0})
                    .ok());

    TrackAChatService track_a(store, Ed25519KeyPair::generate());
    McpServerAdapter mcp(store, track_a);

    // Unknown JSON-RPC method -> -32601.
    const auto unk_m = mcp.handle_jsonrpc_request(
        "mcp-tester", nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "no/such/method"}},
        t0);
    ASSERT_TRUE(unk_m.contains("error"));
    EXPECT_EQ(unk_m["error"]["code"].get<int>(), -32601);

    // track_a_chat_summary on missing chat -> -32004.
    const auto miss_sum = mcp.handle_jsonrpc_request(
        "mcp-tester",
        nlohmann::json{{"jsonrpc", "2.0"},
                       {"id", 2},
                       {"method", "tools/call"},
                       {"params",
                        {{"name", "track_a_get_chat_info"},
                         {"arguments", {{"chat_id", missing_chat_id}}}}}},
        t0);
    ASSERT_TRUE(miss_sum.contains("error"));
    EXPECT_EQ(miss_sum["error"]["code"].get<int>(), -32004);

    // track_a_latest_checkpoint before any checkpoint exists -> -32004.
    const auto no_ckpt = mcp.handle_jsonrpc_request(
        "mcp-tester",
        nlohmann::json{{"jsonrpc", "2.0"},
                       {"id", 3},
                       {"method", "tools/call"},
                       {"params",
                        {{"name", "track_a_latest_checkpoint"},
                         {"arguments", {{"chat_id", chat_id}}}}}},
        t0);
    ASSERT_TRUE(no_ckpt.contains("error"));
    EXPECT_EQ(no_ckpt["error"]["code"].get<int>(), -32004);

    // Create a signed checkpoint and verify track_a_latest_checkpoint succeeds.
    std::array<uint8_t, 32> leaf{};
    leaf.fill(0xAB);
    const auto created_ckpt = track_a.create_signed_checkpoint(chat_id, 1, 1, {leaf}, t0 + 100);
    ASSERT_TRUE(created_ckpt.ok());

    const auto ok_ckpt = mcp.handle_jsonrpc_request(
        "mcp-tester",
        nlohmann::json{{"jsonrpc", "2.0"},
                       {"id", 4},
                       {"method", "tools/call"},
                       {"params",
                        {{"name", "track_a_latest_checkpoint"},
                         {"arguments", {{"chat_id", chat_id}}}}}},
        t0 + 200);
    ASSERT_TRUE(ok_ckpt.contains("result"));
    EXPECT_FALSE(ok_ckpt["result"]["isError"].get<bool>());
    EXPECT_NE(ok_ckpt["result"]["content"][0]["text"].get<std::string>().find(
                  created_ckpt.value->checkpoint_id),
              std::string::npos);

    // (c) CasMediaStorage: invalid sha256_hex & missing-on-disk NotFound.
    const auto media_dir = tmp / "cas_gap";
    CasMediaStorage cas(media_dir, store);
    const auto bad_sha = cas.load_authorized_blob(chat_id, "not-a-valid-sha256", t0);
    EXPECT_FALSE(bad_sha.ok());
    EXPECT_EQ(bad_sha.status.code, ProtocolErrorCode::InvalidIdentifier);

    const std::vector<uint8_t> blob = {1, 2, 3, 4};
    const auto stored = cas.store_encrypted_blob(blob, "application/octet-stream", t0);
    ASSERT_TRUE(stored.ok());
    // Attach to a valid message so authorization succeeds, then unlink file from disk -> NotFound.
    const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
    const std::string did = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    const auto skp = Ed25519KeyPair::generate();
    UserRecord u;
    u.user_id = uid;
    u.username = "cas_gap_user";
    u.password_hash = "unused";
    u.identity_ed25519_pub = skp.public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    DeviceRecord dev;
    dev.device_id = did;
    dev.user_id = uid;
    dev.device_name = "dev";
    dev.sign_ed25519_pub = skp.public_key;
    dev.dh_x25519_pub = X25519KeyPair::generate().public_key;
    dev.last_seen_ms = t0;
    dev.created_at_ms = t0;
    ASSERT_TRUE(store.register_device(dev).ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, uid, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1,
                        "active", {}, t0})
                    .ok());
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = chat_id;
    m.sender_id = uid;
    m.sender_device_id = did;
    m.epoch = 1;
    m.created_at_ms = t0;
    m.ciphertext = {0x01};
    m.content_nonce.assign(24, 0x02);
    m.wrapped_dek_group.assign(48, 0x03);
    m.group_wrap_nonce.assign(24, 0x04);
    m.wrapped_dek_audit.assign(92, 0x05);
    m.audit_key_version = 1;
    m.media_sha256_refs = {stored.value->sha256_hex};
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
    m.sig_sender = *ed25519_sign(pre, skp.secret_key);
    ASSERT_TRUE(track_a.send_message(m, t0).ok());

    std::error_code ec;
    std::filesystem::remove(media_dir / stored.value->storage_rel_path, ec);
    const auto missing_disk = cas.load_authorized_blob(chat_id, stored.value->sha256_hex, t0 - 1000);
    EXPECT_FALSE(missing_disk.ok());
    EXPECT_EQ(missing_disk.status.code, ProtocolErrorCode::NotFound);
    std::filesystem::remove_all(tmp, ec);
  }

  // (d) TomlConfigParser: single-quoted literals, escapes (\n,\r,\t,\\,\"), & malformed rejections.
  {
    using teleneko::shared::config::TomlConfigParser;
    const auto ok_res = TomlConfigParser::parse_string(
        "[sec]\n"
        "lit = 'raw\\path#notcomment'\n"
        "esc = \"line1\\nline2\\r\\t\\\\\\\"\"\n"
        "u32val = 70000\n"
        "neg = -5\n"
        "flag = true\n");
    ASSERT_TRUE(ok_res.ok) << ok_res.error;
    EXPECT_EQ(ok_res.get_string("sec.lit").value_or(""), "raw\\path#notcomment");
    EXPECT_EQ(ok_res.get_string("sec.esc").value_or(""), "line1\nline2\r\t\\\"");
    EXPECT_EQ(ok_res.get_u32("sec.u32val").value_or(0), 70000U);
    EXPECT_FALSE(ok_res.get_u16("sec.u32val").has_value());
    EXPECT_FALSE(ok_res.get_u32("sec.neg").has_value());
    EXPECT_FALSE(ok_res.get_string("sec.flag").has_value());
    EXPECT_FALSE(ok_res.get_int("sec.flag").has_value());
    EXPECT_FALSE(ok_res.get_bool("sec.lit").has_value());

    EXPECT_FALSE(TomlConfigParser::parse_string("a = 'unterminated\n").ok);
    EXPECT_FALSE(TomlConfigParser::parse_string("a = \"unterminated\n").ok);
    EXPECT_FALSE(TomlConfigParser::parse_string("a = \"dangling\\").ok);
    EXPECT_FALSE(TomlConfigParser::parse_string("a = \"bad\\q\"\n").ok);
    EXPECT_FALSE(TomlConfigParser::parse_string("[]\n").ok);
    EXPECT_FALSE(TomlConfigParser::parse_string("[bad sec!]\n").ok);
  }
}

// =============================================================================
// 8. In-Server Security Hardening: Scoped Control Tokens, HTTPS mTLS,
//    PR_SET_NO_NEW_PRIVS, and MySQL TLS/mTLS Config Wiring
// =============================================================================
TEST(CoreResilienceSecurityTest, InternalSecurityScopedTokensMtlsNoNewPrivsAndMysqlTlsConfig) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_sec_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);

  // Generate Server PKI + a separate untrusted CA for mTLS negative assertions.
  EphemeralTestPki srv_pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, srv_pki));
  const auto untrusted_dir = tmp / "untrusted";
  std::filesystem::create_directories(untrusted_dir);
  EphemeralTestPki untrusted_pki;
  ASSERT_TRUE(generate_ephemeral_pki(untrusted_dir, untrusted_pki));

  // (a) Verify ServerTomlConfig parses all new MySQL TLS/mTLS & scoped control-plane fields.
  {
    const auto cfg_path = tmp / "hardened.toml";
    std::ofstream ofs(cfg_path);
    ofs << "[storage]\n"
        << "mysql_host = \"10.0.0.5\"\n"
        << "mysql_port = 3306\n"
        << "mysql_require_tls = true\n"
        << "mysql_ssl_ca_pem = \"/etc/teleneko/mysql-ca.pem\"\n"
        << "mysql_ssl_cert_pem = \"/etc/teleneko/mysql-client.pem\"\n"
        << "mysql_ssl_key_pem = \"/etc/teleneko/mysql-client.key\"\n"
        << "mysql_ssl_verify_server_cert = true\n"
        << "[control_plane]\n"
        << "review_bearer_token = \"rev-secret-1\"\n"
        << "mcp_bearer_token = \"mcp-secret-2\"\n"
        << "tls_client_ca_pem = \"/etc/teleneko/client-ca.pem\"\n";
    ofs.close();

    teleneko::server::config::ServerRuntimeConfig rcfg;
    std::string err;
    ASSERT_TRUE(teleneko::server::config::load_server_config_toml(cfg_path, rcfg, &err)) << err;
    EXPECT_TRUE(rcfg.mysql_require_tls);
    EXPECT_EQ(rcfg.mysql_ssl_ca_pem, "/etc/teleneko/mysql-ca.pem");
    EXPECT_EQ(rcfg.mysql_ssl_cert_pem, "/etc/teleneko/mysql-client.pem");
    EXPECT_EQ(rcfg.mysql_ssl_key_pem, "/etc/teleneko/mysql-client.key");
    EXPECT_TRUE(rcfg.mysql_ssl_verify_server_cert);
    EXPECT_EQ(rcfg.control_review_bearer_token, "rev-secret-1");
    EXPECT_EQ(rcfg.control_mcp_bearer_token, "mcp-secret-2");
    EXPECT_EQ(rcfg.control_tls_client_ca_pem, "/etc/teleneko/client-ca.pem");
  }

  // (b) Scoped Bearer tokens (review_bearer_token vs mcp_bearer_token) + mandatory HTTPS mTLS.
  {
    SqliteTrackAStore store((tmp / "sec.db").string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    const int64_t t0 = 1'726'600'000'000LL;
    const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    const std::string rev_uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
    ASSERT_TRUE(store
                    .create_chat(ChatRecord{chat_id, "group", "SecGroup", 1, std::nullopt,
                                            std::nullopt, {}, {}, t0})
                    .ok());
    UserRecord rev_u;
    rev_u.user_id = rev_uid;
    rev_u.username = "sec_reviewer";
    rev_u.password_hash = "unused";
    rev_u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    rev_u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(rev_u).ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, rev_uid, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                        1, "active", {}, t0})
                    .ok());

    TrackAChatService track_a(store, Ed25519KeyPair::generate());
    std::array<uint8_t, 32> leaf{};
    leaf.fill(0x99);
    ASSERT_TRUE(track_a.create_signed_checkpoint(chat_id, 1, 1, {leaf}, t0).ok());

    ReviewHttpApi review_api(store, track_a);
    McpServerAdapter mcp_adapter(store, track_a);

    // mTLS config without server cert/key MUST fail fast with exception.
    {
      asio::io_context bad_io;
      ControlPlaneHttpConfig bad_cfg;
      bad_cfg.tls_client_ca_pem_path = srv_pki.ca_cert_pem.string();
      EXPECT_THROW(ControlPlaneHttpServer(bad_io, bad_cfg, review_api, mcp_adapter),
                   std::runtime_error);
    }

    asio::io_context io_ctx;
    ControlPlaneHttpConfig hcfg;
    hcfg.bind_address = "127.0.0.1";
    hcfg.port = 0;
    hcfg.review_bearer_token = "only-for-review-777";
    hcfg.mcp_bearer_token = "only-for-mcp-888";
    hcfg.tls_cert_pem_path = srv_pki.server_cert_pem.string();
    hcfg.tls_key_pem_path = srv_pki.server_key_pem.string();
    hcfg.tls_client_ca_pem_path = srv_pki.ca_cert_pem.string();

    ControlPlaneHttpServer http_srv(io_ctx, hcfg, review_api, mcp_adapter);
    http_srv.start();
    const uint16_t port = http_srv.bound_port();
    ASSERT_NE(port, 0U);
    std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

    // (b1) TLS 1.3 client WITHOUT a client certificate MUST be rejected by mTLS server.
    {
      asio::io_context cio;
      asio::ssl::context cctx(asio::ssl::context::tls_client);
      SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
      cctx.load_verify_file(srv_pki.ca_cert_pem.string());
      asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
      s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
      asio::error_code ec;
      s.handshake(asio::ssl::stream_base::client, ec);
      if (!ec) {
        const std::string req = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        asio::write(s, asio::buffer(req), ec);
        char buf[64];
        const size_t n = s.read_some(asio::buffer(buf), ec);
        EXPECT_EQ(n, 0U);
      }
      EXPECT_TRUE(ec) << "mTLS server MUST reject client presenting no certificate";
    }

    // (b2) TLS 1.3 client presenting an UNTRUSTED client certificate MUST be rejected.
    {
      asio::io_context cio;
      asio::ssl::context cctx(asio::ssl::context::tls_client);
      SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
      cctx.load_verify_file(srv_pki.ca_cert_pem.string());
      cctx.use_certificate_chain_file(untrusted_pki.server_cert_pem.string());
      cctx.use_private_key_file(untrusted_pki.server_key_pem.string(), asio::ssl::context::pem);
      asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
      s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
      asio::error_code ec;
      s.handshake(asio::ssl::stream_base::client, ec);
      if (!ec) {
        const std::string req = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        asio::write(s, asio::buffer(req), ec);
        char buf[64];
        const size_t n = s.read_some(asio::buffer(buf), ec);
        EXPECT_EQ(n, 0U);
      }
      EXPECT_TRUE(ec) << "mTLS server MUST reject untrusted client certificate";
    }

    // Helper: sends an mTLS request using a trusted CA-signed client certificate.
    auto send_mtls = [&](const std::string& raw_http) -> std::string {
      asio::io_context cio;
      asio::ssl::context cctx(asio::ssl::context::tls_client);
      SSL_CTX_set_min_proto_version(cctx.native_handle(), TLS1_3_VERSION);
      cctx.load_verify_file(srv_pki.ca_cert_pem.string());
      cctx.use_certificate_chain_file(srv_pki.server_cert_pem.string());
      cctx.use_private_key_file(srv_pki.server_key_pem.string(), asio::ssl::context::pem);
      asio::ssl::stream<asio::ip::tcp::socket> s(cio, cctx);
      s.lowest_layer().connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
      s.handshake(asio::ssl::stream_base::client);
      asio::write(s, asio::buffer(raw_http));
      std::string out;
      char buf[4096];
      asio::error_code ec;
      for (;;) {
        const size_t n = s.read_some(asio::buffer(buf), ec);
        if (n > 0) out.append(buf, n);
        if (ec) break;
      }
      return out;
    };

    // (b3) Cross-scope token rejection: MCP token on /v1/review/* -> 401; review token on /mcp -> 401.
    const std::string review_path = "/v1/review/chats/" + chat_id + "/checkpoints/latest";
    const std::string mcp_body = R"({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})";

    const std::string mcp_on_review = send_mtls(
        "GET " + review_path +
        " HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-for-mcp-888\r\n"
        "X-Teleneko-Reviewer: " + rev_uid + "\r\n\r\n");
    EXPECT_NE(mcp_on_review.find("HTTP/1.1 401 Unauthorized"), std::string::npos);

    const std::string review_on_mcp = send_mtls(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-for-review-777\r\n"
        "Content-Length: " + std::to_string(mcp_body.size()) + "\r\n\r\n" + mcp_body);
    EXPECT_NE(review_on_mcp.find("HTTP/1.1 401 Unauthorized"), std::string::npos);

    // (b4) Matching scoped tokens succeed with 200 OK over mTLS.
    const std::string ok_review = send_mtls(
        "GET " + review_path +
        " HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-for-review-777\r\n"
        "X-Teleneko-Reviewer: " + rev_uid + "\r\n\r\n");
    EXPECT_NE(ok_review.find("HTTP/1.1 200 OK"), std::string::npos);

    const std::string ok_mcp = send_mtls(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-for-mcp-888\r\n"
        "Content-Length: " + std::to_string(mcp_body.size()) + "\r\n\r\n" + mcp_body);
    EXPECT_NE(ok_mcp.find("HTTP/1.1 200 OK"), std::string::npos);

    asio::post(io_ctx, [&http_srv]() { http_srv.stop(); });
    io_ctx.stop();
    srv_thread.join();
  }

  // (c) Verify apply_linux_process_hardening() enables PR_SET_NO_NEW_PRIVS in kernel.
  {
    const auto h = teleneko::server::hardening::apply_linux_process_hardening(false);
    EXPECT_TRUE(h.core_dump_disabled);
    EXPECT_TRUE(h.dumpable_cleared);
    EXPECT_TRUE(h.no_new_privs_enabled);
    EXPECT_EQ(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 9. Production Polish: Argon2id Worker Pool Offload, Prometheus /metrics,
//    deploy/config/server.toml.example Parse, and CLI MySQL TLS/mTLS Alignment
// =============================================================================
TEST(CoreResilienceOpsTest, ProductionPolishAuthPoolMetricsTomlExampleAndCliMysqlTls) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_ops_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  // (a) Verify deploy/config/server.toml.example parses cleanly with expected production defaults.
  {
    const auto example_path =
        std::filesystem::path(TELENEKO_SOURCE_DIR) / "deploy/config/server.toml.example";
    ASSERT_TRUE(std::filesystem::exists(example_path));
    teleneko::server::config::ServerRuntimeConfig rcfg;
    std::string err;
    ASSERT_TRUE(teleneko::server::config::load_server_config_toml(example_path, rcfg, &err)) << err;
    EXPECT_TRUE(rcfg.mysql_require_tls);
    EXPECT_TRUE(rcfg.mysql_ssl_verify_server_cert);
    EXPECT_EQ(rcfg.tls_auth_worker_threads, 2U);
    EXPECT_FALSE(rcfg.allow_unhardened_dev);
  }

  // (b) Verify server-cli StoreConnectionConfig parses MySQL TLS/mTLS fields from TOML.
  {
    const auto cli_toml = tmp / "cli_mysql_tls.toml";
    std::ofstream ofs(cli_toml);
    ofs << "[storage]\n"
        << "mysql_host = \"db.internal\"\n"
        << "mysql_port = 3307\n"
        << "mysql_require_tls = true\n"
        << "mysql_ssl_ca_pem = \"/etc/certs/ca.pem\"\n"
        << "mysql_ssl_cert_pem = \"/etc/certs/cli.pem\"\n"
        << "mysql_ssl_key_pem = \"/etc/certs/cli.key\"\n"
        << "mysql_ssl_verify_server_cert = true\n";
    ofs.close();

    teleneko::cli::StoreConnectionConfig conn;
    conn.config_toml_path = cli_toml;
    std::string err;
    ASSERT_TRUE(conn.apply_config_and_env_defaults(&err)) << err;
    EXPECT_TRUE(conn.uses_mysql());
    EXPECT_EQ(conn.mysql_host, "db.internal");
    EXPECT_EQ(conn.mysql_port, 3307U);
    EXPECT_TRUE(conn.mysql_require_tls);
    EXPECT_EQ(conn.mysql_ssl_ca_pem, "/etc/certs/ca.pem");
    EXPECT_EQ(conn.mysql_ssl_cert_pem, "/etc/certs/cli.pem");
    EXPECT_EQ(conn.mysql_ssl_key_pem, "/etc/certs/cli.key");
    EXPECT_TRUE(conn.mysql_ssl_verify_server_cert);
  }

  // (c) Verify Argon2id auth worker pool offload + authenticated Prometheus GET /metrics.
  {
    SqliteTrackAStore store((tmp / "ops.db").string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    const int64_t t0 = 1'726'700'000'000LL;
    ServerPolicyRecord pol;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = X25519KeyPair::generate().public_key;
    pol.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    const std::string pwd_hash = *TotpAuthenticator::hash_secret_argon2id("pool-pass-123");
    for (int i = 0; i < 4; ++i) {
      UserRecord u;
      u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
      u.username = "pool_u_" + std::to_string(i);
      u.password_hash = pwd_hash;
      u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
      u.created_at_ms = t0;
      ASSERT_TRUE(store.create_user(u).ok());
    }

    TrackAChatService track_a(store, Ed25519KeyPair::generate());
    RamOnlyFrameForwarder track_b;
    CasMediaStorage cas(tmp / "media", store);
    AuthenticationService auth(store);
    TrackIsolationRouter router(track_a, track_b, &cas);
    router.set_auth_service(&auth);
    ReviewHttpApi review_api(store, track_a);
    McpServerAdapter mcp_adapter(store, track_a);

    asio::io_context io_ctx;
    TlsGatewayConfig gcfg;
    gcfg.bind_address = "127.0.0.1";
    gcfg.port = 0;
    gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
    gcfg.private_key_pem_path = pki.server_key_pem.string();
    gcfg.auth_worker_threads = 2;
    TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
    gateway.start();

    ControlPlaneHttpConfig hcfg;
    hcfg.bind_address = "127.0.0.1";
    hcfg.port = 0;
    hcfg.bearer_token = "metrics-token-99";
    hcfg.tls_cert_pem_path = pki.server_cert_pem.string();
    hcfg.tls_key_pem_path = pki.server_key_pem.string();
    hcfg.extra_metrics_provider = [&gateway]() {
      return "teleneko_tls_active_connections " +
             std::to_string(gateway.active_connection_count()) + "\n";
    };
    ControlPlaneHttpServer http_srv(io_ctx, hcfg, review_api, mcp_adapter);
    http_srv.start();

    const uint16_t tls_port = gateway.bound_port();
    const uint16_t https_port = http_srv.bound_port();
    std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

    // 4 concurrent Argon2id logins processed via the 2-thread auth worker pool.
    TlsClientConfig ccfg;
    ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
    std::atomic<int> logins_ok{0};
    std::vector<std::thread> login_threads;
    for (int i = 0; i < 4; ++i) {
      login_threads.emplace_back([&, i]() {
        TlsBinaryClient cli(ccfg);
        std::string err;
        if (!cli.connect("127.0.0.1", tls_port, &err)) return;
        const auto lr = cli.login("pool_u_" + std::to_string(i), "pool-pass-123", "", "", "dev",
                                  Ed25519KeyPair::generate().public_key,
                                  X25519KeyPair::generate().public_key);
        if (lr.has_value()) ++logins_ok;
        cli.close();
      });
    }
    for (auto& t : login_threads) t.join();
    EXPECT_EQ(logins_ok.load(), 4);

    // GET /metrics without Bearer token -> 401 Unauthorized.
    const std::string unauth_metrics = send_https_request(
        https_port, pki.ca_cert_pem, "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    EXPECT_NE(unauth_metrics.find("HTTP/1.1 401 Unauthorized"), std::string::npos);

    // GET /metrics with valid Bearer token -> 200 OK + Prometheus text exposition.
    const std::string ok_metrics = send_https_request(
        https_port, pki.ca_cert_pem,
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer metrics-token-99\r\n\r\n");
    EXPECT_NE(ok_metrics.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(ok_metrics.find("text/plain; version=0.0.4"), std::string::npos);
    EXPECT_NE(ok_metrics.find("teleneko_control_requests_total "), std::string::npos);
    EXPECT_NE(ok_metrics.find("teleneko_control_auth_failures_total 1"), std::string::npos);
    EXPECT_NE(ok_metrics.find("teleneko_tls_active_connections "), std::string::npos);

    asio::post(io_ctx, [&]() {
      http_srv.stop();
      gateway.stop();
    });
    io_ctx.stop();
    srv_thread.join();
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 10. Chat UX Essentials E2E: Reverse/Latest Sync, Pinned List & Unread Mentions,
//     Cross-Device Read-Cursor Push, Device Activity Timestamps, User Search,
//     and Public Channel Discovery/Self-Join
// =============================================================================
TEST(CoreResilienceOpsTest, ChatUxReverseSyncPinsMentionsCrossDeviceReadSearchAndPublicJoin) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_res_ux_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "ux.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'726'800'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.mention_all_daily_limit = 5;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string pwd_hash = *TotpAuthenticator::hash_secret_argon2id("ux-pass-123");
  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string charlie_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  for (const auto& [uid, uname, dname] : std::vector<std::tuple<std::string, std::string, std::string>>{
           {alice_id, "alice_ux", "Alice Wonderland"},
           {bob_id, "bob_ux", "Bob Builder"},
           {charlie_id, "charlie_ux", "Charlie Ops"}}) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.display_name = dname;
    u.password_hash = pwd_hash;
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    ASSERT_TRUE(store.update_user_profile(uid, dname, "", "", "", "").ok());
  }

  const std::string group_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string pub_chan_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{group_id, "group", "PrivateEng", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{pub_chan_id, "public_channel", "Announcements", 1,
                                          std::nullopt, std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      group_id, alice_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                      1, "active", {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      group_id, bob_id, ChatRole::Member, default_permission_mask(ChatRole::Member),
                      1, "active", {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      pub_chan_id, alice_id, ChatRole::Owner,
                      default_permission_mask(ChatRole::Owner), 1, "active", {}, t0})
                  .ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp / "media", store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();

  TlsBinaryClient alice_cli(ccfg), bob_dev1(ccfg), bob_dev2(ccfg), charlie_cli(ccfg);
  std::string err;
  ASSERT_TRUE(alice_cli.connect("127.0.0.1", port, &err)) << err;
  ASSERT_TRUE(bob_dev1.connect("127.0.0.1", port, &err)) << err;
  ASSERT_TRUE(bob_dev2.connect("127.0.0.1", port, &err)) << err;
  ASSERT_TRUE(charlie_cli.connect("127.0.0.1", port, &err)) << err;

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto alice_login = alice_cli.login("alice_ux", "ux-pass-123", "", "", "alice-laptop",
                                           alice_sign.public_key, X25519KeyPair::generate().public_key);
  const auto bob_l1 = bob_dev1.login("bob_ux", "ux-pass-123", "", "", "bob-laptop",
                                     Ed25519KeyPair::generate().public_key,
                                     X25519KeyPair::generate().public_key);
  const auto bob_l2 = bob_dev2.login("bob_ux", "ux-pass-123", "", "", "bob-desktop",
                                     Ed25519KeyPair::generate().public_key,
                                     X25519KeyPair::generate().public_key);
  const auto charlie_login = charlie_cli.login("charlie_ux", "ux-pass-123", "", "", "charlie-term",
                                               Ed25519KeyPair::generate().public_key,
                                               X25519KeyPair::generate().public_key);
  ASSERT_TRUE(alice_login.has_value());
  ASSERT_TRUE(bob_l1.has_value());
  ASSERT_TRUE(bob_l2.has_value());
  ASSERT_TRUE(charlie_login.has_value());

  // 1. Alice sends 10 messages into group_id; msg #5 mentions Bob, msg #8 uses @all.
  std::vector<std::string> msg_ids;
  for (int i = 1; i <= 10; ++i) {
    const std::string mid = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    msg_ids.push_back(mid);
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    teleneko::proto::track_a::SendMessageRequest sreq;
    sreq.set_message_id(mid);
    sreq.set_chat_id(group_id);
    sreq.set_epoch(1);
    sreq.set_created_at_ms(now_ms);
    if (i == 5) sreq.add_mentioned_principal_ids(bob_id);
    if (i == 8) sreq.set_mention_all(true);
    auto* pe = sreq.mutable_envelope();
    pe->set_ciphertext("msg-" + std::to_string(i));
    pe->set_content_nonce(std::string(24, '\x01'));
    pe->set_wrapped_dek_group(std::string(48, '\x02'));
    pe->set_group_wrap_nonce(std::string(24, '\x03'));
    pe->set_wrapped_dek_audit(std::string(92, '\x04'));
    pe->set_audit_key_version(1);
    const auto pre = canonical_track_a_message_payload(
        group_id, mid, alice_login->user_id(), alice_login->device_id(), 1, now_ms,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->ciphertext().data()),
                                 pe->ciphertext().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->content_nonce().data()),
                                 pe->content_nonce().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->wrapped_dek_group().data()),
                                 pe->wrapped_dek_group().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->group_wrap_nonce().data()),
                                 pe->group_wrap_nonce().size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pe->wrapped_dek_audit().data()),
                                 pe->wrapped_dek_audit().size()),
        1, {});
    const auto sig = *ed25519_sign(pre, alice_sign.secret_key);
    sreq.set_sig_sender(sig.data(), sig.size());
    std::string wire;
    sreq.SerializeToString(&wire);
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        static_cast<uint16_t>(3000 + i)));
    const auto ack = read_response_skipping_pushes(alice_cli);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::TrackASendMessageAck);
  }

  // Pin msg #3 then msg #9 (so newest-pin-first order is [msg #9, msg #3]).
  for (int idx : {2, 8}) {
    teleneko::proto::track_a::PinToggleRequest preq;
    preq.set_chat_id(group_id);
    preq.set_message_id(msg_ids[static_cast<size_t>(idx)]);
    preq.set_pinned(true);
    std::string wire;
    preq.SerializeToString(&wire);
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAPinToggle,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        static_cast<uint16_t>(3100 + idx)));
    const auto ack = read_response_skipping_pushes(alice_cli);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::TrackAPinToggle);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  // 2. Reverse / latest-page sync (`before_chat_seq = UINT64_MAX, limit = 3`) -> [8, 9, 10], then [5, 6, 7].
  {
    teleneko::proto::track_a::SyncPageRequest sreq;
    sreq.set_chat_id(group_id);
    sreq.set_before_chat_seq(std::numeric_limits<uint64_t>::max());
    sreq.set_limit(3);
    std::string wire;
    sreq.SerializeToString(&wire);
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3201));
    const auto f = read_response_skipping_pushes(alice_cli);
    ASSERT_TRUE(f.has_value());
    ASSERT_EQ(f->header.msg_type, FrameMsgType::TrackASyncResponse);
    teleneko::proto::track_a::SyncPageResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    ASSERT_EQ(resp.items_size(), 3);
    EXPECT_EQ(resp.items(0).chat_seq(), 8U);
    EXPECT_EQ(resp.items(1).chat_seq(), 9U);
    EXPECT_EQ(resp.items(2).chat_seq(), 10U);
    EXPECT_EQ(resp.earliest_chat_seq(), 8U);
    EXPECT_TRUE(resp.has_more());

    // Scroll older using earliest_chat_seq == 8 -> [5, 6, 7].
    sreq.set_before_chat_seq(resp.earliest_chat_seq());
    sreq.SerializeToString(&wire);
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3202));
    const auto f2 = read_response_skipping_pushes(alice_cli);
    ASSERT_TRUE(f2.has_value());
    teleneko::proto::track_a::SyncPageResponse resp2;
    ASSERT_TRUE(resp2.ParseFromArray(f2->payload.data(), static_cast<int>(f2->payload.size())));
    ASSERT_EQ(resp2.items_size(), 3);
    EXPECT_EQ(resp2.items(0).chat_seq(), 5U);
    EXPECT_EQ(resp2.items(1).chat_seq(), 6U);
    EXPECT_EQ(resp2.items(2).chat_seq(), 7U);
    EXPECT_EQ(resp2.earliest_chat_seq(), 5U);
    EXPECT_TRUE(resp2.has_more());
  }

  // 3. Bob calls TrackAListChats -> pinned_message_ids == [msg9, msg3] & unread_mention_count == 2.
  {
    teleneko::proto::track_a::ListChatsRequest lreq;
    std::string wire;
    lreq.SerializeToString(&wire);
    ASSERT_TRUE(bob_dev1.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAListChats,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3301));
    // Skip pushes (10 messages + 2 pin toggles) until TrackAListChats response arrives.
    std::optional<ReceivedWireFrame> f;
    for (int i = 0; i < 32; ++i) {
      auto cur = bob_dev1.read_frame();
      ASSERT_TRUE(cur.has_value());
      if (cur->header.msg_type == FrameMsgType::TrackAListChats) {
        f = std::move(cur);
        break;
      }
    }
    ASSERT_TRUE(f.has_value());
    teleneko::proto::track_a::ListChatsResponse lresp;
    ASSERT_TRUE(lresp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    ASSERT_EQ(lresp.chats_size(), 1);
    EXPECT_EQ(lresp.chats(0).unread_count(), 10U);
    EXPECT_EQ(lresp.chats(0).unread_mention_count(), 2U);
    ASSERT_EQ(lresp.chats(0).pinned_message_ids_size(), 2);
    EXPECT_EQ(lresp.chats(0).pinned_message_ids(0), msg_ids[8]);
    EXPECT_EQ(lresp.chats(0).pinned_message_ids(1), msg_ids[2]);
  }

  // 4. Cross-device TrackAReadCursorUpdate push: bob_dev1 marks read=10 -> bob_dev2 receives live push.
  {
    teleneko::proto::track_a::ReadCursorUpdateRequest rreq;
    rreq.set_chat_id(group_id);
    rreq.set_last_read_seq(10);
    std::string wire;
    rreq.SerializeToString(&wire);
    ASSERT_TRUE(bob_dev1.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3401));
    const auto ack = read_response_skipping_pushes(bob_dev1);
    ASSERT_TRUE(ack.has_value());
    ASSERT_EQ(ack->header.msg_type, FrameMsgType::ControlAck);

    bool dev2_got_cursor_sync = false;
    for (int i = 0; i < 32; ++i) {
      auto cur = bob_dev2.read_frame();
      ASSERT_TRUE(cur.has_value());
      if (cur->header.msg_type == FrameMsgType::TrackAReadCursorUpdate) {
        teleneko::proto::track_a::ReadCursorUpdateRequest pushed;
        ASSERT_TRUE(pushed.ParseFromArray(cur->payload.data(), static_cast<int>(cur->payload.size())));
        EXPECT_EQ(pushed.chat_id(), group_id);
        EXPECT_EQ(pushed.last_read_seq(), 10U);
        dev2_got_cursor_sync = true;
        break;
      }
    }
    EXPECT_TRUE(dev2_got_cursor_sync);
  }

  // 5. ControlLookupUserDevices exposes last_seen_ms & created_at_ms (> 0).
  {
    teleneko::proto::control::UserDeviceLookupRequest dreq;
    dreq.set_user_id(bob_id);
    std::string wire;
    dreq.SerializeToString(&wire);
    ASSERT_TRUE(bob_dev1.send_frame(
        FrameTrack::Control, FrameMsgType::ControlLookupUserDevices,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3501));
    const auto f = read_response_skipping_pushes(bob_dev1);
    ASSERT_TRUE(f.has_value());
    ASSERT_EQ(f->header.msg_type, FrameMsgType::ControlLookupUserDevices);
    teleneko::proto::control::UserDeviceLookupResponse dresp;
    ASSERT_TRUE(dresp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    ASSERT_EQ(dresp.devices_size(), 2);
    for (int i = 0; i < dresp.devices_size(); ++i) {
      EXPECT_GT(dresp.devices(i).last_seen_ms(), 0);
      EXPECT_GT(dresp.devices(i).created_at_ms(), 0);
    }
  }

  // 6. ControlSearchUsers (fuzzy case-insensitive prefix/substring) + TrackAListPublicChats + TrackAJoinPublicChat.
  {
    teleneko::proto::control::SearchUsersRequest sreq;
    sreq.set_query("wonder");
    sreq.set_limit(10);
    std::string wire;
    sreq.SerializeToString(&wire);
    ASSERT_TRUE(charlie_cli.send_frame(
        FrameTrack::Control, FrameMsgType::ControlSearchUsers,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3601));
    const auto sf = read_response_skipping_pushes(charlie_cli);
    ASSERT_TRUE(sf.has_value());
    ASSERT_EQ(sf->header.msg_type, FrameMsgType::ControlSearchUsers);
    teleneko::proto::control::SearchUsersResponse sresp;
    ASSERT_TRUE(sresp.ParseFromArray(sf->payload.data(), static_cast<int>(sf->payload.size())));
    ASSERT_EQ(sresp.users_size(), 1);
    EXPECT_EQ(sresp.users(0).username(), "alice_ux");

    // Discover public_channel ("Announcements"); private group MUST NOT appear.
    teleneko::proto::track_a::ListPublicChatsRequest lpreq;
    lpreq.set_query("ann");
    lpreq.SerializeToString(&wire);
    ASSERT_TRUE(charlie_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAListPublicChats,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3602));
    const auto lpf = read_response_skipping_pushes(charlie_cli);
    ASSERT_TRUE(lpf.has_value());
    ASSERT_EQ(lpf->header.msg_type, FrameMsgType::TrackAListPublicChats);
    teleneko::proto::track_a::ListPublicChatsResponse lpresp;
    ASSERT_TRUE(lpresp.ParseFromArray(lpf->payload.data(), static_cast<int>(lpf->payload.size())));
    ASSERT_EQ(lpresp.chats_size(), 1);
    EXPECT_EQ(lpresp.chats(0).chat_id(), pub_chan_id);
    EXPECT_EQ(lpresp.chats(0).member_count(), 1U);

    // Self-join public_channel succeeds.
    teleneko::proto::track_a::JoinPublicChatRequest jreq;
    jreq.set_chat_id(pub_chan_id);
    jreq.SerializeToString(&wire);
    ASSERT_TRUE(charlie_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAJoinPublicChat,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3603));
    const auto jf = read_response_skipping_pushes(charlie_cli);
    ASSERT_TRUE(jf.has_value());
    ASSERT_EQ(jf->header.msg_type, FrameMsgType::TrackAJoinPublicChat);
    teleneko::proto::track_a::JoinPublicChatResponse jresp;
    ASSERT_TRUE(jresp.ParseFromArray(jf->payload.data(), static_cast<int>(jf->payload.size())));
    EXPECT_EQ(jresp.chat_id(), pub_chan_id);
    EXPECT_EQ(jresp.assigned_role(), "member");

    // Self-joining a private `group` MUST be strictly rejected with Forbidden.
    jreq.set_chat_id(group_id);
    jreq.SerializeToString(&wire);
    ASSERT_TRUE(charlie_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAJoinPublicChat,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), 0,
        3604));
    const auto rej = read_response_skipping_pushes(charlie_cli);
    ASSERT_TRUE(rej.has_value());
    ASSERT_EQ(rej->header.msg_type, FrameMsgType::ControlError);
    teleneko::proto::control::ErrorResponse er;
    ASSERT_TRUE(er.ParseFromArray(rej->payload.data(), static_cast<int>(rej->payload.size())));
    EXPECT_EQ(er.error_code(), static_cast<uint32_t>(ProtocolErrorCode::Forbidden));
  }

  alice_cli.close();
  bob_dev1.close();
  bob_dev2.close();
  charlie_cli.close();

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
