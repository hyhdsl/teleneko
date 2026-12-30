#include <gtest/gtest.h>

#include <asio.hpp>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>

#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::api;

struct RawHttpReply {
  int status_code = 0;
  std::string raw_headers;
  nlohmann::json json_body;
};

RawHttpReply send_http_request(uint16_t port, const std::string& raw_request) {
  asio::io_context ioc;
  asio::ip::tcp::socket sock(ioc);
  sock.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  asio::write(sock, asio::buffer(raw_request));

  std::string response;
  asio::error_code ec;
  char buf[4096];
  while (true) {
    const size_t n = sock.read_some(asio::buffer(buf), ec);
    if (n > 0) response.append(buf, n);
    if (ec) break;
  }

  RawHttpReply out;
  const size_t sp1 = response.find(' ');
  const size_t sp2 = (sp1 != std::string::npos) ? response.find(' ', sp1 + 1) : std::string::npos;
  if (sp1 != std::string::npos && sp2 != std::string::npos) {
    out.status_code = std::stoi(response.substr(sp1 + 1, sp2 - sp1 - 1));
  }
  const size_t sep = response.find("\r\n\r\n");
  if (sep != std::string::npos) {
    out.raw_headers = response.substr(0, sep);
    const std::string body = response.substr(sep + 4);
    if (!body.empty()) {
      out.json_body = nlohmann::json::parse(body);
    }
  }
  return out;
}

TEST(ControlPlaneHttpAndMcpE2ETest, LiveHttpReviewApiAndStreamableHttpPlusStdioMcp) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_cp_e2e_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);

  SqliteTrackAStore store((tmp / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  {
    std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                      "migrations/sqlite/0001_initial_track_a_schema.sql");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ASSERT_TRUE(store.apply_migrations(oss.str()).ok());
  }

  const int64_t now = 1'700'000'000'000LL;
  const auto tak_kp = X25519KeyPair::generate();
  ASSERT_TRUE(store.upsert_policy(ServerPolicyRecord{true, 3600, 90, 365, 1, tak_kp.public_key, now}).ok());

  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_a_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string secret_b_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto admin_sign_kp = Ed25519KeyPair::generate();

  UserRecord admin_user;
  admin_user.user_id = admin_id;
  admin_user.username = "cp_admin";
  admin_user.password_hash = "unused";
  admin_user.identity_ed25519_pub = admin_sign_kp.public_key;
  admin_user.created_at_ms = now;
  ASSERT_TRUE(store.create_user(admin_user).ok());

  ASSERT_TRUE(store.create_chat(ChatRecord{chat_a_id, "group", "AuditRoom", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_a_id, admin_id, ChatRole::Admin, default_permission_mask(ChatRole::Admin),
                  1, "active", {}, now})
                  .ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  TrackAMessageRecord m;
  m.message_id = msg_id;
  m.chat_id = chat_a_id;
  m.sender_id = admin_id;
  m.epoch = 1;
  m.created_at_ms = now;
  m.ciphertext = {0xAA, 0xBB, 0xCC};
  m.content_nonce.assign(24, 1);
  m.wrapped_dek_group = {0x11, 0x22};
  m.group_wrap_nonce.assign(24, 2);
  m.wrapped_dek_audit.assign(92, 3);
  const auto m_preimage = teleneko::shared::crypto::canonical_track_a_message_payload(
      m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
      m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
      m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
  m.sig_sender = *teleneko::shared::crypto::ed25519_sign(m_preimage, admin_sign_kp.secret_key);
  ASSERT_TRUE(track_a.send_message(m, now).ok());
  ASSERT_TRUE(track_a.recall_message(chat_a_id, msg_id, admin_id, 1, now + 500).ok());

  ReviewHttpApi review_api(store, track_a);
  McpServerAdapter mcp_adapter(store, track_a);

  asio::io_context io_ctx;
  ControlPlaneHttpConfig cp_cfg;
  cp_cfg.bind_address = "127.0.0.1";
  cp_cfg.port = 0;
  ControlPlaneHttpServer http_server(io_ctx, cp_cfg, review_api, mcp_adapter);
  const uint16_t port = http_server.bound_port();
  http_server.start();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  // 1. GET /healthz -> 200
  const auto r_health = send_http_request(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
  EXPECT_EQ(r_health.status_code, 200);
  EXPECT_EQ(r_health.json_body["status"], "ok");

  // 2. Review API over live HTTP: Track B s_<uuidv7> MUST return 403 Forbidden with unified error envelope + X-Request-Id
  const auto r_403 = send_http_request(
      port,
      "GET /v1/review/chats/" + secret_b_id + "/retained/" + msg_id +
          " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Request-Id: trace-403-b\r\nX-Teleneko-Reviewer: " +
          admin_id + "\r\n\r\n");
  EXPECT_EQ(r_403.status_code, 403);
  EXPECT_NE(r_403.raw_headers.find("X-Request-Id: trace-403-b"), std::string::npos);
  EXPECT_EQ(r_403.json_body["error"]["code"], "TRACK_B_FORBIDDEN");
  EXPECT_EQ(r_403.json_body["error"]["request_id"], "trace-403-b");

  // 2b. Review API checkpoints/latest MUST enforce TriggerAuditReview RBAC (non-reviewer -> 403)
  const std::string non_reviewer = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto r_ckpt_403 = send_http_request(
      port,
      "GET /v1/review/chats/" + chat_a_id + "/checkpoints/latest"
          " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Teleneko-Reviewer: " +
          non_reviewer + "\r\n\r\n");
  EXPECT_EQ(r_ckpt_403.status_code, 403);
  EXPECT_EQ(r_ckpt_403.json_body["error"]["code"], "FORBIDDEN");

  // 2c. Oversized Content-Length (> 1 MiB) MUST return 413 Payload Too Large
  const auto r_413 = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2097152\r\n\r\n");
  EXPECT_EQ(r_413.status_code, 413);
  EXPECT_EQ(r_413.json_body["error"]["code"], "PAYLOAD_TOO_LARGE");

  // 3. Review API over live HTTP: Track A retained message -> 200 OK
  const auto r_200 = send_http_request(
      port,
      "GET /v1/review/chats/" + chat_a_id + "/retained/" + msg_id +
          " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Teleneko-Reviewer: " + admin_id + "\r\n\r\n");
  EXPECT_EQ(r_200.status_code, 200);
  EXPECT_EQ(r_200.json_body["message_id"], msg_id);
  EXPECT_EQ(r_200.json_body["ciphertext_hex"], "aabbcc");

  // 4. Streamable HTTP MCP POST /mcp: notifications/initialized -> 202, s_<uuidv7> hidden, c_<uuidv7> succeeds
  const std::string mcp_notif =
      nlohmann::json{{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}}.dump();
  const auto r_mcp_202 = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "Content-Length: " +
          std::to_string(mcp_notif.size()) + "\r\n\r\n" + mcp_notif);
  EXPECT_EQ(r_mcp_202.status_code, 202);
  EXPECT_TRUE(r_mcp_202.json_body.is_null());

  const std::string mcp_body_b =
      nlohmann::json{{"jsonrpc", "2.0"},
                     {"id", 10},
                     {"method", "tools/call"},
                     {"params", {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", secret_b_id}}}}}}
          .dump();
  const auto r_mcp_b = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "X-Teleneko-Actor: bot_http\r\nContent-Length: " +
          std::to_string(mcp_body_b.size()) + "\r\n\r\n" + mcp_body_b);
  EXPECT_EQ(r_mcp_b.status_code, 200);
  EXPECT_TRUE(r_mcp_b.json_body.contains("error"));

  const std::string mcp_body_a =
      nlohmann::json{{"jsonrpc", "2.0"},
                     {"id", 11},
                     {"method", "tools/call"},
                     {"params", {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", chat_a_id}}}}}}
          .dump();
  const auto r_mcp_a = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "X-Teleneko-Actor: bot_http\r\nContent-Length: " +
          std::to_string(mcp_body_a.size()) + "\r\n\r\n" + mcp_body_a);
  EXPECT_EQ(r_mcp_a.status_code, 200);
  EXPECT_EQ(r_mcp_a.json_body["result"]["structuredContent"]["title"], "AuditRoom");
  EXPECT_FALSE(r_mcp_a.json_body["result"]["isError"].get<bool>());

  // 5. Stdio MCP transport loop (notifications/initialized produces no response line)
  std::istringstream stdio_in(
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
      "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"track_a_get_chat_info\",\"arguments\":{\"chat_id\":\"" +
      chat_a_id + "\"}}}\n");
  std::ostringstream stdio_out;
  run_mcp_stdio_loop(mcp_adapter, "bot_stdio", stdio_in, stdio_out);
  EXPECT_NE(stdio_out.str().find("\"teleneko-mcp\""), std::string::npos);
  EXPECT_NE(stdio_out.str().find("AuditRoom"), std::string::npos);
  EXPECT_EQ(stdio_out.str().find("-32601"), std::string::npos);

  asio::post(io_ctx, [&http_server]() { http_server.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

TEST(CoreHardeningTest, ControlPlaneBearerAuthAndAuditChainContinuityAndTotpKekAndEd25519Reload) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_harden_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);

  SqliteTrackAStore store((tmp / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  {
    std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                      "migrations/sqlite/0001_initial_track_a_schema.sql");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ASSERT_TRUE(store.apply_migrations(oss.str()).ok());
  }

  const int64_t now = 1'700'000'000'000LL;
  const auto tak_kp = X25519KeyPair::generate();
  ASSERT_TRUE(store.upsert_policy(ServerPolicyRecord{true, 3600, 90, 365, 1, tak_kp.public_key, now}).ok());

  // H2: Ed25519KeyPair::from_secret_key roundtrip preserves public key & signatures.
  const auto orig_ckpt = Ed25519KeyPair::generate();
  auto reloaded_ckpt = Ed25519KeyPair::from_secret_key(orig_ckpt.secret_key.span());
  ASSERT_TRUE(reloaded_ckpt.has_value());
  EXPECT_EQ(reloaded_ckpt->public_key, orig_ckpt.public_key);

  // H3: Audit log hash chain continuity across TrackAChatService restarts.
  {
    TrackAChatService svc_boot1(store, Ed25519KeyPair::generate());
    ASSERT_TRUE(svc_boot1.record_audit_event("u_admin", "admin", "BOOT1_EVENT", std::nullopt,
                                             std::nullopt, "{}", now)
                    .ok());
  }
  {
    TrackAChatService svc_boot2(store, std::move(*reloaded_ckpt));
    ASSERT_TRUE(svc_boot2.record_audit_event("u_admin", "admin", "BOOT2_EVENT", std::nullopt,
                                             std::nullopt, "{}", now + 1000)
                    .ok());
  }
  const auto logs = store.list_audit_logs(10);
  ASSERT_TRUE(logs.ok());
  ASSERT_EQ(logs.value->size(), 2U);
  // list_audit_logs is newest-first: logs[0] is BOOT2_EVENT, logs[1] is BOOT1_EVENT.
  EXPECT_EQ((*logs.value)[0].action_type, "BOOT2_EVENT");
  EXPECT_EQ((*logs.value)[1].action_type, "BOOT1_EVENT");
  EXPECT_EQ((*logs.value)[0].prev_log_hash, (*logs.value)[1].entry_hash);

  // H5: TOTP secret encrypted at rest with 32-byte KEK + user_id AAD.
  std::array<uint8_t, 32> kek{};
  kek.fill(0x5A);
  std::array<uint8_t, 32> wrong_kek{};
  wrong_kek.fill(0xA5);

  const std::string user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto raw_totp = TotpAuthenticator::generate_secret();
  const auto enc_totp = TotpAuthenticator::encrypt_totp_secret(raw_totp.span(), kek, user_id);
  ASSERT_TRUE(enc_totp.has_value());
  EXPECT_TRUE(TotpAuthenticator::is_encrypted_totp_secret(*enc_totp));
  EXPECT_FALSE(TotpAuthenticator::decrypt_totp_secret(*enc_totp, wrong_kek, user_id).has_value());
  EXPECT_FALSE(TotpAuthenticator::decrypt_totp_secret(*enc_totp, kek, "u_other_user").has_value());

  UserRecord u;
  u.user_id = user_id;
  u.username = "totp_kek_user";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("pw-123");
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.totp_enabled = true;
  u.totp_secret_enc = *enc_totp;
  u.created_at_ms = now;
  ASSERT_TRUE(store.create_user(u).ok());

  const auto valid_code = TotpAuthenticator::generate_code(raw_totp.span(), now / 1000LL);
  ASSERT_TRUE(valid_code.has_value());

  teleneko::server::auth::AuthenticationService auth_wrong_kek(store, wrong_kek);
  EXPECT_FALSE(auth_wrong_kek
                   .authenticate_user("totp_kek_user", "pw-123", *valid_code, "", "dev1",
                                      Ed25519KeyPair::generate().public_key,
                                      X25519KeyPair::generate().public_key, now)
                   .ok());

  teleneko::server::auth::AuthenticationService auth_good_kek(store, kek);
  EXPECT_TRUE(auth_good_kek
                  .authenticate_user("totp_kek_user", "pw-123", *valid_code, "", "dev1",
                                     Ed25519KeyPair::generate().public_key,
                                     X25519KeyPair::generate().public_key, now)
                  .ok());

  // H1: ControlPlaneHttpServer Bearer token enforcement (/healthz open, /mcp & /v1/review/* require token).
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  ReviewHttpApi review_api(store, track_a);
  McpServerAdapter mcp_adapter(store, track_a);

  asio::io_context io_ctx;
  ControlPlaneHttpConfig hcfg;
  hcfg.bind_address = "127.0.0.1";
  hcfg.port = 0;
  hcfg.bearer_token = "super-secret-ops-token";
  ControlPlaneHttpServer http_server(io_ctx, hcfg, review_api, mcp_adapter);
  const uint16_t port = http_server.bound_port();
  http_server.start();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  // /healthz stays accessible without Bearer token
  const auto r_health = send_http_request(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
  EXPECT_EQ(r_health.status_code, 200);

  // /mcp without Authorization -> 401
  const std::string init_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
  const auto r_unauth = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "Content-Length: " +
          std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
  EXPECT_EQ(r_unauth.status_code, 401);

  // /mcp with wrong Bearer token -> 401
  const auto r_wrong = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong-token\r\n"
      "Content-Type: application/json\r\nContent-Length: " +
          std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
  EXPECT_EQ(r_wrong.status_code, 401);

  // /mcp with valid Bearer token -> 200
  const auto r_ok = send_http_request(
      port,
      "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-ops-token\r\n"
      "Content-Type: application/json\r\nContent-Length: " +
          std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
  EXPECT_EQ(r_ok.status_code, 200);
  EXPECT_TRUE(r_ok.json_body.contains("result"));

  asio::post(io_ctx, [&http_server]() { http_server.stop(); });
  io_ctx.stop();
  srv_thread.join();

  // Regression: configuring ONLY review_bearer_token MUST fail closed (401) on /mcp,
  // and configuring ONLY mcp_bearer_token MUST fail closed (401) on /v1/review/*.
  {
    asio::io_context io_review_only;
    ControlPlaneHttpConfig rcfg;
    rcfg.bind_address = "127.0.0.1";
    rcfg.port = 0;
    rcfg.review_bearer_token = "only-review-secret";
    ControlPlaneHttpServer r_srv(io_review_only, rcfg, review_api, mcp_adapter);
    const uint16_t r_port = r_srv.bound_port();
    r_srv.start();
    std::thread r_thr([&io_review_only]() { io_review_only.run(); });

    const auto r_mcp_no_auth = send_http_request(
        r_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
        "Content-Length: " +
            std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
    EXPECT_EQ(r_mcp_no_auth.status_code, 401);

    const auto r_mcp_with_review_tok = send_http_request(
        r_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-review-secret\r\n"
        "Content-Type: application/json\r\nContent-Length: " +
            std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
    EXPECT_EQ(r_mcp_with_review_tok.status_code, 401);

    asio::post(io_review_only, [&r_srv]() { r_srv.stop(); });
    io_review_only.stop();
    r_thr.join();
  }
  {
    asio::io_context io_mcp_only;
    ControlPlaneHttpConfig mcfg;
    mcfg.bind_address = "127.0.0.1";
    mcfg.port = 0;
    mcfg.mcp_bearer_token = "only-mcp-secret";
    ControlPlaneHttpServer m_srv(io_mcp_only, mcfg, review_api, mcp_adapter);
    const uint16_t m_port = m_srv.bound_port();
    m_srv.start();
    std::thread m_thr([&io_mcp_only]() { io_mcp_only.run(); });

    const std::string fake_chat = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    const auto r_rev_no_auth = send_http_request(
        m_port,
        "GET /v1/review/chats/" + fake_chat + "/checkpoints/latest HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    EXPECT_EQ(r_rev_no_auth.status_code, 401);

    const auto r_rev_with_mcp_tok = send_http_request(
        m_port,
        "GET /v1/review/chats/" + fake_chat +
            "/checkpoints/latest HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "Authorization: Bearer only-mcp-secret\r\n\r\n");
    EXPECT_EQ(r_rev_with_mcp_tok.status_code, 401);

    const auto r_mcp_valid = send_http_request(
        m_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-mcp-secret\r\n"
        "Content-Type: application/json\r\nContent-Length: " +
            std::to_string(init_body.size()) + "\r\n\r\n" + init_body);
    EXPECT_EQ(r_mcp_valid.status_code, 200);

    // HTTP transport hardening checks:
    // (a) Duplicate or malformed Content-Length -> 400 Bad Request
    const auto r_bad_cl = send_http_request(
        m_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-mcp-secret\r\n"
        "Content-Length: 10abc\r\n\r\n0123456789");
    EXPECT_EQ(r_bad_cl.status_code, 400);

    const auto r_dup_cl = send_http_request(
        m_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-mcp-secret\r\n"
        "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}");
    EXPECT_EQ(r_dup_cl.status_code, 400);

    // (b) Transfer-Encoding: chunked -> 501 Not Implemented
    const auto r_te = send_http_request(
        m_port,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer only-mcp-secret\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    EXPECT_EQ(r_te.status_code, 501);

    // (c) Oversized HTTP headers (>16 KiB) -> 431 Request Header Fields Too Large
    const std::string huge_hdr(18000U, 'A');
    const auto r_huge = send_http_request(
        m_port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " + huge_hdr + "\r\n\r\n");
    EXPECT_EQ(r_huge.status_code, 431);

    // (d) Unsafe X-Request-Id characters are replaced with a generated safe ID (no injection)
    const auto r_san = send_http_request(
        m_port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Request-Id: bad id/..\r\n\r\n");
    EXPECT_EQ(r_san.status_code, 200);

    asio::post(io_mcp_only, [&m_srv]() { m_srv.stop(); });
    io_mcp_only.stop();
    m_thr.join();
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
