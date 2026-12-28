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
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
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
    out.json_body = nlohmann::json::parse(response.substr(sep + 4));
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
  ControlPlaneHttpServer http_server(io_ctx, ControlPlaneHttpConfig{"127.0.0.1", 0}, review_api, mcp_adapter);
  const uint16_t port = http_server.bound_port();
  http_server.start();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  // 1. GET /healthz -> 200
  const auto r_health = send_http_request(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
  EXPECT_EQ(r_health.status_code, 200);
  EXPECT_EQ(r_health.json_body["status"], "ok");

  // 2. Review API over live HTTP: Track B s_<uuidv7> MUST return 403 Forbidden
  const auto r_403 = send_http_request(
      port,
      "GET /v1/review/chats/" + secret_b_id + "/retained/" + msg_id +
          " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Teleneko-Reviewer: " + admin_id + "\r\n\r\n");
  EXPECT_EQ(r_403.status_code, 403);

  // 3. Review API over live HTTP: Track A retained message -> 200 OK
  const auto r_200 = send_http_request(
      port,
      "GET /v1/review/chats/" + chat_a_id + "/retained/" + msg_id +
          " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Teleneko-Reviewer: " + admin_id + "\r\n\r\n");
  EXPECT_EQ(r_200.status_code, 200);
  EXPECT_EQ(r_200.json_body["message_id"], msg_id);
  EXPECT_EQ(r_200.json_body["ciphertext_hex"], "aabbcc");

  // 4. Streamable HTTP MCP POST /mcp: s_<uuidv7> hidden, c_<uuidv7> succeeds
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
  EXPECT_EQ(r_mcp_a.json_body["result"]["title"], "AuditRoom");

  // 5. Stdio MCP transport loop
  std::istringstream stdio_in(
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
      "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"track_a_get_chat_info\",\"arguments\":{\"chat_id\":\"" +
      chat_a_id + "\"}}}\n");
  std::ostringstream stdio_out;
  run_mcp_stdio_loop(mcp_adapter, "bot_stdio", stdio_in, stdio_out);
  EXPECT_NE(stdio_out.str().find("\"teleneko-mcp\""), std::string::npos);
  EXPECT_NE(stdio_out.str().find("\"AuditRoom\""), std::string::npos);

  asio::post(io_ctx, [&http_server]() { http_server.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
