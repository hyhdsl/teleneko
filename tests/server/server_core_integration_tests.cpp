#include <gtest/gtest.h>
#include <mysql.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/server/storage/mysql/mysql_track_a_store.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::protocol;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::api;
using namespace teleneko::server::audit;
using namespace teleneko::server::network;

std::string read_sqlite_migration() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

struct TestEnv {
  std::filesystem::path tmp_dir;
  SqliteTrackAStore store;
  X25519KeyPair tak_kp;
  TrackAChatService track_a;
  CasMediaStorage cas;

  TestEnv()
      : tmp_dir(std::filesystem::temp_directory_path() /
                ("teleneko_test_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str())),
        store((std::filesystem::create_directories(tmp_dir), (tmp_dir / "track_a.db").string())),
        tak_kp(X25519KeyPair::generate()),
        track_a(store, Ed25519KeyPair::generate()),
        cas(tmp_dir / "media", store) {
    EXPECT_TRUE(store.is_open());
    const auto mig = store.apply_migrations(read_sqlite_migration());
    EXPECT_TRUE(mig.ok()) << mig.message;

    ServerPolicyRecord pol;
    pol.guest_enabled = true;
    pol.guest_ttl_sec = 3600;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = tak_kp.public_key;
    pol.updated_at_ms = 1'700'000'000'000LL;
    EXPECT_TRUE(store.upsert_policy(pol).ok());
  }

  ~TestEnv() {
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
  }
};

TEST(LinuxHardeningTest, DisablesCoreDumpAndDumpableFlag) {
  const auto res = teleneko::server::hardening::apply_linux_process_hardening(false);
  EXPECT_TRUE(res.core_dump_disabled) << res.diagnostic;
  EXPECT_TRUE(res.dumpable_cleared) << res.diagnostic;
}

TEST(TrackARecallAndAuditTest, RecallIsolatesCiphertextBlocksMediaAndAllowsOfflineAuditDecrypt) {
  TestEnv env;
  const int64_t now = 1'700'000'000'000LL;

  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();

  const auto admin_sign_kp = Ed25519KeyPair::generate();
  UserRecord u;
  u.user_id = admin_id;
  u.username = "alice_admin";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("pw123");
  u.identity_ed25519_pub = admin_sign_kp.public_key;
  u.created_at_ms = now;
  ASSERT_TRUE(env.store.create_user(u).ok());

  ChatRecord c;
  c.chat_id = chat_id;
  c.chat_type = "group";
  c.title = "Engineering";
  c.current_epoch = 1;
  c.created_at_ms = now;
  ASSERT_TRUE(env.store.create_chat(c).ok());

  ChatMemberRecord m;
  m.chat_id = chat_id;
  m.principal_id = admin_id;
  m.role = ChatRole::Admin;
  m.permission_mask = default_permission_mask(ChatRole::Admin);
  m.joined_epoch = 1;
  m.join_state = "active";
  m.updated_at_ms = now;
  ASSERT_TRUE(env.store.upsert_chat_member(m).ok());

  // Store an encrypted CAS blob (no chat_id in path).
  const std::vector<uint8_t> enc_blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
  const auto blob_res = env.cas.store_encrypted_blob(enc_blob, "image/png", now);
  ASSERT_TRUE(blob_res.ok());
  EXPECT_EQ(blob_res.value->storage_rel_path.find(chat_id), std::string::npos);

  // Seal message with dual-key envelope (group wrap + offline TAK_pub).
  const auto group_key = SecureByteBuffer::random(32);
  DualKeyEnvelopeContext ectx{chat_id, msg_id, 1, 1};
  const std::string plaintext = "Confidential incident report #42";
  const auto env_res = seal_dual_key_envelope(
      ectx,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
      group_key.span(),
      env.tak_kp.public_key);
  ASSERT_TRUE(env_res.has_value());

  TrackAMessageRecord msg;
  msg.message_id = msg_id;
  msg.chat_id = chat_id;
  msg.sender_id = admin_id;
  msg.epoch = 1;
  msg.created_at_ms = now;
  msg.ciphertext = env_res->ciphertext;
  msg.content_nonce.assign(env_res->content_nonce.begin(), env_res->content_nonce.end());
  msg.wrapped_dek_group = env_res->wrapped_dek_group;
  msg.group_wrap_nonce.assign(env_res->group_wrap_nonce.begin(), env_res->group_wrap_nonce.end());
  msg.wrapped_dek_audit = env_res->wrapped_dek_audit;
  msg.audit_key_version = env_res->audit_key_version;
  msg.media_sha256_refs = {blob_res.value->sha256_hex};
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
        msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
        msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version,
        msg.media_sha256_refs);
    msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }

  ASSERT_TRUE(env.track_a.send_message(msg, now).ok());

  // Before recall: authorized media download succeeds.
  const auto dl_before = env.cas.load_authorized_blob(chat_id, blob_res.value->sha256_hex, now - 1000);
  ASSERT_TRUE(dl_before.ok());
  EXPECT_EQ(*dl_before.value, enc_blob);

  // Admin recalls message atomically.
  const auto recall_res = env.track_a.recall_message(chat_id, msg_id, admin_id, 1, now + 500);
  ASSERT_TRUE(recall_res.ok());

  // 1. Regular sync returns ONLY MSG_RECALLED tombstone (zero ciphertext / zero DEK).
  const auto sync = env.track_a.sync_messages(chat_id, admin_id, 0, 50, now + 1000);
  ASSERT_TRUE(sync.ok());
  ASSERT_EQ(sync.value->items.size(), 1U);
  EXPECT_TRUE(sync.value->items[0].message.is_recalled);
  EXPECT_TRUE(sync.value->items[0].message.ciphertext.empty());
  EXPECT_TRUE(sync.value->items[0].message.wrapped_dek_group.empty());
  EXPECT_TRUE(sync.value->items[0].recall_tombstone.has_value());

  // 2. Regular media download is now blocked (403 Forbidden), preventing direct-link bypass.
  const auto dl_after = env.cas.load_authorized_blob(chat_id, blob_res.value->sha256_hex, now - 1000);
  EXPECT_FALSE(dl_after.ok());
  EXPECT_EQ(dl_after.status.code, ProtocolErrorCode::Forbidden);

  // 3. CAS GC MUST NOT delete physical file while RECALLED_RETAINED ref exists.
  const auto gc_res = env.cas.prune_unreferenced_blobs();
  ASSERT_TRUE(gc_res.ok());
  EXPECT_EQ(*gc_res.value, 0U);

  // 4. Controlled Review API returns retained envelope & logs audit event; offline TAK_priv decrypts.
  ReviewHttpApi review_api(env.store, env.track_a);
  const auto review_resp = review_api.handle_get_retained_message(admin_id, chat_id, msg_id, now + 2000);
  EXPECT_EQ(review_resp.status_code, 200);

  const auto retained = env.store.fetch_retained_message(chat_id, msg_id);
  ASSERT_TRUE(retained.ok());
  const auto decrypted = decrypt_retained_message_offline(*retained.value, env.tak_kp.secret_key);
  ASSERT_TRUE(decrypted.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(decrypted->data()), decrypted->size()),
            plaintext);

  const auto logs = env.store.list_audit_logs(10);
  ASSERT_TRUE(logs.ok());
  EXPECT_GE(logs.value->size(), 2U);
}

TEST(TrackARetentionAndEpochTest, Enforces410GoneAndPrunesExpiredMediaSafely) {
  TestEnv env;
  const int64_t t0 = 1'700'000'000'000LL;
  const int64_t forty_days_ms = 40LL * 86'400'000LL;

  const std::string user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string member2_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string old_msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto user_sign_kp = Ed25519KeyPair::generate();

  UserRecord owner_u;
  owner_u.user_id = user_id;
  owner_u.username = "owner_ret";
  owner_u.password_hash = "unused";
  owner_u.identity_ed25519_pub = user_sign_kp.public_key;
  owner_u.created_at_ms = t0;
  ASSERT_TRUE(env.store.create_user(owner_u).ok());

  ChatRecord c{chat_id, "group", "General", 1, 10, std::nullopt, {}, {}, t0};  // 10-day override
  ASSERT_TRUE(env.store.create_chat(c).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(
      ChatMemberRecord{chat_id, user_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, t0}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(
      ChatMemberRecord{chat_id, member2_id, ChatRole::Member, default_permission_mask(ChatRole::Member), 1, "active", {}, t0}).ok());

  const auto blob = env.cas.store_encrypted_blob(std::vector<uint8_t>{1, 2, 3, 4}, "text/plain", t0);
  ASSERT_TRUE(blob.ok());

  TrackAMessageRecord old_msg;
  old_msg.message_id = old_msg_id;
  old_msg.chat_id = chat_id;
  old_msg.sender_id = user_id;
  old_msg.epoch = 1;
  old_msg.created_at_ms = t0;
  old_msg.ciphertext = {1, 2, 3};
  old_msg.content_nonce.assign(24, 0x11);
  old_msg.wrapped_dek_group.assign(48, 0x22);
  old_msg.group_wrap_nonce.assign(24, 0x33);
  old_msg.wrapped_dek_audit.assign(92, 0x44);
  old_msg.audit_key_version = 1;
  old_msg.media_sha256_refs = {blob.value->sha256_hex};
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        old_msg.chat_id, old_msg.message_id, old_msg.sender_id, old_msg.sender_device_id,
        old_msg.epoch, old_msg.created_at_ms, old_msg.ciphertext, old_msg.content_nonce,
        old_msg.wrapped_dek_group, old_msg.group_wrap_nonce, old_msg.wrapped_dek_audit,
        old_msg.audit_key_version, old_msg.media_sha256_refs);
    old_msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, user_sign_kp.secret_key);
  }
  const auto seq = env.track_a.send_message(old_msg, t0);
  ASSERT_TRUE(seq.ok());

  // 40 days later (outside 10-day override): cursor sync & media download both return 410 Gone.
  const auto sync_gone = env.track_a.sync_messages(chat_id, user_id, *seq.value, 20, t0 + forty_days_ms);
  EXPECT_FALSE(sync_gone.ok());
  EXPECT_EQ(sync_gone.status.code, ProtocolErrorCode::RetentionExpiredGone);

  const int64_t cutoff = t0 + (30LL * 86'400'000LL);
  const auto media_gone = env.cas.load_authorized_blob(chat_id, blob.value->sha256_hex, cutoff);
  EXPECT_EQ(media_gone.status.code, ProtocolErrorCode::RetentionExpiredGone);

  // Prune expired messages + unreferenced blobs reclaims physical file on disk.
  const auto pruned_msgs = env.store.prune_expired_messages(chat_id, cutoff);
  ASSERT_TRUE(pruned_msgs.ok());
  EXPECT_EQ(*pruned_msgs.value, 1U);

  const auto pruned_blobs = env.cas.prune_unreferenced_blobs();
  ASSERT_TRUE(pruned_blobs.ok());
  EXPECT_EQ(*pruned_blobs.value, 1U);

  // Kicking member rotates chat epoch 1 -> 2 (client-sealed keys under BD-4).
  const TrackAChatService::ClientWrappedEpochKeyMap kick_keys = {{user_id, {0x01, 0x02, 0x03}}};
  const auto new_epoch =
      env.track_a.kick_member_and_rotate_epoch(chat_id, user_id, member2_id, t0 + 100, &kick_keys);
  ASSERT_TRUE(new_epoch.ok());
  EXPECT_EQ(*new_epoch.value, 2U);
}

TEST(TrackBIsolationAndRamRelayTest, EnforcesOnlineOnlyDeviceBindingBackpressureAndShutdownWipe) {
  RamOnlyFrameForwarder::Limits lim;
  lim.max_queued_frames_per_endpoint = 2;
  lim.max_queued_bytes_per_endpoint = 1024;
  RamOnlyFrameForwarder relay(lim);

  const DeviceEndpointKey alice{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                                PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey bob{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                              PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey bob_other_dev{bob.user_id,
                                        PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey guest{PrefixedUuidV7::generate(EntityPrefix::Guest).str(),
                                PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const std::string session_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();

  // Guests are strictly forbidden from Track B.
  EXPECT_EQ(relay.register_online_device(guest, nullptr), ProtocolErrorCode::TrackBGuestForbidden);

  // Register Alice only -> bind must fail with TrackBPeerOffline.
  ASSERT_EQ(relay.register_online_device(alice, nullptr), ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.bind_session(session_id, alice, bob), ProtocolErrorCode::TrackBPeerOffline);

  // Register Bob (deferred queue mode to test backpressure).
  ASSERT_EQ(relay.register_online_device(bob, nullptr), ProtocolErrorCode::Ok);
  ASSERT_EQ(relay.bind_session(session_id, alice, bob), ProtocolErrorCode::Ok);

  // Bob's second unbound device cannot inject frames into the session.
  EXPECT_EQ(relay.forward_frame(session_id, bob_other_dev, FrameMsgType::TrackBRatchetMessage, {1, 2}),
            ProtocolErrorCode::Forbidden);

  // Bounded RAM queue accepts 2 frames, rejects 3rd with TrackBBackpressureFull.
  EXPECT_EQ(relay.forward_frame(session_id, alice, FrameMsgType::TrackBRatchetMessage, {10, 20}),
            ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.forward_frame(session_id, alice, FrameMsgType::TrackBRatchetMessage, {30, 40}),
            ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.forward_frame(session_id, alice, FrameMsgType::TrackBRatchetMessage, {50, 60}),
            ProtocolErrorCode::TrackBBackpressureFull);

  // Shutdown wipe broadcasts and clears all sessions.
  int wipe_count = 0;
  const DeviceEndpointKey carol{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                                PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  ASSERT_EQ(relay.register_online_device(
                carol,
                [&](FrameMsgType mt, std::vector<uint8_t>) {
                  if (mt == FrameMsgType::TrackBShutdownWipe) ++wipe_count;
                }),
            ProtocolErrorCode::Ok);

  relay.broadcast_shutdown_wipe(1'700'000'000'000LL, "graceful_shutdown");
  EXPECT_EQ(wipe_count, 1);
  EXPECT_EQ(relay.active_session_count(), 0U);
}

TEST(TrackBIsolationAndRamRelayTest, EnforcesPerEndpointAndGlobalSessionCapsAndReclaimsOnDisconnect) {
  RamOnlyFrameForwarder::Limits lim;
  lim.max_sessions_per_endpoint = 2;
  lim.max_total_sessions = 3;
  RamOnlyFrameForwarder relay(lim);

  const DeviceEndpointKey ep_a{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                               PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey ep_b{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                               PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey ep_c{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                               PrefixedUuidV7::generate(EntityPrefix::Device).str()};
  const DeviceEndpointKey ep_d{PrefixedUuidV7::generate(EntityPrefix::User).str(),
                               PrefixedUuidV7::generate(EntityPrefix::Device).str()};

  ASSERT_EQ(relay.register_online_device(ep_a, nullptr), ProtocolErrorCode::Ok);
  ASSERT_EQ(relay.register_online_device(ep_b, nullptr), ProtocolErrorCode::Ok);
  ASSERT_EQ(relay.register_online_device(ep_c, nullptr), ProtocolErrorCode::Ok);
  ASSERT_EQ(relay.register_online_device(ep_d, nullptr), ProtocolErrorCode::Ok);

  // Per-endpoint cap (2): ep_a can bind 2 sessions, 3rd rejected with TrackBBackpressureFull.
  ASSERT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_a, ep_b),
            ProtocolErrorCode::Ok);
  ASSERT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_a, ep_c),
            ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_a, ep_d),
            ProtocolErrorCode::TrackBBackpressureFull);
  EXPECT_EQ(relay.active_session_count(), 2U);

  // Global cap (3): ep_c + ep_d reaches 3 total, then ep_b + ep_d is rejected by global cap.
  ASSERT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_c, ep_d),
            ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_b, ep_d),
            ProtocolErrorCode::TrackBBackpressureFull);
  EXPECT_EQ(relay.active_session_count(), 3U);

  // Disconnecting ep_b tears down (ep_a, ep_b) and releases ep_a's per-endpoint slot + global slot.
  relay.unregister_online_device(ep_b);
  EXPECT_EQ(relay.active_session_count(), 2U);
  EXPECT_EQ(relay.bind_session(PrefixedUuidV7::generate(EntityPrefix::SecretB).str(), ep_a, ep_d),
            ProtocolErrorCode::Ok);
  EXPECT_EQ(relay.active_session_count(), 3U);
}

TEST(ReviewApiAndMcpIsolationTest, HardBlocksAndFiltersTrackBSessions) {
  TestEnv env;
  const int64_t now = 1'700'000'000'000LL;
  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string secret_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string chat_a_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();

  ASSERT_TRUE(env.store.create_chat(ChatRecord{chat_a_id, "public_channel", "News", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());

  // Review API: s_<uuidv7> MUST return 403 Forbidden at router layer.
  ReviewHttpApi review(env.store, env.track_a);
  EXPECT_EQ(review.handle_get_retained_message(admin_id, secret_id, msg_id, now).status_code, 403);
  EXPECT_EQ(review.handle_get_latest_checkpoint(admin_id, secret_id, now).status_code, 403);

  // MCP Adapter: s_<uuidv7> has ZERO metadata visibility (identical error code -32004
  // to a non-existent Track A chat); Track A succeeds with MCP 2025-03-26 content[] & records audit_logs.
  McpServerAdapter mcp(env.store, env.track_a);
  const auto mcp_list = mcp.handle_jsonrpc_request(
      "bot_1", {{"jsonrpc", "2.0"}, {"id", 0}, {"method", "tools/list"}}, now);
  ASSERT_TRUE(mcp_list["result"]["tools"].is_array());
  ASSERT_EQ(mcp_list["result"]["tools"].size(), 2U);
  EXPECT_TRUE(mcp_list["result"]["tools"][0].contains("inputSchema"));
  EXPECT_EQ(mcp_list["result"]["tools"][0]["inputSchema"]["required"][0], "chat_id");

  const std::string missing_chat_a = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const auto mcp_secret = mcp.handle_jsonrpc_request(
      "bot_1",
      {{"jsonrpc", "2.0"},
       {"id", 1},
       {"method", "tools/call"},
       {"params", {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", secret_id}}}}}},
      now);
  const auto mcp_missing = mcp.handle_jsonrpc_request(
      "bot_1",
      {{"jsonrpc", "2.0"},
       {"id", 1},
       {"method", "tools/call"},
       {"params", {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", missing_chat_a}}}}}},
      now);
  ASSERT_TRUE(mcp_secret.contains("error"));
  ASSERT_TRUE(mcp_missing.contains("error"));
  // Side-channel immunity: s_* and non-existent c_* produce identical error code & message.
  EXPECT_EQ(mcp_secret["error"], mcp_missing["error"]);

  const auto mcp_ok = mcp.handle_jsonrpc_request(
      "bot_1",
      {{"jsonrpc", "2.0"},
       {"id", 2},
       {"method", "tools/call"},
       {"params", {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", chat_a_id}}}}}},
      now);
  ASSERT_TRUE(mcp_ok.contains("result"));
  EXPECT_FALSE(mcp_ok["result"]["isError"].get<bool>());
  ASSERT_TRUE(mcp_ok["result"]["content"].is_array());
  EXPECT_EQ(mcp_ok["result"]["structuredContent"]["title"], "News");

  // MCP notifications/initialized returns null (no response), ping returns empty result.
  EXPECT_TRUE(mcp.handle_jsonrpc_request(
                     "bot_1", {{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}}, now)
                  .is_null());
  const auto mcp_ping =
      mcp.handle_jsonrpc_request("bot_1", {{"jsonrpc", "2.0"}, {"id", 3}, {"method", "ping"}}, now);
  EXPECT_TRUE(mcp_ping["result"].is_object());

  const auto logs = env.store.list_audit_logs(5);
  ASSERT_TRUE(logs.ok());
  ASSERT_FALSE(logs.value->empty());
  EXPECT_EQ(logs.value->front().actor_kind, "mcp");
}

TEST(AuthAndTotpTest, EnforcesTotpReplayProtectionAndSingleDeviceRevocation) {
  TestEnv env;
  const int64_t now_ms = 59'000LL;  // t=59s (step 1)
  const std::string secret_str = "12345678901234567890";

  UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = "bob";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("hunter2");
  u.totp_secret_enc.assign(secret_str.begin(), secret_str.end());
  u.totp_enabled = true;
  u.totp_last_step = 0;
  u.created_at_ms = now_ms;
  ASSERT_TRUE(env.store.create_user(u).ok());

  AuthenticationService auth(env.store);
  const std::array<uint8_t, 32> dummy_pub{};

  // Missing TOTP -> TotpRequired
  const auto r1 = auth.authenticate_user("bob", "hunter2", "", "", "laptop", dummy_pub, dummy_pub, now_ms);
  EXPECT_EQ(r1.status.code, ProtocolErrorCode::TotpRequired);

  // Valid TOTP at t=59s -> succeeds and enrolls device
  const auto r2 = auth.authenticate_user("bob", "hunter2", "287082", "", "laptop", dummy_pub, dummy_pub, now_ms);
  ASSERT_TRUE(r2.ok());
  const std::string dev_id = r2.value->device_id;

  // Replay of same TOTP step -> rejected
  const auto r3 = auth.authenticate_user("bob", "hunter2", "287082", dev_id, "laptop", dummy_pub, dummy_pub, now_ms);
  EXPECT_EQ(r3.status.code, ProtocolErrorCode::TotpInvalid);

  // Revoke device -> subsequent login with fresh TOTP at t=90s rejected with DeviceRevoked
  ASSERT_TRUE(auth.revoke_user_device(u.user_id, dev_id, now_ms + 1000).ok());
  const auto code_90 = TotpAuthenticator::generate_code(u.totp_secret_enc, 90);
  ASSERT_TRUE(code_90.has_value());
  const auto r4 = auth.authenticate_user("bob", "hunter2", *code_90, dev_id, "laptop", dummy_pub, dummy_pub, 90'000LL);
  EXPECT_EQ(r4.status.code, ProtocolErrorCode::DeviceRevoked);
}

TEST(LiveMysqlTrackAStoreTest, RunsMigrationRecallAndPruneAgainstLiveMysql8) {
  const char* host = std::getenv("TELENEKO_MYSQL_HOST");
  if (host == nullptr || std::string_view(host).empty()) {
    GTEST_SKIP() << "TELENEKO_MYSQL_HOST not set; skipping live MySQL 8.0 integration test";
  }

  MysqlConnectionConfig cfg;
  cfg.host = host;
  if (const char* port = std::getenv("TELENEKO_MYSQL_PORT"); port != nullptr) {
    cfg.port = static_cast<uint16_t>(std::stoul(port));
  }
  cfg.user = std::getenv("TELENEKO_MYSQL_USER") ? std::getenv("TELENEKO_MYSQL_USER") : "teleneko";
  cfg.password = std::getenv("TELENEKO_MYSQL_PASSWORD") ? std::getenv("TELENEKO_MYSQL_PASSWORD") : "teleneko_test_pass";
  cfg.database = std::getenv("TELENEKO_MYSQL_DB") ? std::getenv("TELENEKO_MYSQL_DB") : "teleneko_test";

  MysqlTrackAStore store(cfg);
  ASSERT_TRUE(store.is_connected()) << store.last_connect_error();

  const std::filesystem::path mig_path =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/mysql/0001_initial_track_a_schema.sql";
  std::ifstream ifs(mig_path);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  const auto mig = store.apply_versioned_migration("0001_initial_track_a_schema", oss.str(), 1'700'000'000'000LL);
  ASSERT_TRUE(mig.ok()) << mig.message;
  // Re-applying identical SQL must succeed idempotently; tampered SQL must return InvalidSignature.
  ASSERT_TRUE(store.apply_versioned_migration("0001_initial_track_a_schema", oss.str(), 1'700'000'000'001LL).ok());
  EXPECT_EQ(store.apply_versioned_migration("0001_initial_track_a_schema", "-- tampered", 1'700'000'000'002LL).code,
            ProtocolErrorCode::InvalidSignature);

  // Verify MySQL NotFound parity on nonexistent user_id / chat_id updates (CLIENT_FOUND_ROWS).
  const std::string ghost_user = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string ghost_chat = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  EXPECT_EQ(store.set_user_dm_policy(ghost_user, "nobody").code, ProtocolErrorCode::NotFound);
  EXPECT_EQ(store.update_user_status(ghost_user, "disabled").code, ProtocolErrorCode::NotFound);
  EXPECT_EQ(store.rename_chat(ghost_chat, "Nope").code, ProtocolErrorCode::NotFound);

  const int64_t now = 1'700'000'000'000LL;
  const auto tak_kp = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.guest_enabled = true;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = now;
  ASSERT_TRUE(store.upsert_policy(pol).ok());
  const auto loaded_pol = store.get_policy();
  ASSERT_TRUE(loaded_pol.ok());
  EXPECT_EQ(loaded_pol.value->default_retention_days, 30U);

  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto admin_sign_kp = Ed25519KeyPair::generate();

  UserRecord mysql_admin;
  mysql_admin.user_id = admin_id;
  mysql_admin.username = "mysql_admin_" + admin_id.substr(admin_id.size() - 12);
  mysql_admin.password_hash = "unused";
  mysql_admin.identity_ed25519_pub = admin_sign_kp.public_key;
  mysql_admin.created_at_ms = now;
  mysql_admin.dm_policy = "shared_chat_only";
  ASSERT_TRUE(store.create_user(mysql_admin).ok());
  const auto loaded_admin = store.find_user_by_id(admin_id);
  ASSERT_TRUE(loaded_admin.ok());
  EXPECT_EQ(loaded_admin.value->dm_policy, "shared_chat_only");
  ASSERT_TRUE(store.set_user_dm_policy(admin_id, "nobody").ok());
  const auto reloaded_admin = store.find_user_by_id(admin_id);
  ASSERT_TRUE(reloaded_admin.ok());
  EXPECT_EQ(reloaded_admin.value->dm_policy, "nobody");

  ASSERT_TRUE(store.create_chat(ChatRecord{chat_id, "group", "MySQL-Test", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, admin_id, ChatRole::Admin, default_permission_mask(ChatRole::Admin),
                  1, "active", {}, now})
                  .ok());

  TrackAChatService svc(store, Ed25519KeyPair::generate());
  const auto group_key = SecureByteBuffer::random(32);
  const std::string plaintext = "Live MySQL 8.0 dual-key envelope recall test";
  const auto env = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, msg_id, 1, 1},
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
      group_key.span(),
      tak_kp.public_key);
  ASSERT_TRUE(env.has_value());

  TrackAMessageRecord msg;
  msg.message_id = msg_id;
  msg.chat_id = chat_id;
  msg.sender_id = admin_id;
  msg.epoch = 1;
  msg.created_at_ms = now;
  msg.ciphertext = env->ciphertext;
  msg.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
  msg.wrapped_dek_group = env->wrapped_dek_group;
  msg.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
  msg.wrapped_dek_audit = env->wrapped_dek_audit;
  msg.audit_key_version = 1;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
        msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
        msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version,
        msg.media_sha256_refs);
    msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  ASSERT_TRUE(svc.send_message(msg, now).ok());

  ASSERT_TRUE(svc.recall_message(chat_id, msg_id, admin_id, 1, now + 500).ok());

  const auto sync = svc.sync_messages(chat_id, admin_id, 0, 20, now + 1000);
  ASSERT_TRUE(sync.ok());
  ASSERT_EQ(sync.value->items.size(), 1U);
  EXPECT_TRUE(sync.value->items[0].message.is_recalled);
  EXPECT_TRUE(sync.value->items[0].message.ciphertext.empty());

  const auto retained = store.fetch_retained_message(chat_id, msg_id);
  ASSERT_TRUE(retained.ok());
  const auto dec = decrypt_retained_message_offline(*retained.value, tak_kp.secret_key);
  ASSERT_TRUE(dec.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec->data()), dec->size()), plaintext);

  // Verify newly added MySQL 8.0 schema tables/columns:
  // 1. User profile + GPG public key hosting
  const std::string gpg_fp = "0123456789ABCDEF0123456789ABCDEF01234567";
  const std::string gpg_armored =
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmysql-test-key\n-----END PGP PUBLIC KEY BLOCK-----";
  ASSERT_TRUE(store.update_user_profile(admin_id, "MySQL Admin", std::string(64, 'b'),
                                        "Live MySQL 8.0 test", gpg_fp, gpg_armored)
                  .ok());
  const auto admin_reloaded = store.find_user_by_id(admin_id);
  ASSERT_TRUE(admin_reloaded.ok());
  EXPECT_EQ(admin_reloaded.value->display_name, "MySQL Admin");
  EXPECT_EQ(admin_reloaded.value->gpg_key_fingerprint, gpg_fp);
  EXPECT_EQ(admin_reloaded.value->gpg_public_key_armored, gpg_armored);

  // 2. Invite token self-registration (invite_tokens table)
  AuthenticationService auth(store);
  const auto issued = auth.issue_invite_token(admin_id, 1, 3600, "mysql-e2e", now);
  ASSERT_TRUE(issued.ok()) << issued.status.message;
  const auto peer_sign_kp = Ed25519KeyPair::generate();
  const auto peer_dh_kp = X25519KeyPair::generate();
  const std::string peer_username = "mysql_peer_" + admin_id.substr(admin_id.size() - 10);
  const auto reg = auth.register_user_with_invite(
      issued.value->plaintext_token, peer_username, "MySQLPass#2026", "mysql-cli",
      peer_sign_kp.public_key, peer_dh_kp.public_key, now + 100);
  ASSERT_TRUE(reg.ok()) << reg.status.message;
  const std::string peer_id = reg.value->principal_id;

  // 3. Group management (rename, mute, transfer ownership) + user_blocks + reactions + reply jump
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, admin_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                  1, "active", {}, now})
                  .ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, peer_id, ChatRole::Member, default_permission_mask(ChatRole::Member),
                  1, "active", {}, now})
                  .ok());
  ASSERT_TRUE(svc.rename_chat(chat_id, admin_id, "MySQL-Renamed", now + 200).ok());
  ASSERT_TRUE(svc.mute_member(chat_id, admin_id, peer_id, now + 60'000, now + 250).ok());
  ASSERT_TRUE(svc.mute_member(chat_id, admin_id, peer_id, 0, now + 260).ok());

  // Send parent + reply with @all + reaction, then verify fetch_sync_page returns reply_to_chat_seq & reactions
  const std::string parent_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string reply_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  TrackAMessageRecord parent_msg = msg;
  parent_msg.message_id = parent_id;
  parent_msg.created_at_ms = now + 300;
  parent_msg.mention_all = true;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        parent_msg.chat_id, parent_msg.message_id, parent_msg.sender_id,
        parent_msg.sender_device_id, parent_msg.epoch, parent_msg.created_at_ms,
        parent_msg.ciphertext, parent_msg.content_nonce, parent_msg.wrapped_dek_group,
        parent_msg.group_wrap_nonce, parent_msg.wrapped_dek_audit, parent_msg.audit_key_version,
        parent_msg.media_sha256_refs);
    parent_msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  const auto parent_send = svc.send_message(parent_msg, now + 300);
  ASSERT_TRUE(parent_send.ok()) << parent_send.status.message;

  TrackAMessageRecord reply_msg = parent_msg;
  reply_msg.message_id = reply_id;
  reply_msg.created_at_ms = now + 400;
  reply_msg.mention_all = false;
  reply_msg.reply_to_message_id = parent_id;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        reply_msg.chat_id, reply_msg.message_id, reply_msg.sender_id,
        reply_msg.sender_device_id, reply_msg.epoch, reply_msg.created_at_ms,
        reply_msg.ciphertext, reply_msg.content_nonce, reply_msg.wrapped_dek_group,
        reply_msg.group_wrap_nonce, reply_msg.wrapped_dek_audit, reply_msg.audit_key_version,
        reply_msg.media_sha256_refs);
    reply_msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  ASSERT_TRUE(svc.send_message(reply_msg, now + 400).ok());

  ASSERT_TRUE(svc.toggle_reaction(chat_id, parent_id, peer_id, "👍", true, now + 450).ok());
  const auto sync2 = svc.sync_messages(chat_id, peer_id, 0, 20, now + 500);
  ASSERT_TRUE(sync2.ok());
  ASSERT_EQ(sync2.value->items.size(), 3U);
  EXPECT_EQ(sync2.value->items[1].message.reactions.size(), 1U);
  EXPECT_EQ(sync2.value->items[1].message.reactions[0].emoji, "👍");
  EXPECT_EQ(sync2.value->items[2].message.reply_to_chat_seq, *parent_send.value);

  ASSERT_TRUE(store.set_user_block(admin_id, peer_id, true, now + 550).ok());
  EXPECT_TRUE(store.is_user_blocked(admin_id, peer_id).value.value_or(false));
  ASSERT_TRUE(store.set_user_block(admin_id, peer_id, false, now + 560).ok());
  ASSERT_TRUE(svc.set_chat_slow_mode(chat_id, admin_id, 3, now + 580).ok());
  ChatPolicyPatch mysql_patch;
  mysql_patch.mention_all_daily_limit_override = 1;
  mysql_patch.allow_guests_override = false;
  mysql_patch.allow_media_upload = false;
  mysql_patch.allow_member_invite = true;
  mysql_patch.extra_policy_json = "{\"region\":\"cn\"}";
  ASSERT_TRUE(svc.update_chat_policy(chat_id, admin_id, mysql_patch, now + 590).ok());
  const auto sm_reloaded = store.find_chat(chat_id);
  ASSERT_TRUE(sm_reloaded.ok());
  EXPECT_EQ(sm_reloaded.value->slow_mode_max_msgs_per_min, 3U);
  EXPECT_EQ(sm_reloaded.value->mention_all_daily_limit_override, 1U);
  EXPECT_EQ(sm_reloaded.value->allow_guests_override, false);
  EXPECT_FALSE(sm_reloaded.value->allow_media_upload);
  EXPECT_TRUE(sm_reloaded.value->allow_member_invite);
  EXPECT_EQ(sm_reloaded.value->extra_policy_json, "{\"region\":\"cn\"}");
  ASSERT_TRUE(svc.transfer_ownership(chat_id, admin_id, peer_id, now + 600).ok());

  // Verify multi-auditor AllOfN policy persistence + 207-byte v2 wrapped_dek_audit storage in MySQL 8.0
  const auto party_a = X25519KeyPair::generate();
  const auto party_b = X25519KeyPair::generate();
  auto mysql_pol = *store.get_policy().value;
  mysql_pol.active_audit_key_version = 2;
  mysql_pol.audit_policy_mode = teleneko::shared::crypto::AuditPolicyMode::AllOfN;
  mysql_pol.active_audit_auditors = {
      teleneko::shared::crypto::AuditorPublicKey{"party-a", party_a.public_key},
      teleneko::shared::crypto::AuditorPublicKey{"party-b", party_b.public_key},
  };
  mysql_pol.active_tak_pub = party_a.public_key;
  mysql_pol.updated_at_ms = now + 650;
  ASSERT_TRUE(store.upsert_policy(mysql_pol).ok());
  const auto reloaded_pol = store.get_policy();
  ASSERT_TRUE(reloaded_pol.ok());
  EXPECT_EQ(reloaded_pol.value->audit_policy_mode, teleneko::shared::crypto::AuditPolicyMode::AllOfN);
  ASSERT_EQ(reloaded_pol.value->active_audit_auditors.size(), 2U);

  const std::string joint_msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string joint_pt = "MySQL 8.0 2-of-2 joint fair audit payload";
  const auto joint_env = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, joint_msg_id, 1, 2},
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(joint_pt.data()), joint_pt.size()),
      group_key.span(),
      reloaded_pol.value->effective_audit_policy());
  ASSERT_TRUE(joint_env.has_value());
  EXPECT_EQ(joint_env->wrapped_dek_audit.size(), 207U);

  TrackAMessageRecord joint_msg;
  joint_msg.message_id = joint_msg_id;
  joint_msg.chat_id = chat_id;
  joint_msg.sender_id = admin_id;
  joint_msg.epoch = 1;
  joint_msg.created_at_ms = now + 700;
  joint_msg.ciphertext = joint_env->ciphertext;
  joint_msg.content_nonce.assign(joint_env->content_nonce.begin(), joint_env->content_nonce.end());
  joint_msg.wrapped_dek_group = joint_env->wrapped_dek_group;
  joint_msg.group_wrap_nonce.assign(joint_env->group_wrap_nonce.begin(),
                                    joint_env->group_wrap_nonce.end());
  joint_msg.wrapped_dek_audit = joint_env->wrapped_dek_audit;
  joint_msg.audit_key_version = 2;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        joint_msg.chat_id, joint_msg.message_id, joint_msg.sender_id, joint_msg.sender_device_id,
        joint_msg.epoch, joint_msg.created_at_ms, joint_msg.ciphertext, joint_msg.content_nonce,
        joint_msg.wrapped_dek_group, joint_msg.group_wrap_nonce, joint_msg.wrapped_dek_audit,
        joint_msg.audit_key_version, joint_msg.media_sha256_refs);
    joint_msg.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  ASSERT_TRUE(svc.send_message(joint_msg, now + 700).ok());
  ASSERT_TRUE(svc.recall_message(chat_id, joint_msg_id, admin_id, 1, now + 750).ok());

  const auto joint_ret = store.fetch_retained_message(chat_id, joint_msg_id);
  ASSERT_TRUE(joint_ret.ok());
  EXPECT_FALSE(decrypt_retained_message_offline(*joint_ret.value, party_a.secret_key).has_value());
  std::vector<SecureByteBuffer> both_keys;
  both_keys.emplace_back(party_a.secret_key.span());
  both_keys.emplace_back(party_b.secret_key.span());
  const auto joint_dec = decrypt_retained_message_multi_offline(*joint_ret.value, both_keys);
  ASSERT_TRUE(joint_dec.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(joint_dec->data()), joint_dec->size()),
            joint_pt);

  // Verify MySQL 8.0 concurrent append_message sequence monotonicity + atomic @all quota under contention.
  const std::string conc_chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{conc_chat_id, "group", "MySQL-Conc", 1, std::nullopt,
                                          std::nullopt, {}, {}, now + 800})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      conc_chat_id, admin_id, ChatRole::Owner,
                      default_permission_mask(ChatRole::Owner), 1, "active", {}, now + 800})
                  .ok());

  const auto conc_audit_policy = reloaded_pol.value->effective_audit_policy();
  std::mutex mysql_seq_mu;
  std::vector<uint64_t> mysql_seqs;
  std::atomic<int> mysql_send_errs{0};
  std::atomic<int> mysql_quota_ok{0};
  std::atomic<int> mysql_quota_denied{0};
  {
    std::vector<std::thread> workers;
    for (int t = 0; t < 6; ++t) {
      workers.emplace_back([&, t]() {
        for (int j = 0; j < 5; ++j) {
          TrackAMessageRecord cm;
          cm.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
          cm.chat_id = conc_chat_id;
          cm.sender_id = admin_id;
          cm.epoch = 1;
          cm.created_at_ms = now + 1000 + t * 100 + j;
          const std::string cm_pt = "mysql-conc-" + std::to_string(t) + "-" + std::to_string(j);
          const auto cm_env = seal_dual_key_envelope(
              DualKeyEnvelopeContext{conc_chat_id, cm.message_id, 1, 2},
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cm_pt.data()), cm_pt.size()),
              group_key.span(), conc_audit_policy);
          if (!cm_env.has_value()) {
            ++mysql_send_errs;
            continue;
          }
          cm.ciphertext = cm_env->ciphertext;
          cm.content_nonce.assign(cm_env->content_nonce.begin(), cm_env->content_nonce.end());
          cm.wrapped_dek_group = cm_env->wrapped_dek_group;
          cm.group_wrap_nonce.assign(cm_env->group_wrap_nonce.begin(),
                                     cm_env->group_wrap_nonce.end());
          cm.wrapped_dek_audit = cm_env->wrapped_dek_audit;
          cm.audit_key_version = 2;
          const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
              cm.chat_id, cm.message_id, cm.sender_id, cm.sender_device_id, cm.epoch,
              cm.created_at_ms, cm.ciphertext, cm.content_nonce, cm.wrapped_dek_group,
              cm.group_wrap_nonce, cm.wrapped_dek_audit, cm.audit_key_version,
              cm.media_sha256_refs);
          cm.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
          const auto r = svc.send_message(cm, cm.created_at_ms);
          if (!r.ok()) {
            ++mysql_send_errs;
          } else {
            std::lock_guard<std::mutex> lk(mysql_seq_mu);
            mysql_seqs.push_back(*r.value);
          }
        }
        // Contend on atomic @all daily quota (daily_limit = 3 across 6 threads).
        const auto qst = store.consume_mention_all_quota_atomic(
            conc_chat_id, admin_id, 20000, 3, now + 2000 + t);
        if (qst.ok()) {
          ++mysql_quota_ok;
        } else if (qst.code == ProtocolErrorCode::RateLimited) {
          ++mysql_quota_denied;
        }
      });
    }
    for (auto& w : workers) w.join();
  }
  EXPECT_EQ(mysql_send_errs.load(), 0);
  ASSERT_EQ(mysql_seqs.size(), 30U);
  std::set<uint64_t> mysql_uniq(mysql_seqs.begin(), mysql_seqs.end());
  ASSERT_EQ(mysql_uniq.size(), 30U);
  EXPECT_EQ(*mysql_uniq.begin(), 1U);
  EXPECT_EQ(*mysql_uniq.rbegin(), 30U);
  EXPECT_EQ(mysql_quota_ok.load(), 3);
  EXPECT_EQ(mysql_quota_denied.load(), 3);

  // --- Batch 2 Live MySQL 8.0 Verification (ST-2, ST-4, ST-5, ST-7, ST-8, BD-6, KEY-5) ---
  // KEY-5: Verify audit_key_history captured v1 (Single) -> v2 (AllOfN) transitions automatically.
  {
    const auto hist = store.list_audit_key_history();
    ASSERT_TRUE(hist.ok());
    ASSERT_GE(hist.value->size(), 2U);
    const auto v1 = store.find_audit_key_history(1U);
    const auto v2 = store.find_audit_key_history(2U);
    ASSERT_TRUE(v1.ok() && v2.ok());
    EXPECT_EQ(v1.value->mode, teleneko::shared::crypto::AuditPolicyMode::Single);
    EXPECT_TRUE(v1.value->retired_at_ms.has_value());
    EXPECT_EQ(v2.value->mode, teleneko::shared::crypto::AuditPolicyMode::AllOfN);
    EXPECT_EQ(v2.value->auditors.size(), 2U);
  }

  // ST-2 + ST-4 + ST-7: Upload grace period, avatar GC protection, and media reference ownership on MySQL 8.0.
  {
    MediaBlobRecord grace_blob;
    grace_blob.sha256_hex = std::string(64, 'a');
    grace_blob.size_bytes = 256;
    grace_blob.storage_rel_path = "aa/aa/" + grace_blob.sha256_hex;
    grace_blob.created_at_ms = now;
    grace_blob.gc_eligible_after_ms = now + 900'000LL;
    grace_blob.uploader_user_id = admin_id;
    ASSERT_TRUE(store.register_media_blob(grace_blob).ok());

    // Avatar blob matches admin's avatar_sha256 (64x 'b') set above.
    MediaBlobRecord avatar_blob;
    avatar_blob.sha256_hex = std::string(64, 'b');
    avatar_blob.size_bytes = 512;
    avatar_blob.storage_rel_path = "bb/bb/" + avatar_blob.sha256_hex;
    avatar_blob.created_at_ms = now;
    avatar_blob.gc_eligible_after_ms = now;
    avatar_blob.uploader_user_id = admin_id;
    ASSERT_TRUE(store.register_media_blob(avatar_blob).ok());

    // Ownership: uploader allowed, unrelated peer denied.
    EXPECT_TRUE(store.can_principal_reference_media(admin_id, grace_blob.sha256_hex).value.value_or(false));
    EXPECT_FALSE(store.can_principal_reference_media(peer_id, grace_blob.sha256_hex).value.value_or(true));
    EXPECT_TRUE(store.find_avatar_media_blob(avatar_blob.sha256_hex).ok());
    EXPECT_EQ(store.find_avatar_media_blob(grace_blob.sha256_hex).status.code, ProtocolErrorCode::NotFound);

    // Before grace expiry: neither grace_blob nor avatar_blob may be reclaimed.
    const auto gc_early = store.collect_and_delete_unreferenced_blobs(256, now + 100'000LL);
    ASSERT_TRUE(gc_early.ok());
    for (const auto& r : *gc_early.value) {
      EXPECT_NE(r.sha256_hex, grace_blob.sha256_hex);
      EXPECT_NE(r.sha256_hex, avatar_blob.sha256_hex);
    }

    // After grace expiry: grace_blob is reclaimed, avatar_blob STILL protected.
    const auto gc_late = store.collect_and_delete_unreferenced_blobs(256, now + 1'000'000LL);
    ASSERT_TRUE(gc_late.ok());
    bool reclaimed_grace = false;
    bool reclaimed_avatar = false;
    for (const auto& r : *gc_late.value) {
      if (r.sha256_hex == grace_blob.sha256_hex) reclaimed_grace = true;
      if (r.sha256_hex == avatar_blob.sha256_hex) reclaimed_avatar = true;
    }
    EXPECT_TRUE(reclaimed_grace);
    EXPECT_FALSE(reclaimed_avatar);
  }

  // ST-8 + BD-6: Soft archive skips prune; hard purge safely deletes chat with messages_retained;
  // explicit retained prune removes expired retained records.
  {
    ASSERT_TRUE(store.set_chat_status(conc_chat_id, "archived", now + 3000).ok());
    const auto arch_pruned = store.prune_expired_messages(conc_chat_id, now + 999'999'999LL);
    ASSERT_TRUE(arch_pruned.ok());
    EXPECT_EQ(*arch_pruned.value, 0U);

    // Hard purge chat_id (which contains messages_retained + recall_events with ON DELETE RESTRICT!).
    ASSERT_TRUE(store.purge_chat_hard_atomic(chat_id).ok());
    EXPECT_EQ(store.find_chat(chat_id).status.code, ProtocolErrorCode::NotFound);
    EXPECT_EQ(store.fetch_retained_message(chat_id, msg_id).status.code, ProtocolErrorCode::NotFound);

    // Keyset pagination works cleanly on MySQL 8.0.
    const auto page1 = store.list_all_chats_page("", 1);
    ASSERT_TRUE(page1.ok());
    EXPECT_EQ(page1.value->size(), 1U);
  }

  // ST-5: Forced MySQL server idle wait_timeout disconnect -> transparent auto-reconnect on SELECT.
  {
    ASSERT_TRUE(store.apply_migrations("SET SESSION wait_timeout = 1").ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(2200));
    const auto reconnected_user = store.find_user_by_id(admin_id);
    ASSERT_TRUE(reconnected_user.ok()) << reconnected_user.status.message;
    EXPECT_EQ(reconnected_user.value->user_id, admin_id);
    const auto reconnected_ckpt = store.latest_checkpoint(conc_chat_id);
    EXPECT_TRUE(reconnected_ckpt.ok()) << reconnected_ckpt.status.message;
  }

  // Batch 3 MySQL 8.0 parity: TOTP config/atomic step/recovery CAS, user_gpg_keys,
  // chats.needs_epoch_rotation, and checkpoint_key_rotations.
  {
    // 1. Atomic TOTP config + monotonic totp_last_step replay rejection + JSON CAS.
    const std::vector<uint8_t> dummy_secret = {'T', 'K', 'T', '1', 0x01, 0x02, 0x03, 0x04};
    ASSERT_TRUE(
        store.update_user_totp_config(admin_id, dummy_secret, true, 100, R"(["h1","h2"])").ok());
    EXPECT_TRUE(store.update_user_totp_step(admin_id, 101).ok());
    EXPECT_EQ(store.update_user_totp_step(admin_id, 101).code, ProtocolErrorCode::TotpInvalid);
    EXPECT_EQ(store.update_user_totp_step(admin_id, 100).code, ProtocolErrorCode::TotpInvalid);

    const auto loaded_u = store.find_user_by_id(admin_id);
    ASSERT_TRUE(loaded_u.ok());
    EXPECT_TRUE(store
                    .compare_and_swap_user_recovery_codes_json(
                        admin_id, loaded_u.value->recovery_codes_hash_json, R"(["h2"])")
                    .ok());
    // Stale expected_old_json MUST fail atomically on MySQL 8.0.
    EXPECT_NE(store
                  .compare_and_swap_user_recovery_codes_json(
                      admin_id, loaded_u.value->recovery_codes_hash_json, R"([])")
                  .code,
              ProtocolErrorCode::Ok);

    // 2. Hosted GPG key history lifecycle (active -> retired -> revoked).
    UserGpgKeyRecord k1;
    k1.user_id = admin_id;
    k1.fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
    k1.public_key_armored =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmock\n-----END PGP PUBLIC KEY BLOCK-----\n";
    k1.status = "active";
    k1.created_at_ms = now;
    ASSERT_TRUE(store.upsert_user_gpg_key(k1).ok());
    ASSERT_TRUE(store.retire_active_user_gpg_keys(admin_id, now + 1000).ok());
    auto k1_ret = store.find_user_gpg_key(admin_id, k1.fingerprint);
    ASSERT_TRUE(k1_ret.ok());
    EXPECT_EQ(k1_ret.value->status, "retired");
    ASSERT_TRUE(store.update_user_gpg_key_status(admin_id, k1.fingerprint, "revoked", now + 2000).ok());
    auto k1_rev = store.find_user_gpg_key(admin_id, k1.fingerprint);
    ASSERT_TRUE(k1_rev.ok());
    EXPECT_EQ(k1_rev.value->status, "revoked");
    const auto all_keys = store.list_user_gpg_keys(admin_id);
    ASSERT_TRUE(all_keys.ok());
    EXPECT_EQ(all_keys.value->size(), 1U);

    // 2b. Batch 4 MySQL 8.0 parity: user_gpg_keys handover columns & devices endorsement columns.
    UserGpgKeyRecord k2;
    k2.user_id = admin_id;
    k2.fingerprint = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";
    k2.public_key_armored =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmock2\n-----END PGP PUBLIC KEY BLOCK-----\n";
    k2.status = "active";
    k2.created_at_ms = now + 3000;
    k2.handover_from_fingerprint = k1.fingerprint;
    k2.handover_sig_armored = "-----BEGIN PGP SIGNATURE-----\nho\n-----END PGP SIGNATURE-----\n";
    ASSERT_TRUE(store.upsert_user_gpg_key(k2).ok());
    const auto k2_fetched = store.find_user_gpg_key(admin_id, k2.fingerprint);
    ASSERT_TRUE(k2_fetched.ok());
    EXPECT_EQ(k2_fetched.value->handover_from_fingerprint, k1.fingerprint);
    EXPECT_EQ(k2_fetched.value->handover_sig_armored, k2.handover_sig_armored);

    const std::string dev_a = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    const std::string dev_b = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    DeviceRecord da;
    da.device_id = dev_a;
    da.user_id = admin_id;
    da.device_name = "mysql-dev-a";
    da.sign_ed25519_pub = Ed25519KeyPair::generate().public_key;
    da.dh_x25519_pub = X25519KeyPair::generate().public_key;
    da.last_seen_ms = now;
    da.created_at_ms = now;
    ASSERT_TRUE(store.register_device(da).ok());

    DeviceRecord db;
    db.device_id = dev_b;
    db.user_id = admin_id;
    db.device_name = "mysql-dev-b";
    db.sign_ed25519_pub = Ed25519KeyPair::generate().public_key;
    db.dh_x25519_pub = X25519KeyPair::generate().public_key;
    db.last_seen_ms = now;
    db.created_at_ms = now;
    ASSERT_TRUE(store.register_device(db).ok());

    std::array<uint8_t, 64> mock_endorse_sig{};
    mock_endorse_sig.fill(0x5A);
    ASSERT_TRUE(store.set_device_endorsement(admin_id, dev_b, dev_a, mock_endorse_sig, now + 4000).ok());
    const auto active_devs = store.list_active_devices(admin_id);
    ASSERT_TRUE(active_devs.ok());
    bool found_endorsed_b = false;
    for (const auto& d : *active_devs.value) {
      if (d.device_id == dev_b) {
        found_endorsed_b = (d.endorsed_by_device_id == dev_a && d.endorsed_at_ms == now + 4000 &&
                            d.endorsement_sig.size() == 64U && d.endorsement_sig[0] == 0x5AU);
      }
    }
    EXPECT_TRUE(found_endorsed_b);

    // 3. BD-4 needs_epoch_rotation column persistence.
    ASSERT_TRUE(store.set_chat_needs_epoch_rotation(conc_chat_id, true).ok());
    EXPECT_TRUE(store.find_chat(conc_chat_id).value->needs_epoch_rotation);
    ASSERT_TRUE(store.set_chat_needs_epoch_rotation(conc_chat_id, false).ok());
    EXPECT_FALSE(store.find_chat(conc_chat_id).value->needs_epoch_rotation);

    // 4. KEY-4 checkpoint_key_rotations persistence.
    const auto old_ck = Ed25519KeyPair::generate();
    const auto new_ck = Ed25519KeyPair::generate();
    const auto cert =
        teleneko::shared::crypto::sign_checkpoint_key_rotation(old_ck, new_ck.public_key, 2, now);
    ASSERT_TRUE(cert.has_value());
    ASSERT_TRUE(store.append_checkpoint_key_rotation(*cert, now).ok());
    const auto certs = store.list_checkpoint_key_rotations();
    ASSERT_TRUE(certs.ok());
    ASSERT_EQ(certs.value->size(), 1U);
    EXPECT_EQ((*certs.value)[0].key_version, 2U);
    EXPECT_EQ((*certs.value)[0].new_ed25519_pub, new_ck.public_key);

    // 5. Batch 5 MySQL 8.0 parity: guest lease list, revoke, and prune.
    GuestLeaseRecord g_active;
    g_active.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
    g_active.display_name = "mysql-guest-active";
    g_active.ephemeral_ed25519_pub = Ed25519KeyPair::generate().public_key;
    g_active.issued_at_ms = now;
    g_active.expires_at_ms = now + 3'600'000LL;
    ASSERT_TRUE(store.upsert_guest_lease(g_active).ok());

    GuestLeaseRecord g_expired;
    g_expired.guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
    g_expired.display_name = "mysql-guest-expired";
    g_expired.ephemeral_ed25519_pub = Ed25519KeyPair::generate().public_key;
    g_expired.issued_at_ms = now - 10'000LL;
    g_expired.expires_at_ms = now - 1'000LL;
    ASSERT_TRUE(store.upsert_guest_lease(g_expired).ok());

    const auto listed_active = store.list_guest_leases(false, now, 100);
    ASSERT_TRUE(listed_active.ok());
    EXPECT_GE(listed_active.value->size(), 1U);
    ASSERT_TRUE(store.revoke_guest_lease(g_active.guest_id, now + 5000).ok());
    const auto pruned_g = store.prune_expired_guest_leases(now + 5000);
    ASSERT_TRUE(pruned_g.ok());
    EXPECT_GE(*pruned_g.value, 2U);

    // 6. DB-3 Live MySQL 8.0 Least-Privilege Append-Only Role Enforcement (error_code == 1142).
    if (const char* root_pw = std::getenv("TELENEKO_MYSQL_ROOT_PASSWORD");
        root_pw != nullptr && !std::string_view(root_pw).empty()) {
      const std::filesystem::path sql_path =
          std::filesystem::path(TELENEKO_SOURCE_DIR) / "deploy/sql/mysql_least_privilege_app_role.sql";
      std::ifstream sql_ifs(sql_path);
      ASSERT_TRUE(sql_ifs.good()) << "missing " << sql_path.string();
      std::ostringstream sql_oss;
      sql_oss << sql_ifs.rdbuf();
      std::string lp_sql = sql_oss.str();

      auto replace_all = [](std::string& s, std::string_view from, std::string_view to) {
        size_t pos = 0;
        while ((pos = s.find(from, pos)) != std::string::npos) {
          s.replace(pos, from.size(), to);
          pos += to.size();
        }
      };
      replace_all(lp_sql, "'teleneko_app'@'%'", "'teleneko_lp_test'@'%'");
      replace_all(lp_sql, "CHANGE_ME_STRONG_PASSWORD", "LpTestPass#2026");
      replace_all(lp_sql, "teleneko.", cfg.database + ".");

      MYSQL* root_conn = mysql_init(nullptr);
      ASSERT_NE(root_conn, nullptr);
      ASSERT_NE(mysql_real_connect(root_conn, cfg.host.c_str(), "root", root_pw,
                                   cfg.database.c_str(), cfg.port, nullptr, 0),
                nullptr)
          << mysql_error(root_conn);

      // Execute each semicolon-terminated statement in the least-privilege SQL template.
      std::istringstream stmt_stream(lp_sql);
      std::string line, current_stmt;
      while (std::getline(stmt_stream, line)) {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos || line.compare(first, 2, "--") == 0) continue;
        current_stmt += line + "\n";
        if (line.find(';') != std::string::npos) {
          ASSERT_EQ(mysql_query(root_conn, current_stmt.c_str()), 0)
              << "Failed SQL: " << current_stmt << " -> " << mysql_error(root_conn);
          current_stmt.clear();
        }
      }
      mysql_close(root_conn);

      // Connect as least-privilege online app user and verify UPDATE/DELETE are strictly rejected (1142).
      MYSQL* lp_conn = mysql_init(nullptr);
      ASSERT_NE(lp_conn, nullptr);
      ASSERT_NE(mysql_real_connect(lp_conn, cfg.host.c_str(), "teleneko_lp_test", "LpTestPass#2026",
                                   cfg.database.c_str(), cfg.port, nullptr, 0),
                nullptr)
          << mysql_error(lp_conn);

      // SELECT MUST succeed on append-only tables.
      ASSERT_EQ(mysql_query(lp_conn, "SELECT COUNT(*) FROM audit_logs"), 0) << mysql_error(lp_conn);
      if (MYSQL_RES* r = mysql_store_result(lp_conn)) mysql_free_result(r);

      const std::vector<std::string> forbidden_dml = {
          "UPDATE audit_logs SET metadata_json = '{}'",
          "DELETE FROM audit_logs",
          "UPDATE merkle_checkpoints SET epoch = 999",
          "DELETE FROM merkle_checkpoints",
          "UPDATE recall_events SET reason_code = 99",
          "DELETE FROM recall_events",
      };
      for (const auto& stmt : forbidden_dml) {
        const int qrc = mysql_query(lp_conn, stmt.c_str());
        EXPECT_NE(qrc, 0) << "Expected MySQL 1142 denial for: " << stmt;
        EXPECT_EQ(mysql_errno(lp_conn), 1142U) << "Statement: " << stmt << " err: " << mysql_error(lp_conn);
        EXPECT_EQ(mysql_affected_rows(lp_conn), static_cast<my_ulonglong>(-1));
      }
      mysql_close(lp_conn);
    }
  }
}

TEST(TrackAMultiAuditorEnvelopeTest, PersistsPolicyAndSupportsAnyOfNAndAllOfNJointOfflineAudit) {
  SqliteTrackAStore store(":memory:");
  ASSERT_TRUE(store.apply_migrations(read_sqlite_migration()).ok());

  const int64_t now = 1'780'000'000'000LL;
  const auto admin_sign_kp = Ed25519KeyPair::generate();
  const auto party_a = X25519KeyPair::generate();
  const auto party_b = X25519KeyPair::generate();
  const auto group_key = SecureByteBuffer::random(32);

  // Configure Model A (AnyOfN / 1-of-2 OR) first.
  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  pol.audit_policy_mode = teleneko::shared::crypto::AuditPolicyMode::AnyOfN;
  pol.active_audit_auditors = {
      teleneko::shared::crypto::AuditorPublicKey{"party-a", party_a.public_key},
      teleneko::shared::crypto::AuditorPublicKey{"party-b", party_b.public_key},
  };
  pol.active_tak_pub = party_a.public_key;
  pol.updated_at_ms = now;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const auto loaded_or = store.get_policy();
  ASSERT_TRUE(loaded_or.ok());
  EXPECT_EQ(loaded_or.value->audit_policy_mode, teleneko::shared::crypto::AuditPolicyMode::AnyOfN);
  ASSERT_EQ(loaded_or.value->active_audit_auditors.size(), 2U);

  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  UserRecord aud_admin;
  aud_admin.user_id = admin_id;
  aud_admin.username = "aud_admin";
  aud_admin.password_hash = "hash";
  aud_admin.identity_ed25519_pub = admin_sign_kp.public_key;
  aud_admin.created_at_ms = now;
  ASSERT_TRUE(store.create_user(aud_admin).ok());
  ASSERT_TRUE(store.create_chat(ChatRecord{chat_id, "group", "FairAuditRoom", 1, std::nullopt,
                                           std::nullopt, {}, {}, now})
                  .ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, admin_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                  1, "active", {}, now})
                  .ok());

  TrackAChatService svc(store, Ed25519KeyPair::generate());

  // 1. Send + recall a Model A (AnyOfN) message -> both parties can decrypt independently.
  const std::string msg_or_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string pt_or = "Model A 1-of-2 independent audit message";
  const auto env_or = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, msg_or_id, 1, 1},
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt_or.data()), pt_or.size()),
      group_key.span(),
      loaded_or.value->effective_audit_policy());
  ASSERT_TRUE(env_or.has_value());

  TrackAMessageRecord rec_or;
  rec_or.message_id = msg_or_id;
  rec_or.chat_id = chat_id;
  rec_or.sender_id = admin_id;
  rec_or.epoch = 1;
  rec_or.created_at_ms = now + 10;
  rec_or.ciphertext = env_or->ciphertext;
  rec_or.content_nonce.assign(env_or->content_nonce.begin(), env_or->content_nonce.end());
  rec_or.wrapped_dek_group = env_or->wrapped_dek_group;
  rec_or.group_wrap_nonce.assign(env_or->group_wrap_nonce.begin(), env_or->group_wrap_nonce.end());
  rec_or.wrapped_dek_audit = env_or->wrapped_dek_audit;
  rec_or.audit_key_version = 1;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        rec_or.chat_id, rec_or.message_id, rec_or.sender_id, rec_or.sender_device_id,
        rec_or.epoch, rec_or.created_at_ms, rec_or.ciphertext, rec_or.content_nonce,
        rec_or.wrapped_dek_group, rec_or.group_wrap_nonce, rec_or.wrapped_dek_audit,
        rec_or.audit_key_version, rec_or.media_sha256_refs);
    rec_or.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  ASSERT_TRUE(svc.send_message(rec_or, now + 10).ok());
  ASSERT_TRUE(svc.recall_message(chat_id, msg_or_id, admin_id, 1, now + 20).ok());

  const auto ret_or = store.fetch_retained_message(chat_id, msg_or_id);
  ASSERT_TRUE(ret_or.ok());
  const auto dec_or_a = decrypt_retained_message_offline(*ret_or.value, party_a.secret_key);
  const auto dec_or_b = decrypt_retained_message_offline(*ret_or.value, party_b.secret_key);
  ASSERT_TRUE(dec_or_a.has_value());
  ASSERT_TRUE(dec_or_b.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec_or_a->data()), dec_or_a->size()), pt_or);
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec_or_b->data()), dec_or_b->size()), pt_or);

  // 2. Rotate to Model B (AllOfN / 2-of-2 AND) -> single party fails; air-gapped shares combine.
  pol.active_audit_key_version = 2;
  pol.audit_policy_mode = teleneko::shared::crypto::AuditPolicyMode::AllOfN;
  pol.updated_at_ms = now + 30;
  ASSERT_TRUE(store.upsert_policy(pol).ok());
  const auto loaded_and = store.get_policy();
  ASSERT_TRUE(loaded_and.ok());
  EXPECT_EQ(loaded_and.value->audit_policy_mode, teleneko::shared::crypto::AuditPolicyMode::AllOfN);

  const std::string msg_and_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string pt_and = "Model B 2-of-2 joint fair audit message";
  const auto env_and = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, msg_and_id, 1, 2},
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pt_and.data()), pt_and.size()),
      group_key.span(),
      loaded_and.value->effective_audit_policy());
  ASSERT_TRUE(env_and.has_value());

  TrackAMessageRecord rec_and;
  rec_and.message_id = msg_and_id;
  rec_and.chat_id = chat_id;
  rec_and.sender_id = admin_id;
  rec_and.epoch = 1;
  rec_and.created_at_ms = now + 40;
  rec_and.ciphertext = env_and->ciphertext;
  rec_and.content_nonce.assign(env_and->content_nonce.begin(), env_and->content_nonce.end());
  rec_and.wrapped_dek_group = env_and->wrapped_dek_group;
  rec_and.group_wrap_nonce.assign(env_and->group_wrap_nonce.begin(), env_and->group_wrap_nonce.end());
  rec_and.wrapped_dek_audit = env_and->wrapped_dek_audit;
  rec_and.audit_key_version = 2;
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        rec_and.chat_id, rec_and.message_id, rec_and.sender_id, rec_and.sender_device_id,
        rec_and.epoch, rec_and.created_at_ms, rec_and.ciphertext, rec_and.content_nonce,
        rec_and.wrapped_dek_group, rec_and.group_wrap_nonce, rec_and.wrapped_dek_audit,
        rec_and.audit_key_version, rec_and.media_sha256_refs);
    rec_and.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
  }
  ASSERT_TRUE(svc.send_message(rec_and, now + 40).ok());
  ASSERT_TRUE(svc.recall_message(chat_id, msg_and_id, admin_id, 1, now + 50).ok());

  const auto ret_and = store.fetch_retained_message(chat_id, msg_and_id);
  ASSERT_TRUE(ret_and.ok());
  EXPECT_FALSE(decrypt_retained_message_offline(*ret_and.value, party_a.secret_key).has_value());
  EXPECT_FALSE(decrypt_retained_message_offline(*ret_and.value, party_b.secret_key).has_value());

  // Air-gapped per-party share decryption + combination in reverse order (B then A).
  auto share_a = decrypt_retained_audit_share_offline(*ret_and.value, party_a.secret_key);
  auto share_b = decrypt_retained_audit_share_offline(*ret_and.value, party_b.secret_key);
  ASSERT_TRUE(share_a.has_value());
  ASSERT_TRUE(share_b.has_value());
  std::vector<teleneko::shared::crypto::AuditDecryptedShare> shares;
  shares.push_back(std::move(*share_b));
  shares.push_back(std::move(*share_a));
  const auto dec_and = decrypt_retained_message_from_shares_offline(*ret_and.value, shares);
  ASSERT_TRUE(dec_and.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec_and->data()), dec_and->size()), pt_and);
}

TEST(StorageP0HardeningTest, SqliteIndexesAndCasOrphanStagingSweep) {
  const auto tmp_dir =
      std::filesystem::temp_directory_path() /
      ("teleneko_p0_storage_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp_dir);
  const auto db_path = tmp_dir / "track_a.sqlite3";

  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.apply_migrations(read_sqlite_migration()).ok());

    // Store one real CAS blob and plant two orphan staging files under the shard tree.
    CasMediaStorage cas(tmp_dir / "media", store);
    const std::vector<uint8_t> blob_bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
    const auto stored = cas.store_encrypted_blob(blob_bytes, "application/octet-stream", 1'780'000'000'000LL);
    ASSERT_TRUE(stored.ok());

    const auto shard_dir = tmp_dir / "media" / "blobs" / stored.value->sha256_hex.substr(0, 2) /
                           stored.value->sha256_hex.substr(2, 2);
    const auto orphan_a = shard_dir / (stored.value->sha256_hex + ".tmp.99999.0");
    const auto orphan_b = shard_dir / (stored.value->sha256_hex + ".tmp.99999.1");
    {
      std::ofstream f1(orphan_a, std::ios::binary);
      f1 << "partial";
      std::ofstream f2(orphan_b, std::ios::binary);
      f2 << "partial2";
    }
    ASSERT_TRUE(std::filesystem::exists(orphan_a));
    ASSERT_TRUE(std::filesystem::exists(orphan_b));

    // Fresh staging files (<1h old) must NOT be deleted by default 1h threshold.
    EXPECT_EQ(cas.sweep_orphan_staging_files(std::chrono::hours(1)), 0U);
    EXPECT_TRUE(std::filesystem::exists(orphan_a));

    // With 0s threshold, both orphan staging files are swept while the committed blob survives.
    EXPECT_EQ(cas.sweep_orphan_staging_files(std::chrono::seconds(0)), 2U);
    EXPECT_FALSE(std::filesystem::exists(orphan_a));
    EXPECT_FALSE(std::filesystem::exists(orphan_b));
    EXPECT_TRUE(std::filesystem::exists(shard_dir / stored.value->sha256_hex));
  }

  // Verify SQLite schema indexes: 5 new indexes exist, redundant idx_messages_chat_seq is absent.
  sqlite3* raw_db = nullptr;
  ASSERT_EQ(sqlite3_open_v2(db_path.string().c_str(), &raw_db, SQLITE_OPEN_READONLY, nullptr),
            SQLITE_OK);
  std::set<std::string> index_names;
  sqlite3_stmt* stmt = nullptr;
  ASSERT_EQ(sqlite3_prepare_v2(
                raw_db, "SELECT name FROM sqlite_master WHERE type = 'index'", -1, &stmt, nullptr),
            SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const auto* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    if (txt != nullptr) index_names.insert(txt);
  }
  sqlite3_finalize(stmt);
  sqlite3_close(raw_db);

  EXPECT_EQ(index_names.count("idx_messages_chat_seq"), 0U);
  EXPECT_EQ(index_names.count("idx_messages_chat_sender_created"), 1U);
  EXPECT_EQ(index_names.count("idx_messages_reply_target"), 1U);
  EXPECT_EQ(index_names.count("idx_messages_retained_chat_time"), 1U);
  EXPECT_EQ(index_names.count("idx_audit_logs_chat_created"), 1U);
  EXPECT_EQ(index_names.count("idx_audit_logs_actor_created"), 1U);

  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
}

TEST(StorageP0HardeningTest, VersionedMigrationIdempotencyAndTamperRejection) {
  SqliteTrackAStore store(":memory:");
  const std::string mig_sql = read_sqlite_migration();
  ASSERT_TRUE(store.apply_versioned_migration("0001_initial_track_a_schema", mig_sql, 1000).ok());
  // Re-running the exact same version + SQL must succeed idempotently.
  ASSERT_TRUE(store.apply_versioned_migration("0001_initial_track_a_schema", mig_sql, 2000).ok());
  // Modifying the SQL for an already-applied version MUST fail with InvalidSignature.
  const auto tampered =
      store.apply_versioned_migration("0001_initial_track_a_schema", mig_sql + "\n-- drift", 3000);
  EXPECT_FALSE(tampered.ok());
  EXPECT_EQ(tampered.code, ProtocolErrorCode::InvalidSignature);

  // Verify create_user persists dm_policy and display_name cleanly.
  UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = "bot_dm_check";
  u.password_hash = "h";
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.created_at_ms = 4000;
  u.display_name = "Helper Bot";
  u.dm_policy = "nobody";
  ASSERT_TRUE(store.create_user(u).ok());
  const auto fetched = store.find_user_by_id(u.user_id);
  ASSERT_TRUE(fetched.ok());
  EXPECT_EQ(fetched.value->display_name, "Helper Bot");
  EXPECT_EQ(fetched.value->dm_policy, "nobody");
}

}  // namespace
