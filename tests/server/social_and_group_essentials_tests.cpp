/**
 * @file social_and_group_essentials_tests.cpp
 * @brief Comprehensive unit, integration, and live TLS 1.3 E2E tests for group management
 *        (rename, ownership transfer, member mute), user profiles, user blocks, per-chat
 *        notification mute, emoji reactions, RAM-only typing indicators & presence, and
 *        E2EE message forwarding.
 */
#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <asio.hpp>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/client/crypto/gpg_detached_signer.hpp"
#include "teleneko/client/session/async_client_session.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"
#include "track_a_frames.pb.h"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::protocol;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::client::session;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(std::string prefix) {
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    dir = std::filesystem::temp_directory_path() / (prefix + "_" + std::to_string(ts));
    std::filesystem::create_directories(dir);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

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
                             reinterpret_cast<const unsigned char*>("teleneko-social-test-ca"),
                             -1, -1, 0);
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
                             reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_key_usage, "critical,digitalSignature,keyEncipherment");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "srv.pem";
  out.server_key_pem = dir / "srv.key";
  auto write_x509 = [](const std::filesystem::path& p, X509* c) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_key = [](const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    return ok;
  };
  const bool ok = write_x509(out.ca_cert_pem, ca_cert) &&
                  write_x509(out.server_cert_pem, srv_cert) &&
                  write_key(out.server_key_pem, srv_key);
  X509_free(srv_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
  return ok;
}

std::string load_sqlite_schema() {
  std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                    "migrations/sqlite/0001_initial_track_a_schema.sql");
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// Helper: wait for a correlated EvtResponseFrame matching req_id (skipping async pushes).
std::optional<EvtResponseFrame> wait_for_response(
    AsyncClientSession& cli,
    uint16_t req_id,
    std::vector<EvtServerPushFrame>* captured_pushes = nullptr) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline) {
    auto ev = cli.wait_for_event(std::chrono::milliseconds(200));
    if (!ev.has_value()) continue;
    if (auto* resp = std::get_if<EvtResponseFrame>(&*ev)) {
      if (resp->request_id == req_id) {
        return *resp;
      }
    } else if (auto* push = std::get_if<EvtServerPushFrame>(&*ev)) {
      if (captured_pushes != nullptr) {
        captured_pushes->push_back(*push);
      }
    }
  }
  return std::nullopt;
}

// ----------------------------------------------------------------------------
// 1. E2EE Message Forwarding Codec Tests
// ----------------------------------------------------------------------------
TEST(MessageForwardCodecTest, BuildsSanitizedForwardAndStripsCrossChatContext) {
  StructuredMessageContent orig;
  orig.kind = MessageContentKind::Markdown;
  orig.body = "Quarterly **architecture** release notes";
  orig.reply_to_message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  orig.reply_quote = ReplyQuoteInfo{
      .target_message_id = orig.reply_to_message_id,
      .target_sender_id = PrefixedUuidV7::generate(EntityPrefix::User).str(),
      .snippet = "Original quoted snippet",
  };
  orig.mentions.push_back(MessageMentionInfo{
      .principal_id = PrefixedUuidV7::generate(EntityPrefix::User).str(),
      .display_label = "@bob",
  });
  orig.mention_all = true;
  orig.client_msg_id = "orig-id-123";
  MediaAttachment att;
  att.sha256_hex = std::string(64, 'c');
  att.filename = "diagram.png";
  att.mime_type = "image/png";
  att.size_bytes = 4096;
  orig.attachments.push_back(att);

  const auto fwd = MessageContentCodec::build_forwarded_content(
      orig, "Alice (Engineering)", 1700000000000LL, 1700000050000LL);
  ASSERT_TRUE(fwd.has_value());
  EXPECT_EQ(fwd->kind, MessageContentKind::Markdown);
  EXPECT_EQ(fwd->body, orig.body);
  ASSERT_EQ(fwd->attachments.size(), 1U);
  EXPECT_EQ(fwd->attachments[0].sha256_hex, att.sha256_hex);
  // Cross-chat pointers and mentions MUST be stripped on forward.
  EXPECT_TRUE(fwd->reply_to_message_id.empty());
  EXPECT_FALSE(fwd->reply_quote.has_value());
  EXPECT_TRUE(fwd->mentions.empty());
  EXPECT_FALSE(fwd->mention_all);
  EXPECT_TRUE(fwd->client_msg_id.empty());
  ASSERT_TRUE(fwd->forward_origin.has_value());
  EXPECT_TRUE(fwd->forward_origin->is_forwarded);
  EXPECT_EQ(fwd->forward_origin->origin_sender_hint, "Alice (Engineering)");
  EXPECT_EQ(fwd->forward_origin->origin_created_at_ms, 1700000000000LL);

  const auto wire = MessageContentCodec::encode(*fwd);
  ASSERT_TRUE(wire.has_value());
  const auto decoded = MessageContentCodec::decode(*wire);
  ASSERT_TRUE(decoded.has_value());
  ASSERT_TRUE(decoded->forward_origin.has_value());
  EXPECT_TRUE(decoded->forward_origin->is_forwarded);
  EXPECT_EQ(decoded->forward_origin->origin_sender_hint, "Alice (Engineering)");

  // Oversized origin_sender_hint (>128 bytes) must be rejected by validator.
  StructuredMessageContent bad = *fwd;
  bad.forward_origin->origin_sender_hint = std::string(129, 'x');
  std::string err;
  EXPECT_FALSE(MessageContentCodec::validate(bad, &err));
}

// ----------------------------------------------------------------------------
// 2. Group Management, Profiles, Member Mute, Notification Mute, Blocks, & Reactions
// ----------------------------------------------------------------------------
TEST(GroupManagementAndProfileAndBlockServiceTest, EnforcesRbacMuteBlockAndOwnershipTransfer) {
  TempDirGuard tmp("teleneko_social_svc");
  SqliteTrackAStore store((tmp.dir / "track_a.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  ServerPolicyRecord pol;
  pol.active_tak_pub.fill(0x42);
  pol.updated_at_ms = now_utc_ms();
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  const int64_t t0 = now_utc_ms();
  const auto alice_kp = Ed25519KeyPair::generate();
  const auto bob_kp = Ed25519KeyPair::generate();
  const auto charlie_kp = Ed25519KeyPair::generate();

  auto create_user = [&](const std::string& uname, const std::string& pass,
                         const Ed25519KeyPair& kp) -> std::string {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pass);
    u.identity_ed25519_pub = kp.public_key;
    u.created_at_ms = t0;
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  };
  const std::string alice_id_s = create_user("alice", "AlicePass#123", alice_kp);
  const std::string bob_id_s = create_user("bob", "BobPass#123", bob_kp);
  const std::string charlie_id_s = create_user("charlie", "CharliePass#123", charlie_kp);
  const auto alice_id = StorageResult<std::string>::success(alice_id_s);
  const auto bob_id = StorageResult<std::string>::success(bob_id_s);
  const auto charlie_id = StorageResult<std::string>::success(charlie_id_s);

  // --- User Profile ---
  const std::string valid_avatar(64, 'e');
  const auto prof_upd = track_a.update_user_profile(*alice_id.value, "Alice Neko", valid_avatar, "Building E2EE chat");
  ASSERT_TRUE(prof_upd.ok());
  EXPECT_EQ(prof_upd.value->display_name, "Alice Neko");
  EXPECT_EQ(prof_upd.value->avatar_sha256, valid_avatar);
  EXPECT_EQ(prof_upd.value->bio, "Building E2EE chat");

  const auto prof_get = track_a.get_user_profile("", "alice");
  ASSERT_TRUE(prof_get.ok());
  EXPECT_EQ(prof_get.value->display_name, "Alice Neko");
  EXPECT_EQ(prof_get.value->bio, "Building E2EE chat");

  // Reject invalid avatar hex & oversized display_name.
  EXPECT_FALSE(track_a.update_user_profile(*alice_id.value, "ok", "not-a-sha256", "").ok());
  EXPECT_FALSE(track_a.update_user_profile(*alice_id.value, std::string(65, 'a'), "", "").ok());

  // --- Group Creation & Roles ---
  const TrackAChatService::ClientWrappedEpochKeyMap grp_keys = {
      {*alice_id.value, {0x01, 0x02}},
      {*bob_id.value, {0x01, 0x02}},
      {*charlie_id.value, {0x01, 0x02}},
  };
  const auto grp = track_a.create_chat_online(*alice_id.value, "group", "Initial Room",
                                              {*bob_id.value, *charlie_id.value}, t0,
                                              nullptr, {}, &grp_keys);
  ASSERT_TRUE(grp.ok());
  const std::string chat_id = grp.value->chat.chat_id;
  ASSERT_TRUE(track_a.set_member_role(chat_id, *alice_id.value, *bob_id.value, ChatRole::Admin, t0).ok());

  // --- Rename Chat ---
  EXPECT_EQ(track_a.rename_chat(chat_id, *charlie_id.value, "Hacked", t0).code, ProtocolErrorCode::Forbidden);
  ASSERT_TRUE(track_a.rename_chat(chat_id, *bob_id.value, "Eng War Room", t0).ok());
  const auto renamed = store.find_chat(chat_id);
  ASSERT_TRUE(renamed.ok());
  EXPECT_EQ(renamed.value->title, "Eng War Room");

  // --- Member Mute ---
  // Member cannot mute; Admin cannot mute Owner.
  EXPECT_EQ(track_a.mute_member(chat_id, *charlie_id.value, *bob_id.value, t0 + 60000, t0).code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.mute_member(chat_id, *bob_id.value, *alice_id.value, t0 + 60000, t0).code,
            ProtocolErrorCode::Forbidden);
  // Admin mutes Member Charlie for 60 seconds.
  ASSERT_TRUE(track_a.mute_member(chat_id, *bob_id.value, *charlie_id.value, t0 + 60000, t0).ok());

  auto make_msg = [&](const std::string& cid, const std::string& sid,
                      const Ed25519KeyPair& kp, const std::string& text, int64_t ts) {
    StructuredMessageContent sc;
    sc.body = text;
    const auto pt = *MessageContentCodec::encode(sc);
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = cid;
    m.sender_id = sid;
    m.epoch = 1;
    m.created_at_ms = ts;
    m.ciphertext = pt;
    m.content_nonce.assign(24, 0x01);
    m.wrapped_dek_group.assign(48, 0x02);
    m.group_wrap_nonce.assign(24, 0x03);
    m.wrapped_dek_audit.assign(92, 0x04);
    m.audit_key_version = 1;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, 1, {});
    m.sig_sender = *ed25519_sign(pre, kp.secret_key);
    return m;
  };

  // Muted Charlie cannot send or emit typing indicator while muted.
  const auto muted_send = track_a.send_message(
      make_msg(chat_id, *charlie_id.value, charlie_kp, "blocked while muted", t0 + 1000), t0 + 1000);
  EXPECT_EQ(muted_send.status.code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.can_emit_typing(chat_id, *charlie_id.value, t0 + 1000).code,
            ProtocolErrorCode::Forbidden);

  // Unmute Charlie -> sending and typing succeed again.
  ASSERT_TRUE(track_a.mute_member(chat_id, *bob_id.value, *charlie_id.value, 0, t0 + 2000).ok());
  EXPECT_TRUE(track_a.can_emit_typing(chat_id, *charlie_id.value, t0 + 2100).ok());
  const auto charlie_msg = make_msg(chat_id, *charlie_id.value, charlie_kp, "unmuted hello", t0 + 2200);
  ASSERT_TRUE(track_a.send_message(charlie_msg, t0 + 2200).ok());

  // --- Reactions ---
  ASSERT_TRUE(track_a.toggle_reaction(chat_id, charlie_msg.message_id, *alice_id.value, "\xF0\x9F\x91\x8D", true, t0 + 2300).ok());
  ASSERT_TRUE(track_a.toggle_reaction(chat_id, charlie_msg.message_id, *bob_id.value, "\xF0\x9F\x91\x8D", true, t0 + 2400).ok());
  ASSERT_TRUE(track_a.toggle_reaction(chat_id, charlie_msg.message_id, *bob_id.value, "\xE2\x9D\xA4\xEF\xB8\x8F", true, t0 + 2500).ok());

  {
    const auto synced = track_a.sync_messages(chat_id, *alice_id.value, 0, 20, t0 + 2600);
    ASSERT_TRUE(synced.ok());
    ASSERT_EQ(synced.value->items.size(), 1U);
    ASSERT_EQ(synced.value->items[0].message.reactions.size(), 2U);
    EXPECT_EQ(synced.value->items[0].message.reactions[0].emoji, "\xF0\x9F\x91\x8D");
    EXPECT_EQ(synced.value->items[0].message.reactions[0].principal_ids.size(), 2U);
  }
  // Remove Alice's thumbs-up reaction.
  ASSERT_TRUE(track_a.toggle_reaction(chat_id, charlie_msg.message_id, *alice_id.value, "\xF0\x9F\x91\x8D", false, t0 + 2700).ok());
  {
    const auto synced = track_a.sync_messages(chat_id, *alice_id.value, 0, 20, t0 + 2800);
    ASSERT_TRUE(synced.ok());
    ASSERT_EQ(synced.value->items[0].message.reactions[0].principal_ids.size(), 1U);
    EXPECT_EQ(synced.value->items[0].message.reactions[0].principal_ids[0], *bob_id.value);
  }

  // --- Ownership Transfer ---
  EXPECT_EQ(track_a.transfer_ownership(chat_id, *bob_id.value, *charlie_id.value, t0 + 3000).code,
            ProtocolErrorCode::Forbidden);
  ASSERT_TRUE(track_a.transfer_ownership(chat_id, *alice_id.value, *bob_id.value, t0 + 3100).ok());
  const auto alice_mem = store.find_chat_member(chat_id, *alice_id.value);
  const auto bob_mem = store.find_chat_member(chat_id, *bob_id.value);
  ASSERT_TRUE(alice_mem.ok() && bob_mem.ok());
  EXPECT_EQ(alice_mem.value->role, ChatRole::Admin);
  EXPECT_EQ(bob_mem.value->role, ChatRole::Owner);

  // --- Per-Chat Notification Mute ---
  constexpr int64_t kForever = std::numeric_limits<int64_t>::max();
  ASSERT_TRUE(track_a.set_chat_notifications_mute(chat_id, *charlie_id.value, kForever, t0 + 3200).ok());
  const auto c_chats = track_a.list_chats_for_principal(*charlie_id.value);
  ASSERT_TRUE(c_chats.ok());
  ASSERT_EQ(c_chats.value->size(), 1U);
  EXPECT_EQ((*c_chats.value)[0].membership.notifications_muted_until_ms, kForever);

  // --- User Block ---
  ASSERT_TRUE(track_a.set_user_block(*charlie_id.value, *alice_id.value, true, t0 + 4000).ok());
  const auto blocked = track_a.list_blocked_users(*charlie_id.value);
  ASSERT_TRUE(blocked.ok());
  ASSERT_EQ(blocked.value->size(), 1U);
  EXPECT_EQ((*blocked.value)[0], *alice_id.value);

  // Direct chat creation and group invite must be rejected while blocked.
  EXPECT_EQ(track_a.create_chat_online(*alice_id.value, "direct", "DM", {*charlie_id.value}, t0 + 4100,
                                       nullptr, {}, &grp_keys).status.code,
            ProtocolErrorCode::Forbidden);
  const auto grp2 = track_a.create_chat_online(*alice_id.value, "group", "Room 2", {}, t0 + 4200,
                                               nullptr, {}, &grp_keys);
  ASSERT_TRUE(grp2.ok());
  EXPECT_EQ(track_a.invite_member(grp2.value->chat.chat_id, *alice_id.value, *charlie_id.value,
                                  ChatRole::Member, t0 + 4300, &grp_keys).status.code,
            ProtocolErrorCode::Forbidden);

  // Unblock Charlie -> direct chat succeeds; re-block -> sending in existing direct chat fails.
  ASSERT_TRUE(track_a.set_user_block(*charlie_id.value, *alice_id.value, false, t0 + 4400).ok());
  const auto dm = track_a.create_chat_online(*alice_id.value, "direct", "DM", {*charlie_id.value}, t0 + 4500,
                                             nullptr, {}, &grp_keys);
  ASSERT_TRUE(dm.ok());
  // Renaming a direct chat must be forbidden.
  EXPECT_EQ(track_a.rename_chat(dm.value->chat.chat_id, *alice_id.value, "New DM", t0 + 4550).code,
            ProtocolErrorCode::Forbidden);
  // Slow mode on a direct chat must also be forbidden.
  EXPECT_EQ(track_a.set_chat_slow_mode(dm.value->chat.chat_id, *alice_id.value, 2, t0 + 4560).code,
            ProtocolErrorCode::Forbidden);

  // --- Group Slow Mode (max 2 messages per 60s per normal member; Admins/Owners exempt) ---
  // Regular member Charlie cannot enable slow mode.
  EXPECT_EQ(track_a.set_chat_slow_mode(chat_id, *charlie_id.value, 2, t0 + 5000).code,
            ProtocolErrorCode::Forbidden);
  // Owner Bob enables slow mode = 2 msgs/min.
  ASSERT_TRUE(track_a.set_chat_slow_mode(chat_id, *bob_id.value, 2, t0 + 5010).ok());
  const auto sm_chat = store.find_chat(chat_id);
  ASSERT_TRUE(sm_chat.ok());
  EXPECT_EQ(sm_chat.value->slow_mode_max_msgs_per_min, 2U);

  // Charlie sends 2 messages within 60s -> allowed; 3rd within 60s -> RateLimited.
  const int64_t sm_t0 = t0 + 100'000;
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *charlie_id.value, charlie_kp, "s1", sm_t0), sm_t0).ok());
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *charlie_id.value, charlie_kp, "s2", sm_t0 + 10'000), sm_t0 + 10'000).ok());
  EXPECT_EQ(track_a.send_message(make_msg(chat_id, *charlie_id.value, charlie_kp, "s3", sm_t0 + 20'000), sm_t0 + 20'000).status.code,
            ProtocolErrorCode::RateLimited);
  // Once the 60s sliding window passes sm_t0, Charlie can send again.
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *charlie_id.value, charlie_kp, "s4", sm_t0 + 61'000), sm_t0 + 61'000).ok());
  // Owner Bob is exempt from slow mode and can send 3 messages immediately.
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *bob_id.value, bob_kp, "b1", sm_t0 + 100), sm_t0 + 100).ok());
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *bob_id.value, bob_kp, "b2", sm_t0 + 200), sm_t0 + 200).ok());
  ASSERT_TRUE(track_a.send_message(make_msg(chat_id, *bob_id.value, bob_kp, "b3", sm_t0 + 300), sm_t0 + 300).ok());
  // Disabling slow mode (0) lifts the restriction.
  ASSERT_TRUE(track_a.set_chat_slow_mode(chat_id, *bob_id.value, 0, sm_t0 + 62'000).ok());

  // --- Unified L2 ChatPolicy (L1 ceiling enforcement + runtime enforcement) ---
  // Configure L1: guest_enabled=false, mention_all_daily_limit=3, max_retention_days=90.
  ServerPolicyRecord l1_pol;
  l1_pol.guest_enabled = false;
  l1_pol.guest_ttl_sec = 3600;
  l1_pol.default_retention_days = 30;
  l1_pol.max_retention_days = 90;
  l1_pol.mention_all_daily_limit = 3;
  l1_pol.self_recall_window_sec = 120;
  l1_pol.active_audit_key_version = 1;
  l1_pol.active_tak_pub.fill(0x55);
  l1_pol.updated_at_ms = sm_t0 + 63'000;
  ASSERT_TRUE(store.upsert_policy(l1_pol).ok());

  // 1) L2 cannot exceed L1 ceilings:
  {
    ChatPolicyPatch bad_ret;
    bad_ret.retention_days_override = 120;  // > L1 max 90
    EXPECT_EQ(track_a.update_chat_policy(chat_id, *bob_id.value, bad_ret, sm_t0 + 63'100).status.code,
              ProtocolErrorCode::Forbidden);

    ChatPolicyPatch bad_mall;
    bad_mall.mention_all_daily_limit_override = 5;  // > L1 limit 3
    EXPECT_EQ(track_a.update_chat_policy(chat_id, *bob_id.value, bad_mall, sm_t0 + 63'200).status.code,
              ProtocolErrorCode::Forbidden);

    ChatPolicyPatch bad_guest;
    bad_guest.allow_guests_override = true;  // L1 guest_enabled is false
    EXPECT_EQ(track_a.update_chat_policy(chat_id, *bob_id.value, bad_guest, sm_t0 + 63'300).status.code,
              ProtocolErrorCode::Forbidden);

    ChatPolicyPatch bad_json;
    bad_json.extra_policy_json = "[1,2,3]";  // must be JSON object
    EXPECT_EQ(track_a.update_chat_policy(chat_id, *bob_id.value, bad_json, sm_t0 + 63'400).status.code,
              ProtocolErrorCode::BadFrameHeader);
  }

  // 2) Valid L2 patch: disable @all (0), deny media upload, enable member invite, set extra JSON.
  {
    ChatPolicyPatch ok_patch;
    ok_patch.retention_days_override = 14;
    ok_patch.mention_all_daily_limit_override = 0;
    ok_patch.allow_media_upload = false;
    ok_patch.allow_member_invite = true;
    ok_patch.extra_policy_json = "{\"require_gpg_hint\":true}";
    const auto upd = track_a.update_chat_policy(chat_id, *bob_id.value, ok_patch, sm_t0 + 64'000);
    ASSERT_TRUE(upd.ok()) << upd.status.message;
    EXPECT_EQ(upd.value->retention_days_override, 14U);
    EXPECT_EQ(upd.value->mention_all_daily_limit_override, 0U);
    EXPECT_FALSE(upd.value->allow_media_upload);
    EXPECT_TRUE(upd.value->allow_member_invite);
    EXPECT_EQ(upd.value->extra_policy_json, "{\"require_gpg_hint\":true}");
  }

  // 3) Runtime enforcement: @all disabled by L2 (0), media upload blocked by L2 (false).
  {
    auto mall_msg = make_msg(chat_id, *bob_id.value, bob_kp, "ping all", sm_t0 + 64'100);
    mall_msg.mention_all = true;
    EXPECT_EQ(track_a.send_message(mall_msg, sm_t0 + 64'100).status.code,
              ProtocolErrorCode::Forbidden);

    auto media_msg = make_msg(chat_id, *bob_id.value, bob_kp, "img", sm_t0 + 64'200);
    media_msg.media_sha256_refs = {std::string(64, 'a')};
    {
      const auto pre = canonical_track_a_message_payload(
          media_msg.chat_id, media_msg.message_id, media_msg.sender_id,
          media_msg.sender_device_id, media_msg.epoch, media_msg.created_at_ms,
          media_msg.ciphertext, media_msg.content_nonce, media_msg.wrapped_dek_group,
          media_msg.group_wrap_nonce, media_msg.wrapped_dek_audit,
          media_msg.audit_key_version, media_msg.media_sha256_refs);
      media_msg.sig_sender = *ed25519_sign(pre, bob_kp.secret_key);
    }
    EXPECT_EQ(track_a.send_message(media_msg, sm_t0 + 64'200).status.code,
              ProtocolErrorCode::Forbidden);
  }

  // 4) Runtime enforcement: regular Member Charlie can invite a new user as Member (not Admin),
  //    and guest invites are blocked when L2 allow_guests_override == false even if L1 enables guests.
  {
    const std::string dave_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    TrackAChatService::ClientWrappedEpochKeyMap inv_keys = grp_keys;
    inv_keys[dave_id] = {0x01, 0x02};
    EXPECT_EQ(track_a.invite_member(chat_id, *charlie_id.value, dave_id, ChatRole::Admin,
                                    sm_t0 + 64'300, &inv_keys).status.code,
              ProtocolErrorCode::Forbidden);
    ASSERT_TRUE(track_a.invite_member(chat_id, *charlie_id.value, dave_id, ChatRole::Member,
                                      sm_t0 + 64'400, &inv_keys).ok());

    // Enable L1 guests, but disable guests at L2 -> guest invite MUST be forbidden.
    l1_pol.guest_enabled = true;
    ASSERT_TRUE(store.upsert_policy(l1_pol).ok());
    ChatPolicyPatch deny_g;
    deny_g.allow_guests_override = false;
    ASSERT_TRUE(track_a.update_chat_policy(chat_id, *bob_id.value, deny_g, sm_t0 + 64'500).ok());
    const std::string guest_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
    EXPECT_EQ(track_a.invite_member(chat_id, *bob_id.value, guest_id, ChatRole::Guest,
                                    sm_t0 + 64'600).status.code,
              ProtocolErrorCode::Forbidden);
  }

  ASSERT_TRUE(track_a.set_user_block(*charlie_id.value, *alice_id.value, true, t0 + 4600).ok());
  const auto dm_msg = make_msg(dm.value->chat.chat_id, *alice_id.value, alice_kp, "blocked dm", t0 + 4700);
  EXPECT_EQ(track_a.send_message(dm_msg, t0 + 4700).status.code, ProtocolErrorCode::Forbidden);
}

// ----------------------------------------------------------------------------
// 3. Live TLS 1.3 E2E: RAM-Only Presence, Live Typing Push, Live Reaction Push, & Profile Wire
// ----------------------------------------------------------------------------
TEST(LiveTlsPresenceTypingReactionsAndBlocksE2E, FullDuplexPushAndInvisibleMasking) {
  TempDirGuard tmp("teleneko_social_e2e");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  SqliteTrackAStore store((tmp.dir / "e2e.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
  ServerPolicyRecord pol;
  pol.active_tak_pub.fill(0x55);
  pol.updated_at_ms = now_utc_ms();
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  AuthenticationService auth(store);
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);

  const int64_t t0 = now_utc_ms();
  const auto alice_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();
  auto create_e2e_user = [&](const std::string& uname, const std::string& pass,
                             const Ed25519KeyPair& kp) -> std::string {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pass);
    u.identity_ed25519_pub = kp.public_key;
    u.created_at_ms = t0;
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  };
  const std::string alice_id = create_e2e_user("alice_e2e", "PassA#1234", alice_sign);
  const std::string bob_id = create_e2e_user("bob_e2e", "PassB#1234", bob_sign);

  const TrackAChatService::ClientWrappedEpochKeyMap e2e_keys = {
      {alice_id, {0x01, 0x02}}, {bob_id, {0x01, 0x02}}};
  const auto grp = track_a.create_chat_online(alice_id, "group", "Live Group", {bob_id}, t0,
                                              nullptr, {}, &e2e_keys);
  ASSERT_TRUE(grp.ok());
  const std::string chat_id = grp.value->chat.chat_id;

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread srv_thread([&]() { io_ctx.run(); });

  struct ServerStopGuard {
    TlsFrameGateway& gw;
    asio::io_context& io;
    std::thread& th;
    ~ServerStopGuard() {
      gw.stop();
      io.stop();
      if (th.joinable()) th.join();
    }
  } stop_guard{gateway, io_ctx, srv_thread};

  auto connect_and_login = [&](const std::string& user, const std::string& pass,
                               const Ed25519KeyPair& sk, const X25519KeyPair& dk) {
    ClientSessionConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.tls.ca_bundle_pem_path = pki.ca_cert_pem.string();
    ccfg.tls.verify_peer = true;
    ccfg.heartbeat_interval_sec = 0;
    auto cli = std::make_unique<AsyncClientSession>(ccfg);
    cli->start();
    auto ev_conn = cli->wait_for_event(std::chrono::seconds(5));
    EXPECT_TRUE(ev_conn.has_value() && std::holds_alternative<EvtConnected>(*ev_conn));

    CmdAuthenticateLogin login;
    login.username = user;
    login.password = pass;
    login.device_name = user + "_dev";
    login.device_sign_pub = sk.public_key;
    login.device_dh_pub = dk.public_key;
    const uint16_t rid = cli->submit(login);
    auto resp = wait_for_response(*cli, rid);
    EXPECT_TRUE(resp.has_value());
    return cli;
  };

  auto alice = connect_and_login("alice_e2e", "PassA#1234", alice_sign, alice_dh);
  auto bob = connect_and_login("bob_e2e", "PassB#1234", bob_sign, bob_dh);

  // 1. RAM-only Presence: online -> busy -> invisible (reported as offline!) -> disconnect (offline).
  auto query_bob_presence = [&]() -> std::string {
    teleneko::proto::control::PresenceQueryRequest pq;
    pq.add_user_ids(bob_id);
    std::string w;
    pq.SerializeToString(&w);
    const uint16_t rid = alice->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlPresenceQuery,
        std::vector<uint8_t>(w.begin(), w.end())});
    auto r = wait_for_response(*alice, rid);
    if (!r.has_value()) return "";
    teleneko::proto::control::PresenceQueryResponse pqr;
    EXPECT_TRUE(pqr.ParseFromArray(r->payload.data(), static_cast<int>(r->payload.size())));
    return pqr.items_size() == 1 ? pqr.items(0).status() : "";
  };

  EXPECT_EQ(query_bob_presence(), "online");

  {
    teleneko::proto::control::PresenceUpdateRequest pu;
    pu.set_status("busy");
    std::string w;
    pu.SerializeToString(&w);
    const uint16_t rid = bob->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlPresenceUpdate,
        std::vector<uint8_t>(w.begin(), w.end())});
    ASSERT_TRUE(wait_for_response(*bob, rid).has_value());
    EXPECT_EQ(query_bob_presence(), "busy");
  }
  {
    teleneko::proto::control::PresenceUpdateRequest pu;
    pu.set_status("invisible");
    std::string w;
    pu.SerializeToString(&w);
    const uint16_t rid = bob->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlPresenceUpdate,
        std::vector<uint8_t>(w.begin(), w.end())});
    ASSERT_TRUE(wait_for_response(*bob, rid).has_value());
    EXPECT_EQ(query_bob_presence(), "offline");
  }

  // 2. Live RAM-only Typing Indicator: Alice -> Bob receives EvtServerPushFrame.
  {
    teleneko::proto::track_a::TypingIndicatorEvent ti;
    ti.set_chat_id(chat_id);
    ti.set_is_typing(true);
    std::string w;
    ti.SerializeToString(&w);
    (void)alice->submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackATypingIndicator,
        std::vector<uint8_t>(w.begin(), w.end())});

    bool got_typing = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline && !got_typing) {
      auto ev = bob->wait_for_event(std::chrono::milliseconds(200));
      if (!ev.has_value()) continue;
      if (auto* push = std::get_if<EvtServerPushFrame>(&*ev)) {
        if (push->msg_type == FrameMsgType::TrackATypingIndicator) {
          teleneko::proto::track_a::TypingIndicatorEvent recv;
          ASSERT_TRUE(recv.ParseFromArray(push->payload.data(), static_cast<int>(push->payload.size())));
          EXPECT_EQ(recv.chat_id(), chat_id);
          EXPECT_EQ(recv.sender_id(), alice_id);
          EXPECT_TRUE(recv.is_typing());
          got_typing = true;
        }
      }
    }
    EXPECT_TRUE(got_typing);
  }

  // 3. Live Profile Update (including hosted GPG public key) + Peer Fetch over TLS 1.3.
  {
    teleneko::proto::control::UserProfileUpdateRequest up;
    up.set_display_name("Alice TLS");
    up.set_bio("Encrypted everywhere");
    std::string w;
    up.SerializeToString(&w);
    const uint16_t rid = alice->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlUpdateProfile,
        std::vector<uint8_t>(w.begin(), w.end())});
    auto r = wait_for_response(*alice, rid);
    ASSERT_TRUE(r.has_value());
    teleneko::proto::control::UserProfilePayload prof;
    ASSERT_TRUE(prof.ParseFromArray(r->payload.data(), static_cast<int>(r->payload.size())));
    EXPECT_EQ(prof.display_name(), "Alice TLS");
    EXPECT_EQ(prof.bio(), "Encrypted everywhere");

    // GPG-2: Attempting to inject an unverified GPG key via ControlUpdateProfile must be rejected.
    const std::string test_fpr = "0123456789abcdef0123456789abcdef01234567";
    const std::string test_pub =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        "mQENBFexampleTestKeyBlockDataOnly0000000000000000000000000000000\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n";
    up.set_gpg_key_fingerprint(test_fpr);
    up.set_gpg_public_key_armored(test_pub);
    w.clear();
    up.SerializeToString(&w);
    const uint16_t bad_gpg_rid = alice->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlUpdateProfile,
        std::vector<uint8_t>(w.begin(), w.end())});
    bool saw_forbidden = false;
    const auto err_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < err_deadline) {
      auto ev = alice->wait_for_event(std::chrono::milliseconds(100));
      if (!ev.has_value()) continue;
      if (const auto* perr = std::get_if<EvtProtocolError>(&*ev);
          perr != nullptr && perr->request_id == bad_gpg_rid) {
        EXPECT_EQ(perr->code, ProtocolErrorCode::Forbidden);
        saw_forbidden = true;
        break;
      }
    }
    EXPECT_TRUE(saw_forbidden);

    // Bob fetches Alice's public profile via ControlGetProfile.
    teleneko::proto::control::UserProfileGetRequest gp;
    gp.set_user_id(alice_id);
    std::string gw;
    gp.SerializeToString(&gw);
    const uint16_t grid = bob->submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlGetProfile,
        std::vector<uint8_t>(gw.begin(), gw.end())});
    auto gr = wait_for_response(*bob, grid);
    ASSERT_TRUE(gr.has_value());
    teleneko::proto::control::UserProfilePayload fetched;
    ASSERT_TRUE(fetched.ParseFromArray(gr->payload.data(), static_cast<int>(gr->payload.size())));
    EXPECT_EQ(fetched.display_name(), "Alice TLS");
    EXPECT_EQ(fetched.bio(), "Encrypted everywhere");
    EXPECT_TRUE(fetched.gpg_key_fingerprint().empty());
  }

  bob->stop();
  alice->stop();
}

// ----------------------------------------------------------------------------
// 4. OpenPGP/GPG Message & Announcement Signing, Hosting, & VALIDSIG Parser Tests
// ----------------------------------------------------------------------------
TEST(GpgMessageSigningAndHostingTest, ValidatesCodecHostingAuditAndStatusParser) {
  using teleneko::client::crypto::GpgDetachedSigner;

  const std::string fpr_lower = "aabbccddeeff00112233445566778899aabbccdd";
  const std::string fpr_upper = "AABBCCDDEEFF00112233445566778899AABBCCDD";
  const std::string armored_sig =
      "-----BEGIN PGP SIGNATURE-----\n"
      "iQIzBAABCAAdFiEEexampleDetachedSignaturePayload0000000000000000\n"
      "-----END PGP SIGNATURE-----\n";
  const std::string armored_pub =
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
      "mQINBFexamplePublicKeyPayload0000000000000000000000000000000000\n"
      "-----END PGP PUBLIC KEY BLOCK-----\n";

  // 1. Codec round-trip + canonical signable text attachment-order invariance + forward stripping.
  StructuredMessageContent msg;
  msg.kind = MessageContentKind::Markdown;
  msg.body = "Official group announcement: key rotation scheduled at 02:00 UTC.";
  MediaAttachment a1;
  a1.sha256_hex = std::string(64, '2');
  a1.filename = "b.txt";
  MediaAttachment a2;
  a2.sha256_hex = std::string(64, '1');
  a2.filename = "a.txt";
  msg.attachments = {a1, a2};
  msg.gpg_signature = GpgSignature{fpr_lower, armored_sig};

  StructuredMessageContent msg_swapped = msg;
  msg_swapped.attachments = {a2, a1};
  EXPECT_EQ(MessageContentCodec::canonical_gpg_signable_text(msg),
            MessageContentCodec::canonical_gpg_signable_text(msg_swapped));

  const auto encoded = MessageContentCodec::encode(msg);
  ASSERT_TRUE(encoded.has_value());
  const auto decoded = MessageContentCodec::decode(*encoded);
  ASSERT_TRUE(decoded.has_value());
  ASSERT_TRUE(decoded->gpg_signature.has_value());
  EXPECT_EQ(decoded->gpg_signature->key_fingerprint, fpr_upper);
  EXPECT_EQ(decoded->gpg_signature->armored_signature, armored_sig);

  // Forwarding MUST strip gpg_signature so forwarder never impersonates original signer.
  const auto fwd = MessageContentCodec::build_forwarded_content(*decoded, "Alice", 1000, 2000);
  ASSERT_TRUE(fwd.has_value());
  EXPECT_FALSE(fwd->gpg_signature.has_value());

  // 2. Server-side hosting validation + audit logging.
  TempDirGuard tmp("teleneko_gpg_host");
  SqliteTrackAStore store((tmp.dir / "gpg.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  const int64_t t0 = now_utc_ms();
  const auto kp = Ed25519KeyPair::generate();
  UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = "gpg_alice";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Pass#12345");
  u.identity_ed25519_pub = kp.public_key;
  u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u).ok());

  // GPG-2: Plain profile updates must NOT allow unverified GPG key binding (PoP required).
  EXPECT_EQ(track_a.update_user_profile(u.user_id, "Alice", "", "", fpr_lower, "", t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.update_user_profile(u.user_id, "Alice", "", "", "", armored_pub, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.update_user_profile(u.user_id, "Alice", "", "", "badfpr", armored_pub, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.update_user_profile(u.user_id, "Alice", "", "PGP user", fpr_lower, armored_pub, t0 + 10).status.code,
            ProtocolErrorCode::Forbidden);
  // Updating display_name/bio without GPG fields succeeds and preserves existing GPG binding.
  const auto prof_ok = track_a.update_user_profile(u.user_id, "Alice", "", "PGP user", "", "", t0 + 20);
  ASSERT_TRUE(prof_ok.ok());
  EXPECT_EQ(prof_ok.value->display_name, "Alice");

  // 3. Pure GnuPG --status-fd VALIDSIG parser (primary key & hardware subkey matching).
  const std::string subkey_fpr = "1111222233334444555566667777888899990000";
  const std::string status_subkey =
      "[GNUPG:] NEWSIG\n"
      "[GNUPG:] KEY_CONSIDERED " + fpr_upper + " 0\n"
      "[GNUPG:] SIG_ID abc123 2026-12-29 1798500000\n"
      "[GNUPG:] GOODSIG 5566778899AABBCC Alice <alice@example.com>\n"
      "[GNUPG:] VALIDSIG " + subkey_fpr + " 2026-12-29 1798500000 0 4 0 22 8 00 " + fpr_upper + "\n";
  std::string matched;
  EXPECT_TRUE(GpgDetachedSigner::parse_validsig_status_output(status_subkey, fpr_lower, &matched));
  EXPECT_EQ(matched, fpr_upper);
  EXPECT_TRUE(GpgDetachedSigner::parse_validsig_status_output(status_subkey, subkey_fpr, &matched));
  EXPECT_EQ(matched, subkey_fpr);
  EXPECT_FALSE(GpgDetachedSigner::parse_validsig_status_output(
      status_subkey, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", &matched));
  EXPECT_FALSE(GpgDetachedSigner::parse_validsig_status_output(
      "[GNUPG:] BADSIG 5566778899AABBCC Alice\n", fpr_upper, &matched));

  // 4. Graceful unavailable-gpg fallback when gpg is not installed on host.
  if (!GpgDetachedSigner::is_gpg_available()) {
    const auto vr = GpgDetachedSigner::verify_message_content(*decoded, armored_pub, fpr_upper);
    EXPECT_FALSE(vr.valid);
    EXPECT_FALSE(vr.gpg_available);
  }
}

// ----------------------------------------------------------------------------
// 5. Gateway Hardening E2E: max_connections cap & per-principal message burst rate limit
// ----------------------------------------------------------------------------
TEST(GatewayLimitsAndMessageRateLimitE2E, EnforcesConnectionCapAndReactionBurstLimit) {
  TempDirGuard tmp("teleneko_gw_limits");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  SqliteTrackAStore store((tmp.dir / "gw.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
  ServerPolicyRecord pol;
  pol.active_tak_pub.fill(0x44);
  pol.updated_at_ms = now_utc_ms();
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const auto alice_kp = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string alice_dev = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  UserRecord alice_u;
  alice_u.user_id = alice_id;
  alice_u.username = "gw_alice";
  alice_u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Pass#2026");
  alice_u.identity_ed25519_pub = alice_kp.public_key;
  alice_u.created_at_ms = now_utc_ms();
  ASSERT_TRUE(store.create_user(alice_u).ok());

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);

  const TrackAChatService::ClientWrappedEpochKeyMap rate_keys = {{alice_id, {0x01, 0x02}}};
  const auto grp = track_a.create_chat_online(alice_id, "group", "RateRoom", {}, now_utc_ms(),
                                              nullptr, {}, &rate_keys);
  ASSERT_TRUE(grp.ok());
  const std::string chat_id = grp.value->chat.chat_id;
  TrackAMessageRecord seed_msg;
  seed_msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  seed_msg.chat_id = chat_id;
  seed_msg.sender_id = alice_id;
  seed_msg.epoch = 1;
  seed_msg.created_at_ms = now_utc_ms();
  seed_msg.ciphertext = {1, 2, 3, 4};
  seed_msg.content_nonce.assign(24, 0x11);
  seed_msg.wrapped_dek_group.assign(48, 0x22);
  seed_msg.group_wrap_nonce.assign(24, 0x33);
  seed_msg.wrapped_dek_audit.assign(92, 0x44);
  seed_msg.audit_key_version = 1;
  {
    const auto pre = canonical_track_a_message_payload(
        seed_msg.chat_id, seed_msg.message_id, seed_msg.sender_id, seed_msg.sender_device_id,
        seed_msg.epoch, seed_msg.created_at_ms, seed_msg.ciphertext, seed_msg.content_nonce,
        seed_msg.wrapped_dek_group, seed_msg.group_wrap_nonce, seed_msg.wrapped_dek_audit,
        seed_msg.audit_key_version, seed_msg.media_sha256_refs);
    seed_msg.sig_sender = *ed25519_sign(pre, alice_kp.secret_key);
  }
  ASSERT_TRUE(track_a.send_message(seed_msg, now_utc_ms()).ok());

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  gcfg.max_connections = 1;
  gcfg.max_messages_per_minute = 2;

  TlsFrameGateway gw(io_ctx, gcfg, store, auth_svc, track_a, track_b, router);
  const uint16_t port = gw.bound_port();
  gw.start();
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  struct StopGuard {
    TlsFrameGateway& g;
    asio::io_context& io;
    std::thread& th;
    ~StopGuard() {
      g.stop();
      io.stop();
      if (th.joinable()) th.join();
    }
  } stop_guard{gw, io_ctx, srv_thread};

  // 1. First client connects & logs in cleanly.
  ClientSessionConfig ccfg;
  ccfg.host = "127.0.0.1";
  ccfg.port = port;
  ccfg.tls.ca_bundle_pem_path = pki.ca_cert_pem.string();
  ccfg.tls.verify_peer = true;
  ccfg.heartbeat_interval_sec = 0;
  AsyncClientSession c1(ccfg);
  c1.start();
  auto ev_conn = c1.wait_for_event(std::chrono::seconds(5));
  ASSERT_TRUE(ev_conn.has_value() && std::holds_alternative<EvtConnected>(*ev_conn));

  CmdAuthenticateLogin login;
  login.username = "gw_alice";
  login.password = "Pass#2026";
  login.device_name = "dev1";
  login.device_sign_pub = alice_kp.public_key;
  login.device_dh_pub = alice_dh.public_key;
  const uint16_t login_rid = c1.submit(login);
  ASSERT_TRUE(wait_for_response(c1, login_rid).has_value());
  EXPECT_EQ(gw.active_connection_count(), 1U);

  // 2. Second concurrent connection MUST be rejected because max_connections == 1.
  {
    teleneko::client::network::TlsBinaryClient c2(ccfg.tls);
    std::string err;
    EXPECT_FALSE(c2.connect("127.0.0.1", port, &err));
  }

  // 3. Per-principal message/reaction burst limit (max_messages_per_minute == 2):
  //    First 2 TrackAToggleReaction frames succeed; 3rd emits EvtProtocolError(RateLimited).
  for (int i = 1; i <= 3; ++i) {
    teleneko::proto::track_a::ToggleReactionRequest rreq;
    rreq.set_chat_id(chat_id);
    rreq.set_message_id(seed_msg.message_id);
    rreq.set_emoji("🔥");
    rreq.set_add((i % 2) == 1);
    std::string w;
    rreq.SerializeToString(&w);
    const uint16_t rid = c1.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackAToggleReaction,
        std::vector<uint8_t>(w.begin(), w.end())});
    if (i <= 2) {
      auto resp = wait_for_response(c1, rid);
      ASSERT_TRUE(resp.has_value());
      EXPECT_EQ(resp->msg_type, FrameMsgType::TrackAToggleReaction);
    } else {
      bool got_rate_limited = false;
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
      while (std::chrono::steady_clock::now() < deadline) {
        auto ev = c1.wait_for_event(std::chrono::milliseconds(200));
        if (!ev.has_value()) continue;
        if (auto* pe = std::get_if<EvtProtocolError>(&*ev)) {
          EXPECT_EQ(pe->request_id, rid);
          EXPECT_EQ(pe->code, ProtocolErrorCode::RateLimited);
          EXPECT_EQ(pe->correlation_id, std::to_string(rid));
          got_rate_limited = true;
          break;
        }
      }
      EXPECT_TRUE(got_rate_limited);
    }
  }

  c1.stop();
}

TEST(Batch1BoundaryTests, BD10AndBD7FiveTierRbacMatrixSingleOwnerAndRecallCleanup) {
  TempDirGuard tmp("teleneko_bd10_bd7");
  SqliteTrackAStore store((tmp.dir / "track_a.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const auto tak_kp = X25519KeyPair::generate();
  const int64_t t0 = 1'760'500'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = true;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 90;
  pol.max_retention_days = 365;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  AuthenticationService auth(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  auto make_user = [&](const std::string& uname) {
    auto kp = Ed25519KeyPair::generate();
    const auto dh = X25519KeyPair::generate();
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Pass#2026");
    u.identity_ed25519_pub = kp.public_key;
    u.status = "active";
    u.created_at_ms = t0;
    EXPECT_TRUE(store.create_user(u).ok());
    const auto res = auth.authenticate_user(uname, "Pass#2026", "", "", "dev",
                                            kp.public_key, dh.public_key, t0);
    EXPECT_TRUE(res.ok());
    return std::tuple<std::string, std::string, Ed25519KeyPair>(
        u.user_id, res.value->device_id, std::move(kp));
  };

  const auto [owner_id, owner_dev, owner_kp] = make_user("b1_owner");
  const auto [admin1_id, admin1_dev, admin1_kp] = make_user("b1_admin1");
  const auto [admin2_id, admin2_dev, admin2_kp] = make_user("b1_admin2");
  const auto [mod1_id, mod1_dev, mod1_kp] = make_user("b1_mod1");
  const auto [mod2_id, mod2_dev, mod2_kp] = make_user("b1_mod2");
  const auto [mem_id, mem_dev, mem_kp] = make_user("b1_member");
  const auto [custom_id, custom_dev, custom_kp] = make_user("b1_custom");

  const TrackAChatService::ClientWrappedEpochKeyMap rbac_keys = {
      {owner_id, {0x01, 0x02}},  {admin1_id, {0x01, 0x02}}, {admin2_id, {0x01, 0x02}},
      {mod1_id, {0x01, 0x02}},   {mod2_id, {0x01, 0x02}},   {mem_id, {0x01, 0x02}},
      {custom_id, {0x01, 0x02}},
  };
  const auto grp = track_a.create_chat_online(
      owner_id, "group", "RBAC Matrix Room",
      {admin1_id, admin2_id, mod1_id, mod2_id, mem_id, custom_id}, t0,
      nullptr, {}, &rbac_keys);
  ASSERT_TRUE(grp.ok());
  const std::string cid = grp.value->chat.chat_id;

  ASSERT_TRUE(track_a.set_member_role(cid, owner_id, admin1_id, ChatRole::Admin, t0).ok());
  ASSERT_TRUE(track_a.set_member_role(cid, owner_id, admin2_id, ChatRole::Admin, t0).ok());
  ASSERT_TRUE(track_a.set_member_role(cid, owner_id, mod1_id, ChatRole::Moderator, t0).ok());
  ASSERT_TRUE(track_a.set_member_role(cid, owner_id, mod2_id, ChatRole::Moderator, t0).ok());

  // 1. Single-Owner invariant: set_member_role & invite_member NEVER create a 2nd Owner.
  EXPECT_EQ(track_a.set_member_role(cid, owner_id, admin1_id, ChatRole::Owner, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.invite_member(cid, owner_id, mem_id, ChatRole::Owner, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.leave_chat_and_rotate_epoch(cid, owner_id, t0).status.code,
            ProtocolErrorCode::Forbidden);

  // 2. Dedicated permission bits (zero cross-borrowing):
  // 2a. Custom member holding ONLY UpdateAnnouncement cannot rename or change slow_mode/retention.
  {
    ChatMemberRecord cm;
    cm.chat_id = cid;
    cm.principal_id = custom_id;
    cm.role = ChatRole::Member;
    cm.permission_mask =
        to_mask(PermissionBit::SendMessage) | to_mask(PermissionBit::UpdateAnnouncement);
    cm.joined_epoch = 1;
    cm.join_state = "active";
    cm.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_chat_member(cm).ok());

    EXPECT_TRUE(track_a.set_announcement(cid, custom_id, "", {1, 2, 3}, {}, t0).ok());
    EXPECT_EQ(track_a.rename_chat(cid, custom_id, "Hijacked Title", t0).code,
              ProtocolErrorCode::Forbidden);
    EXPECT_EQ(track_a.set_chat_slow_mode(cid, custom_id, 5, t0).code,
              ProtocolErrorCode::Forbidden);
    ChatPolicyPatch p_slow;
    p_slow.slow_mode_max_msgs_per_min = 5;
    EXPECT_EQ(track_a.update_chat_policy(cid, custom_id, p_slow, t0).status.code,
              ProtocolErrorCode::Forbidden);
    ChatPolicyPatch p_ret;
    p_ret.retention_days_override = 30;
    EXPECT_EQ(track_a.update_chat_policy(cid, custom_id, p_ret, t0).status.code,
              ProtocolErrorCode::Forbidden);
    // Missing UploadMedia bit blocks media upload authorization.
    EXPECT_EQ(track_a.authorize_media_upload(cid, custom_id, t0).status.code,
              ProtocolErrorCode::Forbidden);
  }
  // 2b. Custom member holding ONLY ManageRetentionOverride can edit retention but NOT slow_mode.
  {
    ChatMemberRecord cm;
    cm.chat_id = cid;
    cm.principal_id = custom_id;
    cm.role = ChatRole::Member;
    cm.permission_mask =
        to_mask(PermissionBit::SendMessage) | to_mask(PermissionBit::ManageRetentionOverride);
    cm.joined_epoch = 1;
    cm.join_state = "active";
    cm.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_chat_member(cm).ok());

    ChatPolicyPatch p_ret;
    p_ret.retention_days_override = 30;
    EXPECT_TRUE(track_a.update_chat_policy(cid, custom_id, p_ret, t0).ok());
    ChatPolicyPatch p_slow;
    p_slow.slow_mode_max_msgs_per_min = 5;
    EXPECT_EQ(track_a.update_chat_policy(cid, custom_id, p_slow, t0).status.code,
              ProtocolErrorCode::Forbidden);
  }
  // 2c. Custom member holding ONLY MuteMembers (no KickMembers) can mute lower-rank but NOT kick.
  {
    ChatMemberRecord cm;
    cm.chat_id = cid;
    cm.principal_id = custom_id;
    cm.role = ChatRole::Moderator;
    cm.permission_mask =
        to_mask(PermissionBit::SendMessage) | to_mask(PermissionBit::MuteMembers);
    cm.joined_epoch = 1;
    cm.join_state = "active";
    cm.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_chat_member(cm).ok());

    EXPECT_TRUE(track_a.mute_member(cid, custom_id, mem_id, t0 + 5000, t0).ok());
    EXPECT_TRUE(track_a.mute_member(cid, custom_id, mem_id, 0, t0 + 1).ok());
    EXPECT_EQ(track_a.kick_member_and_rotate_epoch(cid, custom_id, mem_id, t0 + 2).status.code,
              ProtocolErrorCode::Forbidden);
  }

  // 3. Moderator vs Admin vs Owner matrix & strict role-rank hierarchy (BD-7 & BD-10).
  EXPECT_EQ(track_a.set_announcement(cid, mod1_id, "", {9}, {}, t0).code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.rename_chat(cid, mod1_id, "ModTitle", t0).code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.invite_member(cid, mod1_id, mem_id, ChatRole::Member, t0).status.code,
            ProtocolErrorCode::Forbidden);
  ChatPolicyPatch p_mod;
  p_mod.slow_mode_max_msgs_per_min = 2;
  EXPECT_EQ(track_a.update_chat_policy(cid, mod1_id, p_mod, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.set_member_role(cid, mod1_id, mem_id, ChatRole::Moderator, t0).status.code,
            ProtocolErrorCode::Forbidden);

  // Admin cannot manage roles or transfer ownership.
  EXPECT_EQ(track_a.set_member_role(cid, admin1_id, mem_id, ChatRole::Moderator, t0).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.transfer_ownership(cid, admin1_id, mem_id, t0).code,
            ProtocolErrorCode::Forbidden);

  // Helper to send a signed Track A message on the current epoch.
  const auto cur_chat = store.find_chat(cid);
  ASSERT_TRUE(cur_chat.ok());
  const uint64_t ep = cur_chat.value->current_epoch;
  auto send_signed = [&](const std::string& sid, const std::string& sdev,
                         const Ed25519KeyPair& kp, const std::string& body, int64_t ts) {
    StructuredMessageContent sc;
    sc.body = body;
    const auto pt = *MessageContentCodec::encode(sc);
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = cid;
    m.sender_id = sid;
    m.sender_device_id = sdev;
    m.epoch = ep;
    m.created_at_ms = ts;
    m.ciphertext = pt;
    m.content_nonce.assign(24, 0x01);
    m.wrapped_dek_group.assign(48, 0x02);
    m.group_wrap_nonce.assign(24, 0x03);
    m.wrapped_dek_audit.assign(92, 0x04);
    m.audit_key_version = 1;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, 1, {});
    m.sig_sender = *ed25519_sign(pre, kp.secret_key);
    const auto st = track_a.send_message(m, ts);
    EXPECT_TRUE(st.ok()) << st.status.message;
    return m.message_id;
  };

  const std::string owner_msg = send_signed(owner_id, owner_dev, owner_kp, "owner msg", t0 + 10);
  const std::string admin1_msg = send_signed(admin1_id, admin1_dev, admin1_kp, "admin1 msg", t0 + 20);
  const std::string mod1_msg = send_signed(mod1_id, mod1_dev, mod1_kp, "mod1 msg", t0 + 30);
  const std::string mem_msg = send_signed(mem_id, mem_dev, mem_kp, "member msg", t0 + 40);

  // Moderator cannot mute/kick/recall peer Moderator, Admin, or Owner.
  EXPECT_EQ(track_a.mute_member(cid, mod1_id, mod2_id, t0 + 5000, t0 + 50).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.mute_member(cid, mod1_id, admin1_id, t0 + 5000, t0 + 50).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.mute_member(cid, mod1_id, owner_id, t0 + 5000, t0 + 50).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.recall_message(cid, mod2_id.empty() ? mod1_msg : admin1_msg, mod1_id, 1, t0 + 50).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.recall_message(cid, owner_msg, mod1_id, 1, t0 + 50).status.code,
            ProtocolErrorCode::Forbidden);
  // Moderator CAN recall Member's message.
  ASSERT_TRUE(track_a.toggle_pin(cid, owner_id, mem_msg, true, t0 + 45).ok());
  const auto pins_before = store.list_pinned_message_ids(cid);
  ASSERT_TRUE(pins_before.ok());
  ASSERT_EQ(pins_before.value->size(), 1U);
  EXPECT_EQ((*pins_before.value)[0], mem_msg);

  ASSERT_TRUE(track_a.recall_message(cid, mem_msg, mod1_id, 1, t0 + 55).ok());
  // BD-7: Recall atomically unpins and freezes further pin/reaction attempts as Forbidden.
  const auto pins_after = store.list_pinned_message_ids(cid);
  ASSERT_TRUE(pins_after.ok());
  EXPECT_TRUE(pins_after.value->empty());
  EXPECT_EQ(track_a.toggle_pin(cid, owner_id, mem_msg, true, t0 + 60).code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.toggle_reaction(cid, mem_msg, owner_id, "👍", true, t0 + 61).code,
            ProtocolErrorCode::Forbidden);

  // Admin cannot mute/kick/recall peer Admin or Owner, CAN recall Moderator.
  EXPECT_EQ(track_a.mute_member(cid, admin1_id, admin2_id, t0 + 5000, t0 + 70).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.recall_message(cid, owner_msg, admin1_id, 1, t0 + 70).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(track_a.recall_message(cid, admin1_msg, admin2_id, 1, t0 + 70).status.code,
            ProtocolErrorCode::Forbidden);
  ASSERT_TRUE(track_a.recall_message(cid, mod1_msg, admin1_id, 1, t0 + 75).ok());

  // Owner CAN mute/recall Admin.
  ASSERT_TRUE(track_a.mute_member(cid, owner_id, admin1_id, t0 + 60000, t0 + 80).ok());
  ASSERT_TRUE(track_a.recall_message(cid, admin1_msg, owner_id, 1, t0 + 85).ok());

  // Transfer ownership -> exactly 1 Owner (admin2), old owner becomes Admin and CAN now leave.
  ASSERT_TRUE(track_a.transfer_ownership(cid, owner_id, admin2_id, t0 + 90).ok());
  const auto members_after_tx = store.list_active_chat_members(cid);
  ASSERT_TRUE(members_after_tx.ok());
  size_t owner_count = 0;
  for (const auto& m : *members_after_tx.value) {
    if (m.role == ChatRole::Owner) {
      ++owner_count;
    }
    if (m.principal_id == owner_id) {
      EXPECT_EQ(m.role, ChatRole::Admin);
    }
    if (m.principal_id == admin2_id) {
      EXPECT_EQ(m.role, ChatRole::Owner);
    }
  }
  EXPECT_EQ(owner_count, 1U);
  EXPECT_TRUE(track_a.leave_chat_and_rotate_epoch(cid, owner_id, t0 + 95).ok());
}

TEST(Batch1BoundaryTests, BD5JoinedEpochHistoryMediaCutoffAndPendingRejection) {
  TempDirGuard tmp("teleneko_bd5");
  SqliteTrackAStore store((tmp.dir / "track_a.db").string());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const auto tak_kp = X25519KeyPair::generate();
  const int64_t t0 = 1'760'600'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = true;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 90;
  pol.max_retention_days = 365;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  AuthenticationService auth(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  CasMediaStorage cas(tmp.dir / "media", store);

  auto make_user = [&](const std::string& uname) {
    auto kp = Ed25519KeyPair::generate();
    const auto dh = X25519KeyPair::generate();
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Pass#2026");
    u.identity_ed25519_pub = kp.public_key;
    u.status = "active";
    u.created_at_ms = t0;
    EXPECT_TRUE(store.create_user(u).ok());
    const auto res = auth.authenticate_user(uname, "Pass#2026", "", "", "dev",
                                            kp.public_key, dh.public_key, t0);
    EXPECT_TRUE(res.ok());
    return std::tuple<std::string, std::string, Ed25519KeyPair>(
        u.user_id, res.value->device_id, std::move(kp));
  };

  const auto alice = make_user("bd5_alice");
  const auto& alice_id = std::get<0>(alice);
  const auto& alice_dev = std::get<1>(alice);
  const auto& alice_kp = std::get<2>(alice);
  const auto [bob_id, bob_dev, bob_kp] = make_user("bd5_bob");
  const auto [carol_id, carol_dev, carol_kp] = make_user("bd5_carol");

  const TrackAChatService::ClientWrappedEpochKeyMap bd5_keys = {
      {alice_id, {0x01, 0x02}}, {bob_id, {0x01, 0x02}}};
  const auto grp = track_a.create_chat_online(alice_id, "group", "Epoch Cutoff Room", {}, t0,
                                              nullptr, {}, &bd5_keys);
  ASSERT_TRUE(grp.ok());
  const std::string cid = grp.value->chat.chat_id;

  // 1. Dead `pending` join_state MUST be rejected at storage layer.
  {
    ChatMemberRecord pending_rec;
    pending_rec.chat_id = cid;
    pending_rec.principal_id = bob_id;
    pending_rec.role = ChatRole::Member;
    pending_rec.permission_mask = default_permission_mask(ChatRole::Member);
    pending_rec.joined_epoch = 1;
    pending_rec.join_state = "pending";
    pending_rec.updated_at_ms = t0;
    EXPECT_EQ(store.upsert_chat_member(pending_rec).code, ProtocolErrorCode::InvalidIdentifier);
  }

  auto post_msg = [&](const std::string& target_cid, uint64_t epoch, int64_t ts,
                      const std::vector<std::string>& media_refs) {
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = target_cid;
    m.sender_id = alice_id;
    m.sender_device_id = alice_dev;
    m.epoch = epoch;
    m.created_at_ms = ts;
    m.ciphertext = {'m', 's', 'g'};
    m.content_nonce.assign(24, 0x01);
    m.wrapped_dek_group.assign(48, 0x02);
    m.group_wrap_nonce.assign(24, 0x03);
    m.wrapped_dek_audit.assign(92, 0x04);
    m.audit_key_version = 1;
    m.media_sha256_refs = media_refs;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, 1, media_refs);
    m.sig_sender = *ed25519_sign(pre, alice_kp.secret_key);
    ASSERT_TRUE(track_a.send_message(m, ts).ok());
  };

  // 2. Epoch 1: Alice sends 5 messages, including one with CAS media blob sha_e1.
  const std::vector<uint8_t> blob1{'e', 'p', 'o', 'c', 'h', '1', 'b', 'l', 'o', 'b'};
  const auto b1 = cas.store_encrypted_blob(blob1, "application/octet-stream", t0 + 10);
  ASSERT_TRUE(b1.ok());
  post_msg(cid, 1, t0 + 10, {b1.value->sha256_hex});
  for (int i = 1; i < 5; ++i) {
    post_msg(cid, 1, t0 + 10 + i, {});
  }

  // 3. Invite Bob -> epoch rotates to 2, Bob's DB joined_epoch == 2.
  const auto inv =
      track_a.invite_member(cid, alice_id, bob_id, ChatRole::Member, t0 + 100, &bd5_keys);
  ASSERT_TRUE(inv.ok());
  const auto bob_rec = store.find_chat_member(cid, bob_id);
  ASSERT_TRUE(bob_rec.ok());
  EXPECT_EQ(bob_rec.value->joined_epoch, 2U);

  // 4. Epoch 2: Alice sends 3 messages, including one with CAS media blob sha_e2.
  const std::vector<uint8_t> blob2{'e', 'p', 'o', 'c', 'h', '2', 'b', 'l', 'o', 'b'};
  const auto b2 = cas.store_encrypted_blob(blob2, "application/octet-stream", t0 + 200);
  ASSERT_TRUE(b2.ok());
  post_msg(cid, 2, t0 + 200, {b2.value->sha256_hex});
  post_msg(cid, 2, t0 + 201, {});
  post_msg(cid, 2, t0 + 202, {});

  // 5. Bob syncs forward (after=0) & reverse (before=UINT64_MAX): strictly sees ONLY the 3 epoch-2 msgs.
  const auto fwd = track_a.sync_messages(cid, bob_id, 0, 50, t0 + 300);
  ASSERT_TRUE(fwd.ok());
  ASSERT_EQ(fwd.value->items.size(), 3U);
  for (const auto& item : fwd.value->items) {
    EXPECT_GE(item.message.epoch, 2U);
  }
  const auto rev = track_a.sync_messages(
      cid, bob_id, 0, 50, t0 + 300, std::numeric_limits<uint64_t>::max());
  ASSERT_TRUE(rev.ok());
  ASSERT_EQ(rev.value->items.size(), 3U);
  for (const auto& item : rev.value->items) {
    EXPECT_GE(item.message.epoch, 2U);
  }

  // 6. Bob CANNOT download epoch-1 media (Forbidden), CAN download epoch-2 media (Ok).
  uint64_t bob_min_ep = 0;
  const auto bob_cutoff = track_a.authorize_active_member_and_cutoff(
      cid, bob_id, t0 + 300, &bob_min_ep);
  ASSERT_TRUE(bob_cutoff.ok());
  EXPECT_EQ(bob_min_ep, 2U);
  EXPECT_EQ(cas.load_authorized_blob(cid, b1.value->sha256_hex, *bob_cutoff.value, bob_min_ep)
                .status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_TRUE(
      cas.load_authorized_blob(cid, b2.value->sha256_hex, *bob_cutoff.value, bob_min_ep).ok());

  // 7. Public channel with explicit allow_history_for_new_members=true allows epoch-1 sync.
  const auto pub = track_a.create_chat_online(alice_id, "public_channel", "Open Archive", {}, t0 + 400);
  ASSERT_TRUE(pub.ok());
  const std::string pub_id = pub.value->chat.chat_id;
  ChatPolicyPatch allow_hist;
  allow_hist.extra_policy_json = R"({"allow_history_for_new_members":true})";
  ASSERT_TRUE(track_a.update_chat_policy(pub_id, alice_id, allow_hist, t0 + 410).ok());
  post_msg(pub_id, 1, t0 + 420, {});
  ASSERT_TRUE(track_a.join_public_chat(pub_id, carol_id, false, t0 + 430).ok());
  const auto carol_sync = track_a.sync_messages(pub_id, carol_id, 0, 50, t0 + 440);
  ASSERT_TRUE(carol_sync.ok());
  ASSERT_EQ(carol_sync.value->items.size(), 1U);
  EXPECT_EQ(carol_sync.value->items[0].message.epoch, 1U);
}

}  // namespace
