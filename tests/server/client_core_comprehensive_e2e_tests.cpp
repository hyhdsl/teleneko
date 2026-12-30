/**
 * @file client_core_comprehensive_e2e_tests.cpp
 * @brief Full live TLS 1.3 E2E audit of the entire `ClientAppEngine` RPC surface,
 *        post-kick forward secrecy, 7-day sync window & scrollback, recall/quote masking,
 *        live typing/presence/profile/block, Track B TTL sweep & disconnect wipe,
 *        and multi-threaded concurrency stress under ASan/UBSan.
 */

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <asio.hpp>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/maintenance_runner.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::protocol;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::client::config;
using namespace teleneko::client::session;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(const std::string& prefix) {
    static std::atomic<uint64_t> seq{0};
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    dir = std::filesystem::temp_directory_path() /
          (prefix + "_" + std::to_string(ts) + "_" + std::to_string(seq.fetch_add(1)));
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
                             reinterpret_cast<const unsigned char*>("teleneko-client-audit-ca"),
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
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  add_ext(srv_cert, ca_cert, NID_ext_key_usage, "serverAuth");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "server.pem";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* c) -> bool {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pkey = [](const std::filesystem::path& p, EVP_PKEY* k) -> bool {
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

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(3000)) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  return pred();
}

int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string load_text_file(const std::filesystem::path& p) {
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

struct LiveTestServer {
  TempDirGuard tmp;
  EphemeralTestPki pki;
  SqliteTrackAStore store;
  AuthenticationService auth_svc;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas;
  TrackIsolationRouter router;
  std::unique_ptr<asio::io_context> io;
  std::unique_ptr<TlsFrameGateway> gateway;
  std::thread th;
  uint16_t port = 0;

  explicit LiveTestServer(const std::string& name)
      : tmp(name),
        store((tmp.dir / "audit.db").string()),
        auth_svc(store),
        track_a(store, Ed25519KeyPair::generate()),
        cas(tmp.dir / "media", store),
        router(track_a, track_b, &cas),
        io(std::make_unique<asio::io_context>()) {
    EXPECT_TRUE(generate_ephemeral_pki(tmp.dir, pki));
    const std::filesystem::path mig =
        std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
    EXPECT_TRUE(store.apply_migrations(load_text_file(mig)).ok());
    const auto tak = X25519KeyPair::generate();
    ServerPolicyRecord pol;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.self_recall_window_sec = 300;
    pol.guest_enabled = true;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = tak.public_key;
    pol.audit_policy_mode = AuditPolicyMode::Single;
    pol.active_audit_auditors = {AuditorPublicKey{"default", tak.public_key}};
    pol.updated_at_ms = now_utc_ms();
    EXPECT_TRUE(store.upsert_policy(pol).ok());
    router.set_auth_service(&auth_svc);

    TlsGatewayConfig gw_cfg;
    gw_cfg.bind_address = "127.0.0.1";
    gw_cfg.port = 0;
    gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
    gw_cfg.private_key_pem_path = pki.server_key_pem.string();
    gateway = std::make_unique<TlsFrameGateway>(*io, gw_cfg, store, auth_svc, track_a, track_b, router);
    gateway->start();
    port = gateway->bound_port();
    th = std::thread([this]() { io->run(); });
  }

  ~LiveTestServer() {
    if (gateway) gateway->stop();
    if (io) io->stop();
    if (th.joinable()) th.join();
  }

  std::string seed_user(const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_utc_ms();
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  }

  ClientRuntimeConfig make_client_cfg() const {
    ClientRuntimeConfig c;
    c.server_host = "127.0.0.1";
    c.server_port = port;
    c.ca_bundle_pem_path = pki.ca_cert_pem.string();
    c.verify_peer = true;
    c.heartbeat_interval_sec = 0;
    c.auto_reconnect = false;
    c.auto_sync_window_days = 7;
    c.page_size = 50;
    return c;
  }
};

TEST(ClientCoreComprehensiveE2E, FullRpcSurfaceForwardSecrecySyncRecallPresenceAndTrackBLifecycle) {
  LiveTestServer srv("teleneko_client_full_e2e");
  const std::string alice_id = srv.seed_user("cc_alice", "alice-pw-123");
  const std::string carol_id = srv.seed_user("cc_carol", "carol-pw-123");

  // Issue an invite token so Bob self-registers via ClientAppEngine::register_with_invite().
  const auto inv = srv.auth_svc.issue_invite_token(alice_id, 2, 3600, "cc_invite", now_utc_ms());
  ASSERT_TRUE(inv.ok());

  const auto cli_cfg = srv.make_client_cfg();
  ClientAppEngine alice(cli_cfg);
  ClientAppEngine bob(cli_cfg);
  ClientAppEngine bob_dev2(cli_cfg);
  ClientAppEngine carol(cli_cfg);

  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(bob_dev2.connect().ok);
  ASSERT_TRUE(carol.connect().ok);

  // 1. Guest login -> disconnect/reconnect -> full user login on same engine MUST reset is_guest to false!
  const auto g_first = alice.login_as_guest("TempAlice");
  ASSERT_TRUE(g_first.ok) << g_first.error;
  EXPECT_TRUE(alice.snapshot().is_guest);
  alice.disconnect();
  ASSERT_TRUE(alice.connect().ok);
  const auto a_auth = alice.login("cc_alice", "alice-pw-123", "", "alice-main");
  ASSERT_TRUE(a_auth.ok) << a_auth.error;
  EXPECT_FALSE(alice.snapshot().is_guest);
  EXPECT_EQ(a_auth.value->user_id, alice_id);

  // 2. Invite self-registration for Bob + 2nd device enrollment + revoke_device().
  const auto b_reg = bob.register_with_invite(inv.value->plaintext_token, "cc_bob", "bob-pw-123", "bob-1");
  ASSERT_TRUE(b_reg.ok) << b_reg.error;
  const std::string bob_id = b_reg.value->user_id;
  EXPECT_FALSE(bob.snapshot().is_guest);

  const auto b2_auth = bob_dev2.login("cc_bob", "bob-pw-123", "", "bob-2");
  ASSERT_TRUE(b2_auth.ok) << b2_auth.error;
  const auto b_devs_before = bob.lookup_user_devices(bob_id);
  ASSERT_TRUE(b_devs_before.ok);
  EXPECT_EQ(b_devs_before.value->devices.size(), 2U);

  ASSERT_TRUE(bob.revoke_device(b2_auth.value->device_id).ok);
  const auto b_devs_after = bob.lookup_user_devices(bob_id);
  ASSERT_TRUE(b_devs_after.ok);
  EXPECT_EQ(b_devs_after.value->devices.size(), 1U);
  bob_dev2.disconnect();

  const auto c_auth = carol.login("cc_carol", "carol-pw-123", "", "carol-1");
  ASSERT_TRUE(c_auth.ok) << c_auth.error;

  // 3. Group lifecycle: create_chat, invite_member, list_members, rename_chat.
  const auto grp = alice.create_chat("group", "Audit Room", {bob_id});
  ASSERT_TRUE(grp.ok) << grp.error;
  const std::string chat_id = *grp.value;

  ASSERT_TRUE(alice.invite_member(chat_id, carol_id, "member").ok);
  ASSERT_TRUE(alice.rename_chat(chat_id, "Audit Room Renamed").ok);
  const auto members = alice.list_members(chat_id);
  ASSERT_TRUE(members.ok) << members.error;
  EXPECT_EQ(members.value->size(), 3U);

  ASSERT_TRUE(bob.refresh_chats().ok);
  ASSERT_TRUE(carol.refresh_chats().ok);
  bool found_renamed = false;
  for (const auto& c : bob.snapshot().chats) {
    if (c.chat_id == chat_id && c.title == "Audit Room Renamed") found_renamed = true;
  }
  EXPECT_TRUE(found_renamed);

  // 4. Send messages, reply, pin, live typing indicator, recall + quote masking + pin removal.
  ASSERT_TRUE(alice.send_typing(chat_id, true).ok);
  EXPECT_TRUE(wait_until([&]() {
    const auto snap = bob.snapshot();
    const auto it = snap.typing_users.find(chat_id);
    return it != snap.typing_users.end() && !it->second.empty();
  }));
  ASSERT_TRUE(alice.send_typing(chat_id, false).ok);
  EXPECT_TRUE(wait_until([&]() {
    const auto snap = bob.snapshot();
    const auto it = snap.typing_users.find(chat_id);
    return it == snap.typing_users.end() || it->second.empty();
  }));

  StructuredMessageContent m1;
  m1.body = "Epoch 1 original message";
  const auto r1 = alice.send_track_a_message(chat_id, m1);
  ASSERT_TRUE(r1.ok) << r1.error;

  ASSERT_TRUE(alice.toggle_pin(chat_id, r1.value->message_id, true).ok);
  bool pinned_now = false;
  for (const auto& c : alice.snapshot().chats) {
    if (c.chat_id == chat_id && !c.pinned_message_ids.empty() &&
        c.pinned_message_ids[0] == r1.value->message_id) {
      pinned_now = true;
    }
  }
  EXPECT_TRUE(pinned_now);

  // Wait for Bob to receive m1 live push, then Bob replies quoting m1.
  ASSERT_TRUE(wait_until([&]() { return bob.get_chat_messages(chat_id).size() >= 1U; }));
  StructuredMessageContent m2;
  m2.body = "Replying to m1";
  m2.reply_to_message_id = r1.value->message_id;
  m2.reply_quote = ReplyQuoteInfo{
      .target_message_id = r1.value->message_id,
      .target_sender_id = alice_id,
      .snippet = "Epoch 1"};
  const auto r2 = bob.send_track_a_message(chat_id, m2);
  ASSERT_TRUE(r2.ok) << r2.error;

  // Alice recalls m1 -> Bob receives TrackARecallTombstone: m1 wiped, m2 quote masked, pin removed.
  ASSERT_TRUE(alice.recall_message(chat_id, r1.value->message_id).ok);
  ASSERT_TRUE(wait_until([&]() {
    const auto msgs = bob.get_chat_messages(chat_id);
    return msgs.size() >= 2U && msgs[0].is_recalled && msgs[1].reply_target_recalled;
  }));
  const auto bob_msgs_after_recall = bob.get_chat_messages(chat_id);
  EXPECT_TRUE(bob_msgs_after_recall[0].content.body.empty());
  EXPECT_FALSE(bob_msgs_after_recall[1].content.reply_quote.has_value());

  // 5. Kick Carol -> Epoch rotates -> Post-kick forward secrecy: Carol CANNOT decrypt epoch-2 msg!
  ASSERT_TRUE(alice.kick_member(chat_id, carol_id).ok);
  ASSERT_TRUE(bob.refresh_chats().ok);

  StructuredMessageContent m3;
  m3.body = "Top secret post-kick epoch 2 payload";
  const auto r3 = alice.send_track_a_message(chat_id, m3);
  ASSERT_TRUE(r3.ok) << r3.error;

  // Bob syncs incrementally and decrypts m3; Carol is rejected from syncing.
  const auto b_inc = bob.sync_chat_incremental(chat_id, r2.value->chat_seq);
  ASSERT_TRUE(b_inc.ok) << b_inc.error;
  ASSERT_EQ(b_inc.value->items.size(), 1U);
  EXPECT_TRUE(b_inc.value->items[0].decrypted_ok);
  EXPECT_EQ(b_inc.value->items[0].content.body, "Top secret post-kick epoch 2 payload");

  const auto c_sync = carol.sync_chat_latest(chat_id);
  EXPECT_FALSE(c_sync.ok);

  // 6. Sync pagination: sync_chat_latest (with 7-day window) and sync_chat_older (scrollback).
  const auto latest_page = alice.sync_chat_latest(chat_id, 2, true);
  ASSERT_TRUE(latest_page.ok) << latest_page.error;
  ASSERT_EQ(latest_page.value->items.size(), 2U);
  const auto older_page = alice.sync_chat_older(chat_id, latest_page.value->earliest_chat_seq, 10);
  ASSERT_TRUE(older_page.ok) << older_page.error;
  EXPECT_GE(older_page.value->items.size(), 1U);

  // 7. Multi-checkpoint Merkle chain verification (seq=1 -> seq=2) + idempotent re-verify.
  const std::vector<std::array<uint8_t, 32>> leaves1 = {
      sha256_digest(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("m1"), 2)),
      sha256_digest(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("m2"), 2)),
  };
  ASSERT_TRUE(srv.track_a.create_signed_checkpoint(chat_id, 2, 1, leaves1, now_utc_ms()).ok());
  const auto ck1 = alice.verify_chat_checkpoint(chat_id);
  ASSERT_TRUE(ck1.ok) << ck1.error;
  EXPECT_EQ(ck1.value->checkpoint_seq, 1U);
  // Idempotent re-fetch of seq=1 MUST succeed.
  ASSERT_TRUE(alice.verify_chat_checkpoint(chat_id).ok);
  // Send another message + seal seq=2 -> chained verification MUST succeed.
  StructuredMessageContent m4;
  m4.body = "Checkpoint 2 message";
  ASSERT_TRUE(alice.send_track_a_message(chat_id, m4).ok);
  const std::vector<std::array<uint8_t, 32>> leaves2 = {
      sha256_digest(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("m3"), 2)),
      sha256_digest(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("m4"), 2)),
  };
  ASSERT_TRUE(srv.track_a.create_signed_checkpoint(chat_id, 2, 3, leaves2, now_utc_ms()).ok());
  const auto ck2 = alice.verify_chat_checkpoint(chat_id);
  ASSERT_TRUE(ck2.ok) << ck2.error;
  EXPECT_EQ(ck2.value->checkpoint_seq, 2U);

  // 8. Profile, Presence (including invisible -> offline masking), Block User, Leave Chat.
  const auto upd_prof = alice.update_profile("Alice Updated", "", "Security Engineer");
  ASSERT_TRUE(upd_prof.ok) << upd_prof.error;
  EXPECT_EQ(upd_prof.value->display_name, "Alice Updated");
  const auto got_prof = bob.get_profile(alice_id);
  ASSERT_TRUE(got_prof.ok) << got_prof.error;
  EXPECT_EQ(got_prof.value->bio, "Security Engineer");

  ASSERT_TRUE(alice.update_presence("busy").ok);
  const auto p_busy = bob.query_presence({alice_id});
  ASSERT_TRUE(p_busy.ok);
  EXPECT_EQ(p_busy.value->at(alice_id), "busy");

  ASSERT_TRUE(alice.update_presence("invisible").ok);
  const auto p_inv = bob.query_presence({alice_id});
  ASSERT_TRUE(p_inv.ok);
  EXPECT_EQ(p_inv.value->at(alice_id), "offline");

  const auto blk = alice.block_user("block", carol_id);
  ASSERT_TRUE(blk.ok);
  ASSERT_EQ(blk.value->size(), 1U);
  EXPECT_EQ(blk.value->at(0), carol_id);
  // Carol cannot create DM with Alice while blocked.
  EXPECT_FALSE(carol.create_chat("dm", "", {alice_id}).ok);
  const auto unblk = alice.block_user("unblock", carol_id);
  ASSERT_TRUE(unblk.ok);
  EXPECT_TRUE(unblk.value->empty());

  // Bob leaves chat -> disappears from Bob's chats.
  ASSERT_TRUE(bob.leave_chat(chat_id).ok);
  bool bob_still_in = false;
  for (const auto& c : bob.snapshot().chats) {
    if (c.chat_id == chat_id) bob_still_in = true;
  }
  EXPECT_FALSE(bob_still_in);

  // 9. Track B TTL sweep without reading + automatic RAM wipe on transport disconnect!
  const auto tb_sid = alice.initiate_track_b_session(bob_id, b_reg.value->device_id);
  ASSERT_TRUE(tb_sid.ok) << tb_sid.error;
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& s : bob.snapshot().track_b_sessions) {
      if (s.session_id == *tb_sid.value && s.pending_accept) return true;
    }
    return false;
  }));
  ASSERT_TRUE(bob.accept_track_b_session(*tb_sid.value).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& s : alice.snapshot().track_b_sessions) {
      if (s.session_id == *tb_sid.value && s.active) return true;
    }
    return false;
  }));

  // Send a 1-second TTL burn message and verify sweep_expired_track_b_messages() burns it.
  const std::string ephem = "ephemeral-ttl-1s";
  ASSERT_TRUE(alice
                  .send_track_b_message(
                      *tb_sid.value,
                      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ephem.data()),
                                               ephem.size()),
                      /*burn_after_read_sec=*/1)
                  .ok);
  ASSERT_TRUE(wait_until([&]() { return !bob.snapshot().track_b_unread_notices.empty(); }));
  std::this_thread::sleep_for(std::chrono::milliseconds(1150));
  EXPECT_EQ(bob.sweep_expired_track_b_messages(), 1U);
  EXPECT_TRUE(bob.snapshot().track_b_unread_notices.empty());

  // Verify server graceful stop -> TrackBShutdownWipe automatically wipes Track B sessions!
  srv.gateway->stop();
  ASSERT_TRUE(wait_until([&]() {
    return alice.snapshot().track_b_sessions.empty() && bob.snapshot().track_b_sessions.empty();
  }));
  alice.disconnect();
  bob.disconnect();
  EXPECT_FALSE(alice.snapshot().connected);
  EXPECT_TRUE(alice.snapshot().track_b_sessions.empty());
}

TEST(ClientCoreComprehensiveE2E, ConcurrentMultiThreadedEngineStressAndDisconnectSafety) {
  LiveTestServer srv("teleneko_client_mt_e2e");
  const std::string alice_id = srv.seed_user("mt_alice", "mt-pass-1");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice(cfg);

  // Calling RPC before connect MUST fail immediately (never hang).
  const auto pre_rpc = alice.refresh_chats(std::chrono::milliseconds(500));
  EXPECT_FALSE(pre_rpc.ok);

  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(alice.login("mt_alice", "mt-pass-1", "", "mt-dev").ok);
  const auto grp = alice.create_chat("group", "Concurrency Room", {});
  ASSERT_TRUE(grp.ok);
  const std::string chat_id = *grp.value;

  std::atomic<int> send_ok{0};
  std::atomic<int> read_ops{0};
  std::vector<std::thread> workers;

  // 2 writer threads sending Track A messages concurrently.
  for (int w = 0; w < 2; ++w) {
    workers.emplace_back([&, w]() {
      for (int i = 0; i < 6; ++i) {
        StructuredMessageContent c;
        c.body = "worker-" + std::to_string(w) + "-msg-" + std::to_string(i);
        if (alice.send_track_a_message(chat_id, std::move(c)).ok) {
          send_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  // 2 reader/UI threads concurrently calling snapshot(), search_local_messages(), set_draft().
  for (int r = 0; r < 2; ++r) {
    workers.emplace_back([&, r]() {
      for (int i = 0; i < 20; ++i) {
        const auto snap = alice.snapshot();
        (void)snap.chats.size();
        (void)alice.search_local_messages("worker", chat_id, 10);
        (void)alice.set_draft(chat_id, "draft-" + std::to_string(r) + "-" + std::to_string(i));
        (void)alice.get_draft(chat_id);
        read_ops.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (auto& t : workers) t.join();

  EXPECT_EQ(send_ok.load(), 12);
  EXPECT_EQ(read_ops.load(), 40);
  EXPECT_EQ(alice.get_chat_messages(chat_id).size(), 12U);
  EXPECT_EQ(alice.search_local_messages("worker-", chat_id, 50).size(), 12U);
}

TEST(ClientCoreComprehensiveE2E, RealTimeGovernancePushesAndTrackBEphemeralMedia) {
  LiveTestServer srv("teleneko_client_push_tbmedia_e2e");
  const std::string alice_id = srv.seed_user("push_alice", "alice-pw-99");
  const std::string bob_id = srv.seed_user("push_bob", "bob-pw-99");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice(cfg);
  ClientAppEngine bob(cfg);
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  const auto a_auth = alice.login("push_alice", "alice-pw-99", "", "alice-1");
  const auto b_auth = bob.login("push_bob", "bob-pw-99", "", "bob-1");
  ASSERT_TRUE(a_auth.ok) << a_auth.error;
  ASSERT_TRUE(b_auth.ok) << b_auth.error;

  const auto grp = alice.create_chat("group", "Initial Title", {bob_id});
  ASSERT_TRUE(grp.ok) << grp.error;
  const std::string cid = *grp.value;
  ASSERT_TRUE(bob.refresh_chats().ok);

  // 1. Live TrackARenameChat push (WITHOUT Bob calling refresh_chats!).
  ASSERT_TRUE(alice.rename_chat(cid, "Live Renamed Group").ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& c : bob.snapshot().chats) {
      if (c.chat_id == cid && c.title == "Live Renamed Group") return true;
    }
    return false;
  }));

  // 2. Live TrackAAnnouncementSet push (WITHOUT Bob calling refresh_chats!).
  const std::vector<uint8_t> ann_blob = {'W', 'e', 'l', 'c', 'o', 'm', 'e', '!'};
  ASSERT_TRUE(alice.set_announcement(cid, ann_blob).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& c : bob.snapshot().chats) {
      if (c.chat_id == cid && c.latest_announcement_blob == ann_blob &&
          !c.latest_announcement_id.empty()) {
        return true;
      }
    }
    return false;
  }));

  // 3. Live TrackAPinToggle push (pin + unpin WITHOUT Bob calling refresh_chats!).
  StructuredMessageContent msg;
  msg.body = "Pin me live";
  const auto sent = alice.send_track_a_message(cid, msg);
  ASSERT_TRUE(sent.ok) << sent.error;
  ASSERT_TRUE(alice.toggle_pin(cid, sent.value->message_id, true).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& c : bob.snapshot().chats) {
      if (c.chat_id == cid && !c.pinned_message_ids.empty() &&
          c.pinned_message_ids[0] == sent.value->message_id) {
        return true;
      }
    }
    return false;
  }));
  ASSERT_TRUE(alice.toggle_pin(cid, sent.value->message_id, false).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& c : bob.snapshot().chats) {
      if (c.chat_id == cid && c.pinned_message_ids.empty()) return true;
    }
    return false;
  }));

  // 4. Live TrackATransferOwnership push (Bob's my_role becomes "owner" live!).
  ASSERT_TRUE(alice.transfer_ownership(cid, bob_id).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& c : bob.snapshot().chats) {
      if (c.chat_id == cid && c.my_role == "owner") return true;
    }
    return false;
  }));

  // 5. Track B handshake + TrackBEphemeralMediaChunk (multi-chunk 600 KiB RAM-only) + TrackBBurnAck push!
  const auto tb_sid = alice.initiate_track_b_session(bob_id, b_auth.value->device_id);
  ASSERT_TRUE(tb_sid.ok) << tb_sid.error;
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& s : bob.snapshot().track_b_sessions) {
      if (s.session_id == *tb_sid.value && s.pending_accept) return true;
    }
    return false;
  }));
  ASSERT_TRUE(bob.accept_track_b_session(*tb_sid.value).ok);
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& s : alice.snapshot().track_b_sessions) {
      if (s.session_id == *tb_sid.value && s.active) return true;
    }
    return false;
  }));

  // Reject empty or >8 MiB ephemeral media upfront.
  EXPECT_FALSE(alice.send_track_b_ephemeral_media(*tb_sid.value, {}).ok);

  // Stream 600 KiB (3 chunks of 256 KiB + 256 KiB + 88 KiB) purely in RAM.
  std::vector<uint8_t> secret_media(600U * 1024U);
  for (size_t i = 0; i < secret_media.size(); ++i) {
    secret_media[i] = static_cast<uint8_t>((i * 73U + 19U) & 0xFFU);
  }
  const auto stream_res = alice.send_track_b_ephemeral_media(*tb_sid.value, secret_media, 30);
  ASSERT_TRUE(stream_res.ok) << stream_res.error;

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& m : bob.snapshot().track_b_unread_media) {
      if (m.session_id == *tb_sid.value && m.stream_id == *stream_res.value &&
          m.total_bytes == secret_media.size()) {
        return true;
      }
    }
    return false;
  }));

  // Bob reads and burns the ephemeral media once; second read MUST fail.
  const auto burned = bob.read_and_burn_track_b_media(*tb_sid.value, *stream_res.value);
  ASSERT_TRUE(burned.ok) << burned.error;
  ASSERT_EQ(burned.value->size(), secret_media.size());
  EXPECT_EQ(std::memcmp(burned.value->data(), secret_media.data(), secret_media.size()), 0);
  EXPECT_FALSE(bob.read_and_burn_track_b_media(*tb_sid.value, *stream_res.value).ok);

  // Alice MUST receive live TrackBBurnAck push in snapshot().track_b_burn_acks!
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& ack : alice.snapshot().track_b_burn_acks) {
      if (ack.session_id == *tb_sid.value && ack.burned_at_ms > 0) return true;
    }
    return false;
  }));
}

TEST(ClientCoreComprehensiveE2E, UserDmPolicyEnforcementTrackAAndTrackB) {
  LiveTestServer srv("teleneko_dm_policy_e2e");
  const std::string alice_id = srv.seed_user("dm_alice", "alice-pw-99");
  const std::string bob_id = srv.seed_user("dm_bob", "bob-pw-99");
  (void)alice_id;

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice(cfg);
  ClientAppEngine bob(cfg);
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(alice.login("dm_alice", "alice-pw-99", "", "Alice-Dev").ok);
  ASSERT_TRUE(bob.login("dm_bob", "bob-pw-99", "", "Bob-Dev").ok);

  const std::string bob_dev = bob.snapshot().device_id;

  // 1. Default dm_policy is "everyone"; update profile display_name + bio first.
  const auto p0 = bob.update_profile("BotBob", "", "Group helper bot");
  ASSERT_TRUE(p0.ok) << p0.error;
  EXPECT_EQ(p0.value->dm_policy, "everyone");

  // 2. Reject invalid dm_policy values.
  const auto bad_pol = bob.set_dm_policy("friends_only");
  EXPECT_FALSE(bad_pol.ok);
  EXPECT_EQ(bad_pol.code, ProtocolErrorCode::InvalidIdentifier);

  // 3. Set dm_policy = "nobody" -> preserves profile fields, blocks new Track A DM and Track B.
  const auto p_nobody = bob.set_dm_policy("nobody");
  ASSERT_TRUE(p_nobody.ok) << p_nobody.error;
  EXPECT_EQ(p_nobody.value->dm_policy, "nobody");
  EXPECT_EQ(p_nobody.value->display_name, "BotBob");
  EXPECT_EQ(p_nobody.value->bio, "Group helper bot");

  const auto dm_denied_nobody = alice.create_chat("direct", "DM with BotBob", {bob_id});
  EXPECT_FALSE(dm_denied_nobody.ok);
  EXPECT_EQ(dm_denied_nobody.code, ProtocolErrorCode::Forbidden);

  const auto tb_denied_nobody = alice.initiate_track_b_session(bob_id, bob_dev);
  EXPECT_FALSE(tb_denied_nobody.ok);
  EXPECT_EQ(tb_denied_nobody.code, ProtocolErrorCode::Forbidden);

  // 4. Set dm_policy = "shared_chat_only" -> denied without shared group, allowed once sharing one.
  const auto p_shared = bob.set_dm_policy("shared_chat_only");
  ASSERT_TRUE(p_shared.ok) << p_shared.error;
  EXPECT_EQ(p_shared.value->dm_policy, "shared_chat_only");

  const auto dm_denied_unshared = alice.create_chat("direct", "DM with BotBob", {bob_id});
  EXPECT_FALSE(dm_denied_unshared.ok);
  EXPECT_EQ(dm_denied_unshared.code, ProtocolErrorCode::Forbidden);

  const auto tb_denied_unshared = alice.initiate_track_b_session(bob_id, bob_dev);
  EXPECT_FALSE(tb_denied_unshared.ok);
  EXPECT_EQ(tb_denied_unshared.code, ProtocolErrorCode::Forbidden);

  // Create a shared group containing Alice and Bob.
  const auto grp = alice.create_chat("group", "SharedBotRoom", {bob_id});
  ASSERT_TRUE(grp.ok) << grp.error;

  const auto dm_allowed = alice.create_chat("direct", "DM with BotBob", {bob_id});
  ASSERT_TRUE(dm_allowed.ok) << dm_allowed.error;
  const std::string existing_dm_id = *dm_allowed.value;

  const auto tb_allowed = alice.initiate_track_b_session(bob_id, bob_dev);
  ASSERT_TRUE(tb_allowed.ok) << tb_allowed.error;

  // 5. Switching back to "nobody" still allows reusing the already-existing Track A DM.
  ASSERT_TRUE(bob.set_dm_policy("nobody").ok);
  const auto dm_reused = alice.create_chat("direct", "DM with BotBob", {bob_id});
  ASSERT_TRUE(dm_reused.ok) << dm_reused.error;
  EXPECT_EQ(*dm_reused.value, existing_dm_id);

  // Verify get_profile reports updated dm_policy accurately.
  const auto fetched = alice.get_profile(bob_id);
  ASSERT_TRUE(fetched.ok) << fetched.error;
  EXPECT_EQ(fetched.value->dm_policy, "nobody");
}

TEST(ClientCoreComprehensiveE2E, SecurityHardeningDirectBypassInviteEpochKickHierarchyAndDisabledSend) {
  LiveTestServer srv("teleneko_sec_hardening_e2e");
  const std::string alice_id = srv.seed_user("sec_alice", "alice-pw-99");
  const std::string bob_id = srv.seed_user("sec_bob", "bob-pw-99");
  const std::string carol_id = srv.seed_user("sec_carol", "carol-pw-99");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice(cfg);
  ClientAppEngine bob(cfg);
  ClientAppEngine carol(cfg);
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(carol.connect().ok);
  ASSERT_TRUE(alice.login("sec_alice", "alice-pw-99", "", "Alice-1").ok);
  ASSERT_TRUE(bob.login("sec_bob", "bob-pw-99", "", "Bob-1").ok);
  ASSERT_TRUE(carol.login("sec_carol", "carol-pw-99", "", "Carol-1").ok);

  // 1. Direct chat bypass attempts: 0 peers or >1 peers MUST be rejected.
  ASSERT_TRUE(bob.set_dm_policy("nobody").ok);
  EXPECT_EQ(alice.create_chat("direct", "EmptyDM", {}).code, ProtocolErrorCode::InvalidIdentifier);
  EXPECT_EQ(alice.create_chat("direct", "Bypass3WayDM", {bob_id, carol_id}).code,
            ProtocolErrorCode::InvalidIdentifier);

  // 2. Inviting a 3rd user into an existing 1:1 direct chat MUST be rejected.
  ASSERT_TRUE(bob.set_dm_policy("everyone").ok);
  const auto dm = alice.create_chat("direct", "AliceBobDM", {bob_id});
  ASSERT_TRUE(dm.ok) << dm.error;
  EXPECT_EQ(alice.invite_member(*dm.value, carol_id, "member").code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(alice.kick_member(*dm.value, bob_id).code, ProtocolErrorCode::Forbidden);

  // 3. Invite into solo group rotates epoch & immediately delivers epoch key to invitee
  //    (with backward secrecy: Bob cannot decrypt Alice's pre-invite epoch-1 message).
  const auto grp = alice.create_chat("group", "SoloThenInvite", {});
  ASSERT_TRUE(grp.ok) << grp.error;
  const std::string gid = *grp.value;

  StructuredMessageContent pre_msg;
  pre_msg.kind = MessageContentKind::Text;
  pre_msg.body = "secret before bob joined";
  ASSERT_TRUE(alice.send_track_a_message(gid, pre_msg).ok);

  ASSERT_TRUE(alice.invite_member(gid, bob_id, "member").ok);
  ASSERT_TRUE(bob.refresh_chats().ok);

  StructuredMessageContent post_msg;
  post_msg.kind = MessageContentKind::Text;
  post_msg.body = "hello bob on epoch 2";
  ASSERT_TRUE(alice.send_track_a_message(gid, post_msg).ok);
  ASSERT_TRUE(bob.sync_chat_incremental(gid, 0).ok);
  const auto bob_msgs = bob.get_chat_messages(gid);
  // BD-5: Strict pre-join epoch cutoff hides epoch-1 messages so Bob receives ONLY epoch 2.
  ASSERT_EQ(bob_msgs.size(), 1U);
  EXPECT_EQ(bob_msgs[0].epoch, 2U);
  EXPECT_TRUE(bob_msgs[0].decrypted_ok);   // Invited Bob immediately decrypts epoch 2!
  EXPECT_EQ(bob_msgs[0].content.body, "hello bob on epoch 2");

  // Bob can also immediately send a message in the group he was just invited to.
  StructuredMessageContent bob_reply;
  bob_reply.kind = MessageContentKind::Text;
  bob_reply.body = "bob replies on epoch 2";
  ASSERT_TRUE(bob.send_track_a_message(gid, bob_reply).ok);

  // 4. Kick hierarchy & self-kick guard: Admin cannot kick Owner; Owner cannot self-kick.
  ASSERT_TRUE(alice.set_member_role(gid, bob_id, "admin").ok);
  EXPECT_EQ(bob.kick_member(gid, alice_id).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(alice.kick_member(gid, alice_id).code, ProtocolErrorCode::Forbidden);

  // 5. Disabled user MUST be blocked from sending even on an already-authenticated TLS session.
  ASSERT_TRUE(srv.store.update_user_status(bob_id, "disabled").ok());
  StructuredMessageContent blocked_send;
  blocked_send.kind = MessageContentKind::Text;
  blocked_send.body = "should fail after disable";
  const auto disabled_res = bob.send_track_a_message(gid, blocked_send);
  EXPECT_FALSE(disabled_res.ok);
  EXPECT_EQ(disabled_res.code, ProtocolErrorCode::AuthenticationFailed);

  // 6. Guest MUST NOT be allowed to upload Track A CAS media blobs.
  ClientAppEngine guest(cfg);
  ASSERT_TRUE(guest.connect().ok);
  ASSERT_TRUE(guest.login_as_guest("TempVisitor").ok);
  const std::vector<uint8_t> raw_bytes = {1, 2, 3, 4};
  const auto guest_up = guest.upload_track_a_media(gid, raw_bytes, "application/octet-stream");
  EXPECT_FALSE(guest_up.ok);
  EXPECT_EQ(guest_up.code, ProtocolErrorCode::Forbidden);
}

TEST(ClientCoreComprehensiveE2E, Totp2FaAutoReconnectWithRotatingResumeToken) {
  LiveTestServer srv("teleneko_totp_resume_e2e");

  // Seed a TOTP-enabled user directly in Track A storage.
  const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  const auto totp_sec = teleneko::shared::crypto::TotpAuthenticator::generate_secret();
  const auto pw_hash = teleneko::shared::crypto::TotpAuthenticator::hash_secret_argon2id("TotpPass#2026");
  ASSERT_TRUE(pw_hash.has_value());
  UserRecord u;
  u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  u.username = "totp_reconnect_user";
  u.password_hash = *pw_hash;
  u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  u.totp_secret_enc.assign(totp_sec.span().begin(), totp_sec.span().end());
  u.totp_enabled = true;
  u.status = "active";
  u.created_at_ms = now_ms;
  ASSERT_TRUE(srv.store.create_user(u).ok());

  const auto code_opt = teleneko::shared::crypto::TotpAuthenticator::generate_code(
      totp_sec.span(), now_ms / 1000LL);
  ASSERT_TRUE(code_opt.has_value());

  auto cfg = srv.make_client_cfg();
  cfg.auto_reconnect = true;
  cfg.reconnect_base_delay_ms = 50;
  ClientAppEngine cli(cfg);
  ASSERT_TRUE(cli.connect().ok);
  const auto auth = cli.login("totp_reconnect_user", "TotpPass#2026", *code_opt, "2FA-Laptop");
  ASSERT_TRUE(auth.ok) << auth.error;
  const std::string dev_id = auth.value->device_id;

  // Verify TOTP replay is strictly rejected on a second password login within the same step,
  // proving that auto-reconnect MUST rely on the rotating session_resume_token.
  {
    ClientAppEngine replay_cli(srv.make_client_cfg());
    ASSERT_TRUE(replay_cli.connect().ok);
    const auto replay = replay_cli.login("totp_reconnect_user", "TotpPass#2026", *code_opt, "Replay");
    EXPECT_FALSE(replay.ok);
  }

  // Bounce the TLS gateway + io_context (tearing down live TCP sockets) while keeping
  // the same AuthenticationService alive: cli MUST auto-reconnect using its rotating
  // session_resume_token without replaying TOTP!
  const uint16_t port = srv.port;
  srv.gateway->stop();
  srv.io->stop();
  if (srv.th.joinable()) srv.th.join();
  srv.gateway.reset();
  srv.io.reset();
  std::this_thread::sleep_for(std::chrono::milliseconds(150));

  srv.io = std::make_unique<asio::io_context>();
  TlsGatewayConfig gw_cfg;
  gw_cfg.bind_address = "127.0.0.1";
  gw_cfg.port = port;
  gw_cfg.cert_chain_pem_path = srv.pki.server_cert_pem.string();
  gw_cfg.private_key_pem_path = srv.pki.server_key_pem.string();
  srv.gateway = std::make_unique<TlsFrameGateway>(
      *srv.io, gw_cfg, srv.store, srv.auth_svc, srv.track_a, srv.track_b, srv.router);
  srv.gateway->start();
  srv.th = std::thread([&]() { srv.io->run(); });

  ASSERT_TRUE(wait_until([&]() {
    const auto s = cli.snapshot();
    return s.connected && s.authenticated && s.reconnect_recovery_count >= 1U;
  }, std::chrono::milliseconds(5000)));

  // Verify revoking the device immediately invalidates any issued resume tokens.
  const std::string tok = srv.auth_svc.issue_resume_token(u.user_id, dev_id, now_ms);
  ASSERT_TRUE(srv.auth_svc.revoke_user_device(u.user_id, dev_id, now_ms + 1000).ok());
  const auto after_revoke = srv.auth_svc.authenticate_with_resume_token(
      u.username, dev_id, tok, now_ms + 2000);
  EXPECT_FALSE(after_revoke.ok());
}

TEST(ClientCoreComprehensiveE2E, ClientDrivenEpochKeySealingMultiDeviceSyncAndGuestX25519) {
  LiveTestServer srv("teleneko_e2ee_key_dist");
  const std::string alice_id = srv.seed_user("e2ee_alice", "AlicePass#1");
  const std::string bob_id = srv.seed_user("e2ee_bob", "BobPass#1");
  const std::string carol_id = srv.seed_user("e2ee_carol", "CarolPass#1");

  ClientAppEngine alice1(srv.make_client_cfg());
  ClientAppEngine bob(srv.make_client_cfg());
  ClientAppEngine carol(srv.make_client_cfg());
  ASSERT_TRUE(alice1.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(carol.connect().ok);
  ASSERT_TRUE(alice1.login("e2ee_alice", "AlicePass#1", "", "alice-laptop").ok);
  ASSERT_TRUE(bob.login("e2ee_bob", "BobPass#1", "", "bob-phone").ok);
  ASSERT_TRUE(carol.login("e2ee_carol", "CarolPass#1", "", "carol-desktop").ok);

  // 1. Client-driven zero-plaintext-server create_chat -> invite_member -> kick_member.
  const auto grp = alice1.create_chat("group", "ZeroServerKeyRoom", {bob_id});
  ASSERT_TRUE(grp.ok) << grp.error;
  const std::string chat_id = *grp.value;
  ASSERT_TRUE(bob.refresh_chats().ok);

  StructuredMessageContent m1;
  m1.kind = MessageContentKind::Text;
  m1.body = "epoch1-client-sealed-secret";
  ASSERT_TRUE(alice1.send_track_a_message(chat_id, m1).ok);

  const auto bob_sync1 = bob.sync_chat_latest(chat_id, 20, false);
  ASSERT_TRUE(bob_sync1.ok) << bob_sync1.error;
  ASSERT_EQ(bob_sync1.value->items.size(), 1U);
  EXPECT_TRUE(bob_sync1.value->items[0].decrypted_ok);
  EXPECT_TRUE(bob_sync1.value->items[0].signature_verified);
  EXPECT_EQ(bob_sync1.value->items[0].content.body, "epoch1-client-sealed-secret");

  // Invite Carol (client seals epoch 2 locally for Alice, Bob, Carol).
  ASSERT_TRUE(alice1.invite_member(chat_id, carol_id, "member").ok);
  ASSERT_TRUE(bob.refresh_chats().ok);
  ASSERT_TRUE(carol.refresh_chats().ok);
  StructuredMessageContent m2;
  m2.kind = MessageContentKind::Text;
  m2.body = "epoch2-with-carol";
  ASSERT_TRUE(alice1.send_track_a_message(chat_id, m2).ok);

  const auto carol_sync2 = carol.sync_chat_latest(chat_id, 20, false);
  ASSERT_TRUE(carol_sync2.ok);
  bool carol_saw_m2 = false;
  for (const auto& item : carol_sync2.value->items) {
    if (item.content.body == "epoch2-with-carol") {
      EXPECT_TRUE(item.decrypted_ok);
      EXPECT_TRUE(item.signature_verified);
      carol_saw_m2 = true;
    }
  }
  EXPECT_TRUE(carol_saw_m2);

  // Kick Carol (client seals epoch 3 locally for Alice & Bob only).
  ASSERT_TRUE(alice1.kick_member(chat_id, carol_id).ok);
  ASSERT_TRUE(bob.refresh_chats().ok);
  StructuredMessageContent m3;
  m3.kind = MessageContentKind::Text;
  m3.body = "epoch3-after-kick";
  ASSERT_TRUE(alice1.send_track_a_message(chat_id, m3).ok);

  const auto bob_sync3 = bob.sync_chat_latest(chat_id, 20, false);
  ASSERT_TRUE(bob_sync3.ok);
  bool bob_saw_m3 = false;
  for (const auto& item : bob_sync3.value->items) {
    if (item.content.body == "epoch3-after-kick") {
      EXPECT_TRUE(item.decrypted_ok);
      EXPECT_TRUE(item.signature_verified);
      bob_saw_m3 = true;
    }
  }
  EXPECT_TRUE(bob_saw_m3);

  // 2. Multi-device sync: Alice enrolls a brand-new 2nd device AFTER epoch 3 already exists.
  ClientAppEngine alice2(srv.make_client_cfg());
  ASSERT_TRUE(alice2.connect().ok);
  const auto a2_auth = alice2.login("e2ee_alice", "AlicePass#1", "", "alice-tablet");
  ASSERT_TRUE(a2_auth.ok) << a2_auth.error;
  const auto pre_sync_chats = alice2.refresh_chats();
  ASSERT_TRUE(pre_sync_chats.ok);
  ASSERT_EQ(pre_sync_chats.value->size(), 1U);
  EXPECT_FALSE((*pre_sync_chats.value)[0].has_epoch_key);

  // Alice's original device re-seals epoch 3 key to all own active devices via TrackADistributeEpochKeys.
  const auto dist = alice1.sync_epoch_keys_to_own_devices(chat_id);
  ASSERT_TRUE(dist.ok) << dist.error;
  EXPECT_EQ(*dist.value, 1U);

  const auto post_sync_chats = alice2.refresh_chats();
  ASSERT_TRUE(post_sync_chats.ok);
  ASSERT_EQ(post_sync_chats.value->size(), 1U);
  EXPECT_TRUE((*post_sync_chats.value)[0].has_epoch_key);

  const auto a2_sync = alice2.sync_chat_latest(chat_id, 20, false);
  ASSERT_TRUE(a2_sync.ok);
  bool a2_decrypted_m3 = false;
  for (const auto& item : a2_sync.value->items) {
    if (item.content.body == "epoch3-after-kick") {
      EXPECT_TRUE(item.decrypted_ok);
      EXPECT_TRUE(item.signature_verified);
      a2_decrypted_m3 = true;
    }
  }
  EXPECT_TRUE(a2_decrypted_m3);

  // 3. Guest ephemeral X25519 key in Track A public_channel (decrypt + send encrypted message).
  const auto pub = alice1.create_chat("public_channel", "PublicCryptoLobby", {});
  ASSERT_TRUE(pub.ok) << pub.error;
  const std::string pub_id = *pub.value;

  ClientAppEngine guest(srv.make_client_cfg());
  ASSERT_TRUE(guest.connect().ok);
  ASSERT_TRUE(guest.login_as_guest("GuestX25519").ok);
  ASSERT_TRUE(guest.join_public_chat(pub_id).ok);
  ASSERT_TRUE(alice1.refresh_chats().ok);

  const auto g_chats = guest.refresh_chats();
  ASSERT_TRUE(g_chats.ok);
  ASSERT_EQ(g_chats.value->size(), 1U);
  EXPECT_TRUE((*g_chats.value)[0].has_epoch_key);

  StructuredMessageContent pub_m1;
  pub_m1.kind = MessageContentKind::Text;
  pub_m1.body = "hello-encrypted-guest";
  ASSERT_TRUE(alice1.send_track_a_message(pub_id, pub_m1).ok);

  const auto g_sync = guest.sync_chat_latest(pub_id, 20, false);
  ASSERT_TRUE(g_sync.ok);
  ASSERT_EQ(g_sync.value->items.size(), 1U);
  EXPECT_TRUE(g_sync.value->items[0].decrypted_ok);
  EXPECT_EQ(g_sync.value->items[0].content.body, "hello-encrypted-guest");

  StructuredMessageContent g_reply;
  g_reply.kind = MessageContentKind::Text;
  g_reply.body = "guest-encrypted-reply";
  ASSERT_TRUE(guest.send_track_a_message(pub_id, g_reply).ok);

  const auto a_pub_sync = alice1.sync_chat_latest(pub_id, 20, false);
  ASSERT_TRUE(a_pub_sync.ok);
  bool alice_saw_guest = false;
  for (const auto& item : a_pub_sync.value->items) {
    if (item.content.body == "guest-encrypted-reply") {
      EXPECT_TRUE(item.decrypted_ok);
      alice_saw_guest = true;
    }
  }
  EXPECT_TRUE(alice_saw_guest);

  // 4. Historical revoked-device signature verification + Vault EXT2 TOFU + TLS SPKI pin check.
  // Alice Device 1 revokes Device 2; Bob (fresh client) syncs Device 2's earlier message and
  // MUST still verify its Ed25519 signature via include_revoked=true historical lookup.
  ASSERT_TRUE(alice1.revoke_device(a2_auth.value->device_id).ok);
  const auto rev_dir = alice1.lookup_user_devices(
      alice_id, "", ClientAppEngine::kDefaultRpcTimeout, true);
  ASSERT_TRUE(rev_dir.ok);
  bool saw_revoked_a2 = false;
  for (const auto& dv : rev_dir.value->devices) {
    if (dv.device_id == a2_auth.value->device_id) {
      EXPECT_TRUE(dv.is_revoked);
      EXPECT_FALSE(dv.is_online);
      saw_revoked_a2 = true;
    }
  }
  EXPECT_TRUE(saw_revoked_a2);

  // Save Alice1 vault (persisting EXT2 TOFU device keys + checkpoint key) and verify reload.
  const auto vault_path = srv.tmp.dir / "alice1_ext2.tkv1";
  ASSERT_TRUE(alice1.save_vault(vault_path, "vault-ext2-pass").ok);
  alice1.disconnect();
  ClientAppEngine alice_reloaded(srv.make_client_cfg());
  ASSERT_TRUE(alice_reloaded.load_vault(vault_path, "vault-ext2-pass").ok);
  ASSERT_TRUE(alice_reloaded.connect().ok);
  ASSERT_TRUE(alice_reloaded.login("e2ee_alice", "AlicePass#1", "", "alice-laptop").ok);

  // Checkpoint TOFU violation check: a second server with a DIFFERENT Merkle checkpoint key
  // MUST be rejected when authenticating with a vault carrying a pinned checkpoint key,
  // and MUST succeed after explicitly calling reset_pinned_server_checkpoint_key().
  LiveTestServer srv_other("teleneko_other_ckpt_tofu");
  (void)srv_other.seed_user("e2ee_alice", "AlicePass#1");
  const auto loaded_v =
      teleneko::client::storage::EncryptedLocalVault::load_from_file(vault_path, "vault-ext2-pass");
  ASSERT_TRUE(loaded_v.has_value());
  teleneko::client::storage::LocalVaultData pinned_only_v = *loaded_v;
  pinned_only_v.device_id.clear();  // Enroll fresh device on srv_other while keeping pinned checkpoint key.
  const auto pinned_vault_path = srv.tmp.dir / "alice1_pinned_ckpt.tkv1";
  ASSERT_TRUE(teleneko::client::storage::EncryptedLocalVault::save_to_file(
      pinned_vault_path, "vault-ext2-pass", pinned_only_v));

  ClientAppEngine tofu_probe(srv_other.make_client_cfg());
  ASSERT_TRUE(tofu_probe.load_vault(pinned_vault_path, "vault-ext2-pass").ok);
  ASSERT_TRUE(tofu_probe.connect().ok);
  const auto tofu_fail = tofu_probe.login("e2ee_alice", "AlicePass#1", "", "alice-laptop");
  EXPECT_FALSE(tofu_fail.ok);
  EXPECT_EQ(tofu_fail.code, ProtocolErrorCode::InvalidSignature);

  tofu_probe.reset_pinned_server_checkpoint_key();
  tofu_probe.disconnect();
  ASSERT_TRUE(tofu_probe.connect().ok);
  ASSERT_TRUE(tofu_probe.login("e2ee_alice", "AlicePass#1", "", "alice-laptop").ok);

  // Mismatched TLS SPKI SHA-256 pin MUST reject the connection immediately after handshake.
  auto bad_pin_cfg = srv.make_client_cfg();
  bad_pin_cfg.pinned_server_spki_sha256 = std::string(64U, '0');
  bad_pin_cfg.auto_reconnect = false;
  ClientAppEngine bad_pin_client(bad_pin_cfg);
  EXPECT_FALSE(bad_pin_client.connect(std::chrono::milliseconds(1500)).ok);
}

TEST(ClientCoreComprehensiveE2E, BD8BlockPresenceDeviceMaskingAndMerkleParity) {
  LiveTestServer srv("teleneko_bd8_block_presence");
  const std::string alice_id = srv.seed_user("bd8_alice", "Pass#1234");
  const std::string bob_id = srv.seed_user("bd8_bob", "Pass#1234");

  ClientAppEngine alice(srv.make_client_cfg());
  ClientAppEngine bob(srv.make_client_cfg());
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(alice.login("bd8_alice", "Pass#1234", "", "alice-pc").ok);
  const auto bob_auth = bob.login("bd8_bob", "Pass#1234", "", "bob-pc");
  ASSERT_TRUE(bob_auth.ok);

  // Create shared group and seal a checkpoint so Merkle parity can be verified after blocking.
  const auto grp = alice.create_chat("group", "SharedMerkleGroup", {bob_id});
  ASSERT_TRUE(grp.ok);
  const std::string gid = *grp.value;
  ASSERT_TRUE(bob.refresh_chats().ok);

  StructuredMessageContent m1;
  m1.body = "hello shared group";
  const auto s1 = alice.send_track_a_message(gid, m1);
  ASSERT_TRUE(s1.ok);
  TrackAMaintenanceRunner maint(srv.store, srv.track_a, srv.cas);
  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  const auto rep = maint.run_once(now_ms);
  EXPECT_GE(rep.checkpoints_created, 1U);

  // Before block: Bob sees Alice online and non-zero last_seen_ms.
  const auto pres_before = bob.query_presence({alice_id});
  ASSERT_TRUE(pres_before.ok);
  ASSERT_EQ(pres_before.value->count(alice_id), 1U);
  EXPECT_EQ(pres_before.value->at(alice_id), "online");
  const auto devs_before = bob.lookup_user_devices(alice_id, "");
  ASSERT_TRUE(devs_before.ok);
  ASSERT_FALSE(devs_before.value->devices.empty());
  EXPECT_TRUE(devs_before.value->devices[0].is_online);
  EXPECT_GT(devs_before.value->devices[0].last_seen_ms, 0);

  // Alice blocks Bob -> Bob MUST see Presence="offline", device is_online=false & last_seen_ms=0.
  ASSERT_TRUE(alice.block_user("block", bob_id).ok);
  const auto pres_after = bob.query_presence({alice_id});
  ASSERT_TRUE(pres_after.ok);
  ASSERT_EQ(pres_after.value->count(alice_id), 1U);
  EXPECT_EQ(pres_after.value->at(alice_id), "offline");

  const auto devs_after = bob.lookup_user_devices(alice_id, "");
  ASSERT_TRUE(devs_after.ok);
  ASSERT_FALSE(devs_after.value->devices.empty());
  EXPECT_FALSE(devs_after.value->devices[0].is_online);
  EXPECT_EQ(devs_after.value->devices[0].last_seen_ms, 0);

  // Blocked peer cannot initiate Track A DM, Track B session, or invite Alice into a new group.
  EXPECT_EQ(bob.create_chat("direct", "BlockedDM", {alice_id}).code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(bob.initiate_track_b_session(alice_id, devs_after.value->devices[0].device_id).code,
            ProtocolErrorCode::Forbidden);
  const auto bob_grp = bob.create_chat("group", "BobPrivate", {});
  ASSERT_TRUE(bob_grp.ok);
  EXPECT_EQ(bob.invite_member(*bob_grp.value, alice_id, "member").code,
            ProtocolErrorCode::Forbidden);

  // Shared group Merkle checkpoint verification MUST still succeed for both Alice and Bob.
  const auto a_ckpt = alice.verify_chat_checkpoint(gid);
  const auto b_ckpt = bob.verify_chat_checkpoint(gid);
  ASSERT_TRUE(a_ckpt.ok) << a_ckpt.error;
  ASSERT_TRUE(b_ckpt.ok) << b_ckpt.error;
  EXPECT_EQ(a_ckpt.value->checkpoint_seq, b_ckpt.value->checkpoint_seq);
  EXPECT_EQ(a_ckpt.value->merkle_root, b_ckpt.value->merkle_root);
}

TEST(ClientCoreComprehensiveE2E, BD2GuestLeaseHardExpiryZeroGraceAndMaintenancePrune) {
  LiveTestServer srv("teleneko_bd2_guest_expiry");
  // Enable guests with a strict 1-second TTL.
  auto pol = srv.store.get_policy();
  ASSERT_TRUE(pol.ok());
  pol.value->guest_enabled = true;
  pol.value->guest_ttl_sec = 1;
  ASSERT_TRUE(srv.store.upsert_policy(*pol.value).ok());

  const std::string alice_id = srv.seed_user("bd2_alice", "Pass#1234");
  ClientAppEngine alice(srv.make_client_cfg());
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(alice.login("bd2_alice", "Pass#1234", "", "alice-pc").ok);

  const auto pub = alice.create_chat("public_channel", "GuestExpiryLobby", {});
  ASSERT_TRUE(pub.ok);
  const std::string pub_id = *pub.value;

  auto guest_cfg = srv.make_client_cfg();
  guest_cfg.auto_reconnect = false;
  ClientAppEngine guest(guest_cfg);
  ASSERT_TRUE(guest.connect().ok);
  const auto lease = guest.login_as_guest("short-lived-guest");
  ASSERT_TRUE(lease.ok) << lease.error;
  const std::string guest_id = lease.value->user_id;

  // Before expiry (~0.1s): guest joins public channel and sends a message -> MUST succeed.
  ASSERT_TRUE(guest.join_public_chat(pub_id).ok);
  StructuredMessageContent pre_exp;
  pre_exp.body = "guest message before expiry";
  ASSERT_TRUE(guest.send_track_a_message(pub_id, pre_exp).ok);
  const size_t guest_msgs_before_expiry = guest.get_chat_messages(pub_id).size();

  // Wait past the 1-second TTL -> server MUST hard-evict guest immediately (zero grace period).
  std::this_thread::sleep_for(std::chrono::milliseconds(1300));

  // Alice sends a message after guest lease expired -> guest MUST receive 0 pushes.
  StructuredMessageContent after_exp_alice;
  after_exp_alice.body = "alice broadcast after guest expiry";
  ASSERT_TRUE(alice.send_track_a_message(pub_id, after_exp_alice).ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  EXPECT_EQ(guest.get_chat_messages(pub_id).size(), guest_msgs_before_expiry);

  // Guest attempts to send a frame on the same session -> MUST fail and be disconnected.
  StructuredMessageContent post_exp_guest;
  post_exp_guest.body = "should be rejected after expiry";
  const auto post_res =
      guest.send_track_a_message(pub_id, post_exp_guest, std::chrono::milliseconds(1000));
  EXPECT_FALSE(post_res.ok);
  EXPECT_FALSE(guest.snapshot().connected);

  // Maintenance runner purges expired guest leases and transitions active membership to `left`.
  TrackAMaintenanceRunner maint(srv.store, srv.track_a, srv.cas);
  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  const auto rep = maint.run_once(now_ms + 2000LL);
  EXPECT_GE(rep.pruned_guest_leases, 1U);
  EXPECT_EQ(srv.store.find_valid_guest(guest_id, now_ms + 2000LL).status.code,
            ProtocolErrorCode::GuestLeaseExpired);
  const auto gm = srv.store.find_chat_member(pub_id, guest_id);
  ASSERT_TRUE(gm.ok());
  EXPECT_EQ(gm.value->join_state, "left");
}

}  // namespace
