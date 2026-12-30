#include <gtest/gtest.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/config/server_toml_config.hpp"
#include "teleneko/server/logging/structured_jsonl_logger.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

struct M3TestEnv {
  std::filesystem::path tmp_dir;
  SqliteTrackAStore store;
  AuthenticationService auth;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router;

  M3TestEnv()
      : tmp_dir(std::filesystem::temp_directory_path() /
                ("teleneko_m3_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str())),
        store((std::filesystem::create_directories(tmp_dir), (tmp_dir / "track_a.db").string())),
        auth(store),
        track_a(store, Ed25519KeyPair::generate()),
        track_b(RamOnlyFrameForwarder::Limits{16, 64 * 1024}),
        router(track_a, track_b, nullptr) {
    std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                      "migrations/sqlite/0001_initial_track_a_schema.sql");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    EXPECT_TRUE(store.apply_migrations(oss.str()).ok());
  }

  ~M3TestEnv() {
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
  }
};

TEST(M3SignatureVerificationTest, RejectsTamperedTrackAAndForgedTrackBBindSignatures) {
  M3TestEnv env;
  const int64_t now = 1'700'000'000'000LL;

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string alice_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string bob_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto attacker_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();

  UserRecord ua{alice_id, "alice", "unused", alice_sign.public_key, {}, false, 0, "[]", "active", now, "", "", "", "", ""};
  UserRecord ub{bob_id, "bob", "unused", bob_sign.public_key, {}, false, 0, "[]", "active", now, "", "", "", "", ""};
  ASSERT_TRUE(env.store.create_user(ua).ok());
  ASSERT_TRUE(env.store.create_user(ub).ok());
  ASSERT_TRUE(env.store.register_device(DeviceRecord{
                  alice_dev_id, alice_id, "alice-dev", alice_sign.public_key, alice_dh.public_key,
                  std::nullopt, now, now}).ok());
  ASSERT_TRUE(env.store.register_device(DeviceRecord{
                  bob_dev_id, bob_id, "bob-dev", bob_sign.public_key, bob_dh.public_key,
                  std::nullopt, now, now}).ok());

  ASSERT_TRUE(env.store.create_chat(ChatRecord{chat_id, "group", "SigRoom", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{
                  chat_id, alice_id, ChatRole::Member, default_permission_mask(ChatRole::Member),
                  1, "active", {}, now}).ok());

  // 1. Track A: forged signature MUST fail with InvalidSignature
  TrackAMessageRecord msg;
  msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  msg.chat_id = chat_id;
  msg.sender_id = alice_id;
  msg.sender_device_id = alice_dev_id;
  msg.epoch = 1;
  msg.created_at_ms = now;
  msg.ciphertext = {0x01, 0x02, 0x03};
  const auto pre = canonical_track_a_message_payload(
      msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
      msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
      msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version, msg.media_sha256_refs);
  msg.sig_sender = *ed25519_sign(pre, attacker_sign.secret_key);

  const auto bad_res = env.track_a.send_message(msg, now);
  EXPECT_FALSE(bad_res.ok());
  EXPECT_EQ(bad_res.status.code, ProtocolErrorCode::InvalidSignature);

  // 2. Track A: valid signature succeeds, then tampering ciphertext fails
  msg.sig_sender = *ed25519_sign(pre, alice_sign.secret_key);
  ASSERT_TRUE(env.track_a.send_message(msg, now).ok());

  msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  msg.ciphertext[0] ^= 0xFF;
  EXPECT_EQ(env.track_a.send_message(msg, now).status.code, ProtocolErrorCode::InvalidSignature);

  // 3. Track B: SessionBindOffer & SessionBindAccept enforce Ed25519 bind_sig
  ASSERT_EQ(env.track_b.register_online_device({alice_id, alice_dev_id}, nullptr), ProtocolErrorCode::Ok);
  ASSERT_EQ(env.track_b.register_online_device({bob_id, bob_dev_id}, nullptr), ProtocolErrorCode::Ok);

  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const auto alice_eph = X25519KeyPair::generate();
  const auto bob_eph = X25519KeyPair::generate();

  teleneko::proto::track_b::SessionBindOffer offer;
  offer.set_session_id(sid);
  offer.set_initiator_user_id(alice_id);
  offer.set_initiator_device_id(alice_dev_id);
  offer.set_peer_user_id(bob_id);
  offer.set_peer_device_id(bob_dev_id);
  offer.set_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  offer.set_created_at_ms(now);

  const auto offer_pre = canonical_track_b_bind_offer_payload(
      sid, alice_id, alice_dev_id, bob_id, bob_dev_id, alice_eph.public_key, now);
  const auto forged_offer_sig = *ed25519_sign(offer_pre, attacker_sign.secret_key);
  offer.set_bind_sig(forged_offer_sig.data(), forged_offer_sig.size());

  std::string wire;
  offer.SerializeToString(&wire);
  BinaryFrameHeader offer_hdr{BinaryFrameHeader::kCurrentVersion, FrameTrack::TrackB,
                              FrameMsgType::TrackBSessionOffer, 0, 0,
                              static_cast<uint32_t>(wire.size())};
  const AuthenticatedPrincipal alice_p{alice_id, alice_dev_id, false};
  const auto bad_offer_resp = env.router.dispatch(
      alice_p, offer_hdr,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), now);
  EXPECT_EQ(bad_offer_resp.msg_type, FrameMsgType::ControlError);
  EXPECT_EQ(env.track_b.active_session_count(), 0U);

  const auto good_offer_sig = *ed25519_sign(offer_pre, alice_sign.secret_key);
  offer.set_bind_sig(good_offer_sig.data(), good_offer_sig.size());
  offer.SerializeToString(&wire);
  offer_hdr.payload_len = static_cast<uint32_t>(wire.size());
  const auto ok_offer_resp = env.router.dispatch(
      alice_p, offer_hdr,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), now);
  EXPECT_EQ(ok_offer_resp.msg_type, FrameMsgType::ControlAck);
  EXPECT_EQ(env.track_b.active_session_count(), 1U);

  // Track B SessionBindAccept: forged rejected, valid accepted (v2 full transcript)
  teleneko::proto::track_b::SessionBindAccept accept;
  accept.set_session_id(sid);
  accept.set_initiator_user_id(alice_id);
  accept.set_initiator_device_id(alice_dev_id);
  accept.set_initiator_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  accept.set_peer_user_id(bob_id);
  accept.set_peer_device_id(bob_dev_id);
  accept.set_ephemeral_x25519_pub(bob_eph.public_key.data(), bob_eph.public_key.size());
  accept.set_accepted_at_ms(now + 10);

  const auto accept_pre = canonical_track_b_bind_accept_payload(
      sid, alice_id, alice_dev_id, alice_eph.public_key, bob_id, bob_dev_id, bob_eph.public_key,
      now + 10);
  const auto bad_acc_sig = *ed25519_sign(accept_pre, attacker_sign.secret_key);
  accept.set_bind_sig(bad_acc_sig.data(), bad_acc_sig.size());
  accept.SerializeToString(&wire);
  BinaryFrameHeader acc_hdr{BinaryFrameHeader::kCurrentVersion, FrameTrack::TrackB,
                            FrameMsgType::TrackBSessionAccept, 0, 0,
                            static_cast<uint32_t>(wire.size())};
  const AuthenticatedPrincipal bob_p{bob_id, bob_dev_id, false};
  EXPECT_EQ(env.router.dispatch(
                bob_p, acc_hdr,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()),
                now + 10).msg_type,
            FrameMsgType::ControlError);

  const auto good_acc_sig = *ed25519_sign(accept_pre, bob_sign.secret_key);
  accept.set_bind_sig(good_acc_sig.data(), good_acc_sig.size());
  accept.SerializeToString(&wire);
  acc_hdr.payload_len = static_cast<uint32_t>(wire.size());
  EXPECT_EQ(env.router.dispatch(
                bob_p, acc_hdr,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()),
                now + 10).msg_type,
            FrameMsgType::ControlAck);

  // 4. Revoked device cannot send Track A messages
  ASSERT_TRUE(env.auth.revoke_user_device(alice_id, alice_dev_id, now + 20).ok());
  TrackAMessageRecord after_revoke;
  after_revoke.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  after_revoke.chat_id = chat_id;
  after_revoke.sender_id = alice_id;
  after_revoke.sender_device_id = alice_dev_id;
  after_revoke.epoch = 1;
  after_revoke.created_at_ms = now + 30;
  after_revoke.ciphertext = {0x09};
  const auto rev_pre = canonical_track_a_message_payload(
      after_revoke.chat_id, after_revoke.message_id, after_revoke.sender_id,
      after_revoke.sender_device_id, after_revoke.epoch, after_revoke.created_at_ms,
      after_revoke.ciphertext, after_revoke.content_nonce, after_revoke.wrapped_dek_group,
      after_revoke.group_wrap_nonce, after_revoke.wrapped_dek_audit,
      after_revoke.audit_key_version, after_revoke.media_sha256_refs);
  after_revoke.sig_sender = *ed25519_sign(rev_pre, alice_sign.secret_key);
  EXPECT_EQ(env.track_a.send_message(after_revoke, now + 30).status.code,
            ProtocolErrorCode::DeviceRevoked);
}

TEST(M3EpochKeyRedistributionTest, KickRotatesEpochAndSealsFreshKeyToRemainingActiveDevicesOnly) {
  M3TestEnv env;
  const int64_t now = 1'700'000'000'000LL;

  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  const std::string alice_dev1 = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string alice_dev2 = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string alice_revoked_dev = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string bob_dev = PrefixedUuidV7::generate(EntityPrefix::Device).str();

  const auto alice_dh1 = X25519KeyPair::generate();
  const auto alice_dh2 = X25519KeyPair::generate();
  const auto alice_dh_rev = X25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();

  ASSERT_TRUE(env.store.create_user(UserRecord{admin_id, "admin", "x", {}, {}, false, 0, "[]", "active", now, "", "", "", "", ""}).ok());
  ASSERT_TRUE(env.store.create_user(UserRecord{alice_id, "alice", "x", {}, {}, false, 0, "[]", "active", now, "", "", "", "", ""}).ok());
  ASSERT_TRUE(env.store.create_user(UserRecord{bob_id, "bob", "x", {}, {}, false, 0, "[]", "active", now, "", "", "", "", ""}).ok());

  ASSERT_TRUE(env.store.register_device(DeviceRecord{alice_dev1, alice_id, "laptop", {}, alice_dh1.public_key, std::nullopt, now, now}).ok());
  ASSERT_TRUE(env.store.register_device(DeviceRecord{alice_dev2, alice_id, "desktop", {}, alice_dh2.public_key, std::nullopt, now, now}).ok());
  ASSERT_TRUE(env.store.register_device(DeviceRecord{alice_revoked_dev, alice_id, "lost", {}, alice_dh_rev.public_key, std::nullopt, now, now}).ok());
  ASSERT_TRUE(env.store.revoke_device(alice_revoked_dev, now + 1).ok());
  ASSERT_TRUE(env.store.register_device(DeviceRecord{bob_dev, bob_id, "bob-pc", {}, bob_dh.public_key, std::nullopt, now, now}).ok());

  ASSERT_TRUE(env.store.create_chat(ChatRecord{chat_id, "public_channel", "EpochGroup", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_id, admin_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, now}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_id, alice_id, ChatRole::Member, default_permission_mask(ChatRole::Member), 1, "active", {}, now}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_id, bob_id, ChatRole::Member, default_permission_mask(ChatRole::Member), 1, "active", {1, 2, 3}, now}).ok());

  const auto new_epoch = env.track_a.kick_member_and_rotate_epoch(chat_id, admin_id, bob_id, now + 100);
  ASSERT_TRUE(new_epoch.ok());
  EXPECT_EQ(*new_epoch.value, 2U);

  // Kicked member's wrapped key bundle MUST be wiped.
  const auto bob_member = env.store.find_chat_member(chat_id, bob_id);
  ASSERT_TRUE(bob_member.ok());
  EXPECT_EQ(bob_member.value->join_state, "kicked");
  EXPECT_TRUE(bob_member.value->wrapped_epoch_key_for_devices.empty());

  // Remaining active member (Alice) receives sealed epoch-2 key for ONLY her 2 active devices.
  const auto alice_member = env.store.find_chat_member(chat_id, alice_id);
  ASSERT_TRUE(alice_member.ok());
  const auto bundle = EpochKeyDistributor::decode_device_key_bundle(
      alice_member.value->wrapped_epoch_key_for_devices);
  ASSERT_TRUE(bundle.has_value());
  ASSERT_EQ(bundle->size(), 2U);

  std::optional<SecureByteBuffer> key_from_dev1;
  std::optional<SecureByteBuffer> key_from_dev2;
  for (const auto& entry : *bundle) {
    EXPECT_NE(entry.device_id, alice_revoked_dev);
    if (entry.device_id == alice_dev1) {
      key_from_dev1 = EpochKeyDistributor::open_for_device(
          chat_id, 2, alice_dev1, entry.sealed_blob, alice_dh1.secret_key);
      // Kicked Bob cannot open Alice's blob
      EXPECT_FALSE(EpochKeyDistributor::open_for_device(
          chat_id, 2, alice_dev1, entry.sealed_blob, bob_dh.secret_key).has_value());
    } else if (entry.device_id == alice_dev2) {
      key_from_dev2 = EpochKeyDistributor::open_for_device(
          chat_id, 2, alice_dev2, entry.sealed_blob, alice_dh2.secret_key);
    }
  }
  ASSERT_TRUE(key_from_dev1.has_value());
  ASSERT_TRUE(key_from_dev2.has_value());
  EXPECT_EQ(key_from_dev1->size(), 32U);
  EXPECT_TRUE(std::equal(key_from_dev1->span().begin(), key_from_dev1->span().end(),
                         key_from_dev2->span().begin(), key_from_dev2->span().end()));
}

TEST(M3TotpRecoveryCodesTest, GeneratesAndAtomicallyConsumesSingleUseRecoveryCodes) {
  M3TestEnv env;
  const int64_t now = 1'700'000'000'000LL;
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto totp_secret = TotpAuthenticator::generate_secret();

  UserRecord u;
  u.user_id = uid;
  u.username = "recovery_user";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("StrongPass#2026");
  u.totp_secret_enc.assign(totp_secret.span().begin(), totp_secret.span().end());
  u.totp_enabled = true;
  u.created_at_ms = now;
  ASSERT_TRUE(env.store.create_user(u).ok());

  const auto codes_res = env.auth.provision_totp_recovery_codes(uid, 4);
  ASSERT_TRUE(codes_res.ok());
  ASSERT_EQ(codes_res.value->size(), 4U);
  for (const auto& c : *codes_res.value) {
    ASSERT_EQ(c.size(), 9U);
    EXPECT_EQ(c[4], '-');
  }

  // First use of recovery code #0 succeeds
  const auto login1 = env.auth.authenticate_user(
      "recovery_user", "StrongPass#2026", (*codes_res.value)[0], "", "dev1", {}, {}, now);
  ASSERT_TRUE(login1.ok());

  // Replaying recovery code #0 MUST fail
  const auto replay = env.auth.authenticate_user(
      "recovery_user", "StrongPass#2026", (*codes_res.value)[0], "", "dev2", {}, {}, now + 1000);
  EXPECT_FALSE(replay.ok());
  EXPECT_EQ(replay.status.code, ProtocolErrorCode::TotpInvalid);

  // Recovery code #1 still works
  const auto login2 = env.auth.authenticate_user(
      "recovery_user", "StrongPass#2026", (*codes_res.value)[1], "", "dev3", {}, {}, now + 2000);
  ASSERT_TRUE(login2.ok());

  // Bogus recovery code fails
  const auto bogus = env.auth.authenticate_user(
      "recovery_user", "StrongPass#2026", "AAAA-BBBB", "", "dev4", {}, {}, now + 3000);
  EXPECT_FALSE(bogus.ok());
  EXPECT_EQ(bogus.status.code, ProtocolErrorCode::TotpInvalid);
}

TEST(M3FuzzAndStressTest, BinaryFrameHeaderFuzzingAndConcurrentTrackBBackpressure) {
  // 1. Deterministic 10,000-iteration frame header fuzzing (never crashes, rejects invalid headers)
  std::mt19937_64 rng(0x7E1E4E60ULL);
  size_t decoded_ok = 0;
  for (int i = 0; i < 10000; ++i) {
    std::array<uint8_t, BinaryFrameHeader::kEncodedSize> buf{};
    for (auto& b : buf) {
      b = static_cast<uint8_t>(rng() & 0xFFU);
    }
    if (i % 5 == 0) {
      // Inject valid magic + version to stress-test deeper track/msg_type/payload_len branches
      buf[0] = BinaryFrameHeader::kMagic[0];
      buf[1] = BinaryFrameHeader::kMagic[1];
      buf[2] = BinaryFrameHeader::kMagic[2];
      buf[3] = BinaryFrameHeader::kMagic[3];
      buf[4] = BinaryFrameHeader::kCurrentVersion;
    }
    BinaryFrameHeader decoded{};
    const auto err = BinaryFrameHeader::decode(buf, decoded);
    if (err == ProtocolErrorCode::Ok) {
      ++decoded_ok;
      EXPECT_TRUE(is_msg_type_valid_for_track(decoded.track, decoded.msg_type));
      EXPECT_EQ(decoded.version, BinaryFrameHeader::kCurrentVersion);
    } else {
      EXPECT_NE(err, ProtocolErrorCode::Ok);
    }
  }
  EXPECT_LT(decoded_ok, 1000U);

  // 2. Concurrent multi-client Track B forwarder stress + backpressure + shutdown wipe
  RamOnlyFrameForwarder fwd(RamOnlyFrameForwarder::Limits{8, 16 * 1024});
  constexpr size_t kPairs = 4;
  std::vector<std::string> sids;
  std::vector<DeviceEndpointKey> ep_a, ep_b;
  for (size_t p = 0; p < kPairs; ++p) {
    sids.push_back(PrefixedUuidV7::generate(EntityPrefix::SecretB).str());
    ep_a.push_back({PrefixedUuidV7::generate(EntityPrefix::User).str(),
                    PrefixedUuidV7::generate(EntityPrefix::Device).str()});
    ep_b.push_back({PrefixedUuidV7::generate(EntityPrefix::User).str(),
                    PrefixedUuidV7::generate(EntityPrefix::Device).str()});
    ASSERT_EQ(fwd.register_online_device(ep_a.back(), nullptr), ProtocolErrorCode::Ok);
    ASSERT_EQ(fwd.register_online_device(ep_b.back(), nullptr), ProtocolErrorCode::Ok);
    ASSERT_EQ(fwd.bind_session(sids.back(), ep_a.back(), ep_b.back()), ProtocolErrorCode::Ok);
  }

  std::atomic<int> ok_count{0};
  std::atomic<int> backpressure_count{0};
  std::vector<std::thread> workers;
  for (size_t p = 0; p < kPairs; ++p) {
    workers.emplace_back([&, p]() {
      for (int k = 0; k < 200; ++k) {
        const auto rc = fwd.forward_frame(
            sids[p], ep_a[p], FrameMsgType::TrackBRatchetMessage, std::vector<uint8_t>(256, 0xAB));
        if (rc == ProtocolErrorCode::Ok) {
          ++ok_count;
        } else if (rc == ProtocolErrorCode::TrackBBackpressureFull) {
          ++backpressure_count;
        }
        if (k % 10 == 0) {
          (void)fwd.pop_queued_frame(ep_b[p]);
        }
      }
    });
    workers.emplace_back([&, p]() {
      for (int k = 0; k < 100; ++k) {
        (void)fwd.pop_queued_frame(ep_b[p]);
        std::this_thread::yield();
      }
    });
  }
  for (auto& t : workers) {
    t.join();
  }
  EXPECT_GT(ok_count.load(), 0);
  EXPECT_GT(backpressure_count.load(), 0);

  // Graceful shutdown wipe clears all active sessions & RAM queues cleanly
  fwd.broadcast_shutdown_wipe(1'700'000'000'000LL, "stress-test-shutdown");
  EXPECT_EQ(fwd.active_session_count(), 0U);
}

TEST(ServerTomlConfigAndJsonlLoggerTest, LoadsTomlEmitsJsonlAndRedactsTrackBAndSecrets) {
  using namespace teleneko::server::config;
  using namespace teleneko::server::logging;

  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_toml_log_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto cfg_path = tmp / "server.toml";
  const auto log_path = tmp / "server.jsonl";

  {
    std::ofstream ofs(cfg_path);
    ofs << "[storage]\n"
        << "db_path = \"/tmp/custom.db\"\n"
        << "mysql_port = 3307\n"
        << "[tls]\n"
        << "port = 10443\n"
        << "[logging]\n"
        << "format = \"jsonl\"\n"
        << "level = \"debug\"\n"
        << "file = \"" << log_path.string() << "\"\n"
        << "[hardening]\n"
        << "allow_unhardened_dev = true\n";
  }

  ServerRuntimeConfig cfg;
  std::string err;
  ASSERT_TRUE(load_server_config_toml(cfg_path, cfg, &err)) << err;
  EXPECT_EQ(cfg.sqlite_db_path, "/tmp/custom.db");
  EXPECT_EQ(cfg.mysql_port, 3307U);
  EXPECT_EQ(cfg.tls_port, 10443U);
  EXPECT_EQ(cfg.logging.format, LogFormat::Jsonl);
  EXPECT_EQ(cfg.logging.level, LogLevel::Debug);
  EXPECT_TRUE(cfg.allow_unhardened_dev);

  const std::string secret_b_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  {
    StructuredJsonlLogger logger(cfg.logging);
    logger.info("gateway", "rejected_cross_track_" + secret_b_id,
                {{"password", "SuperSecret!"},
                 {"totp_secret", "JBSWY3DPEHPK3PXP"},
                 {"session_ref", secret_b_id},
                 {"port", 10443}});
    logger.flush();
  }

  std::ifstream ifs(log_path);
  std::string line;
  ASSERT_TRUE(std::getline(ifs, line));
  const auto parsed = nlohmann::json::parse(line);
  EXPECT_EQ(parsed["level"], "info");
  EXPECT_EQ(parsed["component"], "gateway");
  EXPECT_EQ(parsed["event"].get<std::string>().find(secret_b_id), std::string::npos);
  EXPECT_NE(parsed["event"].get<std::string>().find("[REDACTED_TRACK_B]"), std::string::npos);
  EXPECT_EQ(parsed["fields"]["password"], "[REDACTED]");
  EXPECT_EQ(parsed["fields"]["totp_secret"], "[REDACTED]");
  EXPECT_EQ(parsed["fields"]["session_ref"], "[REDACTED_TRACK_B]");
  EXPECT_EQ(parsed["fields"]["port"], 10443);

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

TEST(TrackAAuditPolicyComplianceTest, ServerRejectsMissingStaleWrongModeAndWrongAuditorAuditBlobs) {
  M3TestEnv env;
  const int64_t now = 1'700'000'000'000LL;

  // Configure AllOfN (2-of-2) tenant audit policy at version 3.
  const auto aud_a = X25519KeyPair::generate();
  const auto aud_b = X25519KeyPair::generate();
  const auto aud_rogue = X25519KeyPair::generate();

  ServerPolicyRecord pol;
  pol.guest_enabled = true;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 90;
  pol.max_retention_days = 365;
  pol.active_audit_key_version = 3;
  pol.active_tak_pub = aud_a.public_key;
  pol.audit_policy_mode = AuditPolicyMode::AllOfN;
  pol.active_audit_auditors = {
      AuditorPublicKey{"party-a", aud_a.public_key},
      AuditorPublicKey{"party-b", aud_b.public_key},
  };
  pol.updated_at_ms = now;
  ASSERT_TRUE(env.store.upsert_policy(pol).ok());

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const auto alice_sign = Ed25519KeyPair::generate();
  UserRecord u;
  u.user_id = alice_id;
  u.username = "audit_enforce_alice";
  u.password_hash = *TotpAuthenticator::hash_secret_argon2id("pass-1234");
  u.identity_ed25519_pub = alice_sign.public_key;
  u.created_at_ms = now;
  ASSERT_TRUE(env.store.create_user(u).ok());
  ASSERT_TRUE(env.store.create_chat(ChatRecord{chat_id, "group", "AuditEnforce", 1, std::nullopt,
                                               std::nullopt, {}, {}, now})
                  .ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{
                  chat_id, alice_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                  1, "active", {}, now})
                  .ok());

  const auto epoch_key = SecureByteBuffer::random(32);
  const std::vector<uint8_t> pt = {'h', 'i'};

  auto submit_with = [&](const std::vector<uint8_t>& audit_blob, uint32_t ver) {
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = chat_id;
    m.sender_id = alice_id;
    m.epoch = 1;
    m.created_at_ms = now;
    m.ciphertext = {1, 2, 3};
    m.content_nonce.assign(24, 1);
    m.wrapped_dek_group.assign(48, 2);
    m.group_wrap_nonce.assign(24, 3);
    m.wrapped_dek_audit = audit_blob;
    m.audit_key_version = ver;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
    m.sig_sender = *ed25519_sign(pre, alice_sign.secret_key);
    return env.track_a.send_message(m, now);
  };

  // 1. Empty audit blob -> rejected.
  EXPECT_EQ(submit_with({}, 3).status.code, ProtocolErrorCode::InvalidSignature);

  // 2. Single-mode 92-byte blob under AllOfN policy -> rejected.
  EXPECT_EQ(submit_with(std::vector<uint8_t>(92, 0x05), 3).status.code,
            ProtocolErrorCode::InvalidSignature);

  // 3. Valid AllOfN envelope with stale audit_key_version (2 instead of 3) -> rejected.
  AuditPolicyConfig valid_cfg{AuditPolicyMode::AllOfN, pol.active_audit_auditors};
  const std::string mid_stale = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto env_stale = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, mid_stale, 1, 2}, pt, epoch_key.span(), valid_cfg);
  ASSERT_TRUE(env_stale.has_value());
  EXPECT_EQ(submit_with(env_stale->wrapped_dek_audit, 2).status.code,
            ProtocolErrorCode::InvalidSignature);

  // 4. AllOfN envelope with a rogue auditor public key (key_id mismatch) -> rejected.
  AuditPolicyConfig rogue_cfg{
      AuditPolicyMode::AllOfN,
      {AuditorPublicKey{"party-a", aud_a.public_key},
       AuditorPublicKey{"rogue", aud_rogue.public_key}}};
  const std::string mid_rogue = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto env_rogue = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, mid_rogue, 1, 3}, pt, epoch_key.span(), rogue_cfg);
  ASSERT_TRUE(env_rogue.has_value());
  EXPECT_EQ(submit_with(env_rogue->wrapped_dek_audit, 3).status.code,
            ProtocolErrorCode::InvalidSignature);

  // 5. Compliant AllOfN envelope at version 3 -> accepted!
  const std::string mid_ok = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto env_ok = seal_dual_key_envelope(
      DualKeyEnvelopeContext{chat_id, mid_ok, 1, 3}, pt, epoch_key.span(), valid_cfg);
  ASSERT_TRUE(env_ok.has_value());
  EXPECT_TRUE(submit_with(env_ok->wrapped_dek_audit, 3).ok());
}

TEST(TrackBHandshakeFreshnessAndAuthHardeningTest, RejectsStaleOffersAndHashesResumeTokens) {
  M3TestEnv env;
  const int64_t now = 1'780'000'000'000LL;

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string alice_dev = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string bob_dev = PrefixedUuidV7::generate(EntityPrefix::Device).str();

  UserRecord au;
  au.user_id = alice_id;
  au.username = "fresh_alice";
  au.password_hash = *TotpAuthenticator::hash_secret_argon2id("pass-alice-123");
  au.identity_ed25519_pub = alice_sign.public_key;
  au.created_at_ms = now;
  ASSERT_TRUE(env.store.create_user(au).ok());
  ASSERT_TRUE(env.store.register_device(
                  DeviceRecord{alice_dev, alice_id, "a-dev", alice_sign.public_key,
                               alice_dh.public_key, std::nullopt, now, now})
                  .ok());

  UserRecord bu;
  bu.user_id = bob_id;
  bu.username = "fresh_bob";
  bu.password_hash = *TotpAuthenticator::hash_secret_argon2id("pass-bob-123");
  bu.identity_ed25519_pub = bob_sign.public_key;
  bu.created_at_ms = now;
  ASSERT_TRUE(env.store.create_user(bu).ok());
  ASSERT_TRUE(env.store.register_device(
                  DeviceRecord{bob_dev, bob_id, "b-dev", bob_sign.public_key,
                               bob_dh.public_key, std::nullopt, now, now})
                  .ok());

  ASSERT_EQ(env.track_b.register_online_device({alice_id, alice_dev}, nullptr),
            ProtocolErrorCode::Ok);
  ASSERT_EQ(env.track_b.register_online_device({bob_id, bob_dev}, nullptr),
            ProtocolErrorCode::Ok);

  // 1. Stale Track B offer (10 minutes old -> outside +/-5 min window) MUST be rejected.
  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const auto alice_eph = X25519KeyPair::generate();
  const int64_t stale_ts = now - 10LL * 60LL * 1000LL;
  teleneko::proto::track_b::SessionBindOffer stale_offer;
  stale_offer.set_session_id(sid);
  stale_offer.set_initiator_user_id(alice_id);
  stale_offer.set_initiator_device_id(alice_dev);
  stale_offer.set_peer_user_id(bob_id);
  stale_offer.set_peer_device_id(bob_dev);
  stale_offer.set_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  stale_offer.set_created_at_ms(stale_ts);
  const auto stale_pre = canonical_track_b_bind_offer_payload(
      sid, alice_id, alice_dev, bob_id, bob_dev, alice_eph.public_key, stale_ts);
  const auto stale_sig = *ed25519_sign(stale_pre, alice_sign.secret_key);
  stale_offer.set_bind_sig(stale_sig.data(), stale_sig.size());

  std::string wire;
  stale_offer.SerializeToString(&wire);
  BinaryFrameHeader hdr{BinaryFrameHeader::kCurrentVersion, FrameTrack::TrackB,
                        FrameMsgType::TrackBSessionOffer, 0, 1,
                        static_cast<uint32_t>(wire.size())};
  const AuthenticatedPrincipal alice_p{alice_id, alice_dev, false};
  const auto stale_resp = env.router.dispatch(
      alice_p, hdr,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), now);
  EXPECT_EQ(stale_resp.msg_type, FrameMsgType::ControlError);
  EXPECT_EQ(env.track_b.active_session_count(), 0U);

  // 2. Hashed RAM-only resume token works exactly once and rejects replay.
  const std::string rtok = env.auth.issue_resume_token(alice_id, alice_dev, now);
  EXPECT_EQ(rtok.size(), 64U);
  EXPECT_TRUE(env.auth.authenticate_with_resume_token("fresh_alice", alice_dev, rtok, now + 1000).ok());
  EXPECT_FALSE(env.auth.authenticate_with_resume_token("fresh_alice", alice_dev, rtok, now + 2000).ok());
}

}  // namespace
