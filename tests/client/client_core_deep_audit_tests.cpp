/**
 * @file client_core_deep_audit_tests.cpp
 * @brief Comprehensive unit, boundary, adversarial, and cryptographic invariant tests
 *        for all offline `client-core` components with strict boolean assertions.
 */

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/crypto/gpg_detached_signer.hpp"
#include "teleneko/client/crypto/track_a_epoch_state.hpp"
#include "teleneko/client/crypto/track_b_double_ratchet.hpp"
#include "teleneko/client/media/in_memory_media_decoder.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/client/storage/local_message_search_index.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace {

using namespace teleneko::client::config;
using namespace teleneko::client::crypto;
using namespace teleneko::client::media;
using namespace teleneko::client::session;
using namespace teleneko::client::state;
using namespace teleneko::client::storage;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(const std::string& prefix) {
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    dir = std::filesystem::temp_directory_path() / (prefix + "_" + std::to_string(ts));
    std::filesystem::create_directories(dir);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

std::vector<uint8_t> to_bytes(std::string_view s) {
  return std::vector<uint8_t>(s.begin(), s.end());
}

TEST(ClientCoreDeepAudit, TrackBDoubleRatchetTransactionalAntiCorruption) {
  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string u_a = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string d_a = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string u_b = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string d_b = PrefixedUuidV7::generate(EntityPrefix::Device).str();

  // Invalid prefix or short root key must be rejected.
  const std::string bad_chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  auto bob_kp = X25519KeyPair::generate();
  const auto bob_pub = bob_kp.public_key;

  std::array<uint8_t, 32> root_raw{};
  root_raw.fill(0x5A);
  EXPECT_FALSE(TrackBDoubleRatchetSession::create_initiator(
                   bad_chat_id, u_a, d_a, u_b, d_b, SecureByteBuffer(root_raw), bob_pub)
                   .has_value());
  EXPECT_FALSE(TrackBDoubleRatchetSession::create_initiator(
                   sid, u_a, d_a, u_b, d_b, SecureByteBuffer(16), bob_pub)
                   .has_value());

  auto alice = TrackBDoubleRatchetSession::create_initiator(
      sid, u_a, d_a, u_b, d_b, SecureByteBuffer(root_raw), bob_pub);
  auto bob = TrackBDoubleRatchetSession::create_responder(
      sid, u_b, d_b, u_a, d_a, SecureByteBuffer(root_raw), std::move(bob_kp));
  ASSERT_TRUE(alice.has_value());
  ASSERT_TRUE(bob.has_value());

  const auto p0 = alice->encrypt_message(to_bytes("hello-0"), 10);
  const auto p1 = alice->encrypt_message(to_bytes("hello-1"), 10);
  const auto p2 = alice->encrypt_message(to_bytes("hello-2"), 10);
  ASSERT_TRUE(p0.has_value());
  ASSERT_TRUE(p1.has_value());
  ASSERT_TRUE(p2.has_value());

  // Attack 1: Forged packet with bogus DH pubkey MUST fail AND NOT corrupt Bob's ratchet state.
  TrackBRatchetPacket forged_dh = *p0;
  forged_dh.dh_pub = X25519KeyPair::generate().public_key;
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(forged_dh, 1000).has_value());

  // Attack 2: Tampered ciphertext MUST fail AND NOT advance recv_msg_num_.
  TrackBRatchetPacket tampered_ct = *p0;
  tampered_ct.ciphertext[0] ^= 0xFF;
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(tampered_ct, 1000).has_value());

  // Attack 3: Wrong session_id MUST fail.
  TrackBRatchetPacket wrong_sid = *p0;
  wrong_sid.session_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(wrong_sid, 1000).has_value());

  // Attack 4: Excessive skip (>64) MUST fail AND NOT corrupt state.
  TrackBRatchetPacket huge_skip = *p0;
  huge_skip.msg_num = 100;
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(huge_skip, 1000).has_value());

  // Attack 5: Tampered burn_after_read_sec TTL MUST fail AEAD (bound in v2 AAD).
  TrackBRatchetPacket tampered_ttl = *p0;
  tampered_ttl.burn_after_read_sec = 999999U;
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(tampered_ttl, 1000).has_value());

  // Legitimate packet p0 MUST still decrypt cleanly after all 5 attacks!
  const auto v0 = bob->decrypt_into_volatile_buffer(*p0, 1000);
  ASSERT_TRUE(v0.has_value());
  const auto plain0 = bob->read_and_burn(*v0, 1500);
  ASSERT_TRUE(plain0.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain0->data()), plain0->size()), "hello-0");
  // Second read of same volatile_id MUST fail (burned).
  EXPECT_FALSE(bob->read_and_burn(*v0, 1500).has_value());

  // Replay of p0 MUST fail.
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(*p0, 2000).has_value());

  // Skipping p1 and decrypting p2 directly MUST succeed AND stash p1's key in MKSKIPPED.
  const auto v2 = bob->decrypt_into_volatile_buffer(*p2, 2000);
  ASSERT_TRUE(v2.has_value());
  EXPECT_EQ(bob->skipped_key_count(), 1U);
  EXPECT_EQ(bob->volatile_message_count(), 1U);
  // Sweeping after TTL (2000 + 10*1000 = 12000) MUST burn without reading.
  EXPECT_EQ(bob->sweep_expired_messages(12001), 1U);
  EXPECT_EQ(bob->volatile_message_count(), 0U);
  EXPECT_FALSE(bob->read_and_burn(*v2, 12002).has_value());

  // Delayed out-of-order p1 MUST now decrypt via MKSKIPPED, and replay of p1 MUST fail.
  const auto v1 = bob->decrypt_into_volatile_buffer(*p1, 2100);
  ASSERT_TRUE(v1.has_value());
  EXPECT_EQ(bob->skipped_key_count(), 0U);
  const auto plain1 = bob->read_and_burn(*v1, 2200);
  ASSERT_TRUE(plain1.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain1->data()), plain1->size()), "hello-1");
  EXPECT_FALSE(bob->decrypt_into_volatile_buffer(*p1, 2300).has_value());

  // Bidirectional DH ratchet turn: Bob -> Alice, then Alice sends 2 packets on new DH chain
  // and Bob receives a cross-DH packet out of order (verifies prev_chain_len MKSKIPPED stashing).
  const auto reply = bob->encrypt_message(to_bytes("bob-reply"), 30);
  ASSERT_TRUE(reply.has_value());
  const auto vr = alice->decrypt_into_volatile_buffer(*reply, 3000);
  ASSERT_TRUE(vr.has_value());
  const auto plain_r = alice->read_and_burn(*vr, 3100);
  ASSERT_TRUE(plain_r.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain_r->data()), plain_r->size()),
            "bob-reply");

  const auto a_new_0 = alice->encrypt_message(to_bytes("new-dh-0"), 20);
  const auto a_new_1 = alice->encrypt_message(to_bytes("new-dh-1"), 20);
  ASSERT_TRUE(a_new_0.has_value());
  ASSERT_TRUE(a_new_1.has_value());
  EXPECT_EQ(a_new_0->prev_chain_len, 3U);
  // Deliver a_new_1 before a_new_0 across DH boundary; then deliver delayed a_new_0.
  const auto vn1 = bob->decrypt_into_volatile_buffer(*a_new_1, 3200);
  ASSERT_TRUE(vn1.has_value());
  const auto plain_n1 = bob->read_and_burn(*vn1, 3250);
  ASSERT_TRUE(plain_n1.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain_n1->data()), plain_n1->size()),
            "new-dh-1");
  const auto vn0 = bob->decrypt_into_volatile_buffer(*a_new_0, 3300);
  ASSERT_TRUE(vn0.has_value());
  const auto plain_n0 = bob->read_and_burn(*vn0, 3350);
  ASSERT_TRUE(plain_n0.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(plain_n0->data()), plain_n0->size()),
            "new-dh-0");

  // Emergency shutdown wipe latches permanently and clears skipped keys too.
  bob->emergency_shutdown_wipe();
  EXPECT_TRUE(bob->is_wiped());
  EXPECT_EQ(bob->skipped_key_count(), 0U);
  EXPECT_FALSE(bob->encrypt_message(to_bytes("after-wipe"), 10).has_value());
}

TEST(ClientCoreDeepAudit, EncryptedLocalVaultAdversarialAndExt1RoundTrip) {
  TempDirGuard tmp("teleneko_vault_audit");
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string did = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string sid_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();

  LocalVaultData d;
  d.server_host = "127.0.0.1";
  d.server_port = 9443;
  d.user_id = uid;
  d.username = "alice";
  d.device_id = did;
  d.device_name = "linux-tui";
  d.device_sign_ed25519_seed.fill(0x11);
  d.device_dh_x25519_secret.fill(0x22);
  d.server_checkpoint_ed25519_pub.fill(0x33);

  std::array<uint8_t, 32> ep1{}, ep2{};
  ep1.fill(0xAA);
  ep2.fill(0xBB);
  d.track_a_chats.push_back(VaultTrackAChatKeyState{cid, 2, ep2, 42});
  d.historical_epoch_keys.push_back(VaultHistoricalEpochKey{cid, 1, ep1});
  d.chat_drafts.push_back(VaultChatDraft{cid, "unsent draft text"});

  // Valid seal/save/load round-trip with EXT1 trailer.
  const auto vault_path = tmp.dir / "vault.tkv1";
  std::string err;
  ASSERT_TRUE(EncryptedLocalVault::save_to_file(vault_path, "strong-passphrase!", d, &err)) << err;
  const auto loaded = EncryptedLocalVault::load_from_file(vault_path, "strong-passphrase!", &err);
  ASSERT_TRUE(loaded.has_value()) << err;
  EXPECT_EQ(loaded->user_id, uid);
  EXPECT_EQ(loaded->device_id, did);
  ASSERT_EQ(loaded->track_a_chats.size(), 1U);
  EXPECT_EQ(loaded->track_a_chats[0].epoch, 2U);
  EXPECT_EQ(loaded->track_a_chats[0].last_synced_seq, 42U);
  ASSERT_EQ(loaded->historical_epoch_keys.size(), 1U);
  EXPECT_EQ(loaded->historical_epoch_keys[0].epoch, 1U);
  EXPECT_EQ(loaded->historical_epoch_keys[0].epoch_key, ep1);
  ASSERT_EQ(loaded->chat_drafts.size(), 1U);
  EXPECT_EQ(loaded->chat_drafts[0].draft_text, "unsent draft text");

  // Wrong passphrase MUST fail.
  EXPECT_FALSE(EncryptedLocalVault::load_from_file(vault_path, "wrong-pass", &err).has_value());
  // Empty passphrase MUST fail.
  EXPECT_FALSE(EncryptedLocalVault::seal_bytes("", d, &err).has_value());
  // Nonexistent file MUST fail.
  EXPECT_FALSE(
      EncryptedLocalVault::load_from_file(tmp.dir / "missing.tkv1", "strong-passphrase!", &err)
          .has_value());

  // Tampered header/version/salt/ciphertext/truncation MUST all fail.
  auto raw = EncryptedLocalVault::seal_bytes("strong-passphrase!", d, &err);
  ASSERT_TRUE(raw.has_value());
  {
    auto bad_magic = *raw;
    bad_magic[0] = 'X';
    EXPECT_FALSE(EncryptedLocalVault::open_bytes("strong-passphrase!", bad_magic, &err).has_value());
  }
  {
    auto bad_ver = *raw;
    bad_ver[4] = 99;
    EXPECT_FALSE(EncryptedLocalVault::open_bytes("strong-passphrase!", bad_ver, &err).has_value());
  }
  {
    auto bad_salt = *raw;
    bad_salt[6] ^= 0x01;
    EXPECT_FALSE(EncryptedLocalVault::open_bytes("strong-passphrase!", bad_salt, &err).has_value());
  }
  {
    auto bad_ct = *raw;
    bad_ct.back() ^= 0x80;
    EXPECT_FALSE(EncryptedLocalVault::open_bytes("strong-passphrase!", bad_ct, &err).has_value());
  }
  {
    std::vector<uint8_t> truncated(raw->begin(), raw->begin() + 16);
    EXPECT_FALSE(EncryptedLocalVault::open_bytes("strong-passphrase!", truncated, &err).has_value());
  }

  // Structural Track B isolation: s_* rejected in track_a_chats, chat_drafts, historical_epoch_keys.
  {
    LocalVaultData bad = d;
    bad.track_a_chats[0].chat_id = sid_b;
    EXPECT_FALSE(EncryptedLocalVault::validate(bad, &err));
  }
  {
    LocalVaultData bad = d;
    bad.chat_drafts[0].chat_id = sid_b;
    EXPECT_FALSE(EncryptedLocalVault::validate(bad, &err));
  }
  {
    LocalVaultData bad = d;
    bad.historical_epoch_keys[0].chat_id = sid_b;
    EXPECT_FALSE(EncryptedLocalVault::validate(bad, &err));
  }
  {
    LocalVaultData bad = d;
    bad.user_id = "invalid_user";
    EXPECT_FALSE(EncryptedLocalVault::validate(bad, &err));
  }

  // EXT2 TOFU persistence round-trip (known device signing keys + pinned server SPKI SHA-256).
  {
    LocalVaultData ext2 = d;
    ext2.pinned_server_spki_sha256 = std::string(64U, 'a');
    VaultPinnedDeviceKey pk;
    pk.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    pk.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    pk.sign_ed25519_pub.fill(0x5B);
    ext2.pinned_device_keys.push_back(pk);

    const auto bytes = EncryptedLocalVault::seal_bytes("strong-passphrase!", ext2, &err);
    ASSERT_TRUE(bytes.has_value()) << err;
    const auto reopened = EncryptedLocalVault::open_bytes("strong-passphrase!", *bytes, &err);
    ASSERT_TRUE(reopened.has_value()) << err;
    EXPECT_EQ(reopened->pinned_server_spki_sha256, ext2.pinned_server_spki_sha256);
    ASSERT_EQ(reopened->pinned_device_keys.size(), 1U);
    EXPECT_EQ(reopened->pinned_device_keys[0].user_id, pk.user_id);
    EXPECT_EQ(reopened->pinned_device_keys[0].device_id, pk.device_id);
    EXPECT_EQ(reopened->pinned_device_keys[0].sign_ed25519_pub, pk.sign_ed25519_pub);

    LocalVaultData bad_spki = ext2;
    bad_spki.pinned_server_spki_sha256 = "not-64-hex";
    EXPECT_FALSE(EncryptedLocalVault::validate(bad_spki, &err));

    LocalVaultData bad_pin = ext2;
    bad_pin.pinned_device_keys[0].user_id = sid_b;
    EXPECT_FALSE(EncryptedLocalVault::validate(bad_pin, &err));
  }
}

TEST(ClientCoreDeepAudit, ClientRuntimeConfigBoundaryAndRoundTrip) {
  TempDirGuard tmp("teleneko_cfg_audit");
  ClientRuntimeConfig cfg;
  cfg.server_host = "chat.example.com";
  cfg.server_port = 9443;
  cfg.ca_bundle_pem_path = "C:\\certs\\ca \"quoted\".pem";
  cfg.verify_peer = true;
  cfg.heartbeat_interval_sec = 15;
  cfg.auto_reconnect = true;
  cfg.reconnect_base_delay_ms = 250;
  cfg.reconnect_max_delay_ms = 8000;
  cfg.auto_sync_window_days = 14;
  cfg.page_size = 75;
  cfg.theme = "mocha";
  cfg.media_render_mode = "halfblock";
  cfg.gpg_key_fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
  cfg.gpg_auto_sign_messages = true;

  std::string err;
  const auto path = tmp.dir / "client.toml";
  ASSERT_TRUE(ClientRuntimeConfigLoader::save_to_file(path, cfg, &err)) << err;

  ClientRuntimeConfig loaded;
  ASSERT_TRUE(ClientRuntimeConfigLoader::load_from_file(path, loaded, &err)) << err;
  EXPECT_EQ(loaded.server_host, cfg.server_host);
  EXPECT_EQ(loaded.server_port, cfg.server_port);
  EXPECT_EQ(loaded.ca_bundle_pem_path, cfg.ca_bundle_pem_path);
  EXPECT_EQ(loaded.auto_sync_window_days, 14U);
  EXPECT_EQ(loaded.page_size, 75U);
  EXPECT_EQ(loaded.media_render_mode, "halfblock");
  EXPECT_TRUE(loaded.gpg_auto_sign_messages);

  const auto sc = loaded.to_session_config();
  EXPECT_EQ(sc.host, "chat.example.com");
  EXPECT_EQ(sc.port, 9443U);
  EXPECT_TRUE(sc.auto_reconnect);

  // Validation boundary checks.
  auto expect_invalid = [](ClientRuntimeConfig bad) {
    std::string e;
    EXPECT_FALSE(ClientRuntimeConfigLoader::validate(bad, &e));
    EXPECT_FALSE(e.empty());
  };
  { auto b = cfg; b.server_host.clear(); expect_invalid(b); }
  { auto b = cfg; b.server_port = 0; expect_invalid(b); }
  { auto b = cfg; b.reconnect_base_delay_ms = 0; expect_invalid(b); }
  { auto b = cfg; b.reconnect_max_delay_ms = 100; expect_invalid(b); }
  { auto b = cfg; b.auto_sync_window_days = 0; expect_invalid(b); }
  { auto b = cfg; b.auto_sync_window_days = 3651; expect_invalid(b); }
  { auto b = cfg; b.page_size = 0; expect_invalid(b); }
  { auto b = cfg; b.page_size = 201; expect_invalid(b); }
  { auto b = cfg; b.media_render_mode = "invalid_mode"; expect_invalid(b); }
  { auto b = cfg; b.gpg_key_fingerprint = "NOT_A_FINGERPRINT"; expect_invalid(b); }

  EXPECT_FALSE(ClientRuntimeConfigLoader::load_from_file(tmp.dir / "none.toml", loaded, &err));
  EXPECT_FALSE(ClientRuntimeConfigLoader::load_from_string("[server\nbroken", loaded, &err));
  EXPECT_FALSE(ClientRuntimeConfigLoader::default_config_path().empty());
  EXPECT_FALSE(ClientRuntimeConfigLoader::default_vault_path().empty());
}

TEST(ClientCoreDeepAudit, LocalMessageSearchIndexExhaustiveAndIsolation) {
  LocalMessageSearchIndex idx(/*max_messages_per_chat=*/3);
  const std::string cid1 = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string cid2 = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string sid_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string u1 = PrefixedUuidV7::generate(EntityPrefix::User).str();

  // Reject Track B IDs and invalid seq/message_id.
  CachedTrackAMessage bad_msg;
  bad_msg.chat_id = sid_b;
  bad_msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  bad_msg.chat_seq = 1;
  EXPECT_FALSE(idx.upsert_message(bad_msg));
  EXPECT_FALSE(idx.set_draft(sid_b, "secret draft"));

  bad_msg.chat_id = cid1;
  bad_msg.chat_seq = 0;
  EXPECT_FALSE(idx.upsert_message(bad_msg));

  // Insert 4 messages into cid1 (max=3 -> seq 1 evicted).
  std::vector<std::string> mids;
  for (uint64_t seq = 1; seq <= 4; ++seq) {
    CachedTrackAMessage m;
    m.chat_id = cid1;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_seq = seq;
    m.sender_id = u1;
    m.created_at_ms = static_cast<int64_t>(seq * 1000);
    m.decrypted_ok = true;
    m.content.body = "Message number " + std::to_string(seq);
    if (seq == 3) {
      MediaAttachment att;
      att.filename = "Quarterly_Report.PDF";
      m.content.attachments.push_back(att);
    }
    if (seq == 4) {
      m.reply_to_message_id = mids[1];  // replies to seq 2
      m.content.reply_quote = ReplyQuoteInfo{
          .target_message_id = mids[1], .target_sender_id = u1, .snippet = "seq2"};
      m.content.forward_origin = ForwardOrigin{
          .is_forwarded = true, .origin_sender_hint = "CaptainNeko", .origin_created_at_ms = 100};
    }
    mids.push_back(m.message_id);
    EXPECT_TRUE(idx.upsert_message(m));
  }
  const auto listed = idx.list_chat_messages(cid1);
  ASSERT_EQ(listed.size(), 3U);
  EXPECT_EQ(listed.front().chat_seq, 2U);
  EXPECT_EQ(listed.back().chat_seq, 4U);

  // Evicted seq 1 must also be removed from the O(1) message_id index.
  EXPECT_FALSE(idx.find_message(cid1, mids[0]).has_value());
  EXPECT_TRUE(idx.find_message(cid1, mids[1]).has_value());

  // Search matches body, attachment filename, and forward_origin hint case-insensitively.
  EXPECT_EQ(idx.search("quarterly_report").size(), 1U);
  EXPECT_EQ(idx.search("captainneko").size(), 1U);
  EXPECT_EQ(idx.search("message", cid1, 2).size(), 2U);
  EXPECT_TRUE(idx.search("message", cid2, 10).empty());
  EXPECT_TRUE(idx.search("").empty());

  // Reactions add/dedup/remove.
  EXPECT_TRUE(idx.apply_reaction_update(cid1, mids[1], "👍", u1, true));
  EXPECT_TRUE(idx.apply_reaction_update(cid1, mids[1], "👍", u1, true));  // dedup
  auto f2 = idx.find_message(cid1, mids[1]);
  ASSERT_TRUE(f2.has_value());
  ASSERT_EQ(f2->reactions.size(), 1U);
  EXPECT_EQ(f2->reactions[0].principal_ids.size(), 1U);
  EXPECT_TRUE(idx.apply_reaction_update(cid1, mids[1], "👍", u1, false));
  f2 = idx.find_message(cid1, mids[1]);
  ASSERT_TRUE(f2.has_value());
  EXPECT_TRUE(f2->reactions.empty());

  // Recall seq 2 -> wipes seq 2 content/reactions/search blob AND masks reply_quote on seq 4.
  EXPECT_TRUE(idx.mark_recalled(cid1, mids[1]));
  EXPECT_TRUE(idx.search("number 2").empty());
  EXPECT_EQ(idx.search("quarterly_report").size(), 1U);
  f2 = idx.find_message(cid1, mids[1]);
  ASSERT_TRUE(f2.has_value());
  EXPECT_TRUE(f2->is_recalled);
  EXPECT_FALSE(f2->decrypted_ok);
  EXPECT_TRUE(f2->content.body.empty());
  const auto f4 = idx.find_message(cid1, mids[3]);
  ASSERT_TRUE(f4.has_value());
  EXPECT_TRUE(f4->reply_target_recalled);
  EXPECT_FALSE(f4->content.reply_quote.has_value());

  // Drafts set/get/export/clear.
  EXPECT_TRUE(idx.set_draft(cid1, "hello draft"));
  EXPECT_EQ(idx.get_draft(cid1), "hello draft");
  EXPECT_EQ(idx.export_drafts().size(), 1U);
  EXPECT_TRUE(idx.set_draft(cid1, ""));
  EXPECT_TRUE(idx.get_draft(cid1).empty());

  idx.clear_chat(cid1);
  EXPECT_TRUE(idx.list_chat_messages(cid1).empty());
  idx.clear_all();
}

TEST(ClientCoreDeepAudit, InMemoryMediaDecoderAdversarialInputs) {
  // Valid RGBA8888 2x2 frame.
  const std::vector<uint8_t> rgba(2 * 2 * 4, 0x7F);
  const auto ok_rgba = InMemoryMediaDecoder::from_rgba_buffer(2, 2, rgba);
  ASSERT_TRUE(ok_rgba.has_value());
  EXPECT_EQ(ok_rgba->width, 2U);
  EXPECT_EQ(ok_rgba->height, 2U);
  EXPECT_EQ(ok_rgba->rgba_pixels.size(), 16U);

  // Invalid RGBA dimensions / buffer length.
  EXPECT_FALSE(InMemoryMediaDecoder::from_rgba_buffer(0, 2, {}).has_value());
  EXPECT_FALSE(InMemoryMediaDecoder::from_rgba_buffer(InMemoryMediaDecoder::kMaxDimension + 1, 1, {})
                   .has_value());
  EXPECT_FALSE(InMemoryMediaDecoder::from_rgba_buffer(2, 2, std::vector<uint8_t>(12, 0)).has_value());

  // Valid PPM P6 with comment line.
  std::string ppm = "P6\n# generated test\n2 1\n255\n";
  ppm.push_back(static_cast<char>(10));
  ppm.push_back(static_cast<char>(20));
  ppm.push_back(static_cast<char>(30));
  ppm.push_back(static_cast<char>(40));
  ppm.push_back(static_cast<char>(50));
  ppm.push_back(static_cast<char>(60));
  const auto decoded = InMemoryMediaDecoder::decode_ppm_p6(to_bytes(ppm));
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->width, 2U);
  EXPECT_EQ(decoded->height, 1U);
  EXPECT_EQ(decoded->rgba_pixels.data()[0], 10U);
  EXPECT_EQ(decoded->rgba_pixels.data()[3], 255U);
  EXPECT_EQ(decoded->rgba_pixels.data()[4], 40U);

  // Invalid PPM P6 inputs.
  EXPECT_FALSE(InMemoryMediaDecoder::decode_ppm_p6(to_bytes("P3 1 1 255 0 0 0")).has_value());
  EXPECT_FALSE(InMemoryMediaDecoder::decode_ppm_p6(to_bytes("P6 1 1 65535 \x00\x00\x00")).has_value());
  EXPECT_FALSE(InMemoryMediaDecoder::decode_ppm_p6(to_bytes("P6 abc 1 255 \x00\x00\x00")).has_value());
  EXPECT_FALSE(InMemoryMediaDecoder::decode_ppm_p6(to_bytes("P6 2 2 255 \x01\x02")).has_value());
}

TEST(ClientCoreDeepAudit, MerkleCheckpointVerifierChainAndTamperRejection) {
  const auto srv_kp = Ed25519KeyPair::generate();
  const auto wrong_kp = Ed25519KeyPair::generate();
  const std::string cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  auto sign_ckpt = [&](ClientCheckpointView& v) {
    CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
    ser.write_string(v.chat_id);
    ser.write_u64(v.checkpoint_seq);
    ser.write_u64(v.epoch);
    ser.write_u64(v.range_start_seq);
    ser.write_u64(v.range_end_seq);
    ser.write_fixed_bytes(v.prev_checkpoint_hash);
    ser.write_fixed_bytes(v.merkle_root);
    ser.write_i64(v.created_at_ms);
    const auto sig = ed25519_sign(ser.span(), srv_kp.secret_key);
    ASSERT_TRUE(sig.has_value());
    v.server_sig = *sig;
  };

  std::vector<std::array<uint8_t, 32>> leaves(2);
  leaves[0] = sha256_digest(to_bytes("leaf-0"));
  leaves[1] = sha256_digest(to_bytes("leaf-1"));
  const auto root1 = MerkleHashTree::compute_root(leaves);
  const auto proof0 = MerkleHashTree::generate_inclusion_proof(leaves, 0);

  ClientCheckpointView c1;
  c1.chat_id = cid;
  c1.checkpoint_seq = 1;
  c1.epoch = 1;
  c1.range_start_seq = 1;
  c1.range_end_seq = 2;
  c1.merkle_root = root1;
  c1.created_at_ms = 1000;
  sign_ckpt(c1);

  MerkleCheckpointVerifier verifier(srv_kp.public_key);
  EXPECT_TRUE(verifier.verify_checkpoint(c1, std::nullopt));
  ASSERT_TRUE(proof0.has_value());
  EXPECT_TRUE(MerkleCheckpointVerifier::verify_leaf_inclusion(leaves[0], *proof0, c1));

  // Wrong server pubkey rejected.
  EXPECT_FALSE(MerkleCheckpointVerifier(wrong_kp.public_key).verify_checkpoint(c1, std::nullopt));

  // Valid chained checkpoint c2.
  CanonicalSerializer prev_ser("teleneko.v1.merkle.ckpt");
  prev_ser.write_string(c1.chat_id);
  prev_ser.write_u64(c1.checkpoint_seq);
  prev_ser.write_fixed_bytes(c1.merkle_root);

  ClientCheckpointView c2 = c1;
  c2.checkpoint_seq = 2;
  c2.range_start_seq = 3;
  c2.range_end_seq = 4;
  c2.prev_checkpoint_hash = sha256_digest(prev_ser.span());
  c2.merkle_root = sha256_digest(to_bytes("root-2"));
  c2.created_at_ms = 2000;
  sign_ckpt(c2);
  EXPECT_TRUE(verifier.verify_checkpoint(c2, c1));

  // Broken prev hash, skipped sequence, and tampered signature rejected.
  {
    auto bad = c2;
    bad.prev_checkpoint_hash[0] ^= 0xFF;
    sign_ckpt(bad);
    EXPECT_FALSE(verifier.verify_checkpoint(bad, c1));
  }
  {
    auto bad = c2;
    bad.checkpoint_seq = 3;
    sign_ckpt(bad);
    EXPECT_FALSE(verifier.verify_checkpoint(bad, c1));
  }
  {
    auto bad = c2;
    bad.server_sig[0] ^= 0x01;
    EXPECT_FALSE(verifier.verify_checkpoint(bad, c1));
  }
}

TEST(ClientCoreDeepAudit, TrackAEpochStateSingleMultiAuditorAndRollback) {
  const std::string cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  std::array<uint8_t, 32> key1{};
  key1.fill(0x42);
  TrackAEpochState st(cid, 1, SecureByteBuffer(key1));

  const auto aud1 = X25519KeyPair::generate();
  const auto aud2 = X25519KeyPair::generate();
  AuditPolicyConfig policy;
  policy.mode = AuditPolicyMode::AllOfN;
  policy.auditors.push_back(AuditorPublicKey{"aud1", aud1.public_key});
  policy.auditors.push_back(AuditorPublicKey{"aud2", aud2.public_key});

  const std::string m1 = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto env1 = st.seal_message(m1, 1, to_bytes("multi-auditor-msg"), policy);
  ASSERT_TRUE(env1.has_value());
  EXPECT_EQ(st.chain_step(), 1U);

  // Non-monotonic epoch or bad key size rejected.
  EXPECT_FALSE(st.rotate_epoch(1, SecureByteBuffer(32)));
  EXPECT_FALSE(st.rotate_epoch(2, SecureByteBuffer(16)));

  std::array<uint8_t, 32> key2{};
  key2.fill(0x99);
  EXPECT_TRUE(st.rotate_epoch(2, SecureByteBuffer(key2)));
  EXPECT_EQ(st.epoch(), 2U);
  EXPECT_EQ(st.chain_step(), 0U);
}

TEST(ClientCoreDeepAudit, GpgStatusParserAndOfflineEngineTrackBGuards) {
  const std::string fpr_sub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const std::string fpr_pri = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
  const std::string status =
      "[GNUPG:] VALIDSIG " + fpr_sub + " 2026-01-01 1767225600 0 4 0 22 8 00 " + fpr_pri + "\n";

  std::string matched;
  EXPECT_TRUE(GpgDetachedSigner::parse_validsig_status_output(status, fpr_sub, &matched));
  EXPECT_EQ(matched, fpr_sub);
  EXPECT_TRUE(GpgDetachedSigner::parse_validsig_status_output(status, fpr_pri, &matched));
  EXPECT_EQ(matched, fpr_pri);
  EXPECT_FALSE(GpgDetachedSigner::parse_validsig_status_output(
      status, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", &matched));
  EXPECT_FALSE(GpgDetachedSigner::parse_validsig_status_output(status, "BAD", &matched));

  // Verify ClientAppEngine rejects Track B IDs on Track A media & forward APIs upfront.
  ClientRuntimeConfig cfg;
  cfg.server_host = "127.0.0.1";
  cfg.server_port = 1;
  ClientAppEngine engine(cfg);
  const std::string sid_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string cid_a = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string mid = PrefixedUuidV7::generate(EntityPrefix::Message).str();

  const auto up_b = engine.upload_track_a_media(sid_b, to_bytes("abc"), "a.bin");
  EXPECT_FALSE(up_b.ok);
  EXPECT_EQ(up_b.code, ProtocolErrorCode::Forbidden);

  const auto up_empty = engine.upload_track_a_media(cid_a, {}, "empty.bin");
  EXPECT_FALSE(up_empty.ok);
  EXPECT_EQ(up_empty.code, ProtocolErrorCode::BadFrameHeader);

  MediaAttachment bad_att;
  bad_att.sha256_hex = "short";
  const auto dl_bad = engine.download_track_a_media(cid_a, bad_att);
  EXPECT_FALSE(dl_bad.ok);
  EXPECT_EQ(dl_bad.code, ProtocolErrorCode::BadFrameHeader);

  const auto fwd_b = engine.forward_track_a_message(cid_a, mid, sid_b);
  EXPECT_FALSE(fwd_b.ok);
  EXPECT_EQ(fwd_b.code, ProtocolErrorCode::Forbidden);
}

}  // namespace
