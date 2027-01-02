#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <string>
#include <vector>

#include "inline_media_fallback_renderer.hpp"
#include "markdown_terminal_renderer.hpp"
#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/network/proxy_tunnel_dialer.hpp"
#include "teleneko/client/crypto/track_a_epoch_state.hpp"
#include "teleneko/client/crypto/track_b_double_ratchet.hpp"
#include "teleneko/client/media/in_memory_media_decoder.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/client/storage/local_message_search_index.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "terminal_capability_probe.hpp"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::protocol;
using namespace teleneko::client::crypto;
using namespace teleneko::client::state;
using namespace teleneko::client::media;
using namespace teleneko::tui;

TEST(TrackAEpochStateTest, RatchetsSenderChainAndRotatesEpoch) {
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const auto tak = X25519KeyPair::generate();

  TrackAEpochState state(chat_id, 1, SecureByteBuffer::random(32));
  const std::string text = "Epoch 1 message";
  const auto env = state.seal_message(
      msg_id, 1,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
      tak.public_key);
  ASSERT_TRUE(env.has_value());
  EXPECT_EQ(state.chain_step(), 1U);

  // Offline auditor can decrypt using TAK_priv
  const auto dec = open_dual_key_envelope_for_audit(
      DualKeyEnvelopeContext{chat_id, msg_id, 1, 1}, *env, tak.secret_key);
  ASSERT_TRUE(dec.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(dec->data()), dec->size()), text);

  // Epoch rotation rejects rollback and resets chain step
  EXPECT_FALSE(state.rotate_epoch(1, SecureByteBuffer::random(32)));
  EXPECT_TRUE(state.rotate_epoch(2, SecureByteBuffer::random(32)));
  EXPECT_EQ(state.epoch(), 2U);
  EXPECT_EQ(state.chain_step(), 0U);
}

TEST(TrackBDoubleRatchetTest, BidirectionalExchangeBurnAfterReadAndShutdownWipe) {
  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string u_a = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string d_a = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string u_b = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string d_b = PrefixedUuidV7::generate(EntityPrefix::Device).str();

  // Guest IDs are rejected for Track B Double Ratchet
  const std::string g_id = PrefixedUuidV7::generate(EntityPrefix::Guest).str();
  auto bob_kp = X25519KeyPair::generate();
  EXPECT_FALSE(TrackBDoubleRatchetSession::create_initiator(
                   sid, g_id, d_a, u_b, d_b, SecureByteBuffer::random(32), bob_kp.public_key)
                   .has_value());

  const auto shared_root = SecureByteBuffer::random(32);
  auto alice = TrackBDoubleRatchetSession::create_initiator(
      sid, u_a, d_a, u_b, d_b, SecureByteBuffer(shared_root.span()), bob_kp.public_key);
  auto bob = TrackBDoubleRatchetSession::create_responder(
      sid, u_b, d_b, u_a, d_a, SecureByteBuffer(shared_root.span()), std::move(bob_kp));
  ASSERT_TRUE(alice.has_value());
  ASSERT_TRUE(bob.has_value());

  const int64_t t0 = 1'700'000'000'000LL;
  const std::string m1 = "Top-secret RAM-only hello";
  const auto pkt1 = alice->encrypt_message(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m1.data()), m1.size()), 10);
  ASSERT_TRUE(pkt1.has_value());

  const auto vid1 = bob->decrypt_into_volatile_buffer(*pkt1, t0);
  ASSERT_TRUE(vid1.has_value());
  EXPECT_EQ(bob->volatile_message_count(), 1U);

  // First read succeeds and immediately burns the message from RAM
  const auto read1 = bob->read_and_burn(*vid1, t0 + 1000);
  ASSERT_TRUE(read1.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(read1->data()), read1->size()), m1);
  EXPECT_EQ(bob->volatile_message_count(), 0U);
  EXPECT_FALSE(bob->read_and_burn(*vid1, t0 + 1001).has_value());

  // Bob replies (triggers DH ratchet step on Alice)
  const std::string m2 = "Reply from Bob";
  const auto pkt2 = bob->encrypt_message(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m2.data()), m2.size()), 5);
  ASSERT_TRUE(pkt2.has_value());
  const auto vid2 = alice->decrypt_into_volatile_buffer(*pkt2, t0 + 2000);
  ASSERT_TRUE(vid2.has_value());

  // Expiry sweep burns unread expired messages
  EXPECT_EQ(alice->sweep_expired_messages(t0 + 10'000), 1U);
  EXPECT_EQ(alice->volatile_message_count(), 0U);

  // Emergency shutdown wipe invalidates session
  alice->emergency_shutdown_wipe();
  EXPECT_TRUE(alice->is_wiped());
  EXPECT_FALSE(alice->encrypt_message(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m1.data()), m1.size())).has_value());
}

TEST(MerkleCheckpointVerifierTest, VerifiesChainedCheckpointsAndDetectsTampering) {
  const auto server_kp = Ed25519KeyPair::generate();
  const MerkleCheckpointVerifier verifier(server_kp.public_key);
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  ClientCheckpointView ckpt1;
  ckpt1.chat_id = chat_id;
  ckpt1.checkpoint_seq = 1;
  ckpt1.epoch = 1;
  ckpt1.range_start_seq = 1;
  ckpt1.range_end_seq = 10;
  ckpt1.merkle_root = sha256_digest(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>("root1"), 5));
  ckpt1.created_at_ms = 1'700'000'000'000LL;

  CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
  ser.write_string(ckpt1.chat_id);
  ser.write_u64(ckpt1.checkpoint_seq);
  ser.write_u64(ckpt1.epoch);
  ser.write_u64(ckpt1.range_start_seq);
  ser.write_u64(ckpt1.range_end_seq);
  ser.write_fixed_bytes(ckpt1.prev_checkpoint_hash);
  ser.write_fixed_bytes(ckpt1.merkle_root);
  ser.write_i64(ckpt1.created_at_ms);
  ckpt1.server_sig = *ed25519_sign(ser.span(), server_kp.secret_key);

  EXPECT_TRUE(verifier.verify_checkpoint(ckpt1, std::nullopt));

  // Tampering root breaks signature verification
  ClientCheckpointView tampered = ckpt1;
  tampered.merkle_root[0] ^= 0x01U;
  EXPECT_FALSE(verifier.verify_checkpoint(tampered, std::nullopt));
}

TEST(InMemoryMediaAndTuiRendererTest, DecodesPpmInRamAndRendersAcrossAllGraphicsTiers) {
  // 2x2 binary PPM (P6) purely in RAM
  const std::string header = "P6\n2 2\n255\n";
  std::vector<uint8_t> ppm(header.begin(), header.end());
  const std::vector<uint8_t> rgb = {
      255, 0, 0,    0, 255, 0,
      0, 0, 255,    255, 255, 255,
  };
  ppm.insert(ppm.end(), rgb.begin(), rgb.end());

  auto frame = InMemoryMediaDecoder::decode_ppm_p6(ppm);
  ASSERT_TRUE(frame.has_value());
  EXPECT_EQ(frame->width, 2U);
  EXPECT_EQ(frame->height, 2U);
  EXPECT_EQ(frame->rgba_pixels.size(), 16U);

  // Probe all capability tiers
  TerminalEnvironmentSnapshot kitty_env;
  kitty_env.kitty_window_id = "1";
  EXPECT_EQ(probe_graphics_capability(kitty_env), TerminalGraphicsCapability::KittyGraphics);

  TerminalEnvironmentSnapshot iterm_env;
  iterm_env.term_program = "iTerm.app";
  EXPECT_EQ(probe_graphics_capability(iterm_env), TerminalGraphicsCapability::ITerm2Inline);

  TerminalEnvironmentSnapshot sixel_env;
  sixel_env.sixel_support = "1";
  EXPECT_EQ(probe_graphics_capability(sixel_env), TerminalGraphicsCapability::Sixel);

  TerminalEnvironmentSnapshot wt_env;
  wt_env.wt_session = "guid";
  EXPECT_EQ(probe_graphics_capability(wt_env), TerminalGraphicsCapability::HalfBlockTrueColor);

  TerminalEnvironmentSnapshot plain_env;
  plain_env.no_color = true;
  EXPECT_EQ(probe_graphics_capability(plain_env), TerminalGraphicsCapability::AsciiArt);

  EXPECT_NE(InlineMediaFallbackRenderer::render_frame(*frame, TerminalGraphicsCapability::KittyGraphics).find("\x1b_G"),
            std::string::npos);
  EXPECT_NE(InlineMediaFallbackRenderer::render_frame(*frame, TerminalGraphicsCapability::ITerm2Inline).find("\x1b]1337;File=inline=1"),
            std::string::npos);
  EXPECT_NE(InlineMediaFallbackRenderer::render_frame(*frame, TerminalGraphicsCapability::Sixel).find("\x1bPq"),
            std::string::npos);
  EXPECT_NE(InlineMediaFallbackRenderer::render_frame(*frame, TerminalGraphicsCapability::HalfBlockTrueColor).find("\x1b[38;2;"),
            std::string::npos);
  EXPECT_EQ(InlineMediaFallbackRenderer::render_frame(*frame, TerminalGraphicsCapability::AsciiArt).find("\x1b["),
            std::string::npos);

  const std::string md = MarkdownTerminalRenderer::render("# Title\n- **Bold** and `code`\n", false);
  EXPECT_NE(md.find("Title"), std::string::npos);
  EXPECT_EQ(md.find("\x1b["), std::string::npos);

  frame->wipe();
  EXPECT_TRUE(frame->rgba_pixels.empty());
}

TEST(ClientRuntimeConfigTest, ParsesValidatesAndAtomicallySavesToml) {
  using namespace teleneko::client::config;

  const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto tmp_dir =
      std::filesystem::temp_directory_path() / ("teleneko_cfg_test_" + std::to_string(ts));
  std::filesystem::create_directories(tmp_dir);
  const auto cfg_path = tmp_dir / "client.toml";

  ClientRuntimeConfig cfg;
  cfg.server_host = "chat.internal.example";
  cfg.server_port = 9443;
  cfg.ca_bundle_pem_path = "/etc/teleneko/ca.pem";
  cfg.verify_peer = true;
  cfg.heartbeat_interval_sec = 45;
  cfg.auto_reconnect = true;
  cfg.reconnect_base_delay_ms = 250;
  cfg.reconnect_max_delay_ms = 8000;
  cfg.auto_sync_window_days = 14;
  cfg.page_size = 75;
  cfg.theme = "nord";
  cfg.media_render_mode = "kitty";
  cfg.show_timestamps = false;
  cfg.enable_notifications = true;
  cfg.vault_path = "/tmp/vault.tkv1";
  cfg.gpg_key_fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
  cfg.gpg_auto_sign_messages = true;

  std::string err;
  ASSERT_TRUE(ClientRuntimeConfigLoader::save_to_file(cfg_path, cfg, &err)) << err;

  ClientRuntimeConfig loaded;
  ASSERT_TRUE(ClientRuntimeConfigLoader::load_from_file(cfg_path, loaded, &err)) << err;
  EXPECT_EQ(loaded.server_host, cfg.server_host);
  EXPECT_EQ(loaded.server_port, 9443U);
  EXPECT_EQ(loaded.ca_bundle_pem_path, cfg.ca_bundle_pem_path);
  EXPECT_EQ(loaded.auto_sync_window_days, 14U);
  EXPECT_EQ(loaded.page_size, 75U);
  EXPECT_EQ(loaded.theme, "nord");
  EXPECT_EQ(loaded.media_render_mode, "kitty");
  EXPECT_FALSE(loaded.show_timestamps);
  EXPECT_TRUE(loaded.gpg_auto_sign_messages);
  EXPECT_EQ(loaded.gpg_key_fingerprint, cfg.gpg_key_fingerprint);

  // Invalid configurations must be rejected deterministically.
  ClientRuntimeConfig bad = cfg;
  bad.media_render_mode = "invalid_mode";
  EXPECT_FALSE(ClientRuntimeConfigLoader::validate(bad, &err));
  bad = cfg;
  bad.auto_sync_window_days = 0;
  EXPECT_FALSE(ClientRuntimeConfigLoader::validate(bad, &err));
  bad = cfg;
  bad.gpg_key_fingerprint = "not-hex";
  EXPECT_FALSE(ClientRuntimeConfigLoader::validate(bad, &err));

  EXPECT_FALSE(ClientRuntimeConfigLoader::default_config_path().empty());
  EXPECT_FALSE(ClientRuntimeConfigLoader::default_vault_path().empty());

  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
}

TEST(LocalMessageSearchIndexAndVaultExtTest, IndexesSearchesDraftsAndPersistsHistoricalEpochs) {
  using namespace teleneko::client::storage;

  const std::string cid_a = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string sid_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string mid1 = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string mid2 = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();

  LocalMessageSearchIndex idx;

  // Track B identifiers must be structurally rejected for messages and drafts.
  CachedTrackAMessage bad_b;
  bad_b.chat_id = sid_b;
  bad_b.message_id = mid1;
  bad_b.chat_seq = 1;
  EXPECT_FALSE(idx.upsert_message(bad_b));
  EXPECT_FALSE(idx.set_draft(sid_b, "secret draft"));

  // Track A message indexing, reaction updates, and case-insensitive search.
  CachedTrackAMessage m1;
  m1.chat_id = cid_a;
  m1.message_id = mid1;
  m1.chat_seq = 1;
  m1.sender_id = uid;
  m1.created_at_ms = 1'700'000'001'000LL;
  m1.decrypted_ok = true;
  m1.content.kind = MessageContentKind::Text;
  m1.content.body = "Deploy Production Release v2";
  ASSERT_TRUE(idx.upsert_message(m1));

  CachedTrackAMessage m2;
  m2.chat_id = cid_a;
  m2.message_id = mid2;
  m2.chat_seq = 2;
  m2.sender_id = uid;
  m2.created_at_ms = 1'700'000'002'000LL;
  m2.decrypted_ok = true;
  m2.reply_to_message_id = mid1;
  m2.content.kind = MessageContentKind::Text;
  m2.content.body = "Confirmed release notes attached";
  m2.content.reply_quote = ReplyQuoteInfo{mid1, uid, "Deploy Production"};
  ASSERT_TRUE(idx.upsert_message(m2));

  ASSERT_TRUE(idx.apply_reaction_update(cid_a, mid2, "👍", uid, true));
  const auto found_m2 = idx.find_message(cid_a, mid2);
  ASSERT_TRUE(found_m2.has_value());
  ASSERT_EQ(found_m2->reactions.size(), 1U);
  EXPECT_EQ(found_m2->reactions[0].emoji, "👍");

  const auto hits = idx.search("RELEASE");
  ASSERT_EQ(hits.size(), 2U);
  EXPECT_EQ(hits[0].message_id, mid2);  // Newest first
  EXPECT_EQ(hits[1].message_id, mid1);

  // Recalling m1 wipes its body from search AND masks m2's reply quote preview.
  ASSERT_TRUE(idx.mark_recalled(cid_a, mid1));
  const auto hits_after = idx.search("production");
  EXPECT_TRUE(hits_after.empty());
  const auto updated_m2 = idx.find_message(cid_a, mid2);
  ASSERT_TRUE(updated_m2.has_value());
  EXPECT_TRUE(updated_m2->reply_target_recalled);
  EXPECT_FALSE(updated_m2->content.reply_quote.has_value());

  // Drafts + historical epoch keys round-trip cleanly through EncryptedLocalVault EXT1.
  ASSERT_TRUE(idx.set_draft(cid_a, "work in progress..."));
  EXPECT_EQ(idx.get_draft(cid_a), "work in progress...");

  LocalVaultData vault;
  vault.server_host = "127.0.0.1";
  vault.server_port = 7443;
  vault.user_id = uid;
  vault.username = "alice";
  vault.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  vault.device_name = "tui-dev";
  VaultTrackAChatKeyState cur_ep{cid_a, 2, {}, 10};
  cur_ep.epoch_key.fill(0x22);
  vault.track_a_chats.push_back(cur_ep);
  VaultHistoricalEpochKey old_ep{cid_a, 1, {}};
  old_ep.epoch_key.fill(0x11);
  vault.historical_epoch_keys.push_back(old_ep);
  vault.chat_drafts.push_back(VaultChatDraft{cid_a, idx.get_draft(cid_a)});

  std::string err;
  const auto sealed = EncryptedLocalVault::seal_bytes("vault-pass-123", vault, &err);
  ASSERT_TRUE(sealed.has_value()) << err;
  const auto opened = EncryptedLocalVault::open_bytes("vault-pass-123", *sealed, &err);
  ASSERT_TRUE(opened.has_value()) << err;
  ASSERT_EQ(opened->chat_drafts.size(), 1U);
  EXPECT_EQ(opened->chat_drafts[0].draft_text, "work in progress...");
  ASSERT_EQ(opened->historical_epoch_keys.size(), 1U);
  EXPECT_EQ(opened->historical_epoch_keys[0].epoch, 1U);
  EXPECT_EQ(opened->historical_epoch_keys[0].epoch_key, old_ep.epoch_key);

  // Structural Track B isolation in vault EXT1 fields.
  LocalVaultData bad_vault = vault;
  bad_vault.chat_drafts.push_back(VaultChatDraft{sid_b, "forbidden"});
  EXPECT_FALSE(EncryptedLocalVault::validate(bad_vault, &err));
}

TEST(TerminalUtf8InitTest, InitializesWithoutError) {
  EXPECT_TRUE(initialize_terminal_utf8_and_ansi());
}

TEST(ProxyUrlParserTest, AcceptsValidSchemesAndRejectsInvalidOrInjectedUrls) {
  using teleneko::client::network::ProxyScheme;
  using teleneko::client::network::parse_proxy_url;

  std::string err;
  {
    const auto direct = parse_proxy_url("", &err);
    ASSERT_TRUE(direct.has_value()) << err;
    EXPECT_EQ(direct->scheme, ProxyScheme::Direct);
    EXPECT_EQ(direct->redacted_summary(), "direct");
  }
  {
    const auto socks = parse_proxy_url("socks5h://alice:p%40ss%3A1@127.0.0.1:10808", &err);
    ASSERT_TRUE(socks.has_value()) << err;
    EXPECT_EQ(socks->scheme, ProxyScheme::Socks5RemoteDns);
    EXPECT_EQ(socks->host, "127.0.0.1");
    EXPECT_EQ(socks->port, 10808U);
    EXPECT_TRUE(socks->has_credentials);
    EXPECT_EQ(socks->username, "alice");
    EXPECT_EQ(socks->password, "p@ss:1");
    const std::string redacted = socks->redacted_summary();
    EXPECT_EQ(redacted, "socks5h://127.0.0.1:10808");
    EXPECT_EQ(redacted.find("p@ss:1"), std::string::npos);
  }
  {
    const auto socks_plain = parse_proxy_url("SOCKS5://[::1]:9050/", &err);
    ASSERT_TRUE(socks_plain.has_value()) << err;
    EXPECT_EQ(socks_plain->scheme, ProxyScheme::Socks5RemoteDns);
    EXPECT_EQ(socks_plain->host, "::1");
    EXPECT_EQ(socks_plain->port, 9050U);
    EXPECT_FALSE(socks_plain->has_credentials);
    EXPECT_EQ(socks_plain->redacted_summary(), "socks5h://[::1]:9050");
  }
  {
    const auto http = parse_proxy_url("http://proxyuser:secret@proxy.example.org:3128", &err);
    ASSERT_TRUE(http.has_value()) << err;
    EXPECT_EQ(http->scheme, ProxyScheme::HttpConnect);
    EXPECT_EQ(http->host, "proxy.example.org");
    EXPECT_EQ(http->port, 3128U);
    EXPECT_TRUE(http->has_credentials);
    EXPECT_EQ(http->username, "proxyuser");
    EXPECT_EQ(http->password, "secret");
    EXPECT_EQ(http->redacted_summary(), "http://proxy.example.org:3128");
  }

  // Strictly reject unsupported schemes, invalid ports, header injection, and oversized RFC1929 creds.
  EXPECT_FALSE(parse_proxy_url("https://127.0.0.1:8080", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("socks4://127.0.0.1:1080", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("127.0.0.1:1080", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("socks5h://127.0.0.1", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("socks5h://127.0.0.1:0", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("socks5h://127.0.0.1:70000", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("socks5h://::1:1080", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("http://127.0.0.1:8080/path", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("http://u:bad%0d%0aHeader@127.0.0.1:8080", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("http://u:p@127.0.0.1:8080\r\n", &err).has_value());
  EXPECT_FALSE(parse_proxy_url("http://u:%ZZ@127.0.0.1:8080", &err).has_value());
  const std::string long_user(256U, 'a');
  EXPECT_FALSE(parse_proxy_url("socks5h://" + long_user + ":pw@127.0.0.1:1080", &err).has_value());
}

TEST(ClientRuntimeConfigTest, ProxyUrlRoundTripAndValidation) {
  using teleneko::client::config::ClientRuntimeConfig;
  using teleneko::client::config::ClientRuntimeConfigLoader;

  ClientRuntimeConfig cfg;
  cfg.server_host = "chat.example.net";
  cfg.server_port = 7443;
  cfg.proxy_url = "socks5h://localuser:localpass@127.0.0.1:10808";

  std::string err;
  ASSERT_TRUE(ClientRuntimeConfigLoader::validate(cfg, &err)) << err;
  const std::string toml = ClientRuntimeConfigLoader::serialize_to_toml(cfg);

  ClientRuntimeConfig loaded;
  ASSERT_TRUE(ClientRuntimeConfigLoader::load_from_string(toml, loaded, &err)) << err;
  EXPECT_EQ(loaded.proxy_url, cfg.proxy_url);
  EXPECT_EQ(loaded.to_session_config().tls.proxy_url, cfg.proxy_url);

  // Invalid proxy_url must be rejected during validation and loading.
  cfg.proxy_url = "ftp://127.0.0.1:21";
  EXPECT_FALSE(ClientRuntimeConfigLoader::validate(cfg, &err));
  const std::string bad_toml = "[server]\nhost = \"127.0.0.1\"\nport = 7443\nproxy_url = \"bad://127.0.0.1:1080\"\n";
  EXPECT_FALSE(ClientRuntimeConfigLoader::load_from_string(bad_toml, loaded, &err));
}

}  // namespace
