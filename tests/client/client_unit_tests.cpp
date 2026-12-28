#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "inline_media_fallback_renderer.hpp"
#include "markdown_terminal_renderer.hpp"
#include "teleneko/client/crypto/track_a_epoch_state.hpp"
#include "teleneko/client/crypto/track_b_double_ratchet.hpp"
#include "teleneko/client/media/in_memory_media_decoder.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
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

}  // namespace
