#include <gtest/gtest.h>

#include <array>
#include <string>
#include <vector>

#include "teleneko/shared/config/toml_config_parser.hpp"
#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/audit_subkey_deriver.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_a_frames.pb.h"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::media;

TEST(PrefixedUuidV7Test, GeneratesValidPrefixedIdsAndRoundTrips) {
  const auto user = PrefixedUuidV7::generate(EntityPrefix::User);
  const auto guest = PrefixedUuidV7::generate(EntityPrefix::Guest);
  const auto chat_a = PrefixedUuidV7::generate(EntityPrefix::ChatA);
  const auto secret_b = PrefixedUuidV7::generate(EntityPrefix::SecretB);

  EXPECT_TRUE(PrefixedUuidV7::is_valid(user.str()));
  EXPECT_TRUE(user.is_registered_user());
  EXPECT_TRUE(guest.is_guest());
  EXPECT_TRUE(chat_a.is_track_a_chat());
  EXPECT_TRUE(secret_b.is_track_b_session());

  const auto parsed = PrefixedUuidV7::parse_expecting(chat_a.str(), EntityPrefix::ChatA);
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(*parsed, chat_a);
  EXPECT_FALSE(PrefixedUuidV7::parse_expecting(chat_a.str(), EntityPrefix::SecretB).has_value());
}

TEST(PrefixedUuidV7Test, RejectsMalformedAndWrongVersionIds) {
  EXPECT_FALSE(PrefixedUuidV7::is_valid("x_018f0000-0000-7000-8000-000000000000"));
  EXPECT_FALSE(PrefixedUuidV7::is_valid("u_018f0000-0000-4000-8000-000000000000"));  // v4 not v7
  EXPECT_FALSE(PrefixedUuidV7::is_valid("u_018F0000-0000-7000-8000-000000000000"));  // uppercase
  EXPECT_FALSE(PrefixedUuidV7::is_valid("u_018f0000-0000-7000-0000-000000000000"));  // bad variant
}

TEST(RbacTest, GuestsCannotObtainAdminRolesOrPermissions) {
  EXPECT_TRUE(is_role_allowed_for_principal(EntityPrefix::Guest, ChatRole::Guest));
  EXPECT_FALSE(is_role_allowed_for_principal(EntityPrefix::Guest, ChatRole::Member));
  EXPECT_FALSE(is_role_allowed_for_principal(EntityPrefix::Guest, ChatRole::Moderator));
  EXPECT_FALSE(is_role_allowed_for_principal(EntityPrefix::Guest, ChatRole::Admin));
  EXPECT_FALSE(is_role_allowed_for_principal(EntityPrefix::Guest, ChatRole::Owner));

  // Strict BD-10 guest permission ceiling: Guest retains SendMessage ONLY (never UploadMedia).
  EXPECT_EQ(sanitize_permissions_for_principal(EntityPrefix::Guest, ~0ULL),
            to_mask(PermissionBit::SendMessage));
  const uint64_t sanitized = sanitize_permissions_for_principal(
      EntityPrefix::Guest, default_permission_mask(ChatRole::Owner));
  EXPECT_FALSE(has_permission(sanitized, PermissionBit::UploadMedia));
  EXPECT_FALSE(has_permission(sanitized, PermissionBit::RecallAnyMessage));
  EXPECT_FALSE(has_permission(sanitized, PermissionBit::ManageRoles));
  EXPECT_FALSE(has_permission(sanitized, PermissionBit::ArchiveChat));
  EXPECT_TRUE(has_permission(sanitized, PermissionBit::SendMessage));

  // Verify strict 5-tier rank ordering and dedicated permission bit assignments.
  EXPECT_LT(role_rank(ChatRole::Guest), role_rank(ChatRole::Member));
  EXPECT_LT(role_rank(ChatRole::Member), role_rank(ChatRole::Moderator));
  EXPECT_LT(role_rank(ChatRole::Moderator), role_rank(ChatRole::Admin));
  EXPECT_LT(role_rank(ChatRole::Admin), role_rank(ChatRole::Owner));

  const uint64_t m_guest = default_permission_mask(ChatRole::Guest);
  const uint64_t m_member = default_permission_mask(ChatRole::Member);
  const uint64_t m_mod = default_permission_mask(ChatRole::Moderator);
  const uint64_t m_admin = default_permission_mask(ChatRole::Admin);
  const uint64_t m_owner = default_permission_mask(ChatRole::Owner);

  EXPECT_FALSE(has_permission(m_guest, PermissionBit::UploadMedia));
  EXPECT_TRUE(has_permission(m_member, PermissionBit::UploadMedia));
  EXPECT_FALSE(has_permission(m_member, PermissionBit::MuteMembers));

  EXPECT_TRUE(has_permission(m_mod, PermissionBit::MuteMembers));
  EXPECT_TRUE(has_permission(m_mod, PermissionBit::KickMembers));
  EXPECT_TRUE(has_permission(m_mod, PermissionBit::RecallAnyMessage));
  EXPECT_TRUE(has_permission(m_mod, PermissionBit::PinMessage));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::UpdateAnnouncement));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::ManageChatProfile));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::ManageChatPolicy));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::ManageRetentionOverride));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::InviteMembers));
  EXPECT_FALSE(has_permission(m_mod, PermissionBit::TriggerAuditReview));

  EXPECT_TRUE(has_permission(m_admin, PermissionBit::UpdateAnnouncement));
  EXPECT_TRUE(has_permission(m_admin, PermissionBit::ManageChatProfile));
  EXPECT_TRUE(has_permission(m_admin, PermissionBit::ManageChatPolicy));
  EXPECT_TRUE(has_permission(m_admin, PermissionBit::ManageRetentionOverride));
  EXPECT_TRUE(has_permission(m_admin, PermissionBit::InviteMembers));
  EXPECT_TRUE(has_permission(m_admin, PermissionBit::TriggerAuditReview));
  EXPECT_FALSE(has_permission(m_admin, PermissionBit::ManageRoles));
  EXPECT_FALSE(has_permission(m_admin, PermissionBit::ArchiveChat));

  EXPECT_TRUE(has_permission(m_owner, PermissionBit::ManageRoles));
  EXPECT_TRUE(has_permission(m_owner, PermissionBit::ArchiveChat));
}

TEST(BinaryFrameHeaderTest, EncodeDecodeAndCrossTrackIsolation) {
  BinaryFrameHeader hdr;
  hdr.track = FrameTrack::TrackA;
  hdr.msg_type = FrameMsgType::TrackASendMessage;
  hdr.flags = static_cast<uint16_t>(FrameFlags::RequiresAck);
  hdr.payload_len = 1024;

  const auto encoded = hdr.encode();
  BinaryFrameHeader decoded;
  EXPECT_EQ(BinaryFrameHeader::decode(encoded, decoded), ProtocolErrorCode::Ok);
  EXPECT_EQ(decoded.track, FrameTrack::TrackA);
  EXPECT_EQ(decoded.msg_type, FrameMsgType::TrackASendMessage);
  EXPECT_EQ(decoded.payload_len, 1024U);

  // Cross-track tampering: Track A header with Track B msg_type must fail with TrackViolation.
  auto tampered = encoded;
  tampered[5] = static_cast<uint8_t>(FrameTrack::TrackB);
  EXPECT_EQ(BinaryFrameHeader::decode(tampered, decoded), ProtocolErrorCode::TrackViolation);

  // Oversized Track B frame (> 1 MiB) must fail with PayloadTooLarge.
  BinaryFrameHeader big_b;
  big_b.track = FrameTrack::TrackB;
  big_b.msg_type = FrameMsgType::TrackBRatchetMessage;
  big_b.payload_len = 2U * 1024U * 1024U;
  EXPECT_EQ(BinaryFrameHeader::decode(big_b.encode(), decoded),
            ProtocolErrorCode::PayloadTooLarge);
}

TEST(CanonicalSerializerTest, DeterministicSortedListsAndDomainSeparation) {
  CanonicalSerializer a("teleneko.v1.track_a.msg");
  a.write_string("c_test");
  a.write_u64(42);
  a.write_sorted_string_list({"bbb", "aaa", "ccc"});

  CanonicalSerializer b("teleneko.v1.track_a.msg");
  b.write_string("c_test");
  b.write_u64(42);
  b.write_sorted_string_list({"ccc", "bbb", "aaa"});

  EXPECT_EQ(a.bytes(), b.bytes());

  CanonicalSerializer diff_domain("teleneko.v1.track_a.recall");
  diff_domain.write_string("c_test");
  diff_domain.write_u64(42);
  diff_domain.write_sorted_string_list({"aaa", "bbb", "ccc"});
  EXPECT_NE(a.bytes(), diff_domain.bytes());
}

TEST(DualKeyEnvelopeTest, MemberAndOfflineAuditorBothDecryptAndTamperingFails) {
  const auto group_wrap_key = SecureByteBuffer::random(32);
  const auto tak_kp = X25519KeyPair::generate();

  DualKeyEnvelopeContext ctx;
  ctx.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ctx.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  ctx.epoch = 7;
  ctx.audit_key_version = 2;

  const std::string secret_msg = "Hello **teleneko** dual-key envelope!";
  const std::span<const uint8_t> pt(reinterpret_cast<const uint8_t*>(secret_msg.data()),
                                    secret_msg.size());

  auto env = seal_dual_key_envelope(ctx, pt, group_wrap_key.span(), tak_kp.public_key);
  ASSERT_TRUE(env.has_value());

  // 1. Authorized Track A member decrypts via group epoch key.
  auto member_pt = open_dual_key_envelope_as_member(ctx, *env, group_wrap_key.span());
  ASSERT_TRUE(member_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(member_pt->data()), member_pt->size()),
            secret_msg);

  // 2. Offline auditor decrypts via TAK_priv.
  auto audit_pt = open_dual_key_envelope_for_audit(ctx, *env, tak_kp.secret_key);
  ASSERT_TRUE(audit_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(audit_pt->data()), audit_pt->size()),
            secret_msg);

  // 3. Wrong epoch in AAD must fail decryption.
  DualKeyEnvelopeContext bad_ctx = ctx;
  bad_ctx.epoch = 8;
  EXPECT_FALSE(open_dual_key_envelope_as_member(bad_ctx, *env, group_wrap_key.span()).has_value());
  EXPECT_FALSE(open_dual_key_envelope_for_audit(bad_ctx, *env, tak_kp.secret_key).has_value());
  EXPECT_EQ(inspect_envelope_audit_mode(*env), AuditPolicyMode::Single);
  EXPECT_EQ(env->wrapped_dek_audit.size(), 92U);
}

TEST(DualKeyEnvelopeTest, MultiAuditorAnyOfNIndependentFairAudit) {
  const auto group_wrap_key = SecureByteBuffer::random(32);
  const auto party_a = X25519KeyPair::generate();
  const auto party_b = X25519KeyPair::generate();
  const auto outsider = X25519KeyPair::generate();

  AuditPolicyConfig policy;
  policy.mode = AuditPolicyMode::AnyOfN;
  policy.auditors = {
      AuditorPublicKey{"party-a", party_a.public_key},
      AuditorPublicKey{"party-b", party_b.public_key},
  };
  ASSERT_TRUE(validate_audit_policy_config(policy));

  DualKeyEnvelopeContext ctx{
      PrefixedUuidV7::generate(EntityPrefix::ChatA).str(),
      PrefixedUuidV7::generate(EntityPrefix::Message).str(),
      3,
      5,
  };
  const std::string secret_msg = "Fair 1-of-2 independent audit payload";
  const std::span<const uint8_t> pt(reinterpret_cast<const uint8_t*>(secret_msg.data()),
                                    secret_msg.size());

  auto env = seal_dual_key_envelope(ctx, pt, group_wrap_key.span(), policy);
  ASSERT_TRUE(env.has_value());
  EXPECT_EQ(inspect_envelope_audit_mode(*env), AuditPolicyMode::AnyOfN);
  EXPECT_EQ(env->wrapped_dek_audit.size(), 7U + 2U * 100U);

  // Member decryption is unaffected by multi-auditor policy.
  auto member_pt = open_dual_key_envelope_as_member(ctx, *env, group_wrap_key.span());
  ASSERT_TRUE(member_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(member_pt->data()), member_pt->size()),
            secret_msg);

  // Both Party A and Party B can independently decrypt offline; outsider fails.
  auto audit_a = open_dual_key_envelope_for_audit(ctx, *env, party_a.secret_key);
  auto audit_b = open_dual_key_envelope_for_audit(ctx, *env, party_b.secret_key);
  ASSERT_TRUE(audit_a.has_value());
  ASSERT_TRUE(audit_b.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(audit_a->data()), audit_a->size()),
            secret_msg);
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(audit_b->data()), audit_b->size()),
            secret_msg);
  EXPECT_FALSE(open_dual_key_envelope_for_audit(ctx, *env, outsider.secret_key).has_value());
}

TEST(DualKeyEnvelopeTest, MultiAuditorAllOfNJointControlXorSplitAndTamperRejection) {
  const auto group_wrap_key = SecureByteBuffer::random(32);
  const auto party_a = X25519KeyPair::generate();
  const auto party_b = X25519KeyPair::generate();
  const auto party_c = X25519KeyPair::generate();
  const auto outsider = X25519KeyPair::generate();

  AuditPolicyConfig policy;
  policy.mode = AuditPolicyMode::AllOfN;
  policy.auditors = {
      AuditorPublicKey{"party-a", party_a.public_key},
      AuditorPublicKey{"party-b", party_b.public_key},
      AuditorPublicKey{"party-c", party_c.public_key},
  };
  ASSERT_TRUE(validate_audit_policy_config(policy));

  DualKeyEnvelopeContext ctx{
      PrefixedUuidV7::generate(EntityPrefix::ChatA).str(),
      PrefixedUuidV7::generate(EntityPrefix::Message).str(),
      9,
      6,
  };
  const std::string secret_msg = "Joint 3-of-3 zero-master-key fair audit payload";
  const std::span<const uint8_t> pt(reinterpret_cast<const uint8_t*>(secret_msg.data()),
                                    secret_msg.size());

  auto env = seal_dual_key_envelope(ctx, pt, group_wrap_key.span(), policy);
  ASSERT_TRUE(env.has_value());
  EXPECT_EQ(inspect_envelope_audit_mode(*env), AuditPolicyMode::AllOfN);
  EXPECT_EQ(env->wrapped_dek_audit.size(), 7U + 3U * 100U);

  // Member still decrypts normally.
  auto member_pt = open_dual_key_envelope_as_member(ctx, *env, group_wrap_key.span());
  ASSERT_TRUE(member_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(member_pt->data()), member_pt->size()),
            secret_msg);

  // Single-auditor decryption MUST fail for AllOfN.
  EXPECT_FALSE(open_dual_key_envelope_for_audit(ctx, *env, party_a.secret_key).has_value());
  EXPECT_FALSE(open_dual_key_envelope_for_audit(ctx, *env, party_b.secret_key).has_value());

  // Each party independently decrypts its own XOR share offline.
  auto share_a = decrypt_audit_dek_share_offline(ctx, *env, party_a.secret_key);
  auto share_b = decrypt_audit_dek_share_offline(ctx, *env, party_b.secret_key);
  auto share_c = decrypt_audit_dek_share_offline(ctx, *env, party_c.secret_key);
  ASSERT_TRUE(share_a.has_value());
  ASSERT_TRUE(share_b.has_value());
  ASSERT_TRUE(share_c.has_value());
  EXPECT_FALSE(decrypt_audit_dek_share_offline(ctx, *env, outsider.secret_key).has_value());

  // Partial shares (2 of 3) MUST fail.
  std::vector<AuditDecryptedShare> partial;
  partial.push_back(AuditDecryptedShare{
      share_a->slot_index, share_a->total_slots, share_a->mode,
      SecureByteBuffer(share_a->share_bytes.span())});
  partial.push_back(AuditDecryptedShare{
      share_b->slot_index, share_b->total_slots, share_b->mode,
      SecureByteBuffer(share_b->share_bytes.span())});
  EXPECT_FALSE(open_dual_key_envelope_from_audit_shares(ctx, *env, partial).has_value());

  // Duplicate slot shares (A, A, B) MUST fail.
  std::vector<AuditDecryptedShare> dup_shares;
  dup_shares.push_back(AuditDecryptedShare{
      share_a->slot_index, share_a->total_slots, share_a->mode,
      SecureByteBuffer(share_a->share_bytes.span())});
  dup_shares.push_back(AuditDecryptedShare{
      share_a->slot_index, share_a->total_slots, share_a->mode,
      SecureByteBuffer(share_a->share_bytes.span())});
  dup_shares.push_back(AuditDecryptedShare{
      share_b->slot_index, share_b->total_slots, share_b->mode,
      SecureByteBuffer(share_b->share_bytes.span())});
  EXPECT_FALSE(open_dual_key_envelope_from_audit_shares(ctx, *env, dup_shares).has_value());

  // Out-of-order full share set (C, A, B) MUST succeed (order-independent XOR reconstruction).
  std::vector<AuditDecryptedShare> full_shares;
  full_shares.push_back(std::move(*share_c));
  full_shares.push_back(std::move(*share_a));
  full_shares.push_back(std::move(*share_b));
  auto joint_pt = open_dual_key_envelope_from_audit_shares(ctx, *env, full_shares);
  ASSERT_TRUE(joint_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(joint_pt->data()), joint_pt->size()),
            secret_msg);

  // Convenience multi-audit helper succeeds with all 3 keys (even with outsider mixed in).
  std::vector<SecureByteBuffer> keys;
  keys.emplace_back(outsider.secret_key.span());
  keys.emplace_back(party_b.secret_key.span());
  keys.emplace_back(party_c.secret_key.span());
  keys.emplace_back(party_a.secret_key.span());
  auto multi_pt = open_dual_key_envelope_for_multi_audit(ctx, *env, keys);
  ASSERT_TRUE(multi_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(multi_pt->data()), multi_pt->size()),
            secret_msg);

  // Downgrade attack: flipping mode header byte from AllOfN(2) to AnyOfN(1) MUST fail AEAD.
  DualKeyEnvelope tampered = *env;
  tampered.wrapped_dek_audit[5] = static_cast<uint8_t>(AuditPolicyMode::AnyOfN);
  EXPECT_FALSE(open_dual_key_envelope_for_audit(ctx, tampered, party_a.secret_key).has_value());

  // Validation rejects duplicate keys and <2 auditors for AllOfN.
  AuditPolicyConfig bad_dup;
  bad_dup.mode = AuditPolicyMode::AllOfN;
  bad_dup.auditors = {
      AuditorPublicKey{"a", party_a.public_key},
      AuditorPublicKey{"b", party_a.public_key},
  };
  EXPECT_FALSE(validate_audit_policy_config(bad_dup));

  AuditPolicyConfig bad_one;
  bad_one.mode = AuditPolicyMode::AllOfN;
  bad_one.auditors = {AuditorPublicKey{"only-one", party_a.public_key}};
  EXPECT_FALSE(validate_audit_policy_config(bad_one));
}

TEST(Ed25519AndMerkleTest, SignVerifyAndInclusionProof) {
  const auto kp = Ed25519KeyPair::generate();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  std::vector<std::array<uint8_t, 32>> leaves;
  for (uint64_t seq = 1; seq <= 5; ++seq) {
    CanonicalSerializer ser("teleneko.v1.track_a.msg");
    ser.write_string(chat_id);
    ser.write_u64(seq);
    const auto digest = sha256_digest(ser.span());
    const auto sig = ed25519_sign(ser.span(), kp.secret_key);
    ASSERT_TRUE(sig.has_value());
    EXPECT_TRUE(ed25519_verify(ser.span(), *sig, kp.public_key));

    leaves.push_back(MerkleHashTree::compute_leaf_hash(
        chat_id, seq, MerkleLeafKind::TrackAMessage, "m_test", digest, *sig));
  }

  const auto root = MerkleHashTree::compute_root(leaves);
  for (size_t i = 0; i < leaves.size(); ++i) {
    const auto proof = MerkleHashTree::generate_inclusion_proof(leaves, i);
    ASSERT_TRUE(proof.has_value());
    EXPECT_TRUE(MerkleHashTree::verify_inclusion_proof(leaves[i], *proof, root));
  }

  // Tampering a leaf breaks verification.
  auto bad_leaf = leaves[2];
  bad_leaf[0] ^= 0xFFU;
  const auto proof = MerkleHashTree::generate_inclusion_proof(leaves, 2);
  ASSERT_TRUE(proof.has_value());
  EXPECT_FALSE(MerkleHashTree::verify_inclusion_proof(bad_leaf, *proof, root));
}

TEST(TotpAndArgon2Test, VerifySkewAndReplayProtection) {
  // RFC 6238 test secret ("12345678901234567890")
  const std::string raw_secret = "12345678901234567890";
  const std::span<const uint8_t> sec(reinterpret_cast<const uint8_t*>(raw_secret.data()),
                                     raw_secret.size());

  const auto code_59 = TotpAuthenticator::generate_code(sec, 59);
  ASSERT_TRUE(code_59.has_value());
  EXPECT_EQ(*code_59, "287082");  // RFC 6238 SHA-1 6-digit vector at t=59

  const auto accepted_step = TotpAuthenticator::verify_code(sec, *code_59, 60, 0, 1);
  ASSERT_TRUE(accepted_step.has_value());
  EXPECT_EQ(*accepted_step, 1);

  // Replay of same step must be rejected.
  EXPECT_FALSE(TotpAuthenticator::verify_code(sec, *code_59, 60, *accepted_step, 1).has_value());

  const auto hash = TotpAuthenticator::hash_secret_argon2id("correct-horse-battery-staple");
  ASSERT_TRUE(hash.has_value());
  EXPECT_TRUE(TotpAuthenticator::verify_secret_argon2id(*hash, "correct-horse-battery-staple"));
  EXPECT_FALSE(TotpAuthenticator::verify_secret_argon2id(*hash, "wrong-password"));
}

TEST(MediaCasPathTest, DerivesShardedPathWithoutChatIdLeakage) {
  const std::string sha =
      "a39f1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab";
  const auto rel = derive_cas_relative_path(sha);
  ASSERT_TRUE(rel.has_value());
  EXPECT_EQ(*rel, "blobs/a3/9f/" + sha);
  EXPECT_FALSE(derive_cas_relative_path("../etc/passwd").has_value());
}

TEST(ProtoSmokeTest, TrackASendMessageRoundTrip) {
  teleneko::proto::track_a::SendMessageRequest req;
  req.set_chat_id(PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  req.set_message_id(PrefixedUuidV7::generate(EntityPrefix::Message).str());
  req.set_epoch(3);
  std::string wire;
  ASSERT_TRUE(req.SerializeToString(&wire));

  teleneko::proto::track_a::SendMessageRequest parsed;
  ASSERT_TRUE(parsed.ParseFromString(wire));
  EXPECT_EQ(parsed.chat_id(), req.chat_id());
  EXPECT_EQ(parsed.epoch(), 3U);
}

TEST(TomlConfigParserTest, ParsesSectionsCommentsEscapesAndRejectsMalformedSyntax) {
  using teleneko::shared::config::TomlConfigParser;
  const std::string doc = R"(
# Leading comment
[storage]
db_path = "/var/lib/teleneko/track_a.db" # trailing comment
mysql_port = 3_306
note = "hash # inside quotes \"escaped\""

[hardening]
allow_unhardened_dev = false
)";
  const auto res = TomlConfigParser::parse_string(doc);
  ASSERT_TRUE(res.ok) << res.error;
  EXPECT_EQ(res.get_string("storage.db_path").value_or(""), "/var/lib/teleneko/track_a.db");
  EXPECT_EQ(res.get_u16("storage.mysql_port").value_or(0), 3306U);
  EXPECT_EQ(res.get_string("storage.note").value_or(""), "hash # inside quotes \"escaped\"");
  EXPECT_FALSE(res.get_bool("hardening.allow_unhardened_dev").value_or(true));

  const auto bad = TomlConfigParser::parse_string("[broken\nkey = 1\n");
  EXPECT_FALSE(bad.ok);
  EXPECT_NE(bad.error.find("line 1"), std::string::npos);
}

TEST(AuditSubkeyDeriverTest, DerivesDeterministicIsolatedSubkeysCompatibleWithDualKeyEnvelope) {
  const auto master_seed = AuditSubkeyDeriver::generate_master_seed();
  const auto sub_q1_a = AuditSubkeyDeriver::derive_subkey(master_seed.span(), 1, "2026-Q1");
  const auto sub_q1_b = AuditSubkeyDeriver::derive_subkey(master_seed.span(), 1, "2026-Q1");
  const auto sub_q2 = AuditSubkeyDeriver::derive_subkey(master_seed.span(), 2, "2026-Q2");
  ASSERT_TRUE(sub_q1_a.has_value());
  ASSERT_TRUE(sub_q1_b.has_value());
  ASSERT_TRUE(sub_q2.has_value());

  // Deterministic for identical (master_seed, version, scope).
  EXPECT_EQ(sub_q1_a->keypair.public_key, sub_q1_b->keypair.public_key);
  // Cryptographically isolated across versions/scopes.
  EXPECT_NE(sub_q1_a->keypair.public_key, sub_q2->keypair.public_key);

  // Full DualKeyEnvelope seal/unseal with derived sub_q2; sub_q1 MUST fail to decrypt.
  const auto group_key = SecureByteBuffer::random(32);
  const DualKeyEnvelopeContext ctx{
      PrefixedUuidV7::generate(EntityPrefix::ChatA).str(),
      PrefixedUuidV7::generate(EntityPrefix::Message).str(),
      1,
      2,
  };
  const std::string msg = "Scoped Q2 audit envelope payload";
  const auto env = seal_dual_key_envelope(
      ctx,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()),
      group_key.span(),
      sub_q2->keypair.public_key);
  ASSERT_TRUE(env.has_value());

  // Wrong-scope subkey (Q1) cannot decrypt Q2 envelope.
  EXPECT_FALSE(open_dual_key_envelope_for_audit(ctx, *env, sub_q1_a->keypair.secret_key).has_value());

  // Matching derived subkey (Q2) decrypts cleanly.
  const auto pt = open_dual_key_envelope_for_audit(ctx, *env, sub_q2->keypair.secret_key);
  ASSERT_TRUE(pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(pt->data()), pt->size()), msg);

  // Invalid inputs rejected.
  EXPECT_FALSE(AuditSubkeyDeriver::derive_subkey(master_seed.span(), 0, "2026-Q1").has_value());
  EXPECT_FALSE(AuditSubkeyDeriver::derive_subkey(master_seed.span(), 1, "").has_value());
}

}  // namespace
