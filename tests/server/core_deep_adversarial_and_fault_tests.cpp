/**
 * @file core_deep_adversarial_and_fault_tests.cpp
 * @brief Deep adversarial fuzzing, RBAC matrix, Track B zero-trace forensics,
 *        fault-injection, and cold-restart durability verification for server-core.
 *
 * Every test enforces deterministic pass/fail assertions without best-effort fallbacks.
 */

#include <gtest/gtest.h>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "control_frames.pb.h"
#include "media_frames.pb.h"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/logging/structured_jsonl_logger.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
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
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::server::api;
using namespace teleneko::server::audit;
using namespace teleneko::server::auth;
using namespace teleneko::server::logging;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

std::string load_sqlite_schema() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

void exec_raw_sqlite(const std::filesystem::path& db_path, const std::string& sql) {
  sqlite3* db = nullptr;
  ASSERT_EQ(sqlite3_open(db_path.string().c_str(), &db), SQLITE_OK);
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &errmsg);
  std::string err_str = errmsg ? errmsg : "";
  if (errmsg != nullptr) {
    sqlite3_free(errmsg);
  }
  sqlite3_close(db);
  ASSERT_EQ(rc, SQLITE_OK) << "SQL failed: " << err_str;
}

ProtocolErrorCode decode_error_code(const RoutedFrameResponse& resp) {
  if (resp.msg_type != FrameMsgType::ControlError) {
    return ProtocolErrorCode::Ok;
  }
  teleneko::proto::control::ErrorResponse er;
  if (!er.ParseFromArray(resp.payload.data(), static_cast<int>(resp.payload.size()))) {
    return ProtocolErrorCode::BadFrameHeader;
  }
  return static_cast<ProtocolErrorCode>(er.error_code());
}

std::string decode_error_correlation_id(const RoutedFrameResponse& resp) {
  teleneko::proto::control::ErrorResponse er;
  if (!er.ParseFromArray(resp.payload.data(), static_cast<int>(resp.payload.size()))) {
    return {};
  }
  return er.correlation_id();
}

struct DeepTestFixture {
  std::filesystem::path tmp_dir;
  std::filesystem::path db_path;
  std::filesystem::path media_dir;
  SqliteTrackAStore store;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas;
  AuthenticationService auth;
  TrackIsolationRouter router;
  X25519KeyPair tak_kp;
  int64_t now = 1'720'000'000'000LL;

  explicit DeepTestFixture(const std::string& tag)
      : tmp_dir(std::filesystem::temp_directory_path() /
                ("teleneko_deep_" + tag + "_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str())),
        db_path((std::filesystem::create_directories(tmp_dir), tmp_dir / "deep.db")),
        media_dir(tmp_dir / "media"),
        store(db_path.string()),
        track_a(store, Ed25519KeyPair::generate()),
        track_b(),
        cas(media_dir, store),
        auth(store),
        router(track_a, track_b, &cas),
        tak_kp(X25519KeyPair::generate()) {
    router.set_auth_service(&auth);
    EXPECT_TRUE(store.is_open());
    EXPECT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    ServerPolicyRecord pol;
    pol.guest_enabled = true;
    pol.guest_ttl_sec = 3600;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.mention_all_daily_limit = 2;
    pol.self_recall_window_sec = 120;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = tak_kp.public_key;
    pol.updated_at_ms = now;
    EXPECT_TRUE(store.upsert_policy(pol).ok());
  }

  ~DeepTestFixture() {
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
  }

  struct TestUser {
    std::string user_id;
    std::string device_id;
    std::string username;
    Ed25519KeyPair id_kp;
    Ed25519KeyPair dev_sign_kp;
    X25519KeyPair dev_dh_kp;
    AuthenticatedPrincipal principal;
  };

  TestUser create_user_with_device(const std::string& username, const std::string& password) {
    TestUser u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    u.username = username;
    u.id_kp = Ed25519KeyPair::generate();
    u.dev_sign_kp = Ed25519KeyPair::generate();
    u.dev_dh_kp = X25519KeyPair::generate();

    UserRecord rec;
    rec.user_id = u.user_id;
    rec.username = username;
    rec.password_hash = *TotpAuthenticator::hash_secret_argon2id(password);
    rec.identity_ed25519_pub = u.id_kp.public_key;
    rec.created_at_ms = now;
    EXPECT_TRUE(store.create_user(rec).ok());

    DeviceRecord dev;
    dev.device_id = u.device_id;
    dev.user_id = u.user_id;
    dev.device_name = username + "-dev";
    dev.sign_ed25519_pub = u.dev_sign_kp.public_key;
    dev.dh_x25519_pub = u.dev_dh_kp.public_key;
    dev.last_seen_ms = now;
    dev.created_at_ms = now;
    EXPECT_TRUE(store.register_device(dev).ok());

    u.principal = AuthenticatedPrincipal{u.user_id, u.device_id, false};
    return u;
  }
};

// =============================================================================
// 1. Adversarial Opcode Fuzzing & Header Bounds Matrix
// =============================================================================
TEST(CoreDeepAdversarialTest, RouterOpcodeFuzzAndHeaderBoundsStrictRejection) {
  DeepTestFixture fx("fuzz");
  const auto alice = fx.create_user_with_device("fuzz_alice", "secret-pass-123");

  // 1a. Strict header bounds: cross-track opcodes and oversized payload_len MUST fail decode.
  struct BadHeaderCase {
    uint16_t version;
    uint8_t track;
    uint16_t msg_type;
    uint32_t payload_len;
    ProtocolErrorCode expected;
  };
  const std::vector<BadHeaderCase> bad_headers = {
      {99, static_cast<uint8_t>(FrameTrack::Control), 0x0007, 0, ProtocolErrorCode::UnsupportedVersion},
      {BinaryFrameHeader::kCurrentVersion, 0x03, 0x0007, 0, ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::Control), 0x0000, 0,
       ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::Control), 0x0100, 0,
       ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackA), 0x0007, 0,
       ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackA), 0x0200, 0,
       ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackB), 0x0100, 0,
       ProtocolErrorCode::TrackViolation},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackB), 0xFFFF, 0,
       ProtocolErrorCode::TrackViolation},
      // Exact payload cap + 1 byte for each track
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::Control), 0x0008,
       256U * 1024U + 1U, ProtocolErrorCode::PayloadTooLarge},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackA), 0x0100,
       4U * 1024U * 1024U + 1U, ProtocolErrorCode::PayloadTooLarge},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackA), 0x0109,
       8U * 1024U * 1024U + 1U, ProtocolErrorCode::PayloadTooLarge},
      {BinaryFrameHeader::kCurrentVersion, static_cast<uint8_t>(FrameTrack::TrackB), 0x0202,
       1U * 1024U * 1024U + 1U, ProtocolErrorCode::PayloadTooLarge},
  };

  for (const auto& tc : bad_headers) {
    std::array<uint8_t, BinaryFrameHeader::kEncodedSize> raw{};
    // Magic "TNK1"
    raw[0] = 'T';
    raw[1] = 'N';
    raw[2] = 'K';
    raw[3] = '1';
    raw[4] = static_cast<uint8_t>(tc.version & 0xFFU);
    raw[5] = tc.track;
    raw[6] = static_cast<uint8_t>((tc.msg_type >> 8U) & 0xFFU);
    raw[7] = static_cast<uint8_t>(tc.msg_type & 0xFFU);
    // flags=0, request_id=7
    raw[10] = 0;
    raw[11] = 7;
    raw[12] = static_cast<uint8_t>((tc.payload_len >> 24U) & 0xFFU);
    raw[13] = static_cast<uint8_t>((tc.payload_len >> 16U) & 0xFFU);
    raw[14] = static_cast<uint8_t>((tc.payload_len >> 8U) & 0xFFU);
    raw[15] = static_cast<uint8_t>(tc.payload_len & 0xFFU);

    BinaryFrameHeader decoded;
    const auto rc = BinaryFrameHeader::decode(raw, decoded);
    EXPECT_EQ(rc, tc.expected) << "track=" << int(tc.track) << " msg_type=" << tc.msg_type
                               << " len=" << tc.payload_len;
  }

  // 1b. Feed deterministic malformed/garbage protobuf bytes to EVERY opcode in the router.
  const std::vector<std::pair<FrameTrack, FrameMsgType>> all_opcodes = {
      {FrameTrack::Control, FrameMsgType::ControlDeviceRevoke},
      {FrameTrack::Control, FrameMsgType::ControlLookupUserDevices},
      {FrameTrack::Control, FrameMsgType::ControlChangePassword},
      {FrameTrack::Control, FrameMsgType::ControlUpdateProfile},
      {FrameTrack::Control, FrameMsgType::ControlGetProfile},
      {FrameTrack::Control, FrameMsgType::ControlPresenceUpdate},
      {FrameTrack::Control, FrameMsgType::ControlPresenceQuery},
      {FrameTrack::Control, FrameMsgType::ControlBlockUser},
      {FrameTrack::TrackA, FrameMsgType::TrackASendMessage},
      {FrameTrack::TrackA, FrameMsgType::TrackASyncRequest},
      {FrameTrack::TrackA, FrameMsgType::TrackARecallRequest},
      {FrameTrack::TrackA, FrameMsgType::TrackAAnnouncementSet},
      {FrameTrack::TrackA, FrameMsgType::TrackAPinToggle},
      {FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk},
      {FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest},
      {FrameTrack::TrackA, FrameMsgType::TrackACheckpointFetch},
      {FrameTrack::TrackA, FrameMsgType::TrackAListMembers},
      {FrameTrack::TrackA, FrameMsgType::TrackACreateChat},
      {FrameTrack::TrackA, FrameMsgType::TrackAInviteMember},
      {FrameTrack::TrackA, FrameMsgType::TrackAKickMember},
      {FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate},
      {FrameTrack::TrackA, FrameMsgType::TrackALeaveChat},
      {FrameTrack::TrackA, FrameMsgType::TrackASetMemberRole},
      {FrameTrack::TrackA, FrameMsgType::TrackARenameChat},
      {FrameTrack::TrackA, FrameMsgType::TrackATransferOwnership},
      {FrameTrack::TrackA, FrameMsgType::TrackAMuteMember},
      {FrameTrack::TrackA, FrameMsgType::TrackAToggleReaction},
      {FrameTrack::TrackA, FrameMsgType::TrackATypingIndicator},
      {FrameTrack::TrackA, FrameMsgType::TrackASetChatMute},
      {FrameTrack::TrackA, FrameMsgType::TrackASetSlowMode},
      {FrameTrack::TrackA, FrameMsgType::TrackAUpdateChatPolicy},
      {FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer},
      {FrameTrack::TrackB, FrameMsgType::TrackBSessionAccept},
      {FrameTrack::TrackB, FrameMsgType::TrackBRatchetMessage},
      {FrameTrack::TrackB, FrameMsgType::TrackBEphemeralMediaChunk},
      {FrameTrack::TrackB, FrameMsgType::TrackBBurnAck},
  };

  // Wire bytes guaranteed to fail protobuf varint / wire-type parsing:
  const std::vector<uint8_t> invalid_proto = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                              0xFF, 0xFF, 0xFF, 0x07};
  uint16_t req_id = 100;
  for (const auto& [track, msg_type] : all_opcodes) {
    ++req_id;
    BinaryFrameHeader hdr{BinaryFrameHeader::kCurrentVersion, track, msg_type, 0, req_id,
                          static_cast<uint32_t>(invalid_proto.size())};
    const auto resp = fx.router.dispatch(alice.principal, hdr, invalid_proto, fx.now);
    ASSERT_TRUE(resp.has_response);
    EXPECT_EQ(resp.msg_type, FrameMsgType::ControlError)
        << "Malformed protobuf did not return ControlError for opcode="
        << static_cast<uint16_t>(msg_type);
    EXPECT_NE(decode_error_code(resp), ProtocolErrorCode::Ok);
    EXPECT_EQ(decode_error_correlation_id(resp), std::to_string(req_id));
  }

  // 1c. Deterministic PRNG fuzzing (500 random payloads across random valid opcodes).
  std::mt19937 rng(0x5EEDBEEFU);
  for (int i = 0; i < 500; ++i) {
    const auto& [track, msg_type] = all_opcodes[rng() % all_opcodes.size()];
    const size_t len = rng() % 96U;
    std::vector<uint8_t> garbage(len);
    for (auto& b : garbage) {
      b = static_cast<uint8_t>(rng() & 0xFFU);
    }
    const uint16_t rid = static_cast<uint16_t>(2000 + i);
    BinaryFrameHeader hdr{BinaryFrameHeader::kCurrentVersion, track, msg_type, 0, rid,
                          static_cast<uint32_t>(garbage.size())};
    const auto resp = fx.router.dispatch(alice.principal, hdr, garbage, fx.now);
    // Must either send a structured response or cleanly ignore without crashing; if error, request_id must match.
    if (resp.has_response && resp.msg_type == FrameMsgType::ControlError) {
      EXPECT_EQ(decode_error_correlation_id(resp), std::to_string(rid));
    }
  }
}

// =============================================================================
// 2. RBAC & Isolation Adversarial Matrix
// =============================================================================
TEST(CoreDeepAdversarialTest, RbacGuestMuteKickBlockAndRevocationMatrix) {
  DeepTestFixture fx("rbac");
  const auto owner = fx.create_user_with_device("rbac_owner", "owner-pass-1");
  const auto member = fx.create_user_with_device("rbac_member", "member-pass-1");
  const auto outsider = fx.create_user_with_device("rbac_outsider", "outsider-pass-1");
  const AuthenticatedPrincipal guest{PrefixedUuidV7::generate(EntityPrefix::Guest).str(), "", true};

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(fx.store
                  .create_chat(ChatRecord{chat_id, "group", "RbacGroup", 1, std::nullopt,
                                          std::nullopt, {}, {}, fx.now})
                  .ok());
  ASSERT_TRUE(fx.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, owner.user_id, ChatRole::Owner,
                      default_permission_mask(ChatRole::Owner), 1, "active", {}, fx.now})
                  .ok());
  ASSERT_TRUE(fx.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, member.user_id, ChatRole::Member,
                      default_permission_mask(ChatRole::Member), 1, "active", {}, fx.now})
                  .ok());

  auto dispatch_pb = [&](const AuthenticatedPrincipal& p, FrameTrack tr, FrameMsgType mt,
                         const google::protobuf::Message& m, uint16_t rid) {
    std::string wire;
    EXPECT_TRUE(m.SerializeToString(&wire));
    BinaryFrameHeader hdr{BinaryFrameHeader::kCurrentVersion, tr, mt, 0, rid,
                          static_cast<uint32_t>(wire.size())};
    return fx.router.dispatch(
        p, hdr, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()),
        fx.now);
  };

  // 2a. Guest MUST be forbidden from Track B and all privileged/registered-only Control & Track A actions.
  {
    teleneko::proto::track_b::SessionBindOffer offer;
    offer.set_session_id(PrefixedUuidV7::generate(EntityPrefix::SecretB).str());
    const auto r = dispatch_pb(guest, FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer, offer, 11);
    EXPECT_EQ(decode_error_code(r), ProtocolErrorCode::TrackBGuestForbidden);
    EXPECT_TRUE(r.should_disconnect);
  }
  {
    teleneko::proto::control::UserDeviceLookupRequest req;
    req.set_user_id(owner.user_id);
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::Control,
                                            FrameMsgType::ControlLookupUserDevices, req, 12)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::control::ChangePasswordRequest req;
    req.set_current_password_proof("x");
    req.set_new_password_proof("new-secret-123");
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::Control,
                                            FrameMsgType::ControlChangePassword, req, 13)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::control::UserProfileUpdateRequest req;
    req.set_display_name("GuestName");
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::Control,
                                            FrameMsgType::ControlUpdateProfile, req, 14)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::control::BlockUserRequest req;
    req.set_action("block");
    req.set_target_user_id(owner.user_id);
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::Control,
                                            FrameMsgType::ControlBlockUser, req, 15)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::control::DeviceRevokeRequest req;
    req.set_target_device_id(owner.device_id);
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::Control,
                                            FrameMsgType::ControlDeviceRevoke, req, 16)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::track_a::CreateChatRequest req;
    req.set_chat_type("group");
    req.set_title("GuestGroup");
    EXPECT_EQ(decode_error_code(dispatch_pb(guest, FrameTrack::TrackA,
                                            FrameMsgType::TrackACreateChat, req, 17)),
              ProtocolErrorCode::Forbidden);
  }

  // 2b. Regular Member MUST be forbidden from admin/owner mutations against Owner or chat policy.
  {
    teleneko::proto::track_a::KickMemberRequest req;
    req.set_chat_id(chat_id);
    req.set_target_principal_id(owner.user_id);
    EXPECT_EQ(decode_error_code(dispatch_pb(member.principal, FrameTrack::TrackA,
                                            FrameMsgType::TrackAKickMember, req, 21)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::track_a::MuteMemberRequest req;
    req.set_chat_id(chat_id);
    req.set_target_principal_id(owner.user_id);
    req.set_muted_until_ms(fx.now + 600'000LL);
    EXPECT_EQ(decode_error_code(dispatch_pb(member.principal, FrameTrack::TrackA,
                                            FrameMsgType::TrackAMuteMember, req, 22)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::track_a::RenameChatRequest req;
    req.set_chat_id(chat_id);
    req.set_new_title("Hijacked");
    EXPECT_EQ(decode_error_code(dispatch_pb(member.principal, FrameTrack::TrackA,
                                            FrameMsgType::TrackARenameChat, req, 23)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::track_a::UpdateChatPolicyRequest req;
    req.set_chat_id(chat_id);
    req.set_slow_mode_max_msgs_per_min(5);
    EXPECT_EQ(decode_error_code(dispatch_pb(member.principal, FrameTrack::TrackA,
                                            FrameMsgType::TrackAUpdateChatPolicy, req, 24)),
              ProtocolErrorCode::Forbidden);
  }
  {
    teleneko::proto::track_a::TransferOwnershipRequest req;
    req.set_chat_id(chat_id);
    req.set_target_user_id(owner.user_id);
    EXPECT_EQ(decode_error_code(dispatch_pb(member.principal, FrameTrack::TrackA,
                                            FrameMsgType::TrackATransferOwnership, req, 25)),
              ProtocolErrorCode::Forbidden);
  }

  // 2c. Owner mutes member -> muted member MUST be blocked from sending messages and reactions.
  ASSERT_TRUE(
      fx.track_a.mute_member(chat_id, owner.user_id, member.user_id, fx.now + 600'000LL, fx.now)
          .ok());
  {
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = chat_id;
    m.sender_id = member.user_id;
    m.sender_device_id = member.device_id;
    m.epoch = 1;
    m.created_at_ms = fx.now + 100;
    m.ciphertext = {0xAA};
    m.content_nonce.assign(24, 0x01);
    m.wrapped_dek_group.assign(48, 0x02);
    m.group_wrap_nonce.assign(24, 0x03);
    m.wrapped_dek_audit.assign(92, 0x04);
    m.audit_key_version = 1;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
    m.sig_sender = *ed25519_sign(pre, member.dev_sign_kp.secret_key);
    const auto send_res = fx.track_a.send_message(m, fx.now + 100);
    EXPECT_FALSE(send_res.ok());
    EXPECT_EQ(send_res.status.code, ProtocolErrorCode::Forbidden);
  }

  // 2d. Outsider blocks owner -> owner cannot invite outsider into chat.
  ASSERT_TRUE(fx.track_a.set_user_block(outsider.user_id, owner.user_id, true, fx.now).ok());
  const auto inv_blocked =
      fx.track_a.invite_member(chat_id, owner.user_id, outsider.user_id, ChatRole::Member, fx.now);
  EXPECT_FALSE(inv_blocked.ok());
  EXPECT_EQ(inv_blocked.status.code, ProtocolErrorCode::Forbidden);

  // 2e. Owner kicks member -> kicked member MUST be denied sync and read cursor updates.
  const TrackAChatService::ClientWrappedEpochKeyMap kick_keys = {{owner.user_id, {0x01, 0x02}}};
  ASSERT_TRUE(fx.track_a.kick_member_and_rotate_epoch(chat_id, owner.user_id, member.user_id, fx.now, &kick_keys).ok());
  EXPECT_EQ(fx.track_a.sync_messages(chat_id, member.user_id, 0, 10, fx.now).status.code,
            ProtocolErrorCode::Forbidden);
  EXPECT_EQ(fx.track_a.update_read_cursor(chat_id, member.user_id, 1, fx.now).code,
            ProtocolErrorCode::Forbidden);
}

// =============================================================================
// 3. Track B Zero-Trace Forensics (DB + Disk + JSONL Logs)
// =============================================================================
TEST(CoreDeepAdversarialTest, TrackBZeroTraceForensicsAcrossDbDiskAndLogs) {
  DeepTestFixture fx("trackb_forensics");
  const auto alice = fx.create_user_with_device("tb_alice", "alice-pass-1");
  const auto bob = fx.create_user_with_device("tb_bob", "bob-pass-1");

  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const std::string secret_marker = "TOP_SECRET_TRACK_B_PAYLOAD_987654321";

  size_t bob_received_count = 0;
  ASSERT_EQ(fx.track_b.register_online_device(
                DeviceEndpointKey{alice.user_id, alice.device_id},
                [](FrameMsgType, std::vector<uint8_t>) {}),
            ProtocolErrorCode::Ok);
  ASSERT_EQ(fx.track_b.register_online_device(
                DeviceEndpointKey{bob.user_id, bob.device_id},
                [&](FrameMsgType, std::vector<uint8_t>) { ++bob_received_count; }),
            ProtocolErrorCode::Ok);

  // Offer -> Accept -> 20 ratcheted messages -> ephemeral media -> burn ack -> shutdown wipe
  const auto alice_eph = X25519KeyPair::generate();
  const auto bob_eph = X25519KeyPair::generate();

  teleneko::proto::track_b::SessionBindOffer offer;
  offer.set_session_id(sid);
  offer.set_initiator_user_id(alice.user_id);
  offer.set_initiator_device_id(alice.device_id);
  offer.set_peer_user_id(bob.user_id);
  offer.set_peer_device_id(bob.device_id);
  offer.set_ephemeral_x25519_pub(alice_eph.public_key.data(), alice_eph.public_key.size());
  offer.set_created_at_ms(fx.now);
  const auto offer_pre = canonical_track_b_bind_offer_payload(
      sid, alice.user_id, alice.device_id, bob.user_id, bob.device_id, alice_eph.public_key, fx.now);
  const auto offer_sig = *ed25519_sign(offer_pre, alice.dev_sign_kp.secret_key);
  offer.set_bind_sig(offer_sig.data(), offer_sig.size());

  std::string wire;
  ASSERT_TRUE(offer.SerializeToString(&wire));
  const auto offer_resp = fx.router.dispatch(
      alice.principal,
      BinaryFrameHeader{BinaryFrameHeader::kCurrentVersion, FrameTrack::TrackB,
                        FrameMsgType::TrackBSessionOffer, 0, 1, static_cast<uint32_t>(wire.size())},
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), fx.now);
  ASSERT_EQ(offer_resp.msg_type, FrameMsgType::ControlAck);

  for (int i = 0; i < 20; ++i) {
    teleneko::proto::track_b::RatchetMessageFrame msg;
    msg.set_session_id(sid);
    msg.set_msg_num(static_cast<uint32_t>(i + 1));
    msg.set_ciphertext(secret_marker + "_" + std::to_string(i));
    ASSERT_TRUE(msg.SerializeToString(&wire));
    const auto r = fx.router.dispatch(
        alice.principal,
        BinaryFrameHeader{BinaryFrameHeader::kCurrentVersion, FrameTrack::TrackB,
                          FrameMsgType::TrackBRatchetMessage, 0, static_cast<uint16_t>(10 + i),
                          static_cast<uint32_t>(wire.size())},
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()), fx.now);
    ASSERT_EQ(r.msg_type, FrameMsgType::ControlAck);
  }
  EXPECT_EQ(bob_received_count, 21U);

  fx.track_b.broadcast_shutdown_wipe(fx.now, "forensic_test");
  EXPECT_EQ(fx.track_b.active_session_count(), 0U);

  // Forensic Check A: Scan EVERY table and EVERY cell in SQLite for sid or secret_marker.
  sqlite3* db = nullptr;
  ASSERT_EQ(sqlite3_open(fx.db_path.string().c_str(), &db), SQLITE_OK);
  std::vector<std::string> tables;
  {
    sqlite3_stmt* st = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type='table';", -1, &st, nullptr),
              SQLITE_OK);
    while (sqlite3_step(st) == SQLITE_ROW) {
      tables.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(st, 0)));
    }
    sqlite3_finalize(st);
  }
  ASSERT_FALSE(tables.empty());
  for (const auto& tbl : tables) {
    sqlite3_stmt* st = nullptr;
    const std::string q = "SELECT * FROM \"" + tbl + "\";";
    ASSERT_EQ(sqlite3_prepare_v2(db, q.c_str(), -1, &st, nullptr), SQLITE_OK);
    const int cols = sqlite3_column_count(st);
    while (sqlite3_step(st) == SQLITE_ROW) {
      for (int c = 0; c < cols; ++c) {
        const void* blob = sqlite3_column_blob(st, c);
        const int bytes = sqlite3_column_bytes(st, c);
        if (blob != nullptr && bytes > 0) {
          std::string cell(reinterpret_cast<const char*>(blob), static_cast<size_t>(bytes));
          EXPECT_EQ(cell.find(sid), std::string::npos) << "Track B sid leaked in table " << tbl;
          EXPECT_EQ(cell.find(secret_marker), std::string::npos)
              << "Track B payload leaked in table " << tbl;
        }
      }
    }
    sqlite3_finalize(st);
  }
  sqlite3_close(db);

  // Forensic Check B: Scan raw SQLite file bytes and all files under tmp_dir.
  for (const auto& entry : std::filesystem::recursive_directory_iterator(fx.tmp_dir)) {
    if (!entry.is_regular_file()) continue;
    std::ifstream ifs(entry.path(), std::ios::binary);
    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_EQ(raw.find(sid), std::string::npos) << "Track B sid leaked in file " << entry.path();
    EXPECT_EQ(raw.find(secret_marker), std::string::npos)
        << "Track B payload leaked in file " << entry.path();
  }

  // Forensic Check C: StructuredJsonlLogger MUST redact Track B sid and sensitive keys.
  const std::string log_line = StructuredJsonlLogger::format_record(
      LogFormat::Jsonl, fx.now, LogLevel::Info, "track_b", "session_event_" + sid,
      nlohmann::json{{"session_id", sid}, {"ciphertext", secret_marker}});
  EXPECT_EQ(log_line.find(sid), std::string::npos);
  EXPECT_EQ(log_line.find(secret_marker), std::string::npos);
  EXPECT_NE(log_line.find("[REDACTED_TRACK_B]"), std::string::npos);
  EXPECT_NE(log_line.find("[REDACTED]"), std::string::npos);
}

// =============================================================================
// 4. Fault Injection & Cold Restart Durability
// =============================================================================
TEST(CoreDeepFaultInjectionTest, SqliteWriteFaultTriggersAndColdRestartDurability) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_fault_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto db_path = tmp / "fault.db";

  const int64_t t0 = 1'720'000'000'000LL;
  const auto aud_a = X25519KeyPair::generate();
  const auto aud_b = X25519KeyPair::generate();
  const auto aud_c = X25519KeyPair::generate();
  const auto user_kp = Ed25519KeyPair::generate();
  const auto dev_sign_kp = Ed25519KeyPair::generate();
  const auto dev_dh_kp = X25519KeyPair::generate();
  const auto totp_secret = SecureByteBuffer::random(20);
  const std::string user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string revoked_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string active_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string plaintext = "Cold-restart ALL_OF_N retained audit payload";
  std::string invite_token;

  // Phase 1: Populate state, run operations, and inject DB faults.
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

    ServerPolicyRecord pol;
    pol.guest_enabled = false;
    pol.guest_ttl_sec = 3600;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.mention_all_daily_limit = 5;
    pol.self_recall_window_sec = 180;
    pol.active_audit_key_version = 2;
    pol.active_tak_pub = aud_a.public_key;
    pol.audit_policy_mode = AuditPolicyMode::AllOfN;
    pol.active_audit_auditors = {
        {"aud-a", aud_a.public_key},
        {"aud-b", aud_b.public_key},
        {"aud-c", aud_c.public_key},
    };
    pol.updated_at_ms = t0;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    UserRecord u;
    u.user_id = user_id;
    u.username = "fault_user";
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("initial-pass-99");
    u.identity_ed25519_pub = user_kp.public_key;
    u.totp_secret_enc.assign(totp_secret.span().begin(), totp_secret.span().end());
    u.totp_enabled = true;
    u.totp_last_step = 0;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());

    for (const auto& did : {active_dev_id, revoked_dev_id}) {
      DeviceRecord dev;
      dev.device_id = did;
      dev.user_id = user_id;
      dev.device_name = "dev";
      dev.sign_ed25519_pub = dev_sign_kp.public_key;
      dev.dh_x25519_pub = dev_dh_kp.public_key;
      dev.last_seen_ms = t0;
      dev.created_at_ms = t0;
      ASSERT_TRUE(store.register_device(dev).ok());
    }

    AuthenticationService auth(store);
    TrackAChatService track_a(store, Ed25519KeyPair::generate());

    // Create & consume a single-use invite token.
    const auto inv = auth.issue_invite_token("admin", 1, 3600U, "once", t0);
    ASSERT_TRUE(inv.ok());
    invite_token = inv.value->plaintext_token;
    const auto reg = auth.register_user_with_invite(
        invite_token, "invited_once", "invited-pass-99", "phone",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0 + 100);
    ASSERT_TRUE(reg.ok());

    // Revoke secondary device.
    ASSERT_TRUE(auth.revoke_user_device(user_id, revoked_dev_id, t0 + 200).ok());

    // Create chat with L2 policy, send & recall ALL_OF_N message, seal checkpoint.
    ASSERT_TRUE(store
                    .create_chat(ChatRecord{chat_id, "group", "RestartGroup", 1, std::nullopt,
                                            std::nullopt, {}, {}, t0})
                    .ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, user_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                        1, "active", {}, t0})
                    .ok());
    ChatPolicyPatch l2;
    l2.retention_days_override = 14;
    l2.slow_mode_max_msgs_per_min = 7;
    l2.mention_all_daily_limit_override = 2;
    l2.allow_media_upload = false;
    l2.allow_member_invite = true;
    ASSERT_TRUE(track_a.update_chat_policy(chat_id, user_id, l2, t0 + 300).ok());

    const auto group_key = SecureByteBuffer::random(32);
    const auto env = seal_dual_key_envelope(
        DualKeyEnvelopeContext{chat_id, msg_id, 1, 2},
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
        group_key.span(), pol.effective_audit_policy());
    ASSERT_TRUE(env.has_value());

    TrackAMessageRecord msg;
    msg.message_id = msg_id;
    msg.chat_id = chat_id;
    msg.sender_id = user_id;
    msg.sender_device_id = active_dev_id;
    msg.epoch = 1;
    msg.created_at_ms = t0 + 400;
    msg.ciphertext = env->ciphertext;
    msg.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
    msg.wrapped_dek_group = env->wrapped_dek_group;
    msg.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
    msg.wrapped_dek_audit = env->wrapped_dek_audit;
    msg.audit_key_version = 2;
    const auto pre = canonical_track_a_message_payload(
        msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
        msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
        msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version,
        msg.media_sha256_refs);
    msg.sig_sender = *ed25519_sign(pre, dev_sign_kp.secret_key);
    std::array<uint8_t, 32> leaf_hash{};
    ASSERT_TRUE(track_a.send_message(msg, t0 + 400, &leaf_hash).ok());
    ASSERT_TRUE(track_a.recall_message(chat_id, msg_id, user_id, 1, t0 + 500).ok());
    ASSERT_TRUE(track_a.create_signed_checkpoint(chat_id, 1, 1, {leaf_hash}, t0 + 600).ok());

    // Fault Injection 1: Inject DB write failure on users.totp_last_step ->
    // authenticate_user() and change_user_password() MUST fail (never silently degrade replay protection).
    exec_raw_sqlite(
        db_path,
        "CREATE TRIGGER inj_totp_fault BEFORE UPDATE OF totp_last_step ON users "
        "BEGIN SELECT RAISE(ABORT, 'injected_totp_step_write_fault'); END;");
    const auto code_step1 = TotpAuthenticator::generate_code(totp_secret.span(), t0 / 1000LL);
    ASSERT_TRUE(code_step1.has_value());
    const auto auth_fail = auth.authenticate_user(
        "fault_user", "initial-pass-99", *code_step1, active_dev_id, "dev",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0);
    EXPECT_FALSE(auth_fail.ok());
    EXPECT_EQ(auth_fail.status.code, ProtocolErrorCode::InternalError);

    const auto pwd_fail = auth.change_user_password(
        user_id, "initial-pass-99", "brand-new-pass-99", *code_step1, t0);
    EXPECT_FALSE(pwd_fail.ok());
    EXPECT_EQ(pwd_fail.code, ProtocolErrorCode::InternalError);

    // Drop fault trigger and verify valid login advances totp_last_step cleanly.
    exec_raw_sqlite(db_path, "DROP TRIGGER inj_totp_fault;");
    const auto auth_ok = auth.authenticate_user(
        "fault_user", "initial-pass-99", *code_step1, active_dev_id, "dev",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0);
    ASSERT_TRUE(auth_ok.ok());

    // Fault Injection 2: Inject DB write failure on audit_logs ->
    // record_audit_event() MUST return error without corrupting in-memory audit chain,
    // while ReviewHttpApi / McpServerAdapter gracefully degrade and still return 200 / JSON-RPC result.
    exec_raw_sqlite(
        db_path,
        "CREATE TRIGGER inj_audit_fault BEFORE INSERT ON audit_logs "
        "BEGIN SELECT RAISE(ABORT, 'injected_audit_write_fault'); END;");
    const auto audit_err = track_a.record_audit_event(
        user_id, "admin", "INJECTED_FAIL_EVENT", chat_id, std::nullopt, "{}", t0 + 700);
    EXPECT_FALSE(audit_err.ok());

    ReviewHttpApi review_api(store, track_a);
    const auto rev_resp = review_api.handle_get_latest_checkpoint(user_id, chat_id, t0 + 710, "req-fi-1");
    EXPECT_EQ(rev_resp.status_code, 200);

    McpServerAdapter mcp(store, track_a);
    const auto mcp_resp = mcp.handle_jsonrpc_request(
        "mcp_bot",
        nlohmann::json{{"jsonrpc", "2.0"},
                       {"id", 1},
                       {"method", "tools/call"},
                       {"params",
                        {{"name", "track_a_get_chat_info"}, {"arguments", {{"chat_id", chat_id}}}}}},
        t0 + 720);
    EXPECT_TRUE(mcp_resp.contains("result"));
    EXPECT_FALSE(mcp_resp.contains("error"));

    exec_raw_sqlite(db_path, "DROP TRIGGER inj_audit_fault;");
    // Audit chain MUST still be intact and accept the next valid event seamlessly.
    ASSERT_TRUE(track_a.record_audit_event(
                    user_id, "admin", "POST_FAULT_RECOVERY_EVENT", chat_id, std::nullopt, "{}", t0 + 800)
                    .ok());
    const auto pre_logs = store.list_audit_logs(200);
    ASSERT_TRUE(pre_logs.ok());
    ASSERT_GE(pre_logs.value->size(), 2U);
    // list_audit_logs() returns newest-first (log_id DESC): entry[i-1].prev_log_hash == entry[i].entry_hash.
    for (size_t i = 1; i < pre_logs.value->size(); ++i) {
      EXPECT_EQ((*pre_logs.value)[i - 1].prev_log_hash, (*pre_logs.value)[i].entry_hash);
    }
    EXPECT_EQ(pre_logs.value->back().prev_log_hash, (std::array<uint8_t, 32>{}));
  }

  // Phase 2: Cold restart (fresh Store, Auth, TrackAChatService from disk).
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    AuthenticationService auth(store);
    TrackAChatService track_a(store, Ed25519KeyPair::generate());

    // 1. ALL_OF_N 3-auditor policy reloaded identically.
    const auto pol = store.get_policy();
    ASSERT_TRUE(pol.ok());
    EXPECT_EQ(pol.value->audit_policy_mode, AuditPolicyMode::AllOfN);
    ASSERT_EQ(pol.value->active_audit_auditors.size(), 3U);
    EXPECT_EQ(pol.value->active_audit_auditors[0].auditor_id, "aud-a");
    EXPECT_EQ(pol.value->active_audit_auditors[2].auditor_id, "aud-c");

    // 2. L2 ChatPolicy reloaded identically.
    const auto chat = store.find_chat(chat_id);
    ASSERT_TRUE(chat.ok());
    ASSERT_TRUE(chat.value->retention_days_override.has_value());
    EXPECT_EQ(*chat.value->retention_days_override, 14U);
    EXPECT_EQ(chat.value->slow_mode_max_msgs_per_min, 7U);
    ASSERT_TRUE(chat.value->mention_all_daily_limit_override.has_value());
    EXPECT_EQ(*chat.value->mention_all_daily_limit_override, 2U);
    EXPECT_FALSE(chat.value->allow_media_upload);
    EXPECT_TRUE(chat.value->allow_member_invite);

    // 3. TOTP replay at step t0 STILL rejected after cold restart.
    const auto replayed_code = TotpAuthenticator::generate_code(totp_secret.span(), t0 / 1000LL);
    ASSERT_TRUE(replayed_code.has_value());
    const auto replay_res = auth.authenticate_user(
        "fault_user", "initial-pass-99", *replayed_code, active_dev_id, "dev",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0);
    EXPECT_FALSE(replay_res.ok());
    EXPECT_EQ(replay_res.status.code, ProtocolErrorCode::TotpInvalid);

    // 4. Revoked device STILL rejected after cold restart (with fresh TOTP step).
    const auto fresh_code = TotpAuthenticator::generate_code(totp_secret.span(), (t0 + 60'000LL) / 1000LL);
    ASSERT_TRUE(fresh_code.has_value());
    const auto rev_res = auth.authenticate_user(
        "fault_user", "initial-pass-99", *fresh_code, revoked_dev_id, "dev",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0 + 60'000LL);
    EXPECT_FALSE(rev_res.ok());
    EXPECT_EQ(rev_res.status.code, ProtocolErrorCode::DeviceRevoked);

    // 5. Consumed single-use invite token STILL rejected after cold restart.
    const auto reuse_inv = auth.register_user_with_invite(
        invite_token, "second_attempt", "pass-123456", "phone",
        dev_sign_kp.public_key, dev_dh_kp.public_key, t0 + 70'000LL);
    EXPECT_FALSE(reuse_inv.ok());

    // 6. Audit chain continuity after cold restart.
    ASSERT_TRUE(track_a.record_audit_event(
                    user_id, "admin", "POST_COLD_RESTART_EVENT", chat_id, std::nullopt, "{}", t0 + 80'000LL)
                    .ok());
    const auto post_logs = store.list_audit_logs(200);
    ASSERT_TRUE(post_logs.ok());
    ASSERT_GE(post_logs.value->size(), 3U);
    for (size_t i = 1; i < post_logs.value->size(); ++i) {
      EXPECT_EQ((*post_logs.value)[i - 1].prev_log_hash, (*post_logs.value)[i].entry_hash);
    }
    EXPECT_EQ(post_logs.value->back().prev_log_hash, (std::array<uint8_t, 32>{}));

    // 7. Retained ALL_OF_N message decrypts ONLY with all 3 auditor private keys (2 of 3 MUST fail).
    const auto retained = store.fetch_retained_message(chat_id, msg_id);
    ASSERT_TRUE(retained.ok());
    std::vector<SecureByteBuffer> two_keys;
    two_keys.emplace_back(aud_a.secret_key.span());
    two_keys.emplace_back(aud_b.secret_key.span());
    const auto fail_2of3 = decrypt_retained_message_multi_offline(*retained.value, two_keys);
    EXPECT_FALSE(fail_2of3.has_value());

    std::vector<SecureByteBuffer> three_keys;
    three_keys.emplace_back(aud_a.secret_key.span());
    three_keys.emplace_back(aud_b.secret_key.span());
    three_keys.emplace_back(aud_c.secret_key.span());
    const auto ok_3of3 = decrypt_retained_message_multi_offline(*retained.value, three_keys);
    ASSERT_TRUE(ok_3of3.has_value());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(ok_3of3->data()), ok_3of3->size()), plaintext);
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
