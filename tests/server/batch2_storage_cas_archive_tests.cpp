/**
 * @file batch2_storage_cas_archive_tests.cpp
 * @brief Strict boolean (PASS/FAIL) verification suite for Batch 2 hardening items:
 *        ST-1, ST-2, ST-3, ST-4, ST-5, ST-7, ST-8, BD-6, and KEY-5.
 */

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <asio.hpp>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "cli_admin_commands.hpp"
#include "media_frames.pb.h"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/maintenance_runner.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"
#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"
#include "track_a_frames.pb.h"
#include "control_frames.pb.h"

namespace {

using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::audit;
using namespace teleneko::client::network;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

std::string load_sqlite_schema_sql() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const std::string& tag) {
    path = std::filesystem::temp_directory_path() /
           ("teleneko_b2_" + tag + "_" + std::to_string(now_utc_ms()) + "_" +
            PrefixedUuidV7::generate(EntityPrefix::Message).str().substr(2, 8));
    std::filesystem::create_directories(path);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

struct Batch2Env {
  ScopedTempDir tmp;
  std::filesystem::path db_path;
  std::filesystem::path media_dir;
  SqliteTrackAStore store;
  Ed25519KeyPair ckpt_kp;
  X25519KeyPair tak_kp;
  TrackAChatService track_a;
  CasMediaStorage cas;
  AuthenticationService auth;

  explicit Batch2Env(const std::string& tag)
      : tmp(tag),
        db_path(tmp.path / "track_a.db"),
        media_dir(tmp.path / "media"),
        store(db_path.string()),
        ckpt_kp(Ed25519KeyPair::generate()),
        tak_kp(X25519KeyPair::generate()),
        track_a(store, Ed25519KeyPair::generate()),
        cas(media_dir, store),
        auth(store) {
    EXPECT_TRUE(store.is_open());
    EXPECT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());
    ServerPolicyRecord pol;
    pol.guest_enabled = true;
    pol.guest_ttl_sec = 3600;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = tak_kp.public_key;
    pol.updated_at_ms = 1'750'000'000'000LL;
    EXPECT_TRUE(store.upsert_policy(pol).ok());
  }

  std::pair<std::string, Ed25519KeyPair> create_user_direct(const std::string& username,
                                                            int64_t ts,
                                                            const std::string& password = {}) {
    auto kp = Ed25519KeyPair::generate();
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = username;
    u.password_hash = password.empty()
                          ? std::string("unused")
                          : *TotpAuthenticator::hash_secret_argon2id(password);
    u.identity_ed25519_pub = kp.public_key;
    u.created_at_ms = ts;
    EXPECT_TRUE(store.create_user(u).ok());
    return {std::move(u.user_id), std::move(kp)};
  }

  TrackAMessageRecord make_signed_message(const std::string& chat_id,
                                          const std::string& sender_id,
                                          const Ed25519KeyPair& sign_kp,
                                          uint64_t epoch,
                                          int64_t ts,
                                          const std::string& plaintext,
                                          const std::vector<std::string>& media_refs = {},
                                          const std::string& device_id = {}) {
    const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    const auto group_key = SecureByteBuffer::random(32);
    const auto env = seal_dual_key_envelope(
        DualKeyEnvelopeContext{chat_id, msg_id, epoch, 1},
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()),
                                 plaintext.size()),
        group_key.span(), tak_kp.public_key);
    EXPECT_TRUE(env.has_value());

    TrackAMessageRecord m;
    m.message_id = msg_id;
    m.chat_id = chat_id;
    m.sender_id = sender_id;
    m.sender_device_id = device_id;
    m.epoch = epoch;
    m.created_at_ms = ts;
    m.ciphertext = env->ciphertext;
    m.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
    m.wrapped_dek_group = env->wrapped_dek_group;
    m.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
    m.wrapped_dek_audit = env->wrapped_dek_audit;
    m.audit_key_version = 1;
    m.media_sha256_refs = media_refs;
    const auto pre = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
    m.sig_sender = *ed25519_sign(pre, sign_kp.secret_key);
    return m;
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
                             reinterpret_cast<const unsigned char*>("teleneko-b2-ca"), -1, -1, 0);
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
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "server.pem";
  out.server_key_pem = dir / "server.key";
  auto write_cert = [](const std::filesystem::path& p, X509* c) {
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
  const bool ok = write_cert(out.ca_cert_pem, ca_cert) &&
                  write_cert(out.server_cert_pem, srv_cert) &&
                  write_key(out.server_key_pem, srv_key);
  X509_free(srv_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
  return ok;
}

struct LiveTlsGatewayFixture {
  Batch2Env& env;
  EphemeralTestPki pki;
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router;
  asio::io_context ioc;
  std::unique_ptr<TlsFrameGateway> gateway;
  std::thread io_thread;
  uint16_t port = 0;

  explicit LiveTlsGatewayFixture(Batch2Env& e, uint32_t max_msgs_per_min = 120)
      : env(e), router(e.track_a, track_b, &e.cas) {
    EXPECT_TRUE(generate_ephemeral_pki(e.tmp.path, pki));
    TlsGatewayConfig gcfg;
    gcfg.bind_address = "127.0.0.1";
    gcfg.port = 0;
    gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
    gcfg.private_key_pem_path = pki.server_key_pem.string();
    gcfg.max_messages_per_minute = max_msgs_per_min;
    gateway = std::make_unique<TlsFrameGateway>(
        ioc, gcfg, env.store, env.auth, env.track_a, track_b, router);
    port = gateway->bound_port();
    gateway->start();
    io_thread = std::thread([this]() { ioc.run(); });
  }

  ~LiveTlsGatewayFixture() {
    if (gateway) gateway->stop();
    ioc.stop();
    if (io_thread.joinable()) io_thread.join();
  }

  TlsClientConfig client_cfg() const {
    TlsClientConfig c;
    c.verify_peer = true;
    c.ca_bundle_pem_path = pki.ca_cert_pem.string();
    return c;
  }
};

std::optional<ReceivedWireFrame> send_and_read_frame(TlsBinaryClient& cli,
                                                     FrameTrack track,
                                                     FrameMsgType type,
                                                     const google::protobuf::Message& msg,
                                                     uint16_t req_id = 1) {
  std::string wire;
  if (!msg.SerializeToString(&wire)) return std::nullopt;
  if (!cli.send_frame(track, type,
                      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()),
                                               wire.size()),
                      0, req_id)) {
    return std::nullopt;
  }
  return cli.read_frame();
}

ProtocolErrorCode extract_error_code(const ReceivedWireFrame& frame) {
  teleneko::proto::control::ErrorResponse err;
  if (!err.ParseFromArray(frame.payload.data(), static_cast<int>(frame.payload.size()))) {
    return ProtocolErrorCode::InternalError;
  }
  return static_cast<ProtocolErrorCode>(err.error_code());
}

// =============================================================================
// ST-1: Empty chat_id rejection, membership/UploadMedia/allow_media_upload auth,
//       and per-user + global CAS storage quotas.
// =============================================================================
TEST(Batch2StorageCasTests, ST1_MediaUploadEnforcesChatIdAuthPolicyAndQuotas) {
  Batch2Env env("st1");
  const int64_t t0 = now_utc_ms();

  const auto [alice_id, alice_kp] = env.create_user_direct("st1_alice", t0, "pass-alice-1");
  const auto [bob_id, bob_kp] = env.create_user_direct("st1_bob", t0, "pass-bob-1");
  const auto [outsider_id, outsider_kp] = env.create_user_direct("st1_out", t0, "pass-out-1");
  (void)alice_kp;
  (void)bob_kp;
  (void)outsider_kp;
  (void)outsider_id;

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ChatRecord chat;
  chat.chat_id = chat_id;
  chat.chat_type = "group";
  chat.title = "ST1-Group";
  chat.current_epoch = 1;
  chat.created_at_ms = t0;
  chat.allow_media_upload = true;
  ASSERT_TRUE(env.store.create_chat(chat).ok());

  // Alice has full Owner perms; Bob lacks PermissionBit::UploadMedia.
  ASSERT_TRUE(env.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, alice_id, ChatRole::Owner,
                      default_permission_mask(ChatRole::Owner), 1, "active", {}, t0})
                  .ok());
  ASSERT_TRUE(env.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, bob_id, ChatRole::Member,
                      to_mask(PermissionBit::SendMessage), 1, "active", {}, t0})
                  .ok());

  // Set tight per-user quota (8 KiB) and global quota (10 KiB) for deterministic assertions.
  env.cas.set_quota_limits(8192U, 10240U);

  LiveTlsGatewayFixture gw(env);
  TlsBinaryClient alice_cli(gw.client_cfg());
  TlsBinaryClient bob_cli(gw.client_cfg());
  TlsBinaryClient out_cli(gw.client_cfg());
  std::string err;
  ASSERT_TRUE(alice_cli.connect("127.0.0.1", gw.port, &err)) << err;
  ASSERT_TRUE(bob_cli.connect("127.0.0.1", gw.port, &err)) << err;
  ASSERT_TRUE(out_cli.connect("127.0.0.1", gw.port, &err)) << err;

  ASSERT_TRUE(alice_cli.login("st1_alice", "pass-alice-1", "", "", "d1",
                              Ed25519KeyPair::generate().public_key,
                              X25519KeyPair::generate().public_key)
                  .has_value());
  ASSERT_TRUE(bob_cli.login("st1_bob", "pass-bob-1", "", "", "d2",
                            Ed25519KeyPair::generate().public_key,
                            X25519KeyPair::generate().public_key)
                  .has_value());
  ASSERT_TRUE(out_cli.login("st1_out", "pass-out-1", "", "", "d3",
                            Ed25519KeyPair::generate().public_key,
                            X25519KeyPair::generate().public_key)
                  .has_value());

  const std::vector<uint8_t> small_blob(1024, 0x41);

  // Assertion 1: Empty chat_id non-avatar upload strictly rejected.
  {
    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_chat_id("");
    req.set_chunk_data(small_blob.data(), small_blob.size());
    req.set_mime_hint("application/octet-stream");
    const auto resp = send_and_read_frame(alice_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 10);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    const auto code = extract_error_code(*resp);
    EXPECT_TRUE(code == ProtocolErrorCode::InvalidIdentifier || code == ProtocolErrorCode::Forbidden);
  }

  // Assertion 2: Non-member upload strictly returns Forbidden.
  {
    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_chat_id(chat_id);
    req.set_chunk_data(small_blob.data(), small_blob.size());
    const auto resp = send_and_read_frame(out_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 11);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*resp), ProtocolErrorCode::Forbidden);
  }

  // Assertion 3: Member missing PermissionBit::UploadMedia strictly returns Forbidden.
  {
    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_chat_id(chat_id);
    req.set_chunk_data(small_blob.data(), small_blob.size());
    const auto resp = send_and_read_frame(bob_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 12);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*resp), ProtocolErrorCode::Forbidden);
  }

  // Assertion 4: chat.allow_media_upload == false strictly returns Forbidden even for Owner.
  {
    ChatPolicyPatch disable_media;
    disable_media.allow_media_upload = false;
    ASSERT_TRUE(env.track_a.update_chat_policy(chat_id, alice_id, disable_media, t0).ok());

    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_chat_id(chat_id);
    req.set_chunk_data(small_blob.data(), small_blob.size());
    const auto resp = send_and_read_frame(alice_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 13);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*resp), ProtocolErrorCode::Forbidden);

    ChatPolicyPatch reenable_media;
    reenable_media.allow_media_upload = true;
    ASSERT_TRUE(env.track_a.update_chat_policy(chat_id, alice_id, reenable_media, t0).ok());
  }

  // Assertion 5: Per-user quota (8 KiB) and global quota (10 KiB) strictly enforced.
  {
    const std::vector<uint8_t> six_kib(6144, 0x52);
    teleneko::proto::media::MediaUploadChunkRequest ok_req;
    ok_req.set_chat_id(chat_id);
    ok_req.set_chunk_data(six_kib.data(), six_kib.size());
    const auto ok_resp = send_and_read_frame(alice_cli, FrameTrack::TrackA,
                                             FrameMsgType::TrackAMediaUploadChunk, ok_req, 14);
    ASSERT_TRUE(ok_resp.has_value());
    EXPECT_EQ(ok_resp->header.msg_type, FrameMsgType::TrackAMediaUploadAck);

    // Another 4 KiB exceeds Alice's 8 KiB per-user quota (6 + 4 = 10 > 8).
    const std::vector<uint8_t> four_kib(4096, 0x53);
    teleneko::proto::media::MediaUploadChunkRequest over_user_req;
    over_user_req.set_chat_id(chat_id);
    over_user_req.set_chunk_data(four_kib.data(), four_kib.size());
    const auto over_user_resp = send_and_read_frame(
        alice_cli, FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk, over_user_req, 15);
    ASSERT_TRUE(over_user_resp.has_value());
    EXPECT_EQ(over_user_resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*over_user_resp), ProtocolErrorCode::PayloadTooLarge);

    // Grant Bob UploadMedia; Bob uploading 5 KiB fits his 8 KiB user quota,
    // but exceeds global 10 KiB quota (6 + 5 = 11 > 10).
    ASSERT_TRUE(env.store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, bob_id, ChatRole::Member,
                        default_permission_mask(ChatRole::Member), 1, "active", {}, t0})
                    .ok());
    const std::vector<uint8_t> five_kib(5120, 0x54);
    teleneko::proto::media::MediaUploadChunkRequest over_global_req;
    over_global_req.set_chat_id(chat_id);
    over_global_req.set_chunk_data(five_kib.data(), five_kib.size());
    const auto over_global_resp = send_and_read_frame(
        bob_cli, FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk, over_global_req, 16);
    ASSERT_TRUE(over_global_resp.has_value());
    EXPECT_EQ(over_global_resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*over_global_resp), ProtocolErrorCode::PayloadTooLarge);
  }
}

// =============================================================================
// ST-2: Upload grace period protects in-flight blobs from GC race; expired orphans reclaimed.
// =============================================================================
TEST(Batch2StorageCasTests, ST2_UploadGracePeriodProtectsInFlightBlobAndReclaimsAfterExpiry) {
  Batch2Env env("st2");
  const int64_t t0 = 1'750'000'000'000LL;
  const int64_t kGraceMs = 15LL * 60LL * 1000LL;
  env.cas.set_upload_grace_ms(kGraceMs);

  const auto [alice_id, alice_kp] = env.create_user_direct("st2_alice", t0);
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ChatRecord chat;
  chat.chat_id = chat_id;
  chat.chat_type = "group";
  chat.title = "ST2-Group";
  chat.created_at_ms = t0;
  ASSERT_TRUE(env.store.create_chat(chat).ok());
  ASSERT_TRUE(env.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, alice_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                      1, "active", {}, t0})
                  .ok());

  // 1. Freshly uploaded unreferenced blob must NOT be reclaimed before gc_eligible_after_ms.
  const std::vector<uint8_t> inflight_blob(2048, 0x2A);
  const auto b1 = env.cas.store_encrypted_blob(inflight_blob, "image/png", t0, alice_id);
  ASSERT_TRUE(b1.ok());
  const auto b1_path = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, b1.value->sha256_hex);
  ASSERT_TRUE(std::filesystem::exists(b1_path));

  const auto gc_early = env.cas.prune_unreferenced_blobs(256, t0 + kGraceMs - 1);
  ASSERT_TRUE(gc_early.ok());
  EXPECT_EQ(*gc_early.value, 0U);
  EXPECT_TRUE(std::filesystem::exists(b1_path));

  // Sending a message referencing b1 after early GC must strictly succeed (no FK failure).
  const auto msg = env.make_signed_message(chat_id, alice_id, alice_kp, 1, t0 + 5000,
                                           "attached after early GC", {b1.value->sha256_hex});
  const auto send_res = env.track_a.send_message(msg, t0 + 5000);
  ASSERT_TRUE(send_res.ok()) << send_res.status.message;

  // 2. An abandoned orphan blob MUST be reclaimed once now_ms >= gc_eligible_after_ms.
  const std::vector<uint8_t> orphan_blob(1024, 0x2B);
  const auto b2 = env.cas.store_encrypted_blob(orphan_blob, "application/octet-stream", t0, alice_id);
  ASSERT_TRUE(b2.ok());
  const auto b2_path = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, b2.value->sha256_hex);
  ASSERT_TRUE(std::filesystem::exists(b2_path));

  const auto gc_expired = env.cas.prune_unreferenced_blobs(256, t0 + kGraceMs);
  ASSERT_TRUE(gc_expired.ok());
  EXPECT_EQ(*gc_expired.value, 1U);
  EXPECT_FALSE(std::filesystem::exists(b2_path));
  EXPECT_TRUE(std::filesystem::exists(b1_path));
}

// =============================================================================
// ST-3: Ranged seekg slice reading, corrupted/short-read rejection, & download rate limit.
// =============================================================================
TEST(Batch2StorageCasTests, ST3_RangedSliceReadBadFileGuardAndDownloadRateLimit) {
  Batch2Env env("st3");
  const int64_t t0 = now_utc_ms();

  const auto [alice_id, alice_kp] = env.create_user_direct("st3_alice", t0, "pass-st3-1");
  (void)alice_kp;

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ChatRecord chat;
  chat.chat_id = chat_id;
  chat.chat_type = "group";
  chat.title = "ST3-Group";
  chat.created_at_ms = t0;
  ASSERT_TRUE(env.store.create_chat(chat).ok());
  ASSERT_TRUE(env.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, alice_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                      1, "active", {}, t0})
                  .ok());

  // Construct deterministic 64 KiB payload.
  std::vector<uint8_t> payload(65536);
  for (size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<uint8_t>((i * 31U + 17U) & 0xFFU);
  }
  const auto blob_res = env.cas.store_encrypted_blob(payload, "application/octet-stream", t0, alice_id);
  ASSERT_TRUE(blob_res.ok());
  const std::string sha = blob_res.value->sha256_hex;

  // Bind blob via a persisted Track A message ref.
  const auto dev_sign = Ed25519KeyPair::generate();
  const auto dev_dh = X25519KeyPair::generate();
  // Configure tight aux rate limit: max_messages_per_minute = 4 -> aux cap = max(60, 4*4) = 60/min.
  LiveTlsGatewayFixture gw(env, /*max_msgs_per_min=*/4);
  TlsBinaryClient cli(gw.client_cfg());
  std::string err;
  ASSERT_TRUE(cli.connect("127.0.0.1", gw.port, &err)) << err;
  const auto login = cli.login("st3_alice", "pass-st3-1", "", "", "st3-dev",
                               dev_sign.public_key, dev_dh.public_key);
  ASSERT_TRUE(login.has_value());

  const auto msg = env.make_signed_message(chat_id, alice_id, dev_sign, 1, t0, "st3-media",
                                           {sha}, login->device_id());
  ASSERT_TRUE(env.track_a.send_message(msg, t0).ok());

  // Assertion 1: Ranged seekg slices match original ciphertext byte-for-byte with exact lengths.
  {
    const auto s1 = env.cas.load_authorized_blob_slice(chat_id, sha, 0, 8192, t0 - 1000);
    ASSERT_TRUE(s1.ok());
    EXPECT_EQ(s1.value->offset, 0U);
    EXPECT_EQ(s1.value->total_size_bytes, payload.size());
    EXPECT_EQ(s1.value->data.size(), 8192U);
    EXPECT_FALSE(s1.value->is_final_chunk);
    EXPECT_EQ(s1.value->data, std::vector<uint8_t>(payload.begin(), payload.begin() + 8192));

    const auto s2 = env.cas.load_authorized_blob_slice(chat_id, sha, 12345, 4096, t0 - 1000);
    ASSERT_TRUE(s2.ok());
    EXPECT_EQ(s2.value->offset, 12345U);
    EXPECT_EQ(s2.value->data.size(), 4096U);
    EXPECT_FALSE(s2.value->is_final_chunk);
    EXPECT_EQ(s2.value->data,
              std::vector<uint8_t>(payload.begin() + 12345, payload.begin() + 12345 + 4096));

    const auto s3 = env.cas.load_authorized_blob_slice(chat_id, sha, 60000, 8192, t0 - 1000);
    ASSERT_TRUE(s3.ok());
    EXPECT_EQ(s3.value->offset, 60000U);
    EXPECT_EQ(s3.value->data.size(), payload.size() - 60000U);
    EXPECT_TRUE(s3.value->is_final_chunk);
    EXPECT_EQ(s3.value->data, std::vector<uint8_t>(payload.begin() + 60000, payload.end()));
  }

  // Assertion 3: Firing TrackAMediaDownloadRequest past aux_rate_limiter_ burst (600/min floor)
  // strictly returns RateLimited (429).
  {
    bool hit_rate_limit = false;
    for (uint32_t i = 0; i < 650; ++i) {
      teleneko::proto::media::MediaDownloadRequest dreq;
      dreq.set_chat_id(chat_id);
      dreq.set_sha256_hex(sha);
      dreq.set_offset(0);
      dreq.set_max_bytes(64);
      const auto resp = send_and_read_frame(
          cli, FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest, dreq,
          static_cast<uint16_t>(100U + i));
      ASSERT_TRUE(resp.has_value());
      if (resp->header.msg_type == FrameMsgType::ControlError &&
          extract_error_code(*resp) == ProtocolErrorCode::RateLimited) {
        hit_rate_limit = true;
        break;
      }
      ASSERT_EQ(resp->header.msg_type, FrameMsgType::TrackAMediaDownloadChunk);
    }
    EXPECT_TRUE(hit_rate_limit);
  }

  // Assertion 2: Corrupted/truncated file returns InternalError; missing file returns NotFound.
  {
    const auto disk_path = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, sha);
    std::filesystem::resize_file(disk_path, payload.size() - 100U);
    const auto bad_read = env.cas.load_authorized_blob_slice(chat_id, sha, 0, 8192, t0 - 1000);
    EXPECT_FALSE(bad_read.ok());
    EXPECT_EQ(bad_read.status.code, ProtocolErrorCode::InternalError);

    std::filesystem::remove(disk_path);
    const auto missing_read = env.cas.load_authorized_blob_slice(chat_id, sha, 0, 8192, t0 - 1000);
    EXPECT_FALSE(missing_read.ok());
    EXPECT_EQ(missing_read.status.code, ProtocolErrorCode::NotFound);
  }
}

// =============================================================================
// ST-4: Avatar CAS GC protection, <= 1 MiB controlled upload, & authenticated download.
// =============================================================================
TEST(Batch2StorageCasTests, ST4_AvatarProtectedFromGcAndReclaimedAfterChange) {
  Batch2Env env("st4");
  const int64_t t0 = now_utc_ms();
  const int64_t kGraceMs = 15LL * 60LL * 1000LL;
  env.cas.set_upload_grace_ms(kGraceMs);

  const auto [alice_id, alice_kp] = env.create_user_direct("st4_alice", t0, "pass-st4-1");
  const auto [bob_id, bob_kp] = env.create_user_direct("st4_bob", t0, "pass-st4-2");
  (void)alice_kp;
  (void)bob_kp;
  (void)bob_id;

  LiveTlsGatewayFixture gw(env);
  TlsBinaryClient alice_cli(gw.client_cfg());
  TlsBinaryClient bob_cli(gw.client_cfg());
  std::string err;
  ASSERT_TRUE(alice_cli.connect("127.0.0.1", gw.port, &err)) << err;
  ASSERT_TRUE(bob_cli.connect("127.0.0.1", gw.port, &err)) << err;
  ASSERT_TRUE(alice_cli.login("st4_alice", "pass-st4-1", "", "", "d1",
                              Ed25519KeyPair::generate().public_key,
                              X25519KeyPair::generate().public_key)
                  .has_value());
  ASSERT_TRUE(bob_cli.login("st4_bob", "pass-st4-2", "", "", "d2",
                            Ed25519KeyPair::generate().public_key,
                            X25519KeyPair::generate().public_key)
                  .has_value());

  // Assertion 3: Avatar exceeding 1 MiB strictly rejected with PayloadTooLarge.
  {
    const std::vector<uint8_t> oversized_avatar(1024U * 1024U + 1U, 0xEE);
    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_is_avatar(true);
    req.set_mime_hint("image/png");
    req.set_chunk_data(oversized_avatar.data(), oversized_avatar.size());
    const auto resp = send_and_read_frame(alice_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 200);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*resp), ProtocolErrorCode::PayloadTooLarge);
  }

  // Assertion 1: Upload valid avatar (is_avatar=true, empty chat_id), bind to profile, survive GC, download & verify SHA-256.
  const std::vector<uint8_t> avatar_bytes(4096, 0xAB);
  const std::string expected_sha = sha256_hex(avatar_bytes);
  {
    teleneko::proto::media::MediaUploadChunkRequest req;
    req.set_is_avatar(true);
    req.set_mime_hint("image/webp");
    req.set_chunk_data(avatar_bytes.data(), avatar_bytes.size());
    const auto resp = send_and_read_frame(alice_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaUploadChunk, req, 201);
    ASSERT_TRUE(resp.has_value());
    ASSERT_EQ(resp->header.msg_type, FrameMsgType::TrackAMediaUploadAck);
    teleneko::proto::media::MediaUploadChunkAck ack;
    ASSERT_TRUE(ack.ParseFromArray(resp->payload.data(), static_cast<int>(resp->payload.size())));
    EXPECT_EQ(ack.sha256_hex(), expected_sha);
  }

  ASSERT_TRUE(env.track_a
                  .update_user_profile(alice_id, "Alice", expected_sha, "bio", "", "", t0)
                  .ok());

  const auto avatar_path =
      *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, expected_sha);
  ASSERT_TRUE(std::filesystem::exists(avatar_path));

  // Run full GC well after grace period -> avatar MUST NOT be reclaimed.
  const auto gc_protected = env.cas.prune_unreferenced_blobs(256, t0 + kGraceMs + 60'000LL);
  ASSERT_TRUE(gc_protected.ok());
  EXPECT_EQ(*gc_protected.value, 0U);
  EXPECT_TRUE(std::filesystem::exists(avatar_path));

  // Bob downloads Alice's avatar via authenticated is_avatar=true download (no chat_id needed).
  {
    teleneko::proto::media::MediaDownloadRequest dreq;
    dreq.set_is_avatar(true);
    dreq.set_sha256_hex(expected_sha);
    dreq.set_offset(0);
    dreq.set_max_bytes(8192);
    const auto resp = send_and_read_frame(bob_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaDownloadRequest, dreq, 202);
    ASSERT_TRUE(resp.has_value());
    ASSERT_EQ(resp->header.msg_type, FrameMsgType::TrackAMediaDownloadChunk);
    teleneko::proto::media::MediaDownloadChunkResponse dresp;
    ASSERT_TRUE(dresp.ParseFromArray(resp->payload.data(), static_cast<int>(resp->payload.size())));
    const std::vector<uint8_t> got(dresp.chunk_data().begin(), dresp.chunk_data().end());
    EXPECT_EQ(got, avatar_bytes);
    EXPECT_EQ(sha256_hex(got), expected_sha);
  }

  // Non-avatar blob cannot be downloaded via is_avatar=true.
  const auto secret_blob =
      env.cas.store_encrypted_blob(std::vector<uint8_t>(256, 0x77), "application/octet-stream", t0,
                                   alice_id);
  ASSERT_TRUE(secret_blob.ok());
  {
    teleneko::proto::media::MediaDownloadRequest bad_dreq;
    bad_dreq.set_is_avatar(true);
    bad_dreq.set_sha256_hex(secret_blob.value->sha256_hex);
    const auto resp = send_and_read_frame(bob_cli, FrameTrack::TrackA,
                                          FrameMsgType::TrackAMediaDownloadRequest, bad_dreq, 203);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(extract_error_code(*resp), ProtocolErrorCode::NotFound);
  }

  // Assertion 2: Clearing avatar_sha256 + advancing past grace allows GC to reclaim old avatar & secret blob.
  ASSERT_TRUE(env.track_a.update_user_profile(alice_id, "Alice", "", "bio", "", "", t0).ok());
  const auto gc_after_clear = env.cas.prune_unreferenced_blobs(256, t0 + kGraceMs + 120'000LL);
  ASSERT_TRUE(gc_after_clear.ok());
  EXPECT_EQ(*gc_after_clear.value, 2U);
  EXPECT_FALSE(std::filesystem::exists(avatar_path));
}

// =============================================================================
// ST-5 (Pagination): TrackAMaintenanceRunner keyset-paginates across all chats > page_size.
// =============================================================================
TEST(Batch2StorageCasTests, ST5_MaintenanceRunnerPaginatesAllActiveChatsAndSkipsArchived) {
  Batch2Env env("st5_page");
  const int64_t t0 = 1'750'000'000'000LL;
  const auto [owner_id, owner_kp] = env.create_user_direct("st5_owner", t0);

  constexpr int kActiveCount = 7;
  constexpr int kArchivedCount = 2;
  for (int i = 0; i < kActiveCount + kArchivedCount; ++i) {
    ChatRecord c;
    c.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    c.chat_type = "group";
    c.title = "Chat-" + std::to_string(i);
    c.created_at_ms = t0 + i;
    if (i >= kActiveCount) {
      c.status = "archived";
      c.archived_at_ms = t0 + 1000;
    }
    ASSERT_TRUE(env.store.create_chat(c).ok());
    ASSERT_TRUE(env.store
                    .upsert_chat_member(ChatMemberRecord{
                        c.chat_id, owner_id, ChatRole::Owner,
                        default_permission_mask(ChatRole::Owner), 1, "active", {}, t0})
                    .ok());
  }

  TrackAMaintenanceRunner runner(env.store, env.track_a, env.cas);
  runner.set_chat_page_size(2);  // Force 5 keyset pagination iterations for 9 total chats.
  const auto report = runner.run_once(t0 + 10'000LL);
  EXPECT_EQ(report.chats_scanned, static_cast<uint64_t>(kActiveCount));
  EXPECT_EQ(report.archived_chats_skipped, static_cast<uint64_t>(kArchivedCount));
}

// =============================================================================
// ST-7: Reference ownership verification + zero-copy forwarding reuse.
// =============================================================================
TEST(Batch2StorageCasTests, ST7_ZeroCopyForwardReuseAllowedAndCrossChatClaimRejected) {
  Batch2Env env("st7");
  const int64_t t0 = 1'750'000'000'000LL;

  const auto [alice_id, alice_kp] = env.create_user_direct("st7_alice", t0);
  const auto [bob_id, bob_kp] = env.create_user_direct("st7_bob", t0);
  const auto [carol_id, carol_kp] = env.create_user_direct("st7_carol", t0);
  const auto [mallory_id, mallory_kp] = env.create_user_direct("st7_mallory", t0);

  const std::string chat_a = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string chat_b = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string chat_c = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  for (const auto& cid : {chat_a, chat_b, chat_c}) {
    ChatRecord c;
    c.chat_id = cid;
    c.chat_type = "group";
    c.title = "ST7";
    c.created_at_ms = t0;
    ASSERT_TRUE(env.store.create_chat(c).ok());
  }
  // Chat A: Alice + Bob; Chat B: Bob + Carol; Chat C: Mallory.
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_a, alice_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, t0}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_a, bob_id, ChatRole::Member, default_permission_mask(ChatRole::Member), 1, "active", {}, t0}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_b, bob_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, t0}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_b, carol_id, ChatRole::Member, default_permission_mask(ChatRole::Member), 1, "active", {}, t0}).ok());
  ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{chat_c, mallory_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, t0}).ok());

  // Alice uploads encrypted media blob.
  const std::vector<uint8_t> encrypted_file(3072, 0x9C);
  const auto blob_res = env.cas.store_encrypted_blob(encrypted_file, "image/jpeg", t0, alice_id);
  ASSERT_TRUE(blob_res.ok());
  const std::string sha = blob_res.value->sha256_hex;

  // Before Alice even sends her message, Mallory tries to claim the unattached blob -> Forbidden!
  {
    const auto steal_pre = env.make_signed_message(chat_c, mallory_id, mallory_kp, 1, t0 + 1,
                                                   "pre-steal", {sha});
    const auto res = env.track_a.send_message(steal_pre, t0 + 1);
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status.code, ProtocolErrorCode::Forbidden);
  }

  // Alice attaches blob in Chat A.
  const auto msg_a = env.make_signed_message(chat_a, alice_id, alice_kp, 1, t0 + 10, "orig", {sha});
  ASSERT_TRUE(env.track_a.send_message(msg_a, t0 + 10).ok());

  auto count_disk_blobs = [&]() -> size_t {
    size_t n = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(env.media_dir)) {
      if (entry.is_regular_file()) ++n;
    }
    return n;
  };
  const size_t blobs_before_forward = count_disk_blobs();
  ASSERT_EQ(blobs_before_forward, 1U);

  // Assertion 1: Bob (active member of Chat A) forwards sha to Chat B with ZERO re-upload.
  const auto msg_b = env.make_signed_message(chat_b, bob_id, bob_kp, 1, t0 + 20, "fwd", {sha});
  ASSERT_TRUE(env.track_a.send_message(msg_b, t0 + 20).ok());
  EXPECT_EQ(count_disk_blobs(), blobs_before_forward);  // 0 new disk blobs.

  // Carol in Chat B can download exact ciphertext bytes.
  const auto carol_dl = env.cas.load_authorized_blob(chat_b, sha, t0 - 1000, 1);
  ASSERT_TRUE(carol_dl.ok());
  EXPECT_EQ(*carol_dl.value, encrypted_file);

  // Assertion 2: Mallory (not in Chat A or Chat B) cannot claim sha in Chat C -> Forbidden & 0 refs created.
  const auto steal_post = env.make_signed_message(chat_c, mallory_id, mallory_kp, 1, t0 + 30,
                                                  "cross-chat-steal", {sha});
  const auto steal_res = env.track_a.send_message(steal_post, t0 + 30);
  EXPECT_FALSE(steal_res.ok());
  EXPECT_EQ(steal_res.status.code, ProtocolErrorCode::Forbidden);

  // Verify zero chat_media_refs were created for Chat C.
  const auto mallory_dl = env.cas.load_authorized_blob(chat_c, sha, t0 - 1000, 1);
  EXPECT_FALSE(mallory_dl.ok());
  EXPECT_EQ(mallory_dl.status.code, ProtocolErrorCode::NotFound);
}

// =============================================================================
// ST-8: Strict boundary between Soft Delete (Archive) and Hard Delete (CLI Purge).
// =============================================================================
TEST(Batch2StorageCasTests, ST8_SoftArchiveFreezesWithoutDeletingAndCliPurgeDestroysWithFkSafety) {
  Batch2Env env("st8");
  const int64_t t0 = 1'750'000'000'000LL;
  const int64_t kFortyDaysMs = 40LL * 86'400'000LL;

  const auto [owner_id, owner_kp] = env.create_user_direct("st8_owner", t0);
  const auto [admin_id, admin_kp] = env.create_user_direct("st8_admin", t0);

  const std::string chat_a = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string chat_b = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  for (const auto& cid : {chat_a, chat_b}) {
    ChatRecord c;
    c.chat_id = cid;
    c.chat_type = "group";
    c.title = "ST8";
    c.created_at_ms = t0;
    if (cid == chat_b) {
      c.retention_days_override = 90U;  // Ensure Chat B's shared ref survives the 40-day prune check.
    }
    ASSERT_TRUE(env.store.create_chat(c).ok());
    ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{cid, owner_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner), 1, "active", {}, t0}).ok());
    ASSERT_TRUE(env.store.upsert_chat_member(ChatMemberRecord{cid, admin_id, ChatRole::Admin, default_permission_mask(ChatRole::Admin), 1, "active", {}, t0}).ok());
  }

  const auto excl_blob = env.cas.store_encrypted_blob(std::vector<uint8_t>(1024, 0xE1), "image/png", t0, owner_id);
  const auto shared_blob = env.cas.store_encrypted_blob(std::vector<uint8_t>(1024, 0x5A), "image/png", t0, owner_id);
  ASSERT_TRUE(excl_blob.ok() && shared_blob.ok());
  const auto excl_path = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, excl_blob.value->sha256_hex);
  const auto shared_path = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, shared_blob.value->sha256_hex);

  // Chat A: 1 active message with exclusive blob + 1 active message with shared blob + 1 recalled message (messages_retained!).
  const auto m_excl = env.make_signed_message(chat_a, owner_id, owner_kp, 1, t0, "excl", {excl_blob.value->sha256_hex});
  const auto m_shared = env.make_signed_message(chat_a, owner_id, owner_kp, 1, t0 + 1, "shared", {shared_blob.value->sha256_hex});
  const auto m_recalled = env.make_signed_message(chat_a, owner_id, owner_kp, 1, t0 + 2, "to-recall", {});
  ASSERT_TRUE(env.track_a.send_message(m_excl, t0).ok());
  ASSERT_TRUE(env.track_a.send_message(m_shared, t0 + 1).ok());
  ASSERT_TRUE(env.track_a.send_message(m_recalled, t0 + 2).ok());
  ASSERT_TRUE(env.track_a.recall_message(chat_a, m_recalled.message_id, owner_id, 1, t0 + 10).ok());

  // Chat B also references shared_blob.
  const auto mb_shared = env.make_signed_message(chat_b, owner_id, owner_kp, 1, t0 + 3, "shared-b", {shared_blob.value->sha256_hex});
  ASSERT_TRUE(env.track_a.send_message(mb_shared, t0 + 3).ok());

  // --- Soft Delete = Archive assertions ---
  // Admin lacks ArchiveChat (Owner-only) -> Forbidden.
  EXPECT_EQ(env.track_a.archive_chat(chat_a, admin_id, t0 + 20).code, ProtocolErrorCode::Forbidden);
  ASSERT_TRUE(env.track_a.archive_chat(chat_a, owner_id, t0 + 20).ok());

  // Archived chat freezes send_message & authorize_media_upload -> Forbidden.
  const auto blocked_msg = env.make_signed_message(chat_a, owner_id, owner_kp, 1, t0 + 30, "nope");
  EXPECT_EQ(env.track_a.send_message(blocked_msg, t0 + 30).status.code, ProtocolErrorCode::Forbidden);
  EXPECT_EQ(env.track_a.authorize_media_upload(chat_a, owner_id, t0 + 30).status.code, ProtocolErrorCode::Forbidden);

  // Pruning expired messages & running maintenance on archived chat MUST delete 0 messages & keep disk files.
  const auto direct_prune = env.store.prune_expired_messages(chat_a, t0 + kFortyDaysMs);
  ASSERT_TRUE(direct_prune.ok());
  EXPECT_EQ(*direct_prune.value, 0U);
  TrackAMaintenanceRunner runner(env.store, env.track_a, env.cas);
  const auto mrep = runner.run_once(t0 + kFortyDaysMs);
  EXPECT_EQ(mrep.archived_chats_skipped, 1U);
  EXPECT_TRUE(std::filesystem::exists(excl_path));

  // Unarchive restores full readability of original messages and exclusive media.
  ASSERT_TRUE(env.track_a.unarchive_chat(chat_a, owner_id, t0 + 40).ok());
  const auto sync_after = env.track_a.sync_messages(chat_a, owner_id, 0, 50, t0 + 40);
  ASSERT_TRUE(sync_after.ok());
  EXPECT_EQ(sync_after.value->items.size(), 3U);
  ASSERT_TRUE(env.cas.load_authorized_blob(chat_a, excl_blob.value->sha256_hex, t0 - 1000).ok());

  // --- Hard Delete = CLI `chat purge` assertions ---
  teleneko::cli::OutputStyle style;
  style.json_output = true;
  std::ostringstream out, err;

  // Reject Track B s_* IDs.
  {
    teleneko::cli::ChatPurgeOptions bad_track;
    bad_track.conn.sqlite_db_path = env.db_path.string();
    bad_track.chat_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
    bad_track.confirm_chat_id = bad_track.chat_id;
    bad_track.media_root = env.media_dir;
    EXPECT_EQ(teleneko::cli::run_cmd_chat_purge(bad_track, style, out, err),
              teleneko::cli::CliExitCode::PolicyOrTrackViolation);
  }
  // Reject mismatched --confirm-chat-id.
  {
    teleneko::cli::ChatPurgeOptions bad_confirm;
    bad_confirm.conn.sqlite_db_path = env.db_path.string();
    bad_confirm.chat_id = chat_a;
    bad_confirm.confirm_chat_id = chat_b;
    bad_confirm.media_root = env.media_dir;
    EXPECT_EQ(teleneko::cli::run_cmd_chat_purge(bad_confirm, style, out, err),
              teleneko::cli::CliExitCode::InvalidArguments);
  }

  // Valid double-confirmed CLI purge destroys Chat A (including messages_retained FK!) + exclusive blob,
  // preserves shared blob for Chat B, and appends CLI_CHAT_HARD_PURGED to audit_logs.
  out.str("");
  err.str("");
  teleneko::cli::ChatPurgeOptions purge_opts;
  purge_opts.conn.sqlite_db_path = env.db_path.string();
  purge_opts.chat_id = chat_a;
  purge_opts.confirm_chat_id = chat_a;
  purge_opts.media_root = env.media_dir;
  purge_opts.operator_id = "ops_admin";
  ASSERT_EQ(teleneko::cli::run_cmd_chat_purge(purge_opts, style, out, err),
            teleneko::cli::CliExitCode::Ok)
      << err.str();

  EXPECT_EQ(env.store.find_chat(chat_a).status.code, ProtocolErrorCode::NotFound);
  EXPECT_EQ(env.store.fetch_retained_message(chat_a, m_recalled.message_id).status.code,
            ProtocolErrorCode::NotFound);
  const auto rem_members = env.store.list_active_chat_members(chat_a);
  ASSERT_TRUE(rem_members.ok());
  EXPECT_TRUE(rem_members.value->empty());

  EXPECT_FALSE(std::filesystem::exists(excl_path));
  EXPECT_TRUE(std::filesystem::exists(shared_path));
  EXPECT_TRUE(env.cas.load_authorized_blob(chat_b, shared_blob.value->sha256_hex, t0 - 1000).ok());

  const auto logs = env.store.list_audit_logs(20);
  ASSERT_TRUE(logs.ok());
  bool found_purge_audit = false;
  for (const auto& l : *logs.value) {
    if (l.action_type == "CLI_CHAT_HARD_PURGED" && l.target_chat_id == chat_a) {
      found_purge_audit = true;
      break;
    }
  }
  EXPECT_TRUE(found_purge_audit);
}

// =============================================================================
// BD-6: Independent audit_retention_days (default 0 = permanent) & explicit CLI prune-retained.
// =============================================================================
TEST(Batch2StorageCasTests, BD6_RegularPrunePreservesRetainedAndExplicitCliPrunesExpiredRetained) {
  Batch2Env env("bd6");
  const int64_t now = now_utc_ms();
  const int64_t old_ts = now - 60LL * 86'400'000LL;  // 60 days ago

  const auto [owner_id, owner_kp] = env.create_user_direct("bd6_owner", old_ts);
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ChatRecord chat;
  chat.chat_id = chat_id;
  chat.chat_type = "group";
  chat.title = "BD6";
  chat.created_at_ms = old_ts;
  ASSERT_TRUE(env.store.create_chat(chat).ok());
  ASSERT_TRUE(env.store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, owner_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                      1, "active", {}, old_ts})
                  .ok());

  // Default audit_retention_days == 0 (permanent).
  const auto pol = env.store.get_policy();
  ASSERT_TRUE(pol.ok());
  EXPECT_EQ(pol.value->audit_retention_days, 0U);

  const auto b_normal = env.cas.store_encrypted_blob(std::vector<uint8_t>(512, 0x11), "text/plain", old_ts, owner_id);
  const auto b_retained = env.cas.store_encrypted_blob(std::vector<uint8_t>(512, 0x22), "text/plain", old_ts, owner_id);
  ASSERT_TRUE(b_normal.ok() && b_retained.ok());
  const auto p_normal = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, b_normal.value->sha256_hex);
  const auto p_retained = *teleneko::shared::media::resolve_cas_absolute_path(env.media_dir, b_retained.value->sha256_hex);

  const auto m_normal = env.make_signed_message(chat_id, owner_id, owner_kp, 1, old_ts, "normal", {b_normal.value->sha256_hex});
  const auto m_retained = env.make_signed_message(chat_id, owner_id, owner_kp, 1, old_ts + 100, "secret-recalled", {b_retained.value->sha256_hex});
  ASSERT_TRUE(env.track_a.send_message(m_normal, old_ts).ok());
  ASSERT_TRUE(env.track_a.send_message(m_retained, old_ts + 100).ok());
  ASSERT_TRUE(env.track_a.recall_message(chat_id, m_retained.message_id, owner_id, 1, old_ts + 200).ok());

  // Assertion 1: Regular maintenance prune deletes expired normal message & blob,
  // but MUST preserve messages_retained & RECALLED_RETAINED disk blob.
  TrackAMaintenanceRunner runner(env.store, env.track_a, env.cas);
  const auto report = runner.run_once(now);
  EXPECT_EQ(report.pruned_messages, 1U);
  EXPECT_FALSE(std::filesystem::exists(p_normal));
  EXPECT_TRUE(env.store.fetch_retained_message(chat_id, m_retained.message_id).ok());
  EXPECT_TRUE(std::filesystem::exists(p_retained));

  // Explicit CLI prune-retained with audit_retention_days==0 and no --older-than-days refuses.
  teleneko::cli::OutputStyle style;
  style.json_output = true;
  std::ostringstream out, err;
  {
    teleneko::cli::AuditPruneRetainedOptions opts;
    opts.conn.sqlite_db_path = env.db_path.string();
    opts.media_root = env.media_dir;
    EXPECT_EQ(teleneko::cli::run_cmd_audit_prune_retained(opts, style, out, err),
              teleneko::cli::CliExitCode::InvalidArguments);
  }

  // Assertion 2: Explicit CLI `audit prune-retained --older-than-days 30` deletes 60d-old retained record,
  // unlinks its RECALLED_RETAINED disk blob, and appends CLI_AUDIT_RETAINED_PRUNED to audit_logs.
  out.str("");
  err.str("");
  teleneko::cli::AuditPruneRetainedOptions prune_opts;
  prune_opts.conn.sqlite_db_path = env.db_path.string();
  prune_opts.older_than_days = 30U;
  prune_opts.media_root = env.media_dir;
  prune_opts.operator_id = "compliance_admin";
  ASSERT_EQ(teleneko::cli::run_cmd_audit_prune_retained(prune_opts, style, out, err),
            teleneko::cli::CliExitCode::Ok)
      << err.str();

  EXPECT_EQ(env.store.fetch_retained_message(chat_id, m_retained.message_id).status.code,
            ProtocolErrorCode::NotFound);
  EXPECT_FALSE(std::filesystem::exists(p_retained));

  const auto logs = env.store.list_audit_logs(20);
  ASSERT_TRUE(logs.ok());
  bool found_audit = false;
  for (const auto& l : *logs.value) {
    if (l.action_type == "CLI_AUDIT_RETAINED_PRUNED") {
      found_audit = true;
      break;
    }
  }
  EXPECT_TRUE(found_audit);
}

// =============================================================================
// KEY-5: audit_key_history tracks v1 (SINGLE) -> v2 (ALL_OF_N) -> v3 (ANY_OF_N)
//        and supports version lookup for offline historical message decryption.
// =============================================================================
TEST(Batch2StorageCasTests, KEY5_AuditKeyHistoryArchivesAllVersionsAndSupportsOfflineLookup) {
  Batch2Env env("key5");
  const int64_t t1 = 1'750'000'000'000LL;
  const int64_t t2 = t1 + 100'000LL;
  const int64_t t3 = t2 + 100'000LL;

  const auto aud_a = X25519KeyPair::generate();
  const auto aud_b = X25519KeyPair::generate();
  const auto aud_c = X25519KeyPair::generate();

  // v1 (SINGLE) was already auto-archived by Batch2Env constructor using env.tak_kp.
  // Rotate to v2 (ALL_OF_N: aud_a + aud_b).
  auto pol = *env.store.get_policy().value;
  pol.active_audit_key_version = 2;
  pol.audit_policy_mode = AuditPolicyMode::AllOfN;
  pol.active_audit_auditors = {{"aud_a", aud_a.public_key}, {"aud_b", aud_b.public_key}};
  pol.active_tak_pub = aud_a.public_key;
  pol.updated_at_ms = t2;
  ASSERT_TRUE(env.store.upsert_policy(pol).ok());

  // Rotate to v3 (ANY_OF_N: aud_a + aud_b + aud_c).
  pol.active_audit_key_version = 3;
  pol.audit_policy_mode = AuditPolicyMode::AnyOfN;
  pol.active_audit_auditors = {
      {"aud_a", aud_a.public_key}, {"aud_b", aud_b.public_key}, {"aud_c", aud_c.public_key}};
  pol.updated_at_ms = t3;
  ASSERT_TRUE(env.store.upsert_policy(pol).ok());

  // Assertion 1: All 3 versions exist in audit_key_history with exact modes, auditors, and retirement timestamps.
  const auto hist = env.store.list_audit_key_history();
  ASSERT_TRUE(hist.ok());
  ASSERT_EQ(hist.value->size(), 3U);

  EXPECT_EQ((*hist.value)[0].audit_key_version, 1U);
  EXPECT_EQ((*hist.value)[0].mode, AuditPolicyMode::Single);
  ASSERT_EQ((*hist.value)[0].auditors.size(), 1U);
  EXPECT_EQ((*hist.value)[0].auditors[0].public_key, env.tak_kp.public_key);
  EXPECT_TRUE((*hist.value)[0].retired_at_ms.has_value());

  EXPECT_EQ((*hist.value)[1].audit_key_version, 2U);
  EXPECT_EQ((*hist.value)[1].mode, AuditPolicyMode::AllOfN);
  ASSERT_EQ((*hist.value)[1].auditors.size(), 2U);
  EXPECT_EQ((*hist.value)[1].auditors[0].auditor_id, "aud_a");
  EXPECT_EQ((*hist.value)[1].auditors[1].public_key, aud_b.public_key);
  EXPECT_TRUE((*hist.value)[1].retired_at_ms.has_value());

  EXPECT_EQ((*hist.value)[2].audit_key_version, 3U);
  EXPECT_EQ((*hist.value)[2].mode, AuditPolicyMode::AnyOfN);
  ASSERT_EQ((*hist.value)[2].auditors.size(), 3U);
  EXPECT_EQ((*hist.value)[2].auditors[2].public_key, aud_c.public_key);
  EXPECT_FALSE((*hist.value)[2].retired_at_ms.has_value());

  // Assertion 2: Direct lookup by audit_key_version == 1 matches historical v1 retained message.
  const auto v1_lookup = env.store.find_audit_key_history(1U);
  ASSERT_TRUE(v1_lookup.ok());
  EXPECT_EQ(v1_lookup.value->mode, AuditPolicyMode::Single);
  EXPECT_EQ(v1_lookup.value->auditors[0].public_key, env.tak_kp.public_key);
}

}  // namespace
