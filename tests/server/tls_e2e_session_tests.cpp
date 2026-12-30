#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <asio.hpp>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "teleneko/client/crypto/track_a_epoch_state.hpp"
#include "teleneko/client/crypto/track_b_double_ratchet.hpp"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/auth_rate_limiter.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/maintenance_runner.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "media_frames.pb.h"
#include "track_a_frames.pb.h"
#include "track_b_frames.pb.h"

namespace {

using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::protocol;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::client::crypto;
using namespace teleneko::client::network;

struct EphemeralTestPki {
  std::filesystem::path ca_cert_pem;
  std::filesystem::path server_cert_pem;
  std::filesystem::path server_key_pem;
};

// Generates an ephemeral ECDSA P-256 CA + server certificate (SAN=IP:127.0.0.1,DNS:localhost)
// strictly in a temporary directory using OpenSSL 3.x (zero checked-in private keys).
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
                             reinterpret_cast<const unsigned char*>("teleneko-test-ca"), -1, -1, 0);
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
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_key = [](const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.c_str(), "wb");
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

TEST(Tls13E2ESessionTest, BidirectionalTrackAAndLiveTrackBRatchetWithShutdownWipe) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_tls_e2e_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);

  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  // Setup SQLite Track A store
  SqliteTrackAStore store((tmp / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  {
    std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                      "migrations/sqlite/0001_initial_track_a_schema.sql");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ASSERT_TRUE(store.apply_migrations(oss.str()).ok());
  }

  const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  const auto tak_kp = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.guest_enabled = true;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 90;
  pol.max_retention_days = 365;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = now;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_a_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();

  UserRecord u_alice;
  u_alice.user_id = alice_id;
  u_alice.username = "alice";
  u_alice.password_hash = *TotpAuthenticator::hash_secret_argon2id("alice-secret");
  u_alice.created_at_ms = now;
  ASSERT_TRUE(store.create_user(u_alice).ok());

  UserRecord u_bob;
  u_bob.user_id = bob_id;
  u_bob.username = "bob";
  u_bob.password_hash = *TotpAuthenticator::hash_secret_argon2id("bob-secret");
  u_bob.created_at_ms = now;
  ASSERT_TRUE(store.create_user(u_bob).ok());

  ASSERT_TRUE(store.create_chat(ChatRecord{chat_a_id, "group", "Core", 1, std::nullopt, std::nullopt, {}, {}, now}).ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_a_id, alice_id, ChatRole::Admin, default_permission_mask(ChatRole::Admin),
                  1, "active", {}, now})
                  .ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_a_id, bob_id, ChatRole::Member, default_permission_mask(ChatRole::Member),
                  1, "active", {}, now})
                  .ok());

  // Start real TLS 1.3 gateway on ephemeral loopback port
  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  CasMediaStorage cas(tmp / "media", store);
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b, &cas);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth_svc, track_a, track_b, router);
  const uint16_t port = gateway.bound_port();
  gateway.start();

  std::thread server_thread([&io_ctx]() { io_ctx.run(); });

  // Connect Alice & Bob over strict TLS 1.3 with verify_peer=true against ephemeral CA
  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  ccfg.verify_peer = true;

  TlsBinaryClient alice_cli(ccfg);
  TlsBinaryClient bob_cli(ccfg);
  std::string err;
  ASSERT_TRUE(alice_cli.connect("127.0.0.1", port, &err)) << err;
  ASSERT_TRUE(bob_cli.connect("127.0.0.1", port, &err)) << err;

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();
  const auto alice_login = alice_cli.login("alice", "alice-secret", "", "", "alice-pc",
                                           alice_sign.public_key, alice_dh.public_key);
  const auto bob_login = bob_cli.login("bob", "bob-secret", "", "", "bob-pc",
                                       bob_sign.public_key, bob_dh.public_key);
  ASSERT_TRUE(alice_login.has_value());
  ASSERT_TRUE(bob_login.has_value());
  EXPECT_EQ(alice_login->user_id(), alice_id);
  EXPECT_EQ(bob_login->user_id(), bob_id);

  // --- 1. Track A E2E: Media Upload -> Send -> Live Push -> Media Download -> Checkpoint Fetch -> Recall -> Sync ---
  const std::vector<uint8_t> encrypted_media_blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
  std::string uploaded_sha256;
  {
    teleneko::proto::media::MediaUploadChunkRequest up_req;
    up_req.set_chat_id(chat_a_id);
    up_req.set_epoch(1);
    up_req.set_mime_hint("application/octet-stream");
    up_req.set_chunk_data(encrypted_media_blob.data(), encrypted_media_blob.size());
    std::string up_wire;
    ASSERT_TRUE(up_req.SerializeToString(&up_wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaUploadChunk,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(up_wire.data()), up_wire.size())));
    const auto up_ack_frame = alice_cli.read_frame();
    ASSERT_TRUE(up_ack_frame.has_value());
    ASSERT_EQ(up_ack_frame->header.msg_type, FrameMsgType::TrackAMediaUploadAck);
    teleneko::proto::media::MediaUploadChunkAck up_ack;
    ASSERT_TRUE(up_ack.ParseFromArray(up_ack_frame->payload.data(),
                                      static_cast<int>(up_ack_frame->payload.size())));
    EXPECT_TRUE(up_ack.upload_complete());
    ASSERT_EQ(up_ack.sha256_hex().size(), 64U);
    uploaded_sha256 = up_ack.sha256_hex();
  }

  const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  TrackAEpochState alice_epoch(chat_a_id, 1, SecureByteBuffer::random(32));
  const std::string body = "Hello over live TLS 1.3 Track A!";
  const auto env = alice_epoch.seal_message(
      msg_id, 1,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
      tak_kp.public_key);
  ASSERT_TRUE(env.has_value());

  teleneko::proto::track_a::SendMessageRequest send_req;
  send_req.set_chat_id(chat_a_id);
  send_req.set_message_id(msg_id);
  send_req.set_epoch(1);
  send_req.set_created_at_ms(now);
  send_req.add_media_sha256_refs(uploaded_sha256);
  auto* pe = send_req.mutable_envelope();
  pe->set_ciphertext(env->ciphertext.data(), env->ciphertext.size());
  pe->set_content_nonce(env->content_nonce.data(), env->content_nonce.size());
  pe->set_wrapped_dek_group(env->wrapped_dek_group.data(), env->wrapped_dek_group.size());
  pe->set_group_wrap_nonce(env->group_wrap_nonce.data(), env->group_wrap_nonce.size());
  pe->set_wrapped_dek_audit(env->wrapped_dek_audit.data(), env->wrapped_dek_audit.size());
  pe->set_audit_key_version(1);
  {
    const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
        chat_a_id, msg_id, alice_id, alice_login->device_id(), 1, now, env->ciphertext,
        env->content_nonce, env->wrapped_dek_group, env->group_wrap_nonce,
        env->wrapped_dek_audit, 1, {uploaded_sha256});
    const auto sig = teleneko::shared::crypto::ed25519_sign(pre, alice_sign.secret_key);
    ASSERT_TRUE(sig.has_value());
    send_req.set_sig_sender(sig->data(), sig->size());
  }
  std::string send_wire;
  ASSERT_TRUE(send_req.SerializeToString(&send_wire));
  ASSERT_TRUE(alice_cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
                                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(send_wire.data()), send_wire.size())));
  const auto ack_frame = alice_cli.read_frame();
  ASSERT_TRUE(ack_frame.has_value());
  EXPECT_EQ(ack_frame->header.msg_type, FrameMsgType::TrackASendMessageAck);

  // M2: Verify SendMessageAck contains a real non-zero 32-byte Merkle leaf hash.
  teleneko::proto::track_a::SendMessageAck send_ack;
  ASSERT_TRUE(send_ack.ParseFromArray(ack_frame->payload.data(),
                                      static_cast<int>(ack_frame->payload.size())));
  ASSERT_EQ(send_ack.merkle_leaf_hash().size(), 32U);
  EXPECT_NE(send_ack.merkle_leaf_hash(), std::string(32, '\0'));

  // M3: Verify Bob receives Alice's Track A message LIVE without polling via TrackAMessagePush.
  const auto bob_track_a_push = bob_cli.read_frame();
  ASSERT_TRUE(bob_track_a_push.has_value());
  EXPECT_EQ(bob_track_a_push->header.track, FrameTrack::TrackA);
  EXPECT_EQ(bob_track_a_push->header.msg_type, FrameMsgType::TrackAMessagePush);
  teleneko::proto::track_a::SyncMessageItem pushed_item;
  ASSERT_TRUE(pushed_item.ParseFromArray(bob_track_a_push->payload.data(),
                                         static_cast<int>(bob_track_a_push->payload.size())));
  EXPECT_EQ(pushed_item.chat_id(), chat_a_id);
  EXPECT_EQ(pushed_item.message_id(), msg_id);
  EXPECT_EQ(pushed_item.chat_seq(), send_ack.chat_seq());
  EXPECT_EQ(pushed_item.merkle_leaf_hash(), send_ack.merkle_leaf_hash());

  // P0: Bob downloads the attached encrypted CAS media blob live over TLS 1.3
  {
    teleneko::proto::media::MediaDownloadRequest dl_req;
    dl_req.set_chat_id(chat_a_id);
    dl_req.set_sha256_hex(uploaded_sha256);
    dl_req.set_offset(0);
    dl_req.set_max_bytes(4096);
    std::string dl_wire;
    ASSERT_TRUE(dl_req.SerializeToString(&dl_wire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAMediaDownloadRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(dl_wire.data()), dl_wire.size())));
    const auto dl_frame = bob_cli.read_frame();
    ASSERT_TRUE(dl_frame.has_value());
    ASSERT_EQ(dl_frame->header.msg_type, FrameMsgType::TrackAMediaDownloadChunk);
    teleneko::proto::media::MediaDownloadChunkResponse dl_resp;
    ASSERT_TRUE(dl_resp.ParseFromArray(dl_frame->payload.data(),
                                       static_cast<int>(dl_frame->payload.size())));
    EXPECT_TRUE(dl_resp.is_final_chunk());
    EXPECT_EQ(dl_resp.total_size_bytes(), encrypted_media_blob.size());
    EXPECT_EQ(std::vector<uint8_t>(dl_resp.chunk_data().begin(), dl_resp.chunk_data().end()),
              encrypted_media_blob);
  }

  // P0: Create a signed Merkle checkpoint and fetch it live over TLS 1.3 via TrackACheckpointFetch
  {
    std::array<uint8_t, 32> leaf{};
    std::copy_n(reinterpret_cast<const uint8_t*>(send_ack.merkle_leaf_hash().data()), 32, leaf.begin());
    ASSERT_TRUE(track_a.create_signed_checkpoint(chat_a_id, 1, 1, {leaf}, now + 50).ok());

    teleneko::proto::track_a::CheckpointFetchRequest ck_req;
    ck_req.set_chat_id(chat_a_id);
    std::string ck_wire;
    ASSERT_TRUE(ck_req.SerializeToString(&ck_wire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackACheckpointFetch,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ck_wire.data()), ck_wire.size())));
    const auto ck_frame = bob_cli.read_frame();
    ASSERT_TRUE(ck_frame.has_value());
    ASSERT_EQ(ck_frame->header.msg_type, FrameMsgType::TrackACheckpointFetch);
    teleneko::proto::track_a::MerkleCheckpointPayload ck_resp;
    ASSERT_TRUE(ck_resp.ParseFromArray(ck_frame->payload.data(),
                                       static_cast<int>(ck_frame->payload.size())));
    EXPECT_EQ(ck_resp.chat_id(), chat_a_id);
    EXPECT_EQ(ck_resp.range_start_seq(), 1U);
    EXPECT_EQ(ck_resp.range_end_seq(), 1U);
    EXPECT_EQ(ck_resp.server_sig().size(), 64U);
  }

  // Alice recalls message over TLS 1.3
  teleneko::proto::track_a::RecallMessageRequest rec_req;
  rec_req.set_chat_id(chat_a_id);
  rec_req.set_target_message_id(msg_id);
  rec_req.set_reason_code(1);
  std::string rec_wire;
  ASSERT_TRUE(rec_req.SerializeToString(&rec_wire));
  ASSERT_TRUE(alice_cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackARecallRequest,
                                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rec_wire.data()), rec_wire.size())));
  const auto tomb_frame = alice_cli.read_frame();
  ASSERT_TRUE(tomb_frame.has_value());
  EXPECT_EQ(tomb_frame->header.msg_type, FrameMsgType::TrackARecallTombstone);

  // M3: Bob also receives the live TrackARecallTombstone push immediately.
  const auto bob_recall_push = bob_cli.read_frame();
  ASSERT_TRUE(bob_recall_push.has_value());
  EXPECT_EQ(bob_recall_push->header.track, FrameTrack::TrackA);
  EXPECT_EQ(bob_recall_push->header.msg_type, FrameMsgType::TrackARecallTombstone);

  // Bob syncs over TLS 1.3 and sees ONLY recalled tombstone (empty ciphertext)
  teleneko::proto::track_a::SyncPageRequest sync_req;
  sync_req.set_chat_id(chat_a_id);
  sync_req.set_after_chat_seq(0);
  sync_req.set_limit(10);
  std::string sync_wire;
  ASSERT_TRUE(sync_req.SerializeToString(&sync_wire));
  ASSERT_TRUE(bob_cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
                                 std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sync_wire.data()), sync_wire.size())));
  const auto sync_frame = bob_cli.read_frame();
  ASSERT_TRUE(sync_frame.has_value());
  ASSERT_EQ(sync_frame->header.msg_type, FrameMsgType::TrackASyncResponse);
  teleneko::proto::track_a::SyncPageResponse sync_resp;
  ASSERT_TRUE(sync_resp.ParseFromArray(sync_frame->payload.data(), static_cast<int>(sync_frame->payload.size())));
  ASSERT_EQ(sync_resp.items_size(), 1);
  EXPECT_TRUE(sync_resp.items(0).is_recalled());
  EXPECT_TRUE(sync_resp.items(0).envelope().ciphertext().empty());

  // --- 2. Track B Live E2E: Session Offer -> Ratchet Message Push -> Burn -> Shutdown Wipe ---
  const std::string sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  const auto shared_root = SecureByteBuffer::random(32);
  auto bob_ratchet_kp = X25519KeyPair::generate();
  auto alice_ratchet = TrackBDoubleRatchetSession::create_initiator(
      sid, alice_id, alice_login->device_id(), bob_id, bob_login->device_id(),
      SecureByteBuffer(shared_root.span()), bob_ratchet_kp.public_key);
  auto bob_ratchet = TrackBDoubleRatchetSession::create_responder(
      sid, bob_id, bob_login->device_id(), alice_id, alice_login->device_id(),
      SecureByteBuffer(shared_root.span()), std::move(bob_ratchet_kp));
  ASSERT_TRUE(alice_ratchet.has_value());
  ASSERT_TRUE(bob_ratchet.has_value());

  const auto alice_eph_b = X25519KeyPair::generate();
  teleneko::proto::track_b::SessionBindOffer offer;
  offer.set_session_id(sid);
  offer.set_initiator_user_id(alice_id);
  offer.set_initiator_device_id(alice_login->device_id());
  offer.set_peer_user_id(bob_id);
  offer.set_peer_device_id(bob_login->device_id());
  offer.set_ephemeral_x25519_pub(alice_eph_b.public_key.data(), alice_eph_b.public_key.size());
  const int64_t offer_now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
  offer.set_created_at_ms(offer_now_ms);
  {
    const auto pre = teleneko::shared::crypto::canonical_track_b_bind_offer_payload(
        sid, alice_id, alice_login->device_id(), bob_id, bob_login->device_id(),
        alice_eph_b.public_key, offer_now_ms);
    const auto sig = teleneko::shared::crypto::ed25519_sign(pre, alice_sign.secret_key);
    ASSERT_TRUE(sig.has_value());
    offer.set_bind_sig(sig->data(), sig->size());
  }
  std::string offer_wire;
  ASSERT_TRUE(offer.SerializeToString(&offer_wire));
  ASSERT_TRUE(alice_cli.send_frame(FrameTrack::TrackB, FrameMsgType::TrackBSessionOffer,
                                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(offer_wire.data()), offer_wire.size())));
  // Alice receives ack, Bob receives live pushed TrackBSessionOffer
  ASSERT_TRUE(alice_cli.read_frame().has_value());
  const auto bob_offer = bob_cli.read_frame();
  ASSERT_TRUE(bob_offer.has_value());
  EXPECT_EQ(bob_offer->header.msg_type, FrameMsgType::TrackBSessionOffer);

  // Alice encrypts via Double Ratchet and sends over TLS 1.3
  const std::string secret_text = "Burn-after-read over real TLS 1.3!";
  const auto pkt = alice_ratchet->encrypt_message(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_text.data()), secret_text.size()), 30);
  ASSERT_TRUE(pkt.has_value());
  teleneko::proto::track_b::RatchetMessageFrame rmsg;
  rmsg.set_session_id(sid);
  rmsg.set_ratchet_dh_pub(pkt->dh_pub.data(), pkt->dh_pub.size());
  rmsg.set_msg_num(pkt->msg_num);
  rmsg.set_nonce(pkt->nonce.data(), pkt->nonce.size());
  rmsg.set_ciphertext(pkt->ciphertext.data(), pkt->ciphertext.size());
  rmsg.set_burn_after_read_sec(pkt->burn_after_read_sec);
  std::string rmsg_wire;
  ASSERT_TRUE(rmsg.SerializeToString(&rmsg_wire));
  ASSERT_TRUE(alice_cli.send_frame(FrameTrack::TrackB, FrameMsgType::TrackBRatchetMessage,
                                   std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rmsg_wire.data()), rmsg_wire.size())));
  ASSERT_TRUE(alice_cli.read_frame().has_value());

  // Bob receives live pushed TrackBRatchetMessage, decrypts & burns
  const auto bob_push = bob_cli.read_frame();
  ASSERT_TRUE(bob_push.has_value());
  ASSERT_EQ(bob_push->header.msg_type, FrameMsgType::TrackBRatchetMessage);
  teleneko::proto::track_b::RatchetMessageFrame rx_proto;
  ASSERT_TRUE(rx_proto.ParseFromArray(bob_push->payload.data(), static_cast<int>(bob_push->payload.size())));
  TrackBRatchetPacket rx_pkt;
  rx_pkt.session_id = rx_proto.session_id();
  std::copy_n(reinterpret_cast<const uint8_t*>(rx_proto.ratchet_dh_pub().data()), 32, rx_pkt.dh_pub.begin());
  rx_pkt.msg_num = rx_proto.msg_num();
  std::copy_n(reinterpret_cast<const uint8_t*>(rx_proto.nonce().data()), 24, rx_pkt.nonce.begin());
  rx_pkt.ciphertext.assign(rx_proto.ciphertext().begin(), rx_proto.ciphertext().end());
  rx_pkt.burn_after_read_sec = rx_proto.burn_after_read_sec();

  const auto vid = bob_ratchet->decrypt_into_volatile_buffer(rx_pkt, now);
  ASSERT_TRUE(vid.has_value());
  const auto burned_pt = bob_ratchet->read_and_burn(*vid, now + 100);
  ASSERT_TRUE(burned_pt.has_value());
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(burned_pt->data()), burned_pt->size()), secret_text);

  // P1: Bob sends TrackBBurnAck over TLS 1.3 and Alice receives it live in RAM
  {
    teleneko::proto::track_b::BurnAckFrame burn_ack;
    burn_ack.set_session_id(sid);
    burn_ack.set_msg_num(rx_pkt.msg_num);
    burn_ack.set_burned_at_ms(now + 100);
    std::string burn_wire;
    ASSERT_TRUE(burn_ack.SerializeToString(&burn_wire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackB, FrameMsgType::TrackBBurnAck,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(burn_wire.data()), burn_wire.size())));
    ASSERT_TRUE(bob_cli.read_frame().has_value());  // heartbeat ack
    const auto alice_burn_push = alice_cli.read_frame();
    ASSERT_TRUE(alice_burn_push.has_value());
    EXPECT_EQ(alice_burn_push->header.track, FrameTrack::TrackB);
    EXPECT_EQ(alice_burn_push->header.msg_type, FrameMsgType::TrackBBurnAck);
  }

  // P1: Online ControlDeviceRevoke revokes Alice's secondary device and immediately kicks its live TLS session
  {
    TlsBinaryClient alice_dev2(ccfg);
    std::string dev2_err;
    ASSERT_TRUE(alice_dev2.connect("127.0.0.1", port, &dev2_err)) << dev2_err;
    const auto dev2_sign = Ed25519KeyPair::generate();
    const auto dev2_dh = X25519KeyPair::generate();
    const auto dev2_login = alice_dev2.login("alice", "alice-secret", "", "", "alice-tablet",
                                             dev2_sign.public_key, dev2_dh.public_key);
    ASSERT_TRUE(dev2_login.has_value());

    teleneko::proto::control::DeviceRevokeRequest rev_req;
    rev_req.set_target_device_id(dev2_login->device_id());
    std::string rev_wire;
    ASSERT_TRUE(rev_req.SerializeToString(&rev_wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::Control, FrameMsgType::ControlDeviceRevoke,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rev_wire.data()), rev_wire.size())));
    const auto rev_ack = alice_cli.read_frame();
    ASSERT_TRUE(rev_ack.has_value());
    EXPECT_EQ(rev_ack->header.msg_type, FrameMsgType::ControlAck);

    // Secondary device's live TLS stream is immediately closed by the gateway.
    EXPECT_FALSE(alice_dev2.read_frame().has_value());
    alice_dev2.close();

    // BD-3: Revoking alice_dev2 rotates shared Track A chat epoch and notifies online peer Bob.
    const auto bob_rot = bob_cli.read_frame();
    ASSERT_TRUE(bob_rot.has_value());
    EXPECT_EQ(bob_rot->header.msg_type, FrameMsgType::TrackAEpochRotate);
  }

  // H4: Verify strict TLS DNS SAN verification succeeds for "localhost" while gateway is live.
  {
    TlsBinaryClient dns_cli(ccfg);
    std::string dns_err;
    EXPECT_TRUE(dns_cli.connect("localhost", port, &dns_err)) << dns_err;
    dns_cli.close();
  }

  // --- 3. Server graceful stop() broadcasts TrackBShutdownWipe over TLS 1.3 ---
  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  const auto wipe_frame = bob_cli.read_frame();
  ASSERT_TRUE(wipe_frame.has_value());
  EXPECT_EQ(wipe_frame->header.msg_type, FrameMsgType::TrackBShutdownWipe);
  EXPECT_NE(wipe_frame->header.flags & static_cast<uint16_t>(FrameFlags::ShutdownWipe), 0U);
  bob_ratchet->emergency_shutdown_wipe();
  EXPECT_TRUE(bob_ratchet->is_wiped());

  alice_cli.close();
  bob_cli.close();
  io_ctx.stop();
  server_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

TEST(ChatLoopAndHardeningTest, OnlineChatLifecycleSelfRecallMaintenanceAndRateLimiter) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_chat_loop_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);

  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  SqliteTrackAStore store((tmp / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  {
    std::ifstream ifs(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                      "migrations/sqlite/0001_initial_track_a_schema.sql");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ASSERT_TRUE(store.apply_migrations(oss.str()).ok());
  }

  const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  const auto tak_kp = X25519KeyPair::generate();
  ASSERT_TRUE(store.upsert_policy(ServerPolicyRecord{true, 3600, 90, 365, 1, tak_kp.public_key, now}).ok());

  auto make_user = [&](const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = now;
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  };
  const std::string alice_id = make_user("alice_loop", "alice-pw");
  const std::string bob_id = make_user("bob_loop", "bob-pw");
  const std::string carol_id = make_user("carol_loop", "carol-pw");

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  CasMediaStorage cas(tmp / "media", store);
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b, &cas);

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  gcfg.auth_rate_limit.max_failures = 3;
  gcfg.auth_rate_limit.window_ms = 60'000;
  gcfg.auth_rate_limit.lockout_ms = 60'000;

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth_svc, track_a, track_b, router);
  const uint16_t port = gateway.bound_port();
  gateway.start();
  std::thread server_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  ccfg.verify_peer = true;

  TlsBinaryClient alice_cli(ccfg);
  TlsBinaryClient bob_cli(ccfg);
  std::string err;
  ASSERT_TRUE(alice_cli.connect("127.0.0.1", port, &err)) << err;
  ASSERT_TRUE(bob_cli.connect("127.0.0.1", port, &err)) << err;

  const auto alice_sign = Ed25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();
  const auto alice_login = alice_cli.login("alice_loop", "alice-pw", "", "", "alice-pc",
                                           alice_sign.public_key, alice_dh.public_key);
  const auto bob_login = bob_cli.login("bob_loop", "bob-pw", "", "", "bob-pc",
                                       bob_sign.public_key, bob_dh.public_key);
  ASSERT_TRUE(alice_login.has_value());
  ASSERT_TRUE(bob_login.has_value());

  // 1. ControlLookupUserDevices: Alice looks up Bob by username and sees Bob's online device pubkeys.
  {
    teleneko::proto::control::UserDeviceLookupRequest req;
    req.set_username("bob_loop");
    std::string wire;
    ASSERT_TRUE(req.SerializeToString(&wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::Control, FrameMsgType::ControlLookupUserDevices,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size())));
    const auto f = alice_cli.read_frame();
    ASSERT_TRUE(f.has_value());
    ASSERT_EQ(f->header.msg_type, FrameMsgType::ControlLookupUserDevices);
    teleneko::proto::control::UserDeviceLookupResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    EXPECT_EQ(resp.user_id(), bob_id);
    ASSERT_EQ(resp.devices_size(), 1);
    EXPECT_EQ(resp.devices(0).device_id(), bob_login->device_id());
    EXPECT_TRUE(resp.devices(0).is_online());
  }

  // 2. TrackACreateChat: Alice creates a Track A group with Bob online (BD-4 client-sealed keys).
  std::string created_chat_id;
  {
    const std::string pre_cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    const auto epoch1_key = SecureByteBuffer::random(32);
    const auto alice_sealed = teleneko::shared::crypto::EpochKeyDistributor::seal_for_device(
        pre_cid, 1, alice_login->device_id(), epoch1_key.span(), alice_dh.public_key);
    const auto bob_sealed = teleneko::shared::crypto::EpochKeyDistributor::seal_for_device(
        pre_cid, 1, bob_login->device_id(), epoch1_key.span(), bob_dh.public_key);
    ASSERT_TRUE(alice_sealed.has_value() && bob_sealed.has_value());
    const auto alice_bundle = teleneko::shared::crypto::EpochKeyDistributor::encode_device_key_bundle(
        {teleneko::shared::crypto::DeviceWrappedEpochKey{alice_login->device_id(), *alice_sealed}});
    const auto bob_bundle = teleneko::shared::crypto::EpochKeyDistributor::encode_device_key_bundle(
        {teleneko::shared::crypto::DeviceWrappedEpochKey{bob_login->device_id(), *bob_sealed}});
    teleneko::proto::track_a::CreateChatRequest req;
    req.set_chat_type("group");
    req.set_title("OnlineGroup");
    req.set_client_chat_id(pre_cid);
    req.add_initial_member_ids(bob_id);
    auto* ka = req.add_client_wrapped_epoch_keys();
    ka->set_principal_id(alice_id);
    ka->set_wrapped_epoch_key_for_devices(alice_bundle.data(), alice_bundle.size());
    auto* kb = req.add_client_wrapped_epoch_keys();
    kb->set_principal_id(bob_id);
    kb->set_wrapped_epoch_key_for_devices(bob_bundle.data(), bob_bundle.size());
    std::string wire;
    ASSERT_TRUE(req.SerializeToString(&wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackACreateChat,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size())));
    const auto f = alice_cli.read_frame();
    ASSERT_TRUE(f.has_value());
    ASSERT_EQ(f->header.msg_type, FrameMsgType::TrackACreateChat);
    teleneko::proto::track_a::CreateChatResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    created_chat_id = resp.chat_id();
    EXPECT_EQ(resp.current_epoch(), 1U);
    EXPECT_FALSE(resp.my_wrapped_epoch_key_for_devices().empty());
  }

  // 3. TrackAListChats & TrackAListMembers: Bob discovers the chat + sealed epoch key + members.
  {
    ASSERT_TRUE(bob_cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackAListChats, {}));
    const auto f = bob_cli.read_frame();
    ASSERT_TRUE(f.has_value());
    ASSERT_EQ(f->header.msg_type, FrameMsgType::TrackAListChats);
    teleneko::proto::track_a::ListChatsResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())));
    ASSERT_EQ(resp.chats_size(), 1);
    EXPECT_EQ(resp.chats(0).chat_id(), created_chat_id);
    EXPECT_EQ(resp.chats(0).my_role(), "member");
    EXPECT_FALSE(resp.chats(0).wrapped_epoch_key_for_devices().empty());

    teleneko::proto::track_a::ListMembersRequest mreq;
    mreq.set_chat_id(created_chat_id);
    std::string mwire;
    ASSERT_TRUE(mreq.SerializeToString(&mwire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAListMembers,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(mwire.data()), mwire.size())));
    const auto mf = bob_cli.read_frame();
    ASSERT_TRUE(mf.has_value());
    ASSERT_EQ(mf->header.msg_type, FrameMsgType::TrackAListMembers);
    teleneko::proto::track_a::ListMembersResponse mresp;
    ASSERT_TRUE(mresp.ParseFromArray(mf->payload.data(), static_cast<int>(mf->payload.size())));
    EXPECT_EQ(mresp.members_size(), 2);
  }

  // 4. Bob (normal Member) sends a message -> Alice advances read cursor -> Bob self-recalls!
  const std::string bob_msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  {
    TrackAEpochState bob_epoch(created_chat_id, 1, SecureByteBuffer::random(32));
    const std::string body = "Bob normal member message";
    const auto env = bob_epoch.seal_message(
        bob_msg_id, 1,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
        tak_kp.public_key);
    ASSERT_TRUE(env.has_value());
    teleneko::proto::track_a::SendMessageRequest sreq;
    sreq.set_chat_id(created_chat_id);
    sreq.set_message_id(bob_msg_id);
    sreq.set_epoch(1);
    sreq.set_created_at_ms(now);
    auto* pe = sreq.mutable_envelope();
    pe->set_ciphertext(env->ciphertext.data(), env->ciphertext.size());
    pe->set_content_nonce(env->content_nonce.data(), env->content_nonce.size());
    pe->set_wrapped_dek_group(env->wrapped_dek_group.data(), env->wrapped_dek_group.size());
    pe->set_group_wrap_nonce(env->group_wrap_nonce.data(), env->group_wrap_nonce.size());
    pe->set_wrapped_dek_audit(env->wrapped_dek_audit.data(), env->wrapped_dek_audit.size());
    pe->set_audit_key_version(1);
    const auto pre = canonical_track_a_message_payload(
        created_chat_id, bob_msg_id, bob_id, bob_login->device_id(), 1, now, env->ciphertext,
        env->content_nonce, env->wrapped_dek_group, env->group_wrap_nonce,
        env->wrapped_dek_audit, 1, {});
    const auto sig = ed25519_sign(pre, bob_sign.secret_key);
    ASSERT_TRUE(sig.has_value());
    sreq.set_sig_sender(sig->data(), sig->size());
    std::string swire;
    ASSERT_TRUE(sreq.SerializeToString(&swire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(swire.data()), swire.size())));
    ASSERT_EQ(bob_cli.read_frame()->header.msg_type, FrameMsgType::TrackASendMessageAck);
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackAMessagePush);

    // Alice updates read cursor to seq 1
    teleneko::proto::track_a::ReadCursorUpdateRequest rc_req;
    rc_req.set_chat_id(created_chat_id);
    rc_req.set_last_read_seq(1);
    std::string rc_wire;
    ASSERT_TRUE(rc_req.SerializeToString(&rc_wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rc_wire.data()), rc_wire.size())));
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::ControlAck);

    // Alice sets announcement and pins message; Bob receives live push for both
    teleneko::proto::track_a::AnnouncementSetRequest ann_req;
    ann_req.set_chat_id(created_chat_id);
    ann_req.set_announcement_blob("Welcome!");
    std::string ann_wire;
    ASSERT_TRUE(ann_req.SerializeToString(&ann_wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAAnnouncementSet,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ann_wire.data()), ann_wire.size())));
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackAAnnouncementSet);
    ASSERT_EQ(bob_cli.read_frame()->header.msg_type, FrameMsgType::TrackAAnnouncementSet);

    teleneko::proto::track_a::PinToggleRequest pin_req;
    pin_req.set_chat_id(created_chat_id);
    pin_req.set_message_id(bob_msg_id);
    pin_req.set_pinned(true);
    std::string pin_wire;
    ASSERT_TRUE(pin_req.SerializeToString(&pin_wire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAPinToggle,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pin_wire.data()), pin_wire.size())));
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackAPinToggle);
    ASSERT_EQ(bob_cli.read_frame()->header.msg_type, FrameMsgType::TrackAPinToggle);

    // Bob (normal member) self-recalls his own message -> succeeds & pushes tombstone to Alice!
    teleneko::proto::track_a::RecallMessageRequest rec_req;
    rec_req.set_chat_id(created_chat_id);
    rec_req.set_target_message_id(bob_msg_id);
    rec_req.set_reason_code(0);
    std::string rec_wire;
    ASSERT_TRUE(rec_req.SerializeToString(&rec_wire));
    ASSERT_TRUE(bob_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackARecallRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rec_wire.data()), rec_wire.size())));
    ASSERT_EQ(bob_cli.read_frame()->header.msg_type, FrameMsgType::TrackARecallTombstone);
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackARecallTombstone);
  }

  // 5. Online invite + kick Carol -> rotates epoch to 2 and pushes TrackAEpochRotate to Bob!
  {
    const std::vector<uint8_t> opaque_bundle = {0x05, 0x06, 0x07, 0x08};
    teleneko::proto::track_a::InviteMemberRequest inv;
    inv.set_chat_id(created_chat_id);
    inv.set_target_principal_id(carol_id);
    inv.set_role("member");
    for (const auto& pid : {alice_id, bob_id, carol_id}) {
      auto* kw = inv.add_client_wrapped_epoch_keys();
      kw->set_principal_id(pid);
      kw->set_wrapped_epoch_key_for_devices(opaque_bundle.data(), opaque_bundle.size());
    }
    std::string iwire;
    ASSERT_TRUE(inv.SerializeToString(&iwire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAInviteMember,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(iwire.data()), iwire.size())));
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackAInviteMember);
    // Invite rotates epoch 1 -> 2 (backward secrecy + epoch key sealing) and pushes TrackAEpochRotate.
    {
      const auto bob_inv_rot = bob_cli.read_frame();
      ASSERT_TRUE(bob_inv_rot.has_value());
      ASSERT_EQ(bob_inv_rot->header.msg_type, FrameMsgType::TrackAEpochRotate);
      teleneko::proto::track_a::EpochRotateEvent inv_ev;
      ASSERT_TRUE(inv_ev.ParseFromArray(bob_inv_rot->payload.data(),
                                        static_cast<int>(bob_inv_rot->payload.size())));
      EXPECT_EQ(inv_ev.new_epoch(), 2U);
      EXPECT_TRUE(inv_ev.kicked_principal_id().empty());
    }

    teleneko::proto::track_a::KickMemberRequest kick;
    kick.set_chat_id(created_chat_id);
    kick.set_target_principal_id(carol_id);
    for (const auto& pid : {alice_id, bob_id}) {
      auto* kw = kick.add_client_wrapped_epoch_keys();
      kw->set_principal_id(pid);
      kw->set_wrapped_epoch_key_for_devices(opaque_bundle.data(), opaque_bundle.size());
    }
    std::string kwire;
    ASSERT_TRUE(kick.SerializeToString(&kwire));
    ASSERT_TRUE(alice_cli.send_frame(
        FrameTrack::TrackA, FrameMsgType::TrackAKickMember,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kwire.data()), kwire.size())));
    ASSERT_EQ(alice_cli.read_frame()->header.msg_type, FrameMsgType::TrackAEpochRotate);
    const auto bob_rot = bob_cli.read_frame();
    ASSERT_TRUE(bob_rot.has_value());
    ASSERT_EQ(bob_rot->header.msg_type, FrameMsgType::TrackAEpochRotate);
    teleneko::proto::track_a::EpochRotateEvent ev;
    ASSERT_TRUE(ev.ParseFromArray(bob_rot->payload.data(), static_cast<int>(bob_rot->payload.size())));
    EXPECT_EQ(ev.new_epoch(), 3U);
    EXPECT_EQ(ev.kicked_principal_id(), carol_id);
  }

  // 6. Batch 2: Background TrackAMaintenanceRunner seals automated Merkle checkpoint.
  {
    TrackAMaintenanceRunner maint(store, track_a, cas);
    const auto rep = maint.run_once(now + 1000);
    EXPECT_EQ(rep.chats_scanned, 1U);
    EXPECT_EQ(rep.checkpoints_created, 1U);
  }

  // 7. Batch 2: AuthRateLimiter blocks after 3 failed login attempts with ProtocolErrorCode::RateLimited.
  {
    for (int attempt = 0; attempt < 4; ++attempt) {
      TlsBinaryClient bad_cli(ccfg);
      ASSERT_TRUE(bad_cli.connect("127.0.0.1", port, &err)) << err;
      teleneko::proto::control::LoginRequest lreq;
      lreq.set_username("carol_loop");
      lreq.set_password_proof("wrong-password");
      lreq.set_device_name("brute");
      std::string lwire;
      ASSERT_TRUE(lreq.SerializeToString(&lwire));
      ASSERT_TRUE(bad_cli.send_frame(
          FrameTrack::Control, FrameMsgType::ControlLoginRequest,
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(lwire.data()), lwire.size())));
      const auto resp = bad_cli.read_frame();
      ASSERT_TRUE(resp.has_value());
      ASSERT_EQ(resp->header.msg_type, FrameMsgType::ControlError);
      teleneko::proto::control::ErrorResponse er;
      ASSERT_TRUE(er.ParseFromArray(resp->payload.data(), static_cast<int>(resp->payload.size())));
      if (attempt < 3) {
        EXPECT_EQ(er.error_code(), static_cast<uint32_t>(ProtocolErrorCode::AuthenticationFailed));
      } else {
        EXPECT_EQ(er.error_code(), static_cast<uint32_t>(ProtocolErrorCode::RateLimited));
      }
      bad_cli.close();
    }
  }

  // 8. GuestLease error branch propagates hdr.request_id in both frame header and ErrorResponse.
  {
    const auto pol_res = store.get_policy();
    ASSERT_TRUE(pol_res.ok());
    auto pol_disabled = *pol_res.value;
    pol_disabled.guest_enabled = false;
    ASSERT_TRUE(store.upsert_policy(pol_disabled).ok());
    TlsBinaryClient guest_cli(ccfg);
    ASSERT_TRUE(guest_cli.connect("127.0.0.1", port, &err)) << err;
    teleneko::proto::control::GuestLeaseRequest greq;
    greq.set_display_name("visitor");
    std::string gwire;
    ASSERT_TRUE(greq.SerializeToString(&gwire));
    constexpr uint32_t kGuestReqId = 4242U;
    ASSERT_TRUE(guest_cli.send_frame(
        FrameTrack::Control, FrameMsgType::ControlGuestLeaseRequest,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(gwire.data()), gwire.size()),
        0, kGuestReqId));
    const auto gresp = guest_cli.read_frame();
    ASSERT_TRUE(gresp.has_value());
    EXPECT_EQ(gresp->header.msg_type, FrameMsgType::ControlError);
    EXPECT_EQ(gresp->header.request_id, kGuestReqId);
    teleneko::proto::control::ErrorResponse ger;
    ASSERT_TRUE(ger.ParseFromArray(gresp->payload.data(), static_cast<int>(gresp->payload.size())));
    EXPECT_EQ(ger.error_code(), static_cast<uint32_t>(ProtocolErrorCode::GuestDisabled));
    EXPECT_EQ(ger.correlation_id(), std::to_string(kGuestReqId));
    guest_cli.close();
  }

  alice_cli.close();
  bob_cli.close();
  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  server_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
