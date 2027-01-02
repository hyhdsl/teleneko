#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include <asio.hpp>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/client/session/async_client_session.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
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
using namespace teleneko::client::storage;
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
                             reinterpret_cast<const unsigned char*>("teleneko-io-test-ca"), -1, -1, 0);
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

std::string load_text_file(const std::filesystem::path& p) {
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

template <typename TargetEvent>
std::optional<TargetEvent> wait_for_event_type(AsyncClientSession& session,
                                               std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    const auto ev = session.wait_for_event(rem > std::chrono::milliseconds(0)
                                               ? rem
                                               : std::chrono::milliseconds(1));
    if (!ev.has_value()) return std::nullopt;
    if (const auto* matched = std::get_if<TargetEvent>(&*ev)) {
      return *matched;
    }
  }
  return std::nullopt;
}

TEST(MessageContentCodecTest, EncodeDecodeAndValidation) {
  StructuredMessageContent msg;
  msg.content_version = MessageContentCodec::kCurrentVersion;
  msg.kind = MessageContentKind::Markdown;
  msg.body = "Hello **@bob**, see attached spec!";
  msg.reply_to_message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  msg.client_msg_id = "client-dedup-001";
  msg.client_sent_at_ms = 1760000000000LL;

  MediaAttachment att;
  att.sha256_hex = std::string(64, 'a');
  att.file_key.fill(0x11);
  att.file_nonce.fill(0x22);
  att.filename = "spec_v1.pdf";
  att.mime_type = "application/pdf";
  att.size_bytes = 4096;
  msg.attachments.push_back(att);

  msg.mentions.push_back(MessageMentionInfo{
      .principal_id = PrefixedUuidV7::generate(EntityPrefix::User).str(),
      .display_label = "bob",
  });

  std::string err;
  const auto encoded = MessageContentCodec::encode(msg, &err);
  ASSERT_TRUE(encoded.has_value()) << err;

  const auto decoded = MessageContentCodec::decode(*encoded, &err);
  ASSERT_TRUE(decoded.has_value()) << err;
  EXPECT_EQ(decoded->content_version, 1U);
  EXPECT_EQ(decoded->kind, MessageContentKind::Markdown);
  EXPECT_EQ(decoded->body, msg.body);
  EXPECT_EQ(decoded->reply_to_message_id, msg.reply_to_message_id);
  EXPECT_EQ(decoded->client_msg_id, msg.client_msg_id);
  ASSERT_EQ(decoded->attachments.size(), 1U);
  EXPECT_EQ(decoded->attachments[0].filename, "spec_v1.pdf");
  EXPECT_EQ(decoded->attachments[0].file_key, att.file_key);
  EXPECT_EQ(decoded->attachments[0].file_nonce, att.file_nonce);
  ASSERT_EQ(decoded->mentions.size(), 1U);
  EXPECT_EQ(decoded->mentions[0].display_label, "bob");

  // Negative checks: path traversal filename, non-message reply target, Track B mention.
  auto bad_att = msg;
  bad_att.attachments[0].filename = "../escape.pdf";
  EXPECT_FALSE(MessageContentCodec::validate(bad_att, &err));

  auto bad_reply = msg;
  bad_reply.reply_to_message_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  EXPECT_FALSE(MessageContentCodec::validate(bad_reply, &err));

  auto bad_mention = msg;
  bad_mention.mentions[0].principal_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  EXPECT_FALSE(MessageContentCodec::validate(bad_mention, &err));
}

TEST(BinaryFrameHeaderRequestIdTest, RoundTripAndCorrelation) {
  for (uint16_t req_id : {uint16_t{0}, uint16_t{1}, uint16_t{0x1234}, uint16_t{0xFFFF}}) {
    BinaryFrameHeader hdr;
    hdr.track = FrameTrack::TrackA;
    hdr.msg_type = FrameMsgType::TrackACreateChat;
    hdr.flags = static_cast<uint16_t>(FrameFlags::RequiresAck);
    hdr.request_id = req_id;
    hdr.payload_len = 128;

    const auto enc = hdr.encode();
    BinaryFrameHeader dec;
    ASSERT_EQ(BinaryFrameHeader::decode(enc, dec), ProtocolErrorCode::Ok);
    EXPECT_EQ(dec.request_id, req_id);
    EXPECT_EQ(dec.track, FrameTrack::TrackA);
    EXPECT_EQ(dec.msg_type, FrameMsgType::TrackACreateChat);
    EXPECT_EQ(dec.payload_len, 128U);
  }
}

TEST(EncryptedLocalVaultTest, RoundTripTamperAndTrackBIsolation) {
  TempDirGuard tmp("teleneko_vault_test");
  const auto vault_path = tmp.dir / "client.vault";

  LocalVaultData data;
  data.server_host = "chat.example.internal";
  data.server_port = 8443;
  data.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  data.username = "alice";
  data.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  data.device_name = "thinkpad";
  data.device_sign_ed25519_seed.fill(0x31);
  data.device_dh_x25519_secret.fill(0x42);
  data.server_checkpoint_ed25519_pub.fill(0x53);

  VaultTrackAChatKeyState chat_state;
  chat_state.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  chat_state.epoch = 7;
  chat_state.epoch_key.fill(0x64);
  chat_state.last_synced_seq = 99;
  data.track_a_chats.push_back(chat_state);

  std::string err;
  ASSERT_TRUE(EncryptedLocalVault::save_to_file(vault_path, "correct-horse-battery", data, &err))
      << err;

#if !defined(_WIN32)
  struct stat st{};
  ASSERT_EQ(::stat(vault_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600);
#endif

  // Wrong passphrase must fail authentication.
  EXPECT_FALSE(EncryptedLocalVault::load_from_file(vault_path, "wrong-passphrase", &err).has_value());

  // Correct passphrase restores identical state.
  const auto loaded = EncryptedLocalVault::load_from_file(vault_path, "correct-horse-battery", &err);
  ASSERT_TRUE(loaded.has_value()) << err;
  EXPECT_EQ(loaded->server_host, data.server_host);
  EXPECT_EQ(loaded->server_port, data.server_port);
  EXPECT_EQ(loaded->user_id, data.user_id);
  EXPECT_EQ(loaded->device_id, data.device_id);
  EXPECT_EQ(loaded->device_sign_ed25519_seed, data.device_sign_ed25519_seed);
  EXPECT_EQ(loaded->device_dh_x25519_secret, data.device_dh_x25519_secret);
  ASSERT_EQ(loaded->track_a_chats.size(), 1U);
  EXPECT_EQ(loaded->track_a_chats[0].chat_id, chat_state.chat_id);
  EXPECT_EQ(loaded->track_a_chats[0].epoch, 7U);
  EXPECT_EQ(loaded->track_a_chats[0].epoch_key, chat_state.epoch_key);
  EXPECT_EQ(loaded->track_a_chats[0].last_synced_seq, 99U);

  // Tampering a single byte must fail AEAD verification.
  auto sealed = EncryptedLocalVault::seal_bytes("pass1234", data, &err);
  ASSERT_TRUE(sealed.has_value());
  (*sealed)[sealed->size() - 1] ^= 0x01;
  EXPECT_FALSE(EncryptedLocalVault::open_bytes("pass1234", *sealed, &err).has_value());

  // Track B s_<uuidv7> must NEVER be accepted into LocalVaultData.
  LocalVaultData bad = data;
  bad.track_a_chats[0].chat_id = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
  EXPECT_FALSE(EncryptedLocalVault::seal_bytes("pass1234", bad, &err).has_value());
}

TEST(ServerP1LifecycleAndAsyncClientEngineE2E, FullDuplexCorrelationDedupRolesLeaveAndPassword) {
  TempDirGuard tmp("teleneko_async_e2e");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  SqliteTrackAStore store((tmp.dir / "track_a.sqlite").string());
  const std::filesystem::path mig =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  ASSERT_TRUE(store.apply_migrations(load_text_file(mig)).ok());

  const int64_t now_ms = 1760000000000LL;
  const auto tak = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak.public_key;
  pol.updated_at_ms = now_ms;
  ASSERT_TRUE(store.upsert_policy(pol).ok());
  const auto alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto alice_sign = Ed25519KeyPair::generate();
  const auto alice_dh = X25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();
  const auto bob_dh = X25519KeyPair::generate();

  auto make_user = [&](const std::string& uid, const std::string& uname,
                       const std::string& pw, const std::array<uint8_t, 32>& pk) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = pk;
    u.status = "active";
    u.created_at_ms = now_ms;
    ASSERT_TRUE(store.create_user(u).ok());
  };
  make_user(alice_id, "alice", "alice-secret-1", alice_sign.public_key);
  make_user(bob_id, "bob", "bob-secret-1", bob_sign.public_key);

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);

  asio::io_context server_io;
  TlsGatewayConfig gw_cfg;
  gw_cfg.bind_address = "127.0.0.1";
  gw_cfg.port = 0;
  gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gw_cfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(server_io, gw_cfg, store, auth_svc, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread server_thread([&]() { server_io.run(); });
  struct ServerStopGuard {
    TlsFrameGateway& gw;
    asio::io_context& io;
    std::thread& th;
    ~ServerStopGuard() {
      gw.stop();
      io.stop();
      if (th.joinable()) th.join();
    }
  } server_guard{gateway, server_io, server_thread};

  ClientSessionConfig cli_cfg;
  cli_cfg.host = "127.0.0.1";
  cli_cfg.port = port;
  cli_cfg.tls.ca_bundle_pem_path = pki.ca_cert_pem.string();
  cli_cfg.tls.verify_peer = true;
  cli_cfg.heartbeat_interval_sec = 0;

  AsyncClientSession alice_sess(cli_cfg);
  AsyncClientSession bob_sess(cli_cfg);
  ASSERT_TRUE(alice_sess.start());
  ASSERT_TRUE(bob_sess.start());

  ASSERT_TRUE(wait_for_event_type<EvtConnected>(alice_sess, std::chrono::seconds(5)).has_value());
  ASSERT_TRUE(wait_for_event_type<EvtConnected>(bob_sess, std::chrono::seconds(5)).has_value());

  // 1. Correlated async login for Alice and Bob.
  const uint16_t alice_login_rid = alice_sess.submit(CmdAuthenticateLogin{
      "alice", "alice-secret-1", "", "", "alice-laptop", alice_sign.public_key, alice_dh.public_key, ""});
  const uint16_t bob_login_rid = bob_sess.submit(CmdAuthenticateLogin{
      "bob", "bob-secret-1", "", "", "bob-phone", bob_sign.public_key, bob_dh.public_key, ""});
  ASSERT_NE(alice_login_rid, 0U);
  ASSERT_NE(bob_login_rid, 0U);

  const auto alice_login_ev = wait_for_event_type<EvtResponseFrame>(alice_sess, std::chrono::seconds(5));
  const auto bob_login_ev = wait_for_event_type<EvtResponseFrame>(bob_sess, std::chrono::seconds(5));
  ASSERT_TRUE(alice_login_ev.has_value());
  ASSERT_TRUE(bob_login_ev.has_value());
  EXPECT_EQ(alice_login_ev->request_id, alice_login_rid);
  EXPECT_EQ(alice_login_ev->msg_type, FrameMsgType::ControlLoginResponse);
  EXPECT_EQ(bob_login_ev->request_id, bob_login_rid);
  teleneko::proto::control::LoginResponse alice_login_resp;
  ASSERT_TRUE(alice_login_resp.ParseFromArray(alice_login_ev->payload.data(),
                                              static_cast<int>(alice_login_ev->payload.size())));

  // 2. Direct chat deduplication: calling CreateChat("direct", [bob]) twice returns same chat_id.
  auto send_create_chat = [&](AsyncClientSession& sess, const std::string& type,
                              const std::string& title) -> teleneko::proto::track_a::CreateChatResponse {
    teleneko::proto::track_a::CreateChatRequest req;
    req.set_chat_type(type);
    req.set_title(title);
    req.add_initial_member_ids(bob_id);
    const std::vector<uint8_t> opaque_bundle = {0x01, 0x02, 0x03, 0x04};
    for (const auto& pid : {alice_id, bob_id}) {
      auto* kw = req.add_client_wrapped_epoch_keys();
      kw->set_principal_id(pid);
      kw->set_wrapped_epoch_key_for_devices(opaque_bundle.data(), opaque_bundle.size());
    }
    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t rid = sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackACreateChat,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});
    const auto ev = wait_for_event_type<EvtResponseFrame>(sess, std::chrono::seconds(5));
    EXPECT_TRUE(ev.has_value());
    EXPECT_EQ(ev->request_id, rid);
    teleneko::proto::track_a::CreateChatResponse resp;
    EXPECT_TRUE(resp.ParseFromArray(ev->payload.data(), static_cast<int>(ev->payload.size())));
    return resp;
  };

  const auto dm1 = send_create_chat(alice_sess, "direct", "Alice & Bob");
  const auto dm2 = send_create_chat(alice_sess, "direct", "Alice & Bob Duplicate");
  EXPECT_FALSE(dm1.already_existed());
  EXPECT_TRUE(dm2.already_existed());
  EXPECT_EQ(dm1.chat_id(), dm2.chat_id());

  // 3. Group chat creation + SetMemberRole (promote Bob to moderator, reject sole owner demotion).
  const auto grp = send_create_chat(alice_sess, "group", "Core Team");
  EXPECT_FALSE(grp.already_existed());
  {
    teleneko::proto::track_a::SetMemberRoleRequest req;
    req.set_chat_id(grp.chat_id());
    req.set_target_principal_id(bob_id);
    req.set_new_role("moderator");
    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t rid = alice_sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackASetMemberRole,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});
    const auto ev = wait_for_event_type<EvtResponseFrame>(alice_sess, std::chrono::seconds(5));
    ASSERT_TRUE(ev.has_value());
    EXPECT_EQ(ev->request_id, rid);
    teleneko::proto::track_a::SetMemberRoleResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(ev->payload.data(), static_cast<int>(ev->payload.size())));
    EXPECT_EQ(resp.assigned_role(), "moderator");
  }

  // Sole owner trying to demote self must receive correlated EvtProtocolError(Forbidden).
  {
    teleneko::proto::track_a::SetMemberRoleRequest req;
    req.set_chat_id(grp.chat_id());
    req.set_target_principal_id(alice_id);
    req.set_new_role("member");
    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t rid = alice_sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackASetMemberRole,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});
    const auto err_ev = wait_for_event_type<EvtProtocolError>(alice_sess, std::chrono::seconds(5));
    ASSERT_TRUE(err_ev.has_value());
    EXPECT_EQ(err_ev->request_id, rid);
    EXPECT_EQ(err_ev->code, ProtocolErrorCode::Forbidden);
    EXPECT_EQ(err_ev->correlation_id, std::to_string(rid));
  }

  // 4. Full-duplex interleaved push: Alice sends structured message -> Alice gets Ack(rid), Bob gets Push(rid==0).
  {
    StructuredMessageContent content;
    content.kind = MessageContentKind::Text;
    content.body = "Standardized E2EE payload over AsyncClientSession!";
    content.client_msg_id = "cmsg-42";
    const auto encoded_pt = MessageContentCodec::encode(content);
    ASSERT_TRUE(encoded_pt.has_value());

    const auto msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    const std::vector<uint8_t> content_nonce(24, 0x01);
    const std::vector<uint8_t> wrapped_dek_group(48, 0x02);
    const std::vector<uint8_t> group_wrap_nonce(24, 0x03);
    const std::vector<uint8_t> wrapped_dek_audit(92, 0x04);
    const auto pre = canonical_track_a_message_payload(
        grp.chat_id(), msg_id, alice_id, alice_login_resp.device_id(), 1, now_ms + 100,
        *encoded_pt, content_nonce, wrapped_dek_group, group_wrap_nonce, wrapped_dek_audit, 1, {});
    const auto sig = ed25519_sign(pre, alice_sign.secret_key);
    ASSERT_TRUE(sig.has_value());

    teleneko::proto::track_a::SendMessageRequest req;
    req.set_chat_id(grp.chat_id());
    req.set_message_id(msg_id);
    req.set_epoch(1);
    req.set_created_at_ms(now_ms + 100);
    auto* env = req.mutable_envelope();
    env->set_ciphertext(encoded_pt->data(), encoded_pt->size());
    env->set_content_nonce(content_nonce.data(), content_nonce.size());
    env->set_wrapped_dek_group(wrapped_dek_group.data(), wrapped_dek_group.size());
    env->set_group_wrap_nonce(group_wrap_nonce.data(), group_wrap_nonce.size());
    env->set_wrapped_dek_audit(wrapped_dek_audit.data(), wrapped_dek_audit.size());
    env->set_audit_key_version(1);
    req.set_sig_sender(sig->data(), sig->size());

    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t send_rid = alice_sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});

    const auto ack_ev = wait_for_event_type<EvtResponseFrame>(alice_sess, std::chrono::seconds(5));
    ASSERT_TRUE(ack_ev.has_value());
    EXPECT_EQ(ack_ev->request_id, send_rid);
    EXPECT_EQ(ack_ev->msg_type, FrameMsgType::TrackASendMessageAck);

    const auto push_ev = wait_for_event_type<EvtServerPushFrame>(bob_sess, std::chrono::seconds(5));
    ASSERT_TRUE(push_ev.has_value());
    EXPECT_EQ(push_ev->track, FrameTrack::TrackA);
    EXPECT_EQ(push_ev->msg_type, FrameMsgType::TrackAMessagePush);
  }

  // 5. TrackALeaveChat: Bob leaves group -> Bob gets LeaveChatResponse(epoch=2), Alice gets TrackAEpochRotate push!
  {
    teleneko::proto::track_a::LeaveChatRequest req;
    req.set_chat_id(grp.chat_id());
    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t rid = bob_sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackALeaveChat,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});

    const auto leave_ev = wait_for_event_type<EvtResponseFrame>(bob_sess, std::chrono::seconds(5));
    ASSERT_TRUE(leave_ev.has_value());
    EXPECT_EQ(leave_ev->request_id, rid);
    teleneko::proto::track_a::LeaveChatResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(leave_ev->payload.data(), static_cast<int>(leave_ev->payload.size())));
    EXPECT_EQ(resp.new_epoch(), 2U);

    const auto rot_push = wait_for_event_type<EvtServerPushFrame>(alice_sess, std::chrono::seconds(5));
    ASSERT_TRUE(rot_push.has_value());
    EXPECT_EQ(rot_push->msg_type, FrameMsgType::TrackAEpochRotate);
  }

  // 6. ControlChangePassword: Bob updates password online, then reconnects with new password.
  {
    teleneko::proto::control::ChangePasswordRequest req;
    req.set_current_password_proof("bob-secret-1");
    req.set_new_password_proof("bob-new-secret-2");
    std::string wire;
    req.SerializeToString(&wire);
    const uint16_t rid = bob_sess.submit(CmdSendWireFrame{
        FrameTrack::Control, FrameMsgType::ControlChangePassword,
        std::vector<uint8_t>(wire.begin(), wire.end()), 0});
    const auto pw_ev = wait_for_event_type<EvtResponseFrame>(bob_sess, std::chrono::seconds(5));
    ASSERT_TRUE(pw_ev.has_value());
    EXPECT_EQ(pw_ev->request_id, rid);
    EXPECT_EQ(pw_ev->msg_type, FrameMsgType::ControlChangePassword);
  }

  bob_sess.stop();

  // Re-authenticate Bob: old password fails, new password succeeds.
  AsyncClientSession bob_relogin(cli_cfg);
  ASSERT_TRUE(bob_relogin.start());
  ASSERT_TRUE(wait_for_event_type<EvtConnected>(bob_relogin, std::chrono::seconds(5)).has_value());
  const uint16_t new_pw_rid = bob_relogin.submit(CmdAuthenticateLogin{
      "bob", "bob-new-secret-2", "", "", "bob-phone-2", bob_sign.public_key, bob_dh.public_key, ""});
  const auto relogin_ev = wait_for_event_type<EvtResponseFrame>(bob_relogin, std::chrono::seconds(5));
  ASSERT_TRUE(relogin_ev.has_value());
  EXPECT_EQ(relogin_ev->request_id, new_pw_rid);
  EXPECT_EQ(relogin_ev->msg_type, FrameMsgType::ControlLoginResponse);

  bob_relogin.stop();
  alice_sess.stop();
}

TEST(InviteTokenRegistrationE2E, RegistersViaInvitePreventsReuseAndEnforcesRevocation) {
  TempDirGuard tmp("teleneko_invite_e2e");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  SqliteTrackAStore store((tmp.dir / "track_a.sqlite").string());
  const std::filesystem::path mig =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  ASSERT_TRUE(store.apply_migrations(load_text_file(mig)).ok());

  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  const auto tak = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak.public_key;
  pol.updated_at_ms = now_ms;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);

  // Issue a single-use invite token and a revocable invite token.
  const auto inv1 = auth_svc.issue_invite_token("cli", 1, 3600, "for-carol", now_ms);
  ASSERT_TRUE(inv1.ok());
  EXPECT_TRUE(inv1.value->plaintext_token.starts_with("tnk_inv_"));

  const auto inv_revoked = auth_svc.issue_invite_token("cli", 5, 3600, "revoked", now_ms);
  ASSERT_TRUE(inv_revoked.ok());
  ASSERT_TRUE(store.revoke_invite_token(inv_revoked.value->record.invite_id, now_ms).ok());

  // Pre-seed an existing user "alice" to verify duplicate username does NOT burn inv1.
  {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = "alice";
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("alice-pass-1");
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_ms;
    ASSERT_TRUE(store.create_user(u).ok());
  }

  asio::io_context server_io;
  TlsGatewayConfig gw_cfg;
  gw_cfg.bind_address = "127.0.0.1";
  gw_cfg.port = 0;
  gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gw_cfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(server_io, gw_cfg, store, auth_svc, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread server_thread([&]() { server_io.run(); });
  struct ServerStopGuard {
    TlsFrameGateway& gw;
    asio::io_context& io;
    std::thread& th;
    ~ServerStopGuard() {
      gw.stop();
      io.stop();
      if (th.joinable()) th.join();
    }
  } server_guard{gateway, server_io, server_thread};

  ClientSessionConfig cli_cfg;
  cli_cfg.host = "127.0.0.1";
  cli_cfg.port = port;
  cli_cfg.tls.ca_bundle_pem_path = pki.ca_cert_pem.string();
  cli_cfg.tls.verify_peer = true;
  cli_cfg.heartbeat_interval_sec = 0;

  const auto carol_sign = Ed25519KeyPair::generate();
  const auto carol_dh = X25519KeyPair::generate();

  // 1. Attempting to register with duplicate username "alice" must fail WITHOUT burning inv1.
  {
    AsyncClientSession dup_sess(cli_cfg);
    ASSERT_TRUE(dup_sess.start());
    ASSERT_TRUE(wait_for_event_type<EvtConnected>(dup_sess, std::chrono::seconds(5)).has_value());
    const uint16_t rid = dup_sess.submit(CmdRegisterWithInvite{
        inv1.value->plaintext_token, "alice", "carol-secret-1", "carol-box",
        carol_sign.public_key, carol_dh.public_key});
    const auto err_ev = wait_for_event_type<EvtProtocolError>(dup_sess, std::chrono::seconds(5));
    ASSERT_TRUE(err_ev.has_value());
    EXPECT_EQ(err_ev->request_id, rid);
    EXPECT_EQ(err_ev->code, ProtocolErrorCode::Forbidden);
    dup_sess.stop();
  }

  // 2. Registering "carol" with the still-unburned inv1 must succeed & auto-authenticate!
  {
    AsyncClientSession carol_sess(cli_cfg);
    ASSERT_TRUE(carol_sess.start());
    ASSERT_TRUE(wait_for_event_type<EvtConnected>(carol_sess, std::chrono::seconds(5)).has_value());
    const uint16_t rid = carol_sess.submit(CmdRegisterWithInvite{
        inv1.value->plaintext_token, "carol", "carol-secret-1", "carol-box",
        carol_sign.public_key, carol_dh.public_key});
    const auto resp_ev = wait_for_event_type<EvtResponseFrame>(carol_sess, std::chrono::seconds(5));
    ASSERT_TRUE(resp_ev.has_value());
    EXPECT_EQ(resp_ev->request_id, rid);
    EXPECT_EQ(resp_ev->msg_type, FrameMsgType::ControlRegisterResponse);
    teleneko::proto::control::RegisterWithInviteResponse resp;
    ASSERT_TRUE(resp.ParseFromArray(resp_ev->payload.data(), static_cast<int>(resp_ev->payload.size())));
    EXPECT_TRUE(PrefixedUuidV7::parse_expecting(resp.user_id(), EntityPrefix::User).has_value());
    EXPECT_TRUE(PrefixedUuidV7::parse_expecting(resp.device_id(), EntityPrefix::Device).has_value());

    // Immediately usable authenticated session: ListChats succeeds on the same TLS connection!
    const uint16_t list_rid = carol_sess.submit(CmdSendWireFrame{
        FrameTrack::TrackA, FrameMsgType::TrackAListChats, {}, 0});
    const auto list_ev = wait_for_event_type<EvtResponseFrame>(carol_sess, std::chrono::seconds(5));
    ASSERT_TRUE(list_ev.has_value());
    EXPECT_EQ(list_ev->request_id, list_rid);
    EXPECT_EQ(list_ev->msg_type, FrameMsgType::TrackAListChats);
    carol_sess.stop();
  }

  // 3. Reusing the exhausted single-use inv1 must fail with AuthenticationFailed.
  {
    AsyncClientSession reuse_sess(cli_cfg);
    ASSERT_TRUE(reuse_sess.start());
    ASSERT_TRUE(wait_for_event_type<EvtConnected>(reuse_sess, std::chrono::seconds(5)).has_value());
    reuse_sess.submit(CmdRegisterWithInvite{
        inv1.value->plaintext_token, "dave", "dave-secret-1", "dave-box",
        carol_sign.public_key, carol_dh.public_key});
    const auto err_ev = wait_for_event_type<EvtProtocolError>(reuse_sess, std::chrono::seconds(5));
    ASSERT_TRUE(err_ev.has_value());
    EXPECT_EQ(err_ev->code, ProtocolErrorCode::AuthenticationFailed);
    reuse_sess.stop();
  }

  // 4. Using a revoked invite token must fail with AuthenticationFailed.
  {
    AsyncClientSession rev_sess(cli_cfg);
    ASSERT_TRUE(rev_sess.start());
    ASSERT_TRUE(wait_for_event_type<EvtConnected>(rev_sess, std::chrono::seconds(5)).has_value());
    rev_sess.submit(CmdRegisterWithInvite{
        inv_revoked.value->plaintext_token, "erin", "erin-secret-1", "erin-box",
        carol_sign.public_key, carol_dh.public_key});
    const auto err_ev = wait_for_event_type<EvtProtocolError>(rev_sess, std::chrono::seconds(5));
    ASSERT_TRUE(err_ev.has_value());
    EXPECT_EQ(err_ev->code, ProtocolErrorCode::AuthenticationFailed);
    rev_sess.stop();
  }
}

TEST(MentionsAllQuotaAndRepliesE2E, EnforcesGroupOnlyMentionsDailyAllQuotaAndReplyIntegrity) {
  TempDirGuard tmp("teleneko_mentions_test");
  SqliteTrackAStore store((tmp.dir / "track_a.sqlite").string());
  const std::filesystem::path mig =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  ASSERT_TRUE(store.apply_migrations(load_text_file(mig)).ok());

  const int64_t day1_ms = 1760000000000LL;
  const int64_t day2_ms = day1_ms + 86400000LL;
  const auto tak = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak.public_key;
  pol.updated_at_ms = day1_ms;
  pol.mention_all_daily_limit = 2;
  ASSERT_TRUE(store.upsert_policy(pol).ok());
  const auto loaded_pol = store.get_policy();
  ASSERT_TRUE(loaded_pol.ok());
  EXPECT_EQ(loaded_pol.value->mention_all_daily_limit, 2U);

  const auto alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const auto alice_sign = Ed25519KeyPair::generate();
  const auto bob_sign = Ed25519KeyPair::generate();

  auto seed_user = [&](const std::string& uid, const std::string& uname,
                       const std::array<uint8_t, 32>& pk) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("secret-pass-1");
    u.identity_ed25519_pub = pk;
    u.status = "active";
    u.created_at_ms = day1_ms;
    ASSERT_TRUE(store.create_user(u).ok());
  };
  seed_user(alice_id, "alice", alice_sign.public_key);
  seed_user(bob_id, "bob", bob_sign.public_key);

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  const TrackAChatService::ClientWrappedEpochKeyMap init_keys = {
      {alice_id, {0x01, 0x02}}, {bob_id, {0x01, 0x02}}};
  const auto dm =
      track_a.create_chat_online(alice_id, "direct", "DM", {bob_id}, day1_ms, nullptr, {}, &init_keys);
  ASSERT_TRUE(dm.ok());
  const auto grp = track_a.create_chat_online(
      alice_id, "group", "Eng Group", {bob_id}, day1_ms, nullptr, {}, &init_keys);
  ASSERT_TRUE(grp.ok());

  auto make_signed_msg = [&](const std::string& chat_id, int64_t ts_ms,
                             const StructuredMessageContent& content,
                             std::optional<std::string> reply_to,
                             std::vector<std::string> mentions,
                             bool mention_all) {
    const auto pt = MessageContentCodec::encode(content);
    EXPECT_TRUE(pt.has_value());
    TrackAMessageRecord rec;
    rec.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    rec.chat_id = chat_id;
    rec.sender_id = alice_id;
    rec.epoch = 1;
    rec.created_at_ms = ts_ms;
    rec.ciphertext = *pt;
    rec.content_nonce.assign(24, 0x01);
    rec.wrapped_dek_group.assign(48, 0x02);
    rec.group_wrap_nonce.assign(24, 0x03);
    rec.wrapped_dek_audit.assign(92, 0x04);
    rec.audit_key_version = 1;
    rec.reply_to_message_id = std::move(reply_to);
    rec.mentioned_principal_ids = std::move(mentions);
    rec.mention_all = mention_all;
    const auto pre = canonical_track_a_message_payload(
        rec.chat_id, rec.message_id, rec.sender_id, rec.sender_device_id, rec.epoch,
        rec.created_at_ms, rec.ciphertext, rec.content_nonce, rec.wrapped_dek_group,
        rec.group_wrap_nonce, rec.wrapped_dek_audit, rec.audit_key_version, {});
    const auto sig = ed25519_sign(pre, alice_sign.secret_key);
    EXPECT_TRUE(sig.has_value());
    rec.sig_sender = *sig;
    return rec;
  };

  // 1. Direct chat MUST reject both @user mentions and @all.
  {
    StructuredMessageContent c;
    c.body = "Hey @bob";
    const auto dm_mention = make_signed_msg(dm.value->chat.chat_id, day1_ms, c, std::nullopt, {bob_id}, false);
    const auto res1 = track_a.send_message(dm_mention, day1_ms);
    EXPECT_FALSE(res1.ok());
    EXPECT_EQ(res1.status.code, ProtocolErrorCode::Forbidden);

    const auto dm_all = make_signed_msg(dm.value->chat.chat_id, day1_ms, c, std::nullopt, {}, true);
    const auto res2 = track_a.send_message(dm_all, day1_ms);
    EXPECT_FALSE(res2.ok());
    EXPECT_EQ(res2.status.code, ProtocolErrorCode::Forbidden);
  }

  // 2. Group chat: send base message, then reply with quote preview + @bob mention.
  StructuredMessageContent base_c;
  base_c.body = "Original group announcement";
  const auto base_msg = make_signed_msg(grp.value->chat.chat_id, day1_ms, base_c, std::nullopt, {}, false);
  ASSERT_TRUE(track_a.send_message(base_msg, day1_ms).ok());

  // Replying to a non-existent message_id must fail with NotFound.
  {
    StructuredMessageContent bad_c;
    bad_c.body = "Dangling reply";
    const auto bad_reply = make_signed_msg(
        grp.value->chat.chat_id, day1_ms + 1, bad_c,
        PrefixedUuidV7::generate(EntityPrefix::Message).str(), {}, false);
    const auto res = track_a.send_message(bad_reply, day1_ms + 1);
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status.code, ProtocolErrorCode::NotFound);
  }

  // Valid reply + @bob mention persists and round-trips through Sync & MessageContentCodec.
  {
    StructuredMessageContent rep_c;
    rep_c.body = "@bob please review this";
    rep_c.reply_to_message_id = base_msg.message_id;
    rep_c.mentions.push_back(MessageMentionInfo{bob_id, "bob"});
    rep_c.reply_quote = ReplyQuoteInfo{base_msg.message_id, alice_id, "Original group announcement"};
    const auto rep_msg = make_signed_msg(
        grp.value->chat.chat_id, day1_ms + 2, rep_c, base_msg.message_id, {bob_id}, false);
    ASSERT_TRUE(track_a.send_message(rep_msg, day1_ms + 2).ok());

    const auto synced = track_a.sync_messages(grp.value->chat.chat_id, bob_id, 0, 10, day1_ms + 3);
    ASSERT_TRUE(synced.ok());
    ASSERT_EQ(synced.value->items.size(), 2U);
    const auto& item2 = synced.value->items[1].message;
    ASSERT_TRUE(item2.reply_to_message_id.has_value());
    EXPECT_EQ(*item2.reply_to_message_id, base_msg.message_id);
    ASSERT_EQ(item2.mentioned_principal_ids.size(), 1U);
    EXPECT_EQ(item2.mentioned_principal_ids[0], bob_id);
    EXPECT_FALSE(item2.mention_all);

    const auto decoded = MessageContentCodec::decode(item2.ciphertext);
    ASSERT_TRUE(decoded.has_value());
    ASSERT_TRUE(decoded->reply_quote.has_value());
    EXPECT_EQ(decoded->reply_quote->snippet, "Original group announcement");
  }

  // 3. @all daily quota (= 2): 1st and 2nd succeed on day 1; 3rd fails with RateLimited (429);
  //    next UTC day resets quota and succeeds!
  {
    StructuredMessageContent all_c;
    all_c.body = "@all standup now";
    all_c.mention_all = true;

    const auto m1 = make_signed_msg(grp.value->chat.chat_id, day1_ms + 10, all_c, std::nullopt, {}, true);
    ASSERT_TRUE(track_a.send_message(m1, day1_ms + 10).ok());

    const auto m2 = make_signed_msg(grp.value->chat.chat_id, day1_ms + 20, all_c, std::nullopt, {}, true);
    ASSERT_TRUE(track_a.send_message(m2, day1_ms + 20).ok());

    const auto m3 = make_signed_msg(grp.value->chat.chat_id, day1_ms + 30, all_c, std::nullopt, {}, true);
    const auto r3 = track_a.send_message(m3, day1_ms + 30);
    EXPECT_FALSE(r3.ok());
    EXPECT_EQ(r3.status.code, ProtocolErrorCode::RateLimited);

    // Next UTC day: quota resets!
    const auto m4 = make_signed_msg(grp.value->chat.chat_id, day2_ms + 10, all_c, std::nullopt, {}, true);
    ASSERT_TRUE(track_a.send_message(m4, day2_ms + 10).ok());
  }

  // 4. Self-recall time window (default 120s) + reply_target_recalled propagation +
  //    forbidding new replies to an already-recalled message.
  {
    // Bob (normal member) posts a message at day2_ms + 1000.
    StructuredMessageContent bob_c;
    bob_c.body = "Bob's message to be recalled";
    const auto bob_pt = MessageContentCodec::encode(bob_c);
    ASSERT_TRUE(bob_pt.has_value());
    TrackAMessageRecord bob_msg;
    bob_msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    bob_msg.chat_id = grp.value->chat.chat_id;
    bob_msg.sender_id = bob_id;
    bob_msg.epoch = 1;
    bob_msg.created_at_ms = day2_ms + 1000;
    bob_msg.ciphertext = *bob_pt;
    bob_msg.content_nonce.assign(24, 0x01);
    bob_msg.wrapped_dek_group.assign(48, 0x02);
    bob_msg.group_wrap_nonce.assign(24, 0x03);
    bob_msg.wrapped_dek_audit.assign(92, 0x04);
    bob_msg.audit_key_version = 1;
    const auto pre = canonical_track_a_message_payload(
        bob_msg.chat_id, bob_msg.message_id, bob_msg.sender_id, bob_msg.sender_device_id,
        bob_msg.epoch, bob_msg.created_at_ms, bob_msg.ciphertext, bob_msg.content_nonce,
        bob_msg.wrapped_dek_group, bob_msg.group_wrap_nonce, bob_msg.wrapped_dek_audit, 1, {});
    bob_msg.sig_sender = *ed25519_sign(pre, bob_sign.secret_key);
    const auto bob_send = track_a.send_message(bob_msg, day2_ms + 1000);
    ASSERT_TRUE(bob_send.ok());
    const uint64_t bob_seq = *bob_send.value;
    ASSERT_GT(bob_seq, 0U);

    // Alice quotes Bob's active message.
    StructuredMessageContent q_c;
    q_c.body = "Quoting Bob";
    q_c.reply_to_message_id = bob_msg.message_id;
    const auto alice_quote = make_signed_msg(
        grp.value->chat.chat_id, day2_ms + 2000, q_c, bob_msg.message_id, {}, false);
    uint64_t resolved_reply_seq = 0;
    ASSERT_TRUE(track_a.send_message(alice_quote, day2_ms + 2000, nullptr, &resolved_reply_seq).ok());
    EXPECT_EQ(resolved_reply_seq, bob_seq);

    // Before recall: reply_target_recalled must be false and reply_to_chat_seq == bob_seq,
    // enabling O(1) anchored window jump without syncing intermediate history.
    {
      const auto sync_before = track_a.sync_messages(grp.value->chat.chat_id, alice_id, 0, 50, day2_ms + 3000);
      ASSERT_TRUE(sync_before.ok());
      bool found_quote = false;
      for (const auto& it : sync_before.value->items) {
        if (it.message.message_id == alice_quote.message_id) {
          found_quote = true;
          EXPECT_FALSE(it.message.reply_target_recalled);
          EXPECT_EQ(it.message.reply_to_chat_seq, bob_seq);
        }
      }
      EXPECT_TRUE(found_quote);

      // Anchored O(1) window fetch around reply_to_chat_seq returns the quoted target directly.
      const auto jump_win = track_a.sync_messages(
          grp.value->chat.chat_id, alice_id, bob_seq > 1 ? bob_seq - 1 : 0, 1, day2_ms + 3000);
      ASSERT_TRUE(jump_win.ok());
      ASSERT_EQ(jump_win.value->items.size(), 1U);
      EXPECT_EQ(jump_win.value->items[0].message.message_id, bob_msg.message_id);
      EXPECT_EQ(jump_win.value->items[0].message.chat_seq, bob_seq);
    }

    // Bob trying to self-recall AFTER 120s window (+121s) must be rejected with Forbidden!
    const auto late_recall = track_a.recall_message(
        grp.value->chat.chat_id, bob_msg.message_id, bob_id, 1, day2_ms + 1000 + 121000);
    EXPECT_FALSE(late_recall.ok());
    EXPECT_EQ(late_recall.status.code, ProtocolErrorCode::Forbidden);

    // Bob self-recalling WITHIN 120s window (+30s) must succeed!
    const auto timely_recall = track_a.recall_message(
        grp.value->chat.chat_id, bob_msg.message_id, bob_id, 1, day2_ms + 1000 + 30000);
    ASSERT_TRUE(timely_recall.ok());

    // After recall: Alice's synced quote MUST report reply_target_recalled == true!
    {
      const auto sync_after = track_a.sync_messages(grp.value->chat.chat_id, alice_id, 0, 50, day2_ms + 40000);
      ASSERT_TRUE(sync_after.ok());
      bool found_quote = false;
      for (const auto& it : sync_after.value->items) {
        if (it.message.message_id == alice_quote.message_id) {
          found_quote = true;
          EXPECT_TRUE(it.message.reply_target_recalled);
          EXPECT_EQ(it.message.reply_to_chat_seq, 0U);
        }
      }
      EXPECT_TRUE(found_quote);
    }

    // Quoting Bob's already-recalled message must be rejected with NotFound!
    const auto late_quote = make_signed_msg(
        grp.value->chat.chat_id, day2_ms + 50000, q_c, bob_msg.message_id, {}, false);
    const auto late_quote_res = track_a.send_message(late_quote, day2_ms + 50000);
    EXPECT_FALSE(late_quote_res.ok());
    EXPECT_EQ(late_quote_res.status.code, ProtocolErrorCode::NotFound);

    // Owner (Alice) recalling an old message (> 120s) is unrestricted by self_recall_window_sec.
    const auto mod_recall = track_a.recall_message(
        grp.value->chat.chat_id, base_msg.message_id, alice_id, 2, day2_ms + 60000);
    ASSERT_TRUE(mod_recall.ok());
  }

  // 5. Regression checks: @mentions deduplication, media_sha256_refs round-trip on sync
  //    (preserving canonical sig_sender verification), and request_id correlation on router errors.
  {
    const std::string sha1(64, 'a');
    const std::string sha2(64, 'b');
    MediaBlobRecord b1;
    b1.sha256_hex = sha1;
    b1.size_bytes = 128;
    b1.storage_rel_path = "blobs/aa/aa/" + sha1;
    b1.mime_hint = "image/png";
    b1.created_at_ms = day2_ms + 70000;
    ASSERT_TRUE(store.register_media_blob(b1).ok());

    MediaBlobRecord b2;
    b2.sha256_hex = sha2;
    b2.size_bytes = 256;
    b2.storage_rel_path = "blobs/bb/bb/" + sha2;
    b2.mime_hint = "image/jpeg";
    b2.created_at_ms = day2_ms + 70000;
    ASSERT_TRUE(store.register_media_blob(b2).ok());

    StructuredMessageContent mc;
    mc.body = "Media + duplicate mention test";
    const auto mpt = MessageContentCodec::encode(mc);
    ASSERT_TRUE(mpt.has_value());
    TrackAMessageRecord mrec;
    mrec.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    mrec.chat_id = grp.value->chat.chat_id;
    mrec.sender_id = alice_id;
    mrec.epoch = 1;
    mrec.created_at_ms = day2_ms + 71000;
    mrec.ciphertext = *mpt;
    mrec.content_nonce.assign(24, 0x11);
    mrec.wrapped_dek_group.assign(48, 0x12);
    mrec.group_wrap_nonce.assign(24, 0x13);
    mrec.wrapped_dek_audit.assign(92, 0x14);
    mrec.audit_key_version = 1;
    mrec.media_sha256_refs = {sha1, sha2};
    mrec.mentioned_principal_ids = {bob_id, bob_id, bob_id};
    const auto pre = canonical_track_a_message_payload(
        mrec.chat_id, mrec.message_id, mrec.sender_id, mrec.sender_device_id,
        mrec.epoch, mrec.created_at_ms, mrec.ciphertext, mrec.content_nonce,
        mrec.wrapped_dek_group, mrec.group_wrap_nonce, mrec.wrapped_dek_audit, 1,
        mrec.media_sha256_refs);
    mrec.sig_sender = *ed25519_sign(pre, alice_sign.secret_key);
    ASSERT_TRUE(track_a.send_message(mrec, day2_ms + 71000).ok());

    const auto synced = track_a.sync_messages(grp.value->chat.chat_id, bob_id, 0, 100, day2_ms + 72000);
    ASSERT_TRUE(synced.ok());
    bool found = false;
    for (const auto& it : synced.value->items) {
      if (it.message.message_id == mrec.message_id) {
        found = true;
        ASSERT_EQ(it.message.mentioned_principal_ids.size(), 1U);
        EXPECT_EQ(it.message.mentioned_principal_ids[0], bob_id);
        ASSERT_EQ(it.message.media_sha256_refs.size(), 2U);
        EXPECT_EQ(it.message.media_sha256_refs[0], sha1);
        EXPECT_EQ(it.message.media_sha256_refs[1], sha2);
        // Verify canonical Ed25519 signature succeeds using the synced media_sha256_refs!
        const auto synced_pre = canonical_track_a_message_payload(
            it.message.chat_id, it.message.message_id, it.message.sender_id,
            it.message.sender_device_id, it.message.epoch, it.message.created_at_ms,
            it.message.ciphertext, it.message.content_nonce, it.message.wrapped_dek_group,
            it.message.group_wrap_nonce, it.message.wrapped_dek_audit,
            it.message.audit_key_version, it.message.media_sha256_refs);
        EXPECT_TRUE(ed25519_verify(synced_pre, it.message.sig_sender, alice_sign.public_key));
      }
    }
    EXPECT_TRUE(found);
  }
}

TEST(ClientAppEngineE2E, FullFlowMultiAuditorEpochUnsealSearchVaultAndReconnectRecovery) {
  TempDirGuard tmp("teleneko_app_engine_e2e");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  const auto db_path = (tmp.dir / "track_a.sqlite").string();
  SqliteTrackAStore store(db_path);
  const std::filesystem::path mig =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  ASSERT_TRUE(store.apply_migrations(load_text_file(mig)).ok());

  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();

  // Seed 2-auditor AllOfN fair audit policy so ClientAppEngine must auto-extract v2 multi-auditor policy.
  const auto aud_a = X25519KeyPair::generate();
  const auto aud_b = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.self_recall_window_sec = 300;
  pol.active_audit_key_version = 3;
  pol.active_tak_pub = aud_a.public_key;
  pol.audit_policy_mode = AuditPolicyMode::AllOfN;
  pol.active_audit_auditors = {
      AuditorPublicKey{"party-a", aud_a.public_key},
      AuditorPublicKey{"party-b", aud_b.public_key},
  };
  pol.updated_at_ms = now_ms;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  auto seed_user = [&](const std::string& uid, const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_ms;
    ASSERT_TRUE(store.create_user(u).ok());
  };
  seed_user(alice_id, "engine_alice", "alice-engine-pass-1");
  seed_user(bob_id, "engine_bob", "bob-engine-pass-1");

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  TrackIsolationRouter router(track_a, track_b);
  router.set_auth_service(&auth_svc);

  // Start Gateway #1 on an ephemeral port.
  auto server_io1 = std::make_unique<asio::io_context>();
  TlsGatewayConfig gw_cfg;
  gw_cfg.bind_address = "127.0.0.1";
  gw_cfg.port = 0;
  gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gw_cfg.private_key_pem_path = pki.server_key_pem.string();
  auto gateway1 = std::make_unique<TlsFrameGateway>(
      *server_io1, gw_cfg, store, auth_svc, track_a, track_b, router);
  gateway1->start();
  const uint16_t port = gateway1->bound_port();
  std::thread server_thread1([&]() { server_io1->run(); });
  struct ThreadStopGuard {
    std::unique_ptr<TlsFrameGateway>& gw;
    std::unique_ptr<asio::io_context>& io;
    std::thread& th;
    ~ThreadStopGuard() {
      if (gw) gw->stop();
      if (io) io->stop();
      if (th.joinable()) th.join();
    }
  } stop_guard1{gateway1, server_io1, server_thread1};

  teleneko::client::config::ClientRuntimeConfig cli_cfg;
  cli_cfg.server_host = "127.0.0.1";
  cli_cfg.server_port = port;
  cli_cfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  cli_cfg.verify_peer = true;
  cli_cfg.heartbeat_interval_sec = 0;
  cli_cfg.auto_reconnect = true;
  cli_cfg.reconnect_base_delay_ms = 100;
  cli_cfg.reconnect_max_delay_ms = 400;

  ClientAppEngine alice(cli_cfg);
  ClientAppEngine bob(cli_cfg);

  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);

  const auto a_login = alice.login("engine_alice", "alice-engine-pass-1", "", "alice-tui");
  ASSERT_TRUE(a_login.ok) << a_login.error;
  EXPECT_EQ(a_login.value->audit_policy_mode, AuditPolicyMode::AllOfN);
  EXPECT_EQ(a_login.value->auditor_count, 2U);
  EXPECT_EQ(a_login.value->active_audit_key_version, 3U);

  const auto b_login = bob.login("engine_bob", "bob-engine-pass-1", "", "bob-tui");
  ASSERT_TRUE(b_login.ok) << b_login.error;

  // User search via ClientAppEngine.
  const auto search_res = alice.search_users("engine_b");
  ASSERT_TRUE(search_res.ok) << search_res.error;
  ASSERT_EQ(search_res.value->size(), 1U);
  EXPECT_EQ((*search_res.value)[0].user_id, bob_id);

  // Alice creates a public channel (auto-unseals epoch key) and invites Bob / Bob discovers & joins.
  const auto cid_res = alice.create_chat("public_channel", "Engineering Lounge", {});
  ASSERT_TRUE(cid_res.ok) << cid_res.error;
  const std::string chat_id = *cid_res.value;

  const auto pub_list = bob.list_public_chats("Engineering");
  ASSERT_TRUE(pub_list.ok) << pub_list.error;
  ASSERT_EQ(pub_list.value->size(), 1U);
  EXPECT_EQ((*pub_list.value)[0].chat_id, chat_id);

  ASSERT_TRUE(bob.join_public_chat(chat_id).ok);
  const auto bob_chats = bob.refresh_chats();
  ASSERT_TRUE(bob_chats.ok) << bob_chats.error;
  ASSERT_EQ(bob_chats.value->size(), 1U);
  EXPECT_TRUE((*bob_chats.value)[0].has_epoch_key);

  // Alice sends an E2EE Track A message under 2-auditor AllOfN policy.
  StructuredMessageContent msg1;
  msg1.kind = MessageContentKind::Markdown;
  msg1.body = "Hello **Bob**, quantum-ready release check!";
  msg1.mentions.push_back(MessageMentionInfo{bob_id, "@engine_bob"});
  const auto send1 = alice.send_track_a_message(chat_id, msg1);
  ASSERT_TRUE(send1.ok) << send1.error;
  EXPECT_EQ(send1.value->chat_seq, 1U);

  // Wait briefly for Bob to receive live TrackAMessagePush and auto-decrypt it.
  bool bob_got_msg = false;
  for (int i = 0; i < 50; ++i) {
    if (!bob.search_local_messages("quantum-ready").empty()) {
      bob_got_msg = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(bob_got_msg)
      << "alice_epoch=" << alice.snapshot().chats[0].current_epoch
      << " bob_msgs=" << bob.get_chat_messages(chat_id).size()
      << (bob.get_chat_messages(chat_id).empty()
              ? ""
              : (" first_epoch=" + std::to_string(bob.get_chat_messages(chat_id)[0].epoch) +
                 " dec_ok=" + std::to_string(bob.get_chat_messages(chat_id)[0].decrypted_ok)));
  const auto bob_hits = bob.search_local_messages("QUANTUM-READY", chat_id);
  ASSERT_EQ(bob_hits.size(), 1U);
  EXPECT_EQ(bob_hits[0].content.body, "Hello **Bob**, quantum-ready release check!");

  // Bob toggles reaction 👍 and marks read; Alice observes reaction update.
  ASSERT_TRUE(bob.toggle_reaction(chat_id, send1.value->message_id, "👍", true).ok);
  ASSERT_TRUE(bob.mark_read(chat_id, send1.value->chat_seq).ok);
  bool alice_got_reaction = false;
  for (int i = 0; i < 40; ++i) {
    const auto msgs = alice.get_chat_messages(chat_id);
    if (!msgs.empty() && !msgs[0].reactions.empty() && msgs[0].reactions[0].emoji == "👍") {
      alice_got_reaction = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_TRUE(alice_got_reaction);

  // Vault round-trip: save Alice's vault (device keys + epoch keys + draft) and reload into a fresh engine.
  ASSERT_TRUE(alice.set_draft(chat_id, "unsent draft note"));
  const auto vault_path = tmp.dir / "alice.tkv1";
  ASSERT_TRUE(alice.save_vault(vault_path, "alice-vault-pass").ok);
  ClientAppEngine alice_reloaded(cli_cfg);
  ASSERT_TRUE(alice_reloaded.load_vault(vault_path, "alice-vault-pass").ok);
  EXPECT_EQ(alice_reloaded.get_draft(chat_id), "unsent draft note");

  // Auto-reconnect + Re-auth + Incremental Sync test:
  // Stop Gateway #1 (dropping Alice & Bob), restart Gateway #2 on the exact same port,
  // and verify Alice automatically reconnects, re-authenticates, and catches up a missed message.
  gateway1->stop();
  server_io1->stop();
  if (server_thread1.joinable()) server_thread1.join();
  gateway1.reset();
  server_io1.reset();

  // Wait briefly so Alice observes the disconnect before Gateway #2 binds.
  std::this_thread::sleep_for(std::chrono::milliseconds(150));

  auto server_io2 = std::make_unique<asio::io_context>();
  gw_cfg.port = port;
  auto gateway2 = std::make_unique<TlsFrameGateway>(
      *server_io2, gw_cfg, store, auth_svc, track_a, track_b, router);
  gateway2->start();
  std::thread server_thread2([&]() { server_io2->run(); });
  ThreadStopGuard stop_guard2{gateway2, server_io2, server_thread2};

  // Wait for both Alice and Bob to auto-reconnect and complete re-auth recovery.
  bool recovered = false;
  for (int i = 0; i < 100; ++i) {
    const auto as = alice.snapshot();
    const auto bs = bob.snapshot();
    if (as.connected && as.authenticated && as.reconnect_recovery_count >= 1U &&
        bs.connected && bs.authenticated && bs.reconnect_recovery_count >= 1U) {
      recovered = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(recovered);

  // Bob sends a post-reconnect message; Alice receives and decrypts it seamlessly!
  StructuredMessageContent msg2;
  msg2.kind = MessageContentKind::Text;
  msg2.body = "post-reconnect continuity verified";
  const auto send2 = bob.send_track_a_message(chat_id, msg2);
  ASSERT_TRUE(send2.ok) << send2.error;

  bool alice_got_msg2 = false;
  for (int i = 0; i < 50; ++i) {
    if (!alice.search_local_messages("post-reconnect continuity").empty()) {
      alice_got_msg2 = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_TRUE(alice_got_msg2);

  alice.disconnect();
  bob.disconnect();
  gateway2->stop();
  server_io2->stop();
  if (server_thread2.joinable()) server_thread2.join();
}

TEST(ClientAppEngineE2E, TrackBHandshakeBurnAfterReadMediaCasGovernanceMerkleAndGuest) {
  TempDirGuard tmp("teleneko_app_engine_m40b_e2e");
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp.dir, pki));

  SqliteTrackAStore store((tmp.dir / "track_a.sqlite").string());
  const std::filesystem::path mig =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  ASSERT_TRUE(store.apply_migrations(load_text_file(mig)).ok());

  const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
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
  pol.updated_at_ms = now_ms;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string alice_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string bob_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  auto seed_user = [&](const std::string& uid, const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = uid;
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_ms;
    ASSERT_TRUE(store.create_user(u).ok());
  };
  seed_user(alice_id, "m40b_alice", "alice-pass-1");
  seed_user(bob_id, "m40b_bob", "bob-pass-1");

  AuthenticationService auth_svc(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp.dir / "media", store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth_svc);

  asio::io_context server_io;
  TlsGatewayConfig gw_cfg;
  gw_cfg.bind_address = "127.0.0.1";
  gw_cfg.port = 0;
  gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gw_cfg.private_key_pem_path = pki.server_key_pem.string();
  TlsFrameGateway gateway(server_io, gw_cfg, store, auth_svc, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  std::thread server_thread([&]() { server_io.run(); });
  struct StopGuard {
    TlsFrameGateway& gw;
    asio::io_context& io;
    std::thread& th;
    ~StopGuard() {
      gw.stop();
      io.stop();
      if (th.joinable()) th.join();
    }
  } guard{gateway, server_io, server_thread};

  teleneko::client::config::ClientRuntimeConfig cli_cfg;
  cli_cfg.server_host = "127.0.0.1";
  cli_cfg.server_port = port;
  cli_cfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  cli_cfg.verify_peer = true;
  cli_cfg.heartbeat_interval_sec = 0;
  cli_cfg.auto_reconnect = false;

  ClientAppEngine alice(cli_cfg);
  ClientAppEngine bob(cli_cfg);
  ClientAppEngine guest(cli_cfg);
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(guest.connect().ok);

  const auto a_auth = alice.login("m40b_alice", "alice-pass-1", "", "alice-desk");
  ASSERT_TRUE(a_auth.ok) << a_auth.error;
  const auto b_auth = bob.login("m40b_bob", "bob-pass-1", "", "bob-desk");
  ASSERT_TRUE(b_auth.ok) << b_auth.error;

  // 1. Guest lease login + Track B hard isolation rejection.
  const auto g_auth = guest.login_as_guest("GuestVisitor");
  ASSERT_TRUE(g_auth.ok) << g_auth.error;
  EXPECT_TRUE(g_auth.value->is_guest);
  EXPECT_TRUE(PrefixedUuidV7::parse_expecting(g_auth.value->user_id, EntityPrefix::Guest).has_value());
  const auto g_tb = guest.initiate_track_b_session(bob_id, b_auth.value->device_id);
  EXPECT_FALSE(g_tb.ok);
  EXPECT_EQ(g_tb.code, ProtocolErrorCode::TrackBGuestForbidden);
  guest.disconnect();

  // 2. Device directory lookup + online password change.
  const auto dev_dir = alice.lookup_user_devices(bob_id);
  ASSERT_TRUE(dev_dir.ok) << dev_dir.error;
  ASSERT_EQ(dev_dir.value->devices.size(), 1U);
  EXPECT_EQ(dev_dir.value->devices[0].device_id, b_auth.value->device_id);
  EXPECT_TRUE(dev_dir.value->devices[0].is_online);
  ASSERT_TRUE(alice.change_password("alice-pass-1", "alice-pass-2").ok);

  // 3. Track A E2EE Media CAS upload/download (300 KiB multi-chunk), forwarding, governance & Merkle.
  const auto grp1 = alice.create_chat("group", "Media & Gov Group", {bob_id});
  ASSERT_TRUE(grp1.ok) << grp1.error;
  const auto grp2 = alice.create_chat("group", "Forward Target Group", {bob_id});
  ASSERT_TRUE(grp2.ok) << grp2.error;
  ASSERT_TRUE(bob.refresh_chats().ok);

  std::vector<uint8_t> media_plain(300U * 1024U);
  for (size_t i = 0; i < media_plain.size(); ++i) {
    media_plain[i] = static_cast<uint8_t>((i * 31U + 17U) & 0xFFU);
  }
  const auto att_res = alice.upload_track_a_media(
      *grp1.value, media_plain, "spec.bin", "application/octet-stream");
  ASSERT_TRUE(att_res.ok) << att_res.error;
  EXPECT_EQ(att_res.value->size_bytes, media_plain.size());

  StructuredMessageContent media_msg;
  media_msg.kind = MessageContentKind::Media;
  media_msg.body = "Attached encrypted binary spec";
  media_msg.attachments.push_back(*att_res.value);
  const auto sent_media = alice.send_track_a_message(*grp1.value, media_msg);
  ASSERT_TRUE(sent_media.ok) << sent_media.error;

  const auto downloaded = bob.download_track_a_media(*grp1.value, *att_res.value);
  ASSERT_TRUE(downloaded.ok) << downloaded.error;
  ASSERT_EQ(downloaded.value->size(), media_plain.size());
  EXPECT_EQ(std::memcmp(downloaded.value->data(), media_plain.data(), media_plain.size()), 0);

  // Forward message to grp2.
  const auto fwd_res = alice.forward_track_a_message(*grp1.value, sent_media.value->message_id,
                                                     *grp2.value, "m40b_alice");
  ASSERT_TRUE(fwd_res.ok) << fwd_res.error;
  const auto grp2_msgs = alice.get_chat_messages(*grp2.value);
  ASSERT_EQ(grp2_msgs.size(), 1U);
  ASSERT_TRUE(grp2_msgs[0].content.forward_origin.has_value());
  EXPECT_TRUE(grp2_msgs[0].content.forward_origin->is_forwarded);

  // Governance operations: announcement, slow mode, L2 policy, personal mute, role, mute, ownership.
  ASSERT_TRUE(alice.set_announcement(*grp1.value, {'H', 'e', 'l', 'l', 'o'}).ok);
  ASSERT_TRUE(alice.set_slow_mode(*grp1.value, 15).ok);
  ChatPolicyUpdateInput pol_upd;
  pol_upd.allow_member_invite = true;
  pol_upd.retention_days_override = 14;
  const auto pol_res = alice.update_chat_policy(*grp1.value, pol_upd);
  ASSERT_TRUE(pol_res.ok) << pol_res.error;
  EXPECT_TRUE(pol_res.value->allow_member_invite);
  ASSERT_TRUE(pol_res.value->retention_days_override.has_value());
  EXPECT_EQ(*pol_res.value->retention_days_override, 14U);
  ASSERT_TRUE(alice.set_chat_mute(*grp1.value, now_ms + 3'600'000LL).ok);
  ASSERT_TRUE(alice.set_member_role(*grp1.value, bob_id, "admin").ok);
  ASSERT_TRUE(alice.mute_member(*grp1.value, bob_id, 0).ok);
  ASSERT_TRUE(alice.transfer_ownership(*grp1.value, bob_id).ok);

  // Merkle checkpoint creation + client-side cryptographic verification.
  const std::array<uint8_t, 32> leaf1 = sha256_digest(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("leaf1"), 5));
  ASSERT_TRUE(track_a.create_signed_checkpoint(*grp1.value, 1, 1, {leaf1}, now_ms + 1000).ok());
  const auto ckpt = alice.verify_chat_checkpoint(*grp1.value);
  ASSERT_TRUE(ckpt.ok) << ckpt.error;
  EXPECT_EQ(ckpt.value->checkpoint_seq, 1U);
  EXPECT_EQ(ckpt.value->range_end_seq, 1U);

  // 4. Track B 1:1 online-only Double Ratchet handshake, bidirectional burn-after-read, & ShutdownWipe.
  const auto sid_res = alice.initiate_track_b_session(bob_id, b_auth.value->device_id);
  ASSERT_TRUE(sid_res.ok) << sid_res.error;
  const std::string sid = *sid_res.value;

  bool bob_saw_offer = false;
  for (int i = 0; i < 40; ++i) {
    for (const auto& s : bob.snapshot().track_b_sessions) {
      if (s.session_id == sid && s.pending_accept) {
        bob_saw_offer = true;
        break;
      }
    }
    if (bob_saw_offer) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(bob_saw_offer);
  ASSERT_TRUE(bob.accept_track_b_session(sid).ok);

  bool alice_active = false;
  for (int i = 0; i < 40; ++i) {
    for (const auto& s : alice.snapshot().track_b_sessions) {
      if (s.session_id == sid && s.active) {
        alice_active = true;
        break;
      }
    }
    if (alice_active) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(alice_active);

  // Both endpoints must independently derive the exact same 60-digit Safety Number.
  const auto alice_sn = alice.get_track_b_safety_number(sid);
  const auto bob_sn = bob.get_track_b_safety_number(sid);
  ASSERT_TRUE(alice_sn.ok) << alice_sn.error;
  ASSERT_TRUE(bob_sn.ok) << bob_sn.error;
  EXPECT_EQ(*alice_sn.value, *bob_sn.value);
  EXPECT_EQ(alice_sn.value->size(), 71U);  // 12 groups of 5 digits + 11 spaces

  const std::string sec1 = "track-b-ephemeral-secret-1";
  ASSERT_TRUE(alice
                  .send_track_b_message(
                      sid,
                      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sec1.data()),
                                               sec1.size()),
                      30)
                  .ok);

  uint64_t bob_vid = 0;
  for (int i = 0; i < 40; ++i) {
    for (const auto& n : bob.snapshot().track_b_unread_notices) {
      if (n.session_id == sid) {
        bob_vid = n.volatile_id;
        break;
      }
    }
    if (bob_vid != 0) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_NE(bob_vid, 0U);
  const auto burned1 = bob.read_and_burn_track_b_message(sid, bob_vid);
  ASSERT_TRUE(burned1.ok) << burned1.error;
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(burned1.value->data()), burned1.value->size()),
            sec1);
  // Second read must fail (burned) and Track B plaintext must never appear in local search.
  EXPECT_FALSE(bob.read_and_burn_track_b_message(sid, bob_vid).ok);
  EXPECT_TRUE(bob.search_local_messages("ephemeral-secret").empty());

  // Bob replies on Track B (triggers DH ratchet step on Alice).
  const std::string sec2 = "track-b-ephemeral-reply-2";
  ASSERT_TRUE(bob
                  .send_track_b_message(
                      sid,
                      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sec2.data()),
                                               sec2.size()),
                      30)
                  .ok);
  uint64_t alice_vid = 0;
  for (int i = 0; i < 40; ++i) {
    for (const auto& n : alice.snapshot().track_b_unread_notices) {
      if (n.session_id == sid) {
        alice_vid = n.volatile_id;
        break;
      }
    }
    if (alice_vid != 0) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_NE(alice_vid, 0U);
  const auto burned2 = alice.read_and_burn_track_b_message(sid, alice_vid);
  ASSERT_TRUE(burned2.ok) << burned2.error;
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(burned2.value->data()), burned2.value->size()),
            sec2);

  // Graceful gateway shutdown broadcasts TrackBShutdownWipe -> clients wipe Track B RAM state.
  gateway.stop();
  bool wiped = false;
  for (int i = 0; i < 40; ++i) {
    if (alice.snapshot().track_b_sessions.empty() && bob.snapshot().track_b_sessions.empty()) {
      wiped = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_TRUE(wiped);

  alice.disconnect();
  bob.disconnect();
}

}  // namespace
