/**
 * @file batch4_vault_ext3_pinning_sync_tests.cpp
 * @brief Strict boolean (PASS/FAIL) verification suite for Batch 4 hardening items:
 *        DB-1, DB-2, GPG-4, KEY-2, KEY-3, KEY-6, BD-9, and backward-compatible Vault EXT3.
 */

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <asio.hpp>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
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
#include "teleneko/shared/crypto/gpg_detached_signer.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace {

using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::client::config;
using namespace teleneko::client::network;
using namespace teleneko::client::session;
using namespace teleneko::client::state;
using namespace teleneko::client::storage;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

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

std::string load_sqlite_schema_sql() {
  return load_text_file(std::filesystem::path(TELENEKO_SOURCE_DIR) /
                        "migrations/sqlite/0001_initial_track_a_schema.sql");
}

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const std::string& tag) {
    static std::atomic<uint64_t> seq{0};
    path = std::filesystem::temp_directory_path() /
           ("teleneko_b4_" + tag + "_" + std::to_string(now_utc_ms()) + "_" +
            std::to_string(seq.fetch_add(1)));
    std::filesystem::create_directories(path);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

struct IssuedLeafCert {
  std::filesystem::path cert_pem;
  std::filesystem::path key_pem;
  std::string spki_sha256_hex;
};

struct EphemeralTestCa {
  EVP_PKEY* ca_key = nullptr;
  X509* ca_cert = nullptr;
  std::filesystem::path ca_cert_pem;
  long next_serial = 2;

  ~EphemeralTestCa() {
    if (ca_cert) X509_free(ca_cert);
    if (ca_key) EVP_PKEY_free(ca_key);
  }

  static EVP_PKEY* gen_ec_key() {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!kctx) return nullptr;
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1) {
      EVP_PKEY_keygen(kctx, &pkey);
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
  }

  static bool add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ex) return false;
    const bool ok = (X509_add_ext(cert, ex, -1) == 1);
    X509_EXTENSION_free(ex);
    return ok;
  }

  static bool write_x509(const std::filesystem::path& p, X509* c) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  }

  static bool write_pkey(const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    return ok;
  }

  static std::string compute_spki_sha256_hex(X509* cert) {
    const X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
    const int der_len = i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), nullptr);
    std::vector<uint8_t> der(static_cast<size_t>(der_len));
    unsigned char* ptr = der.data();
    (void)i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), &ptr);
    return sha256_hex(der);
  }

  bool init(const std::filesystem::path& dir) {
    ca_key = gen_ec_key();
    if (!ca_key) return false;
    ca_cert = X509_new();
    X509_set_version(ca_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(ca_cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(ca_cert), 86400);
    X509_set_pubkey(ca_cert, ca_key);
    X509_NAME* ca_name = X509_get_subject_name(ca_cert);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("teleneko-b4-ca"),
                               -1, -1, 0);
    X509_set_issuer_name(ca_cert, ca_name);
    if (!add_ext(ca_cert, ca_cert, NID_basic_constraints, "critical,CA:TRUE") ||
        !add_ext(ca_cert, ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign")) {
      return false;
    }
    X509_sign(ca_cert, ca_key, EVP_sha256());
    ca_cert_pem = dir / "ca.pem";
    return write_x509(ca_cert_pem, ca_cert);
  }

  bool issue_server_leaf(const std::filesystem::path& dir,
                         const std::string& label,
                         IssuedLeafCert& out) {
    EVP_PKEY* srv_key = gen_ec_key();
    if (!srv_key) return false;
    X509* srv_cert = X509_new();
    X509_set_version(srv_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(srv_cert), next_serial++);
    X509_gmtime_adj(X509_getm_notBefore(srv_cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(srv_cert), 86400);
    X509_set_pubkey(srv_cert, srv_key);
    X509_NAME* srv_name = X509_get_subject_name(srv_cert);
    X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("127.0.0.1"),
                               -1, -1, 0);
    X509_set_issuer_name(srv_cert, X509_get_subject_name(ca_cert));
    add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
    add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
    add_ext(srv_cert, ca_cert, NID_ext_key_usage, "serverAuth");
    X509_sign(srv_cert, ca_key, EVP_sha256());

    out.cert_pem = dir / ("server_" + label + ".pem");
    out.key_pem = dir / ("server_" + label + ".key");
    out.spki_sha256_hex = compute_spki_sha256_hex(srv_cert);
    const bool ok = write_x509(out.cert_pem, srv_cert) && write_pkey(out.key_pem, srv_key);
    X509_free(srv_cert);
    EVP_PKEY_free(srv_key);
    return ok;
  }
};

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(3000)) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  return pred();
}

bool contains_subsequence(std::span<const uint8_t> haystack, std::span<const uint8_t> needle) {
  if (needle.empty() || needle.size() > haystack.size()) return false;
  return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
         haystack.end();
}

struct LiveBatch4Server {
  ScopedTempDir tmp;
  EphemeralTestCa ca;
  IssuedLeafCert leaf;
  Ed25519KeyPair ckpt_kp;
  SqliteTrackAStore store;
  AuthenticationService auth_svc;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas;
  TrackIsolationRouter router;
  std::unique_ptr<asio::io_context> io;
  std::unique_ptr<TlsFrameGateway> gateway;
  std::thread th;
  uint16_t tls_port = 0;

  explicit LiveBatch4Server(const std::string& tag)
      : tmp(tag),
        ckpt_kp(Ed25519KeyPair::generate()),
        store((tmp.path / "track_a.db").string()),
        auth_svc(store),
        track_a(store, *Ed25519KeyPair::from_secret_key(ckpt_kp.secret_key.span())),
        cas(tmp.path / "media", store),
        router(track_a, track_b, &cas),
        io(std::make_unique<asio::io_context>()) {
    EXPECT_TRUE(ca.init(tmp.path));
    EXPECT_TRUE(ca.issue_server_leaf(tmp.path, "primary", leaf));
    EXPECT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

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
    gw_cfg.cert_chain_pem_path = leaf.cert_pem.string();
    gw_cfg.private_key_pem_path = leaf.key_pem.string();
    gateway = std::make_unique<TlsFrameGateway>(
        *io, gw_cfg, store, auth_svc, track_a, track_b, router);
    gateway->start();
    tls_port = gateway->bound_port();
    th = std::thread([this]() { io->run(); });
  }

  ~LiveBatch4Server() {
    if (gateway) gateway->stop();
    if (io) io->stop();
    if (th.joinable()) th.join();
  }

  ClientRuntimeConfig make_client_cfg() const {
    ClientRuntimeConfig cfg;
    cfg.server_host = "127.0.0.1";
    cfg.server_port = tls_port;
    cfg.ca_bundle_pem_path = ca.ca_cert_pem.string();
    cfg.verify_peer = true;
    cfg.auto_reconnect = false;
    cfg.heartbeat_interval_sec = 0;
    return cfg;
  }

  std::string seed_user(const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_utc_ms();
    u.display_name = uname;
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  }
};

struct GeneratedGpgKey {
  std::filesystem::path gnupghome;
  std::string fingerprint;
  std::string armored_pubkey;
};

bool generate_ephemeral_gpg_key(const std::filesystem::path& dir,
                                const std::string& real_name,
                                const std::string& email,
                                GeneratedGpgKey& out) {
  const auto gpg = GpgDetachedSigner::resolve_safe_gpg_executable();
  if (!gpg.has_value()) return false;
  out.gnupghome = dir;
  std::filesystem::create_directories(out.gnupghome);
#if !defined(_WIN32)
  std::error_code perm_ec;
  std::filesystem::permissions(
      out.gnupghome,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
          std::filesystem::perms::owner_exec,
      std::filesystem::perm_options::replace, perm_ec);
#endif
  const std::string batch =
      "Key-Type: eddsa\n"
      "Key-Curve: ed25519\n"
      "Name-Real: " + real_name + "\n"
      "Name-Email: " + email + "\n"
      "Expire-Date: 0\n"
      "%no-protection\n"
      "%commit\n";
  const auto gen = GpgDetachedSigner::run_executable_with_timeout(
      *gpg, {"--homedir", out.gnupghome.string(), "--batch", "--gen-key"}, batch, 20'000U);
  if (!gen.launched || gen.timed_out || gen.exit_code != 0) return false;
  const auto list = GpgDetachedSigner::run_executable_with_timeout(
      *gpg,
      {"--homedir", out.gnupghome.string(), "--batch", "--with-colons", "--fingerprint",
       "--list-keys", email},
      std::nullopt, 10'000U);
  if (!list.launched || list.timed_out || list.exit_code != 0) return false;
  const auto insp = GpgDetachedSigner::parse_colon_public_key_listing(list.stdout_text);
  if (!insp.ok) return false;
  const auto exp = GpgDetachedSigner::run_executable_with_timeout(
      *gpg,
      {"--homedir", out.gnupghome.string(), "--batch", "--armor", "--export",
       insp.primary_fingerprint},
      std::nullopt, 10'000U);
  if (!exp.launched || exp.timed_out || exp.exit_code != 0) return false;
  out.fingerprint = insp.primary_fingerprint;
  out.armored_pubkey = exp.stdout_text;
  return true;
}

// ============================================================================
// 0. Vault EXT3 Backward Compatibility + Track B Structural Isolation
// ============================================================================

TEST(Batch4VaultExt3Test, RoundTripBackwardCompatAndTrackBIsolation) {
  const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string did = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string peer_uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string peer_did = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string cid = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string track_b_sid = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();

  // 1. Pre-EXT3 (EXT1+EXT2 only) vault still seals and opens cleanly.
  {
    LocalVaultData legacy;
    legacy.server_host = "127.0.0.1";
    legacy.server_port = 7443;
    legacy.user_id = uid;
    legacy.username = "alice";
    legacy.device_id = did;
    legacy.device_name = "legacy-dev";
    legacy.pinned_server_spki_sha256 = std::string(64U, 'a');
    legacy.track_a_chats.push_back(VaultTrackAChatKeyState{cid, 1, {0x11}, 5});
    legacy.chat_drafts.push_back(VaultChatDraft{cid, "unsent"});
    const auto bytes = EncryptedLocalVault::seal_bytes("pass-legacy", legacy);
    ASSERT_TRUE(bytes.has_value());
    const auto opened = EncryptedLocalVault::open_bytes("pass-legacy", *bytes);
    ASSERT_TRUE(opened.has_value());
    EXPECT_EQ(opened->pinned_server_spki_sha256, std::string(64U, 'a'));
    EXPECT_FALSE(opened->pinned_audit_policy.has_value());
    EXPECT_TRUE(opened->pinned_merkle_checkpoints.empty());
    EXPECT_EQ(opened->effective_pinned_spki_sha256s().size(), 1U);
  }

  // 2. Full EXT3 round-trip preserves all 5 Batch 4 security pin collections.
  LocalVaultData ext3;
  ext3.server_host = "127.0.0.1";
  ext3.server_port = 7443;
  ext3.user_id = uid;
  ext3.username = "alice";
  ext3.device_id = did;
  ext3.device_name = "ext3-dev";
  VaultPinnedAuditPolicy pol;
  pol.audit_key_version = 3;
  pol.mode = "all_of_n";
  pol.auditors.push_back(VaultPinnedAuditorKey{"aud-1", {0x21}});
  pol.auditors.push_back(VaultPinnedAuditorKey{"aud-2", {0x22}});
  ext3.pinned_audit_policy = pol;

  VaultPinnedMerkleCheckpoint ckpt;
  ckpt.chat_id = cid;
  ckpt.checkpoint_seq = 7;
  ckpt.epoch = 2;
  ckpt.range_start_seq = 1;
  ckpt.range_end_seq = 40;
  ckpt.merkle_root.fill(0xAB);
  ckpt.checkpoint_hash = MerkleCheckpointVerifier::compute_checkpoint_hash(
      ckpt.chat_id, ckpt.checkpoint_seq, ckpt.merkle_root);
  ckpt.server_sig.fill(0xCD);
  ckpt.created_at_ms = 123456789;
  ext3.pinned_merkle_checkpoints.push_back(ckpt);

  ext3.pinned_gpg_keys.push_back(VaultPinnedGpgKey{
      peer_uid, "0123456789ABCDEF0123456789ABCDEF01234567", 555555});
  ext3.trusted_peer_devices.push_back(
      VaultTrustedPeerDevice{peer_uid, peer_did, {0x31}, {0x32}});
  ext3.pinned_server_spki_sha256s = {std::string(64U, 'a'), std::string(64U, 'b')};

  const auto sealed = EncryptedLocalVault::seal_bytes("pass-ext3", ext3);
  ASSERT_TRUE(sealed.has_value());
  const auto reopened = EncryptedLocalVault::open_bytes("pass-ext3", *sealed);
  ASSERT_TRUE(reopened.has_value());
  ASSERT_TRUE(reopened->pinned_audit_policy.has_value());
  EXPECT_EQ(reopened->pinned_audit_policy->audit_key_version, 3U);
  EXPECT_EQ(reopened->pinned_audit_policy->mode, "all_of_n");
  ASSERT_EQ(reopened->pinned_audit_policy->auditors.size(), 2U);
  EXPECT_EQ(reopened->pinned_audit_policy->auditors[0].auditor_id, "aud-1");
  ASSERT_EQ(reopened->pinned_merkle_checkpoints.size(), 1U);
  EXPECT_EQ(reopened->pinned_merkle_checkpoints[0].checkpoint_seq, 7U);
  EXPECT_EQ(reopened->pinned_merkle_checkpoints[0].merkle_root, ckpt.merkle_root);
  ASSERT_EQ(reopened->pinned_gpg_keys.size(), 1U);
  EXPECT_EQ(reopened->pinned_gpg_keys[0].fingerprint, "0123456789ABCDEF0123456789ABCDEF01234567");
  ASSERT_EQ(reopened->trusted_peer_devices.size(), 1U);
  EXPECT_EQ(reopened->trusted_peer_devices[0].device_id, peer_did);
  EXPECT_EQ(reopened->pinned_server_spki_sha256s.size(), 2U);

  // 3. Structural Track B isolation: s_<uuidv7> in pinned_merkle_checkpoints MUST fail validate().
  ext3.pinned_merkle_checkpoints[0].chat_id = track_b_sid;
  std::string err;
  EXPECT_FALSE(EncryptedLocalVault::validate(ext3, &err));
}

// ============================================================================
// 1. DB-1: Audit Policy TOFU Pinning in EncryptedLocalVault
// ============================================================================

TEST(Batch4Db1Test, AuditPolicyTofuPinningDetectsTakSwapBlocksSendAndRecoversOnConfirm) {
  LiveBatch4Server srv("db1");
  srv.seed_user("alice", "AlicePass#1234");
  const auto vault_path = srv.tmp.path / "alice.tkv1";

  std::string chat_id;
  {
    ClientAppEngine alice(srv.make_client_cfg());
    ASSERT_TRUE(alice.connect().ok);
    const auto auth = alice.login("alice", "AlicePass#1234", "", "alice-d1");
    ASSERT_TRUE(auth.ok) << auth.error;
    EXPECT_TRUE(auth.value->audit_policy_pin_ok);
    EXPECT_FALSE(auth.value->audit_policy_changed_warning);

    const auto chat = alice.create_chat("group", "DB1 Room", {});
    ASSERT_TRUE(chat.ok) << chat.error;
    chat_id = *chat.value;
    ASSERT_TRUE(alice.save_vault(vault_path, "vault-pw").ok);
    alice.disconnect();
  }

  // Assertion 1: Reopen Vault & relogin with unchanged policy -> audit_policy_pin_ok == true.
  {
    ClientAppEngine alice(srv.make_client_cfg());
    ASSERT_TRUE(alice.load_vault(vault_path, "vault-pw").ok);
    ASSERT_TRUE(alice.connect().ok);
    const auto auth = alice.login("alice", "AlicePass#1234", "", "alice-d1");
    ASSERT_TRUE(auth.ok) << auth.error;
    EXPECT_TRUE(auth.value->audit_policy_pin_ok);
    EXPECT_FALSE(auth.value->audit_policy_changed_warning);
    ASSERT_TRUE(alice.refresh_chats().ok);

    StructuredMessageContent msg;
    msg.kind = MessageContentKind::Text;
    msg.body = "baseline message under pinned TAK";
    const auto send1 = alice.send_track_a_message(chat_id, msg);
    EXPECT_TRUE(send1.ok) << send1.error;
    alice.disconnect();
  }

  // Assertion 2: Malicious DBA flips 1 byte in DB active_tak_pub / audit_auditors_json.
  {
    auto pol = srv.store.get_policy();
    ASSERT_TRUE(pol.ok());
    pol.value->active_tak_pub[0] ^= 0x01U;
    ASSERT_FALSE(pol.value->active_audit_auditors.empty());
    pol.value->active_audit_auditors[0].public_key[0] ^= 0x01U;
    pol.value->updated_at_ms = now_utc_ms();
    ASSERT_TRUE(srv.store.upsert_policy(*pol.value).ok());
  }

  {
    ClientAppEngine alice(srv.make_client_cfg());
    ASSERT_TRUE(alice.load_vault(vault_path, "vault-pw").ok);
    ASSERT_TRUE(alice.connect().ok);
    const auto auth = alice.login("alice", "AlicePass#1234", "", "alice-d1");
    ASSERT_TRUE(auth.ok) << auth.error;
    EXPECT_FALSE(auth.value->audit_policy_pin_ok);
    EXPECT_TRUE(auth.value->audit_policy_changed_warning);
    EXPECT_TRUE(alice.audit_policy_changed_warning());
    EXPECT_TRUE(alice.snapshot().audit_policy_changed_warning);
    ASSERT_TRUE(alice.refresh_chats().ok);

    StructuredMessageContent blocked_msg;
    blocked_msg.kind = MessageContentKind::Text;
    blocked_msg.body = "must be blocked until rotation confirmed";
    const auto blocked_send = alice.send_track_a_message(chat_id, blocked_msg);
    EXPECT_FALSE(blocked_send.ok);
    EXPECT_EQ(blocked_send.code, ProtocolErrorCode::Forbidden);

    // Assertion 3: User explicitly confirms legitimate rotation -> subsequent send == Ok.
    ASSERT_TRUE(alice.confirm_audit_policy_rotation().ok);
    EXPECT_TRUE(alice.audit_policy_pin_ok());
    EXPECT_FALSE(alice.audit_policy_changed_warning());

    StructuredMessageContent ok_msg;
    ok_msg.kind = MessageContentKind::Text;
    ok_msg.body = "message after explicit rotation confirmation";
    const auto resumed_send = alice.send_track_a_message(chat_id, ok_msg);
    EXPECT_TRUE(resumed_send.ok) << resumed_send.error;
    alice.disconnect();
  }
}

// ============================================================================
// 2. DB-2: Merkle Checkpoint Persistence Pinning (Fork & Rollback Detection)
// ============================================================================

TEST(Batch4Db2Test, PersistedMerkleCheckpointPinDetectsForkRollbackAndAllowsValidChain) {
  LiveBatch4Server srv("db2");
  srv.seed_user("alice", "AlicePass#1234");
  const auto vault_path = srv.tmp.path / "alice_db2.tkv1";

  std::string chat_id;
  ClientCheckpointView pinned_ckpt2;

  {
    ClientAppEngine alice(srv.make_client_cfg());
    ASSERT_TRUE(alice.connect().ok);
    ASSERT_TRUE(alice.login("alice", "AlicePass#1234", "", "alice-d1").ok);
    const auto chat = alice.create_chat("group", "DB2 Audit Room", {});
    ASSERT_TRUE(chat.ok);
    chat_id = *chat.value;

    StructuredMessageContent m1;
    m1.body = "message 1";
    const auto r1 = alice.send_track_a_message(chat_id, m1);
    ASSERT_TRUE(r1.ok);
    std::array<uint8_t, 32> leaf1{};
    leaf1.fill(0x11);
    ASSERT_TRUE(srv.track_a.create_signed_checkpoint(chat_id, 1, 1, {leaf1}, now_utc_ms()).ok());
    const auto c1 = alice.verify_chat_checkpoint(chat_id);
    ASSERT_TRUE(c1.ok) << c1.error;
    EXPECT_EQ(c1.value->checkpoint_seq, 1U);

    StructuredMessageContent m2;
    m2.body = "message 2";
    const auto r2 = alice.send_track_a_message(chat_id, m2);
    ASSERT_TRUE(r2.ok);
    std::array<uint8_t, 32> leaf2{};
    leaf2.fill(0x22);
    ASSERT_TRUE(
        srv.track_a.create_signed_checkpoint(chat_id, 2, 2, {leaf2}, now_utc_ms() + 10).ok());
    const auto c2 = alice.verify_chat_checkpoint(chat_id);
    ASSERT_TRUE(c2.ok) << c2.error;
    EXPECT_EQ(c2.value->checkpoint_seq, 2U);
    pinned_ckpt2 = *c2.value;

    ASSERT_TRUE(alice.save_vault(vault_path, "vault-db2").ok);
    alice.disconnect();
  }

  // Reopen Vault in a brand-new client instance (simulating restart).
  ClientAppEngine alice_restarted(srv.make_client_cfg());
  ASSERT_TRUE(alice_restarted.load_vault(vault_path, "vault-db2").ok);

  auto sign_ckpt = [&](ClientCheckpointView v) -> ClientCheckpointView {
    CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
    ser.write_string(v.chat_id);
    ser.write_u64(v.checkpoint_seq);
    ser.write_u64(v.epoch);
    ser.write_u64(v.range_start_seq);
    ser.write_u64(v.range_end_seq);
    ser.write_fixed_bytes(v.prev_checkpoint_hash);
    ser.write_fixed_bytes(v.merkle_root);
    ser.write_i64(v.created_at_ms);
    v.server_sig = *ed25519_sign(ser.span(), srv.ckpt_kp.secret_key);
    return v;
  };

  // Assertion 1: Attacker holding BOTH checkpoint_ed25519.key + DB re-signs ckpt_seq=2 with a
  // different merkle_root -> MUST be rejected (fork detected).
  {
    ClientCheckpointView forked_ckpt2 = pinned_ckpt2;
    forked_ckpt2.merkle_root[0] ^= 0xFFU;
    forked_ckpt2 = sign_ckpt(forked_ckpt2);
    const auto res = alice_restarted.verify_checkpoint_against_pin(forked_ckpt2);
    EXPECT_FALSE(res.ok);
    EXPECT_EQ(res.code, ProtocolErrorCode::InvalidSignature);
  }

  // Assertion 2: Attacker rolls back DB to ckpt_seq=1 -> MUST be rejected (rollback detected).
  {
    ClientCheckpointView rollback_ckpt1 = pinned_ckpt2;
    rollback_ckpt1.checkpoint_seq = 1;
    rollback_ckpt1.prev_checkpoint_hash.fill(0);
    rollback_ckpt1 = sign_ckpt(rollback_ckpt1);
    const auto res = alice_restarted.verify_checkpoint_against_pin(rollback_ckpt1);
    EXPECT_FALSE(res.ok);
    EXPECT_EQ(res.code, ProtocolErrorCode::InvalidSignature);
  }

  // Assertion 3: Normal progression to ckpt_seq=3 chaining from pinned ckpt_seq=2 -> verify == true.
  {
    ASSERT_TRUE(alice_restarted.connect().ok);
    ASSERT_TRUE(alice_restarted.login("alice", "AlicePass#1234", "", "alice-d1").ok);
    ASSERT_TRUE(alice_restarted.refresh_chats().ok);
    StructuredMessageContent m3;
    m3.body = "message 3";
    ASSERT_TRUE(alice_restarted.send_track_a_message(chat_id, m3).ok);
    std::array<uint8_t, 32> leaf3{};
    leaf3.fill(0x33);
    ASSERT_TRUE(
        srv.track_a.create_signed_checkpoint(chat_id, 3, 3, {leaf3}, now_utc_ms() + 20).ok());
    const auto c3 = alice_restarted.verify_chat_checkpoint(chat_id);
    EXPECT_TRUE(c3.ok) << c3.error;
    ASSERT_TRUE(c3.ok);
    EXPECT_EQ(c3.value->checkpoint_seq, 3U);
    alice_restarted.disconnect();
  }
}

// ============================================================================
// 3. GPG-4: Peer Hosted GPG Key TOFU Pinning + Optional Old-Key Handover Proof
// ============================================================================

TEST(Batch4Gpg4Test, PeerGpgTofuPinningBlocksSilentSwapAndSupportsConfirmPlusHandover) {
  LiveBatch4Server srv("gpg4");
  const std::string alice_id = srv.seed_user("alice", "AlicePass#1234");
  srv.seed_user("bob", "BobPass#1234");
  const auto bob_vault = srv.tmp.path / "bob_gpg4.tkv1";

  const bool have_gpg = GpgDetachedSigner::is_gpg_available();
  GeneratedGpgKey key1, key2, key3;
  std::string fpr1 = "1111111111111111111111111111111111111111";
  std::string fpr2 = "2222222222222222222222222222222222222222";
  std::string pub1 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey1\n-----END PGP PUBLIC KEY BLOCK-----\n";
  std::string pub2 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey2\n-----END PGP PUBLIC KEY BLOCK-----\n";

  if (have_gpg) {
    ASSERT_TRUE(generate_ephemeral_gpg_key(srv.tmp.path / "gpg_k1", "Alice K1", "a1@test.local", key1));
    ASSERT_TRUE(generate_ephemeral_gpg_key(srv.tmp.path / "gpg_k2", "Alice K2", "a2@test.local", key2));
    ASSERT_TRUE(generate_ephemeral_gpg_key(srv.tmp.path / "gpg_k3", "Alice K3", "a3@test.local", key3));
    fpr1 = key1.fingerprint;
    fpr2 = key2.fingerprint;
    pub1 = key1.armored_pubkey;
    pub2 = key2.armored_pubkey;
  }

  // Host Alice's initial active GPG key F1.
  {
    UserGpgKeyRecord r1;
    r1.user_id = alice_id;
    r1.fingerprint = fpr1;
    r1.public_key_armored = pub1;
    r1.status = "active";
    r1.created_at_ms = now_utc_ms();
    ASSERT_TRUE(srv.store.upsert_user_gpg_key(r1).ok());
  }

  // Assertion 1: First fetch Alice F1 -> save Vault -> reopen Vault & fetch F1 -> Trusted.
  {
    ClientAppEngine bob(srv.make_client_cfg());
    ASSERT_TRUE(bob.connect().ok);
    ASSERT_TRUE(bob.login("bob", "BobPass#1234", "", "bob-d1").ok);
    const auto first = bob.check_peer_gpg_tofu(alice_id);
    ASSERT_TRUE(first.ok) << first.error;
    EXPECT_EQ(first.value->tofu_status, GpgTofuStatus::Trusted);
    EXPECT_FALSE(first.value->tofu_changed_warning);
    ASSERT_TRUE(bob.save_vault(bob_vault, "bob-vault-pw").ok);
    bob.disconnect();
  }

  ClientAppEngine bob(srv.make_client_cfg());
  ASSERT_TRUE(bob.load_vault(bob_vault, "bob-vault-pw").ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(bob.login("bob", "BobPass#1234", "", "bob-d1").ok);
  {
    const auto second = bob.check_peer_gpg_tofu(alice_id);
    ASSERT_TRUE(second.ok) << second.error;
    EXPECT_EQ(second.value->tofu_status, GpgTofuStatus::Trusted);
    EXPECT_FALSE(second.value->tofu_changed_warning);
  }

  // Assertion 2: Malicious server silently swaps Alice's hosted key to F2 WITHOUT handover proof.
  {
    ASSERT_TRUE(srv.store.retire_active_user_gpg_keys(alice_id, now_utc_ms()).ok());
    UserGpgKeyRecord r2;
    r2.user_id = alice_id;
    r2.fingerprint = fpr2;
    r2.public_key_armored = pub2;
    r2.status = "active";
    r2.created_at_ms = now_utc_ms() + 10;
    ASSERT_TRUE(srv.store.upsert_user_gpg_key(r2).ok());
  }
  {
    const auto swapped = bob.check_peer_gpg_tofu(alice_id);
    ASSERT_TRUE(swapped.ok) << swapped.error;
    EXPECT_EQ(swapped.value->tofu_status, GpgTofuStatus::ChangedWarning);
    EXPECT_TRUE(swapped.value->tofu_changed_warning);

    StructuredMessageContent signed_msg;
    signed_msg.body = "hello";
    signed_msg.gpg_signature = GpgSignature{fpr2, "-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n"};
    const auto ver = bob.verify_message_gpg_signature(alice_id, signed_msg);
    ASSERT_TRUE(ver.ok);
    EXPECT_FALSE(ver.value->valid);
    EXPECT_TRUE(ver.value->tofu_changed_warning);
  }

  // Assertion 3a: User explicitly confirms F2 -> tofu_status == Trusted.
  {
    ASSERT_TRUE(bob.confirm_peer_gpg_fingerprint(alice_id, fpr2).ok);
    const auto confirmed = bob.check_peer_gpg_tofu(alice_id);
    ASSERT_TRUE(confirmed.ok);
    EXPECT_EQ(confirmed.value->tofu_status, GpgTofuStatus::Trusted);
    EXPECT_FALSE(confirmed.value->tofu_changed_warning);
  }

  // Assertion 3b (when real gpg binary is available): Alice rotates F2 -> F3 with valid old-key
  // handover signature -> Bob automatically trusts F3 with handover_verified == true.
  if (have_gpg) {
    const auto beg = srv.auth_svc.begin_gpg_key_bind(alice_id, "AlicePass#1234", "", now_utc_ms());
    ASSERT_TRUE(beg.ok()) << beg.status.message;
    const auto pop_sig = GpgDetachedSigner::sign_detached(
        beg.value->challenge_text, key3.fingerprint, key3.gnupghome.string());
    ASSERT_TRUE(pop_sig.ok) << pop_sig.diagnostic;
    const std::string handover_stmt =
        GpgDetachedSigner::canonical_gpg_handover_text(alice_id, key2.fingerprint, key3.fingerprint);
    const auto handover_sig = GpgDetachedSigner::sign_detached(
        handover_stmt, key2.fingerprint, key2.gnupghome.string());
    ASSERT_TRUE(handover_sig.ok) << handover_sig.diagnostic;

    const auto committed = srv.auth_svc.commit_gpg_key_bind(
        alice_id, key3.fingerprint, key3.armored_pubkey, pop_sig.armored_signature,
        now_utc_ms() + 50, handover_sig.armored_signature);
    ASSERT_TRUE(committed.ok()) << committed.status.message;

    const auto rotated = bob.check_peer_gpg_tofu(alice_id);
    ASSERT_TRUE(rotated.ok) << rotated.error;
    EXPECT_EQ(rotated.value->tofu_status, GpgTofuStatus::Trusted);
    EXPECT_FALSE(rotated.value->tofu_changed_warning);
    EXPECT_TRUE(rotated.value->handover_verified);
    EXPECT_EQ(rotated.value->pinned_fingerprint, key3.fingerprint);
  }

  bob.disconnect();
}

// ============================================================================
// 4. KEY-2: Ghost-Device Injection Exclusion + Device Cross-Signature Endorsement
// ============================================================================

TEST(Batch4Key2Test, ExcludesServerInjectedGhostDeviceAndAcceptsEndorsedOrConfirmedDevice) {
  LiveBatch4Server srv("key2");
  const std::string alice_id = srv.seed_user("alice", "AlicePass#1234");
  const std::string bob_id = srv.seed_user("bob", "BobPass#1234");
  const auto bob_vault = srv.tmp.path / "bob_key2.tkv1";

  ClientAppEngine alice1(srv.make_client_cfg());
  ASSERT_TRUE(alice1.connect().ok);
  const auto a1_auth = alice1.login("alice", "AlicePass#1234", "", "alice-d1");
  ASSERT_TRUE(a1_auth.ok);
  const std::string alice_d1 = a1_auth.value->device_id;

  // Bob establishes first-use TOFU pin for Alice's device set ({d1}) and persists Vault.
  {
    ClientAppEngine bob_init(srv.make_client_cfg());
    ASSERT_TRUE(bob_init.connect().ok);
    ASSERT_TRUE(bob_init.login("bob", "BobPass#1234", "", "bob-d1").ok);
    const auto dir0 = bob_init.lookup_user_devices(alice_id);
    ASSERT_TRUE(dir0.ok);
    EXPECT_FALSE(dir0.value->unknown_new_device_warning);
    ASSERT_EQ(dir0.value->devices.size(), 1U);
    EXPECT_TRUE(dir0.value->devices[0].trusted);
    ASSERT_TRUE(bob_init.save_vault(bob_vault, "bob-key2-pw").ok);
    bob_init.disconnect();
  }

  // Malicious server silently injects ghost device `d_evil` into Alice's account.
  const std::string d_evil = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const auto evil_sign = Ed25519KeyPair::generate();
  const auto evil_dh = X25519KeyPair::generate();
  {
    DeviceRecord ghost;
    ghost.device_id = d_evil;
    ghost.user_id = alice_id;
    ghost.device_name = "server-injected-ghost";
    ghost.sign_ed25519_pub = evil_sign.public_key;
    ghost.dh_x25519_pub = evil_dh.public_key;
    ghost.last_seen_ms = now_utc_ms();
    ghost.created_at_ms = now_utc_ms();
    ASSERT_TRUE(srv.store.register_device(ghost).ok());
  }

  // Assertion 1: Reopened Bob detects `d_evil` (unknown_new_device_warning == true) and
  // strictly excludes `d_evil` when sealing K_epoch for Alice (sealed_for(d_evil) == false).
  ClientAppEngine bob(srv.make_client_cfg());
  ASSERT_TRUE(bob.load_vault(bob_vault, "bob-key2-pw").ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(bob.login("bob", "BobPass#1234", "", "bob-d1").ok);
  {
    const auto dir1 = bob.lookup_user_devices(alice_id);
    ASSERT_TRUE(dir1.ok);
    EXPECT_TRUE(dir1.value->unknown_new_device_warning);
    EXPECT_TRUE(bob.has_unknown_peer_device_warning(alice_id));
    EXPECT_TRUE(bob.snapshot().unknown_new_device_warning);
    ASSERT_EQ(dir1.value->untrusted_device_ids.size(), 1U);
    EXPECT_EQ(dir1.value->untrusted_device_ids[0], d_evil);

    const auto chat1 = bob.create_chat("group", "Ghost Shield Room", {alice_id});
    ASSERT_TRUE(chat1.ok) << chat1.error;

    const auto member = srv.store.find_chat_member(*chat1.value, alice_id);
    ASSERT_TRUE(member.ok());
    const auto decoded =
        EpochKeyDistributor::decode_device_key_bundle(member.value->wrapped_epoch_key_for_devices);
    ASSERT_TRUE(decoded.has_value());
    bool sealed_for_d1 = false;
    bool sealed_for_evil = false;
    for (const auto& slot : *decoded) {
      if (slot.device_id == alice_d1) sealed_for_d1 = true;
      if (slot.device_id == d_evil) sealed_for_evil = true;
    }
    EXPECT_TRUE(sealed_for_d1);
    EXPECT_FALSE(sealed_for_evil);
  }

  // Assertion 2a: Alice's legitimate 2nd device `d2` enrolls and is cross-signed by `d1`
  // -> Bob automatically trusts `d2` and seals for `d2`, while STILL excluding `d_evil`.
  ClientAppEngine alice2(srv.make_client_cfg());
  ASSERT_TRUE(alice2.connect().ok);
  const auto a2_auth = alice2.login("alice", "AlicePass#1234", "", "alice-d2");
  ASSERT_TRUE(a2_auth.ok);
  const std::string alice_d2 = a2_auth.value->device_id;

  {
    const auto own_devs = alice1.lookup_user_devices(alice_id);
    ASSERT_TRUE(own_devs.ok);
    std::array<uint8_t, 32> d2_sign{};
    std::array<uint8_t, 32> d2_dh{};
    bool found_d2 = false;
    for (const auto& d : own_devs.value->devices) {
      if (d.device_id == alice_d2) {
        d2_sign = d.sign_ed25519_pub;
        d2_dh = d.dh_x25519_pub;
        found_d2 = true;
      }
    }
    ASSERT_TRUE(found_d2);
    ASSERT_TRUE(alice1.endorse_own_device(alice_d2, d2_sign, d2_dh).ok);

    const auto chat2 = bob.create_chat("group", "Endorsed Device Room", {alice_id});
    ASSERT_TRUE(chat2.ok) << chat2.error;
    const auto member = srv.store.find_chat_member(*chat2.value, alice_id);
    ASSERT_TRUE(member.ok());
    const auto decoded =
        EpochKeyDistributor::decode_device_key_bundle(member.value->wrapped_epoch_key_for_devices);
    ASSERT_TRUE(decoded.has_value());
    bool sealed_d1 = false;
    bool sealed_d2 = false;
    bool sealed_evil = false;
    for (const auto& slot : *decoded) {
      if (slot.device_id == alice_d1) sealed_d1 = true;
      if (slot.device_id == alice_d2) sealed_d2 = true;
      if (slot.device_id == d_evil) sealed_evil = true;
    }
    EXPECT_TRUE(sealed_d1);
    EXPECT_TRUE(sealed_d2);
    EXPECT_FALSE(sealed_evil);
  }

  // Assertion 2b: After Bob explicitly trusts `d_evil`, sealing includes `d_evil`.
  {
    ASSERT_TRUE(bob.trust_peer_device(alice_id, d_evil, evil_sign.public_key, evil_dh.public_key).ok);
    EXPECT_FALSE(bob.has_unknown_peer_device_warning(alice_id));

    const auto chat3 = bob.create_chat("group", "Explicit Trust Room", {alice_id});
    ASSERT_TRUE(chat3.ok) << chat3.error;
    const auto member = srv.store.find_chat_member(*chat3.value, alice_id);
    ASSERT_TRUE(member.ok());
    const auto decoded =
        EpochKeyDistributor::decode_device_key_bundle(member.value->wrapped_epoch_key_for_devices);
    ASSERT_TRUE(decoded.has_value());
    bool sealed_evil = false;
    for (const auto& slot : *decoded) {
      if (slot.device_id == d_evil) sealed_evil = true;
    }
    EXPECT_TRUE(sealed_evil);
  }

  // Assertion 3 (KEY-2 zombie root key closure): Registered user with enrolled devices cannot
  // bypass device auth by submitting an empty sender_device_id.
  {
    TrackAMessageRecord zombie_msg;
    zombie_msg.chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    zombie_msg.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    zombie_msg.sender_id = alice_id;
    zombie_msg.sender_device_id = "";
    zombie_msg.epoch = 1;
    zombie_msg.created_at_ms = now_utc_ms();
    // Create a chat where alice is a member so check reaches signature/device stage.
    const auto zchat = alice1.create_chat("group", "Zombie Check", {bob_id});
    ASSERT_TRUE(zchat.ok);
    zombie_msg.chat_id = *zchat.value;
    const auto zres = srv.track_a.send_message(zombie_msg, now_utc_ms());
    EXPECT_FALSE(zres.ok());
    EXPECT_EQ(zres.status.code, ProtocolErrorCode::DeviceRevoked);
  }

  bob.disconnect();
  alice2.disconnect();
  alice1.disconnect();
}

// ============================================================================
// 5. KEY-3: Same-Account New Device E2EE Historical K_epoch Migration
// ============================================================================

TEST(Batch4Key3Test, SameAccountNewDeviceDecryptsHistoricalEpochsWithZeroServerPlaintextKey) {
  LiveBatch4Server srv("key3");
  const std::string alice_id = srv.seed_user("alice", "AlicePass#1234");
  const std::string bob_id = srv.seed_user("bob", "BobPass#1234");
  const std::string charlie_id = srv.seed_user("charlie", "CharliePass#1234");

  ClientAppEngine alice1(srv.make_client_cfg());
  ClientAppEngine bob(srv.make_client_cfg());
  ClientAppEngine charlie(srv.make_client_cfg());
  ASSERT_TRUE(alice1.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(charlie.connect().ok);
  ASSERT_TRUE(alice1.login("alice", "AlicePass#1234", "", "alice-d1").ok);
  ASSERT_TRUE(bob.login("bob", "BobPass#1234", "", "bob-d1").ok);
  ASSERT_TRUE(charlie.login("charlie", "CharliePass#1234", "", "charlie-d1").ok);

  // Create group at epoch = 1 and send M1.
  const auto chat = alice1.create_chat("group", "Historical Sync Group", {bob_id, charlie_id});
  ASSERT_TRUE(chat.ok) << chat.error;
  const std::string chat_id = *chat.value;

  StructuredMessageContent m1;
  m1.body = "Epoch-1 Secret History M1";
  const auto s1 = alice1.send_track_a_message(chat_id, m1);
  ASSERT_TRUE(s1.ok) << s1.error;

  // Rotate to epoch = 2 (kick charlie) and send M2.
  ASSERT_TRUE(alice1.kick_member(chat_id, charlie_id).ok);
  StructuredMessageContent m2;
  m2.body = "Epoch-2 Current History M2";
  const auto s2 = alice1.send_track_a_message(chat_id, m2);
  ASSERT_TRUE(s2.ok) << s2.error;

  // Extract plaintext K_epoch(1) and K_epoch(2) via alice1's local vault ONLY to prove zero
  // plaintext bytes ever appear in the E2EE wire bundle!
  const auto a1_vault_path = srv.tmp.path / "a1_inspect.tkv1";
  ASSERT_TRUE(alice1.save_vault(a1_vault_path, "inspect-pw").ok);
  const auto a1_vault = EncryptedLocalVault::load_from_file(a1_vault_path, "inspect-pw");
  ASSERT_TRUE(a1_vault.has_value());
  std::array<uint8_t, 32> k_epoch_1{};
  std::array<uint8_t, 32> k_epoch_2{};
  bool got_k1 = false;
  bool got_k2 = false;
  for (const auto& c : a1_vault->track_a_chats) {
    if (c.chat_id == chat_id && c.epoch == 2U) {
      k_epoch_2 = c.epoch_key;
      got_k2 = true;
    }
  }
  for (const auto& h : a1_vault->historical_epoch_keys) {
    if (h.chat_id == chat_id && h.epoch == 1U) {
      k_epoch_1 = h.epoch_key;
      got_k1 = true;
    }
  }
  ASSERT_TRUE(got_k1);
  ASSERT_TRUE(got_k2);

  // Enroll Alice's brand-new device `d2` (holds zero historical or current epoch keys).
  ClientAppEngine alice2(srv.make_client_cfg());
  ASSERT_TRUE(alice2.connect().ok);
  const auto a2_auth = alice2.login("alice", "AlicePass#1234", "", "alice-d2");
  ASSERT_TRUE(a2_auth.ok) << a2_auth.error;
  const std::string alice_d2 = a2_auth.value->device_id;

  // Verify zero plaintext key bytes in exported "TKS1" wire bundle (Assertion 2).
  {
    const auto dir = alice1.lookup_user_devices(alice_id);
    ASSERT_TRUE(dir.ok);
    std::array<uint8_t, 32> d2_dh{};
    for (const auto& d : dir.value->devices) {
      if (d.device_id == alice_d2) d2_dh = d.dh_x25519_pub;
    }
    const auto bundle = alice1.export_historical_epoch_keys_for_device(alice_d2, d2_dh);
    ASSERT_TRUE(bundle.ok) << bundle.error;
    const bool server_saw_plaintext_key =
        contains_subsequence(*bundle.value, k_epoch_1) ||
        contains_subsequence(*bundle.value, k_epoch_2);
    EXPECT_FALSE(server_saw_plaintext_key);

    // Tampered bundle must fail verification/decryption.
    auto tampered = *bundle.value;
    tampered.back() ^= 0x01U;
    std::array<uint8_t, 32> d1_sign{};
    for (const auto& d : dir.value->devices) {
      if (d.device_id == alice1.snapshot().device_id) d1_sign = d.sign_ed25519_pub;
    }
    EXPECT_FALSE(alice2.import_historical_epoch_keys_bundle(tampered, d1_sign).ok);
  }

  // Relay live over TLS via ControlSyncHistoricalKeys (server relays blindly).
  const auto sent = alice1.send_historical_epoch_keys_to_own_device(alice_d2);
  ASSERT_TRUE(sent.ok) << sent.error;
  EXPECT_GE(*sent.value, 2U);

  // Assertion 1: Alice's new device `d2` syncs and decrypts BOTH M1 (epoch=1) AND M2 (epoch=2).
  ASSERT_TRUE(wait_until([&]() {
    (void)alice2.process_pending_historical_key_bundles();
    return alice2.count_local_epoch_keys(chat_id) >= 2U;
  }));
  const auto page = alice2.sync_chat_latest(chat_id, 50, /*enforce_auto_sync_window=*/false);
  ASSERT_TRUE(page.ok) << page.error;
  bool decrypted_m1 = false;
  bool decrypted_m2 = false;
  for (const auto& item : page.value->items) {
    if (item.epoch == 1U && item.decrypted_ok && item.content.body == "Epoch-1 Secret History M1") {
      decrypted_m1 = true;
    }
    if (item.epoch == 2U && item.decrypted_ok && item.content.body == "Epoch-2 Current History M2") {
      decrypted_m2 = true;
    }
  }
  EXPECT_TRUE(decrypted_m1);
  EXPECT_TRUE(decrypted_m2);

  // Cross-account boundary: Bob cannot relay ControlSyncHistoricalKeys to Alice's d2.
  const auto cross_err = bob.send_historical_epoch_keys_to_own_device(alice_d2);
  EXPECT_FALSE(cross_err.ok);

  alice2.disconnect();
  charlie.disconnect();
  bob.disconnect();
  alice1.disconnect();
}

// ============================================================================
// 6. KEY-6: Dual/Multi TLS SPKI Pinning (Primary + Backup Pin Rotation)
// ============================================================================

TEST(Batch4Key6Test, DualSpkiPinningAllowsPrimaryAndBackupAndRejectsRogue) {
  ScopedTempDir tmp("key6");
  EphemeralTestCa ca;
  ASSERT_TRUE(ca.init(tmp.path));

  IssuedLeafCert cert_primary, cert_backup, cert_rogue;
  ASSERT_TRUE(ca.issue_server_leaf(tmp.path, "primary", cert_primary));
  ASSERT_TRUE(ca.issue_server_leaf(tmp.path, "backup", cert_backup));
  ASSERT_TRUE(ca.issue_server_leaf(tmp.path, "rogue", cert_rogue));
  ASSERT_NE(cert_primary.spki_sha256_hex, cert_backup.spki_sha256_hex);
  ASSERT_NE(cert_primary.spki_sha256_hex, cert_rogue.spki_sha256_hex);
  ASSERT_NE(cert_backup.spki_sha256_hex, cert_rogue.spki_sha256_hex);

  // Verify ClientRuntimeConfig TOML round-trip of multi-SPKI pins.
  {
    ClientRuntimeConfig cfg;
    cfg.server_host = "127.0.0.1";
    cfg.server_port = 7443;
    cfg.pinned_server_spki_sha256s = {cert_primary.spki_sha256_hex, cert_backup.spki_sha256_hex};
    const std::string toml = ClientRuntimeConfigLoader::serialize_to_toml(cfg);
    ClientRuntimeConfig parsed;
    std::string err;
    ASSERT_TRUE(ClientRuntimeConfigLoader::load_from_string(toml, parsed, &err)) << err;
    ASSERT_EQ(parsed.pinned_server_spki_sha256s.size(), 2U);
    EXPECT_EQ(parsed.pinned_server_spki_sha256s[0], cert_primary.spki_sha256_hex);
    EXPECT_EQ(parsed.pinned_server_spki_sha256s[1], cert_backup.spki_sha256_hex);
  }

  auto test_connect_with_cert = [&](const IssuedLeafCert& active_leaf) -> bool {
    SqliteTrackAStore store(":memory:");
    EXPECT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());
    AuthenticationService auth_svc(store);
    TrackAChatService track_a(store, Ed25519KeyPair::generate());
    RamOnlyFrameForwarder track_b;
    TrackIsolationRouter router(track_a, track_b, nullptr);
    router.set_auth_service(&auth_svc);
    asio::io_context io;
    TlsGatewayConfig gw_cfg;
    gw_cfg.bind_address = "127.0.0.1";
    gw_cfg.port = 0;
    gw_cfg.cert_chain_pem_path = active_leaf.cert_pem.string();
    gw_cfg.private_key_pem_path = active_leaf.key_pem.string();
    TlsFrameGateway gateway(io, gw_cfg, store, auth_svc, track_a, track_b, router);
    gateway.start();
    const uint16_t port = gateway.bound_port();
    std::thread th([&]() { io.run(); });

    TlsClientConfig tls_cfg;
    tls_cfg.ca_bundle_pem_path = ca.ca_cert_pem.string();
    tls_cfg.verify_peer = true;
    tls_cfg.pinned_server_spki_sha256s = {cert_primary.spki_sha256_hex, cert_backup.spki_sha256_hex};
    TlsBinaryClient cli(tls_cfg);
    std::string conn_err;
    const bool ok = cli.connect("127.0.0.1", port, &conn_err);
    const bool still_connected = cli.is_connected();
    cli.close();

    gateway.stop();
    io.stop();
    if (th.joinable()) th.join();
    return ok && still_connected;
  };

  // Assertion 1: Server presenting pin_primary connects == true.
  EXPECT_TRUE(test_connect_with_cert(cert_primary));
  // Assertion 2: Server smoothly rotates to pin_backup -> connects == true.
  EXPECT_TRUE(test_connect_with_cert(cert_backup));
  // Assertion 3: Server presenting rogue cert outside pin set -> connects == false.
  EXPECT_FALSE(test_connect_with_cert(cert_rogue));
}

// ============================================================================
// 7. BD-9: Client Local Vault & Search Index Cleanup on Leave/Kick vs Archive
// ============================================================================

TEST(Batch4Bd9Test, PurgesLocalCacheDraftsAndKeysOnLeaveOrKickButRetainsReadOnlyOnArchive) {
  LiveBatch4Server srv("bd9");
  const std::string alice_id = srv.seed_user("alice", "AlicePass#1234");
  const std::string bob_id = srv.seed_user("bob", "BobPass#1234");
  const std::string charlie_id = srv.seed_user("charlie", "CharliePass#1234");
  const auto bob_vault_path = srv.tmp.path / "bob_bd9.tkv1";

  ClientAppEngine alice(srv.make_client_cfg());
  ClientAppEngine bob(srv.make_client_cfg());
  ClientAppEngine charlie(srv.make_client_cfg());
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(charlie.connect().ok);
  ASSERT_TRUE(alice.login("alice", "AlicePass#1234", "", "alice-d1").ok);
  ASSERT_TRUE(bob.login("bob", "BobPass#1234", "", "bob-d1").ok);
  ASSERT_TRUE(charlie.login("charlie", "CharliePass#1234", "", "charlie-d1").ok);

  const auto chat = alice.create_chat("group", "BD9 Lifecycle Group", {bob_id, charlie_id});
  ASSERT_TRUE(chat.ok) << chat.error;
  const std::string chat_id = *chat.value;

  ASSERT_TRUE(bob.refresh_chats().ok);
  ASSERT_TRUE(charlie.refresh_chats().ok);

  StructuredMessageContent msg;
  msg.body = "searchable bd9 alpha keyword";
  ASSERT_TRUE(alice.send_track_a_message(chat_id, msg).ok);
  ASSERT_TRUE(bob.sync_chat_latest(chat_id, 50, false).ok);
  ASSERT_TRUE(charlie.sync_chat_latest(chat_id, 50, false).ok);
  ASSERT_TRUE(bob.set_draft(chat_id, "bob unsent draft"));
  ASSERT_TRUE(charlie.set_draft(chat_id, "charlie unsent draft"));
  ASSERT_GT(bob.search_local_messages("bd9 alpha", chat_id).size(), 0U);
  ASSERT_GT(charlie.search_local_messages("bd9 alpha", chat_id).size(), 0U);
  ASSERT_GT(bob.count_local_epoch_keys(chat_id), 0U);
  ASSERT_GT(charlie.count_local_epoch_keys(chat_id), 0U);

  // Assertion 1a (Voluntary leave): Bob leaves -> search index, draft, and vault K_epoch == 0.
  ASSERT_TRUE(bob.leave_chat(chat_id).ok);
  EXPECT_EQ(bob.get_chat_messages(chat_id).size(), 0U);
  EXPECT_EQ(bob.search_local_messages("bd9 alpha", chat_id).size(), 0U);
  EXPECT_TRUE(bob.get_draft(chat_id).empty());
  EXPECT_EQ(bob.count_local_epoch_keys(chat_id), 0U);

  ASSERT_TRUE(bob.save_vault(bob_vault_path, "bob-bd9-pw").ok);
  const auto bob_vault = EncryptedLocalVault::load_from_file(bob_vault_path, "bob-bd9-pw");
  ASSERT_TRUE(bob_vault.has_value());
  for (const auto& d : bob_vault->chat_drafts) EXPECT_NE(d.chat_id, chat_id);
  for (const auto& c : bob_vault->track_a_chats) EXPECT_NE(c.chat_id, chat_id);
  for (const auto& h : bob_vault->historical_epoch_keys) EXPECT_NE(h.chat_id, chat_id);

  // Assertion 1b (Kicked): Owner Alice kicks online Charlie -> push purges Charlie's local state.
  // First refresh Alice (leave_chat rotated epoch/flagged needs_epoch_rotation on private group).
  ASSERT_TRUE(alice.refresh_chats().ok);
  ASSERT_TRUE(alice.kick_member(chat_id, charlie_id).ok);
  ASSERT_TRUE(wait_until([&]() {
    return charlie.get_chat_messages(chat_id).empty() && charlie.get_draft(chat_id).empty() &&
           charlie.count_local_epoch_keys(chat_id) == 0U;
  }));
  EXPECT_EQ(charlie.search_local_messages("bd9 alpha", chat_id).size(), 0U);
  EXPECT_EQ(charlie.count_local_epoch_keys(chat_id), 0U);

  // Assertion 2 (Archived / soft-delete): Create a fresh chat with Alice & Bob, cache messages,
  // archive it -> is_archived == true, send & upload == Forbidden, search_index & K_epoch retained!
  const auto arch_chat = alice.create_chat("group", "BD9 Archive Room", {bob_id});
  ASSERT_TRUE(arch_chat.ok) << arch_chat.error;
  const std::string arch_id = *arch_chat.value;
  ASSERT_TRUE(bob.refresh_chats().ok);

  StructuredMessageContent amsg;
  amsg.body = "archived read-only searchable record";
  ASSERT_TRUE(alice.send_track_a_message(arch_id, amsg).ok);
  ASSERT_TRUE(bob.sync_chat_latest(arch_id, 50, false).ok);
  ASSERT_GT(bob.search_local_messages("searchable record", arch_id).size(), 0U);

  ASSERT_TRUE(alice.archive_chat(arch_id, true).ok);
  ASSERT_TRUE(wait_until([&]() {
    const auto snap = bob.snapshot();
    for (const auto& c : snap.chats) {
      if (c.chat_id == arch_id && c.is_archived) return true;
    }
    return false;
  }));

  // Verify Bob's UI snapshot shows is_archived == true, send & upload return Forbidden,
  // and local search index + K_epoch remain strictly > 0.
  bool bob_sees_archived = false;
  for (const auto& c : bob.snapshot().chats) {
    if (c.chat_id == arch_id) bob_sees_archived = c.is_archived;
  }
  EXPECT_TRUE(bob_sees_archived);

  StructuredMessageContent blocked_send;
  blocked_send.body = "should not send to archived chat";
  const auto send_arch = bob.send_track_a_message(arch_id, blocked_send);
  EXPECT_FALSE(send_arch.ok);
  EXPECT_EQ(send_arch.code, ProtocolErrorCode::Forbidden);

  const std::vector<uint8_t> dummy_file = {1, 2, 3, 4};
  const auto up_arch = bob.upload_track_a_media(arch_id, dummy_file, "file.bin");
  EXPECT_FALSE(up_arch.ok);
  EXPECT_EQ(up_arch.code, ProtocolErrorCode::Forbidden);

  EXPECT_GT(bob.search_local_messages("searchable record", arch_id).size(), 0U);
  EXPECT_GT(bob.get_chat_messages(arch_id).size(), 0U);
  EXPECT_GT(bob.count_local_epoch_keys(arch_id), 0U);

  charlie.disconnect();
  bob.disconnect();
  alice.disconnect();
}

}  // namespace
