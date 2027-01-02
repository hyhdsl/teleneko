/**
 * @file batch3_totp_gpg_session_crypto_tests.cpp
 * @brief Strict boolean (PASS/FAIL) verification suite for Batch 3 hardening items:
 *        TOTP-1, TOTP-2, TOTP-3, TOTP-4, TOTP-5,
 *        GPG-1, GPG-2, GPG-3, GPG-5,
 *        BD-1, BD-3, BD-4, ST-6, and KEY-4.
 */

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <asio.hpp>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "cli_admin_commands.hpp"
#include "control_frames.pb.h"
#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/checkpoint_key_rotation.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/encrypted_announcement.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/gpg_detached_signer.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"
#include "track_a_frames.pb.h"

namespace {

using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::api;
using namespace teleneko::client::config;
using namespace teleneko::client::network;
using namespace teleneko::client::session;
using namespace teleneko::client::state;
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

std::string bytes_to_hex(std::span<const uint8_t> bytes) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint8_t b : bytes) {
    oss << std::setw(2) << static_cast<unsigned int>(b);
  }
  return oss.str();
}

void write_hex_key_file(const std::filesystem::path& p, const std::array<uint8_t, 32>& key) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ofs << bytes_to_hex(key) << "\n";
  ofs.flush();
}

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const std::string& tag) {
    static std::atomic<uint64_t> seq{0};
    path = std::filesystem::temp_directory_path() /
           ("teleneko_b3_" + tag + "_" + std::to_string(now_utc_ms()) + "_" +
            std::to_string(seq.fetch_add(1)));
    std::filesystem::create_directories(path);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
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
                             reinterpret_cast<const unsigned char*>("teleneko-b3-ca"),
                             -1, -1, 0);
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
                             reinterpret_cast<const unsigned char*>("127.0.0.1"),
                             -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  add_ext(srv_cert, ca_cert, NID_ext_key_usage, "serverAuth");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "server.pem";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* c) -> bool {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pkey = [](const std::filesystem::path& p, EVP_PKEY* k) -> bool {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    return ok;
  };

  const bool ok = write_x509(out.ca_cert_pem, ca_cert) &&
                  write_x509(out.server_cert_pem, srv_cert) &&
                  write_pkey(out.server_key_pem, srv_key);
  X509_free(srv_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
  return ok;
}

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = std::chrono::milliseconds(3000)) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  return pred();
}

struct RawHttpReply {
  int status_code = 0;
  nlohmann::json json_body;
};

RawHttpReply send_http_request(uint16_t port, const std::string& raw_request) {
  asio::io_context ioc;
  asio::ip::tcp::socket sock(ioc);
  sock.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  asio::write(sock, asio::buffer(raw_request));

  std::string response;
  asio::error_code ec;
  char buf[4096];
  while (true) {
    const size_t n = sock.read_some(asio::buffer(buf), ec);
    if (n > 0) response.append(buf, n);
    if (ec) break;
  }

  RawHttpReply out;
  const size_t sp1 = response.find(' ');
  const size_t sp2 = (sp1 != std::string::npos) ? response.find(' ', sp1 + 1) : std::string::npos;
  if (sp1 != std::string::npos && sp2 != std::string::npos) {
    out.status_code = std::stoi(response.substr(sp1 + 1, sp2 - sp1 - 1));
  }
  const size_t sep = response.find("\r\n\r\n");
  if (sep != std::string::npos) {
    const std::string body = response.substr(sep + 4);
    if (!body.empty()) {
      out.json_body = nlohmann::json::parse(body);
    }
  }
  return out;
}

struct LiveBatch3Server {
  ScopedTempDir tmp;
  EphemeralTestPki pki;
  SqliteTrackAStore store;
  AuthenticationService auth_svc;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas;
  TrackIsolationRouter router;
  ReviewHttpApi review_api;
  McpServerAdapter mcp_adapter;
  std::unique_ptr<asio::io_context> io;
  std::unique_ptr<TlsFrameGateway> gateway;
  std::unique_ptr<ControlPlaneHttpServer> http_srv;
  std::thread th;
  uint16_t tls_port = 0;
  uint16_t http_port = 0;

  explicit LiveBatch3Server(const std::string& tag,
                            const std::string& admin_token = "batch3-admin-token")
      : tmp(tag),
        store((tmp.path / "track_a.db").string()),
        auth_svc(store),
        track_a(store, Ed25519KeyPair::generate()),
        cas(tmp.path / "media", store),
        router(track_a, track_b, &cas),
        review_api(store, track_a),
        mcp_adapter(store, track_a),
        io(std::make_unique<asio::io_context>()) {
    EXPECT_TRUE(generate_ephemeral_pki(tmp.path, pki));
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
    gw_cfg.cert_chain_pem_path = pki.server_cert_pem.string();
    gw_cfg.private_key_pem_path = pki.server_key_pem.string();
    gateway = std::make_unique<TlsFrameGateway>(
        *io, gw_cfg, store, auth_svc, track_a, track_b, router);
    gateway->start();
    tls_port = gateway->bound_port();

    ControlPlaneHttpConfig http_cfg;
    http_cfg.bind_address = "127.0.0.1";
    http_cfg.port = 0;
    http_cfg.admin_bearer_token = admin_token;
    http_cfg.session_invalidate_callback =
        [this](std::string_view uid, std::string_view did) -> size_t {
      return gateway->invalidate_sessions(uid, did);
    };
    http_srv = std::make_unique<ControlPlaneHttpServer>(*io, http_cfg, review_api, mcp_adapter);
    http_srv->start();
    http_port = http_srv->bound_port();

    th = std::thread([this]() { io->run(); });
  }

  ~LiveBatch3Server() {
    if (http_srv) http_srv->stop();
    if (gateway) gateway->stop();
    if (io) io->stop();
    if (th.joinable()) th.join();
  }

  std::string seed_user(const std::string& uname, const std::string& pw) {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_utc_ms();
    EXPECT_TRUE(store.create_user(u).ok());
    return u.user_id;
  }

  ClientRuntimeConfig make_client_cfg() const {
    ClientRuntimeConfig c;
    c.server_host = "127.0.0.1";
    c.server_port = tls_port;
    c.ca_bundle_pem_path = pki.ca_cert_pem.string();
    c.verify_peer = true;
    c.heartbeat_interval_sec = 0;
    c.auto_reconnect = false;
    c.auto_sync_window_days = 7;
    c.page_size = 50;
    return c;
  }
};

struct EphemeralGpgKey {
  std::string fingerprint;
  std::string armored_pubkey;
};

bool generate_ephemeral_gpg_key(const std::filesystem::path& gnupghome,
                                const std::string& real_name,
                                const std::string& email,
                                EphemeralGpgKey& out) {
  const auto gpg = GpgDetachedSigner::resolve_safe_gpg_executable();
  if (!gpg.has_value()) return false;
  std::filesystem::create_directories(gnupghome);
#if !defined(_WIN32)
  std::error_code perm_ec;
  std::filesystem::permissions(
      gnupghome,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
          std::filesystem::perms::owner_exec,
      std::filesystem::perm_options::replace, perm_ec);
#endif

  const std::string batch_script =
      "Key-Type: eddsa\n"
      "Key-Curve: ed25519\n"
      "Name-Real: " +
      real_name +
      "\n"
      "Name-Email: " +
      email +
      "\n"
      "Expire-Date: 0\n"
      "%no-protection\n"
      "%commit\n";

  const auto gen = GpgDetachedSigner::run_executable_with_timeout(
      *gpg, {"--homedir", gnupghome.string(), "--batch", "--gen-key"}, batch_script, 20'000U);
  if (!gen.launched || gen.timed_out || gen.exit_code != 0) return false;

  const auto list = GpgDetachedSigner::run_executable_with_timeout(
      *gpg,
      {"--homedir", gnupghome.string(), "--batch", "--with-colons", "--fingerprint", "--list-keys",
       email},
      std::nullopt, 10'000U);
  if (!list.launched || list.timed_out || list.exit_code != 0) return false;

  const auto insp = GpgDetachedSigner::parse_colon_public_key_listing(list.stdout_text);
  if (!insp.ok || insp.primary_fingerprint.empty()) return false;

  const auto exp = GpgDetachedSigner::run_executable_with_timeout(
      *gpg,
      {"--homedir", gnupghome.string(), "--batch", "--armor", "--export", insp.primary_fingerprint},
      std::nullopt, 10'000U);
  if (!exp.launched || exp.timed_out || exp.exit_code != 0) return false;

  out.fingerprint = insp.primary_fingerprint;
  out.armored_pubkey = exp.stdout_text;
  return MessageContentCodec::is_valid_gpg_public_key_armored(out.armored_pubkey);
}

// ============================================================================
// TOTP-1 + TOTP-2: Two-step enroll, rotate, disable, and resume token revocation
// ============================================================================
TEST(Batch3HardeningTests, TOTP1_And_TOTP2_TwoStepEnrollRotateDisableAndResumeRevocation) {
  ScopedTempDir tmp("totp12");
  const auto db_path = tmp.path / "track_a.db";
  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  std::array<uint8_t, 32> kek{};
  const auto rand_kek = SecureByteBuffer::random(32);
  std::copy(rand_kek.span().begin(), rand_kek.span().end(), kek.begin());
  AuthenticationService auth(store, kek, /*require_totp_kek=*/true);

  const int64_t t0 = 1'780'000'000'000LL;  // exact multiple of 30s
  const auto inv = auth.issue_invite_token("u_admin", 1, 3600, "self-reg", t0);
  ASSERT_TRUE(inv.ok());

  const auto dev_sign = Ed25519KeyPair::generate();
  const auto dev_dh = X25519KeyPair::generate();
  const auto reg = auth.register_user_with_invite(
      inv.value->plaintext_token, "totp_alice", "StrongPass#2027", "alice-laptop",
      dev_sign.public_key, dev_dh.public_key, t0);
  ASSERT_TRUE(reg.ok());
  const std::string uid = reg.value->principal_id;
  const std::string did = reg.value->device_id;

  // Issue a pre-TOTP resume token that MUST be invalidated once TOTP is confirmed.
  const std::string resume_before_enable = auth.issue_resume_token(uid, did, t0);

  // Step 1 without Step 2 MUST NOT enable TOTP in DB.
  const auto begin1 =
      auth.begin_totp_setup(uid, "StrongPass#2027", "", "TelenekoTest", t0, 300'000LL);
  ASSERT_TRUE(begin1.ok());
  EXPECT_EQ(begin1.value->otpauth_uri.rfind("otpauth://totp/", 0), 0U);
  const auto secret1_opt = TotpAuthenticator::base32_decode(begin1.value->secret_base32);
  ASSERT_TRUE(secret1_opt.has_value());
  EXPECT_EQ(secret1_opt->size(), TotpAuthenticator::kDefaultSecretBytes);

  auto u_mid = store.find_user_by_id(uid);
  ASSERT_TRUE(u_mid.ok());
  EXPECT_FALSE(u_mid.value->totp_enabled);
  EXPECT_TRUE(u_mid.value->totp_secret_enc.empty());

  // Wrong 6-digit code MUST fail with TotpInvalid and leave DB untouched.
  const auto bad_confirm = auth.confirm_totp_setup(uid, "000000", t0);
  EXPECT_EQ(bad_confirm.status.code, ProtocolErrorCode::TotpInvalid);
  u_mid = store.find_user_by_id(uid);
  ASSERT_TRUE(u_mid.ok());
  EXPECT_FALSE(u_mid.value->totp_enabled);

  // Expired pending secret (> 5-minute TTL) MUST fail with Forbidden.
  const auto code1_late =
      TotpAuthenticator::generate_code(secret1_opt->span(), (t0 + 360'000LL) / 1000LL);
  ASSERT_TRUE(code1_late.has_value());
  const auto expired_confirm = auth.confirm_totp_setup(uid, *code1_late, t0 + 360'000LL);
  EXPECT_EQ(expired_confirm.status.code, ProtocolErrorCode::Forbidden);

  // Re-run Step 1 + valid Step 2 confirm.
  const auto begin1b =
      auth.begin_totp_setup(uid, "StrongPass#2027", "", "TelenekoTest", t0 + 60'000LL, 300'000LL);
  ASSERT_TRUE(begin1b.ok());
  const auto secret1b = TotpAuthenticator::base32_decode(begin1b.value->secret_base32);
  ASSERT_TRUE(secret1b.has_value());
  const auto code1b =
      TotpAuthenticator::generate_code(secret1b->span(), (t0 + 60'000LL) / 1000LL);
  ASSERT_TRUE(code1b.has_value());

  const auto confirm1 = auth.confirm_totp_setup(uid, *code1b, t0 + 60'000LL);
  ASSERT_TRUE(confirm1.ok());
  EXPECT_FALSE(confirm1.value->was_rotation);
  EXPECT_EQ(confirm1.value->recovery_codes.size(), 8U);

  // Old resume token MUST be rejected after enabling TOTP.
  const auto stale_resume =
      auth.authenticate_with_resume_token("totp_alice", did, resume_before_enable, t0 + 60'000LL);
  EXPECT_EQ(stale_resume.status.code, ProtocolErrorCode::AuthenticationFailed);

  // Password-only login MUST fail with TotpRequired; valid 6-digit login MUST succeed.
  EXPECT_EQ(auth.authenticate_user("totp_alice", "StrongPass#2027", "", did, "alice-laptop",
                                   dev_sign.public_key, dev_dh.public_key, t0 + 120'000LL)
                .status.code,
            ProtocolErrorCode::TotpRequired);
  const auto login1_code =
      TotpAuthenticator::generate_code(secret1b->span(), (t0 + 120'000LL) / 1000LL);
  ASSERT_TRUE(login1_code.has_value());
  ASSERT_TRUE(auth.authenticate_user("totp_alice", "StrongPass#2027", *login1_code, did,
                                     "alice-laptop", dev_sign.public_key, dev_dh.public_key,
                                     t0 + 120'000LL)
                  .ok());

  // Two-step rotation: Step 1 does NOT break old seed before Step 2.
  const int64_t t_rot = t0 + 240'000LL;
  const std::string resume_before_rot = auth.issue_resume_token(uid, did, t_rot);
  const auto rot_curr_code =
      TotpAuthenticator::generate_code(secret1b->span(), t_rot / 1000LL);
  ASSERT_TRUE(rot_curr_code.has_value());
  const auto begin_rot =
      auth.begin_totp_setup(uid, "StrongPass#2027", *rot_curr_code, "TelenekoTest", t_rot);
  ASSERT_TRUE(begin_rot.ok());
  const auto secret2 = TotpAuthenticator::base32_decode(begin_rot.value->secret_base32);
  ASSERT_TRUE(secret2.has_value());

  // Before Confirm: old seed still authenticates at next step.
  const int64_t t_pre_confirm = t_rot + 60'000LL;
  const auto old_code_still_ok =
      TotpAuthenticator::generate_code(secret1b->span(), t_pre_confirm / 1000LL);
  ASSERT_TRUE(old_code_still_ok.has_value());
  ASSERT_TRUE(auth.authenticate_user("totp_alice", "StrongPass#2027", *old_code_still_ok, did,
                                     "alice-laptop", dev_sign.public_key, dev_dh.public_key,
                                     t_pre_confirm)
                  .ok());

  // Confirm rotation -> old seed invalidated, new seed works, old resume token invalidated.
  const auto new_code_confirm =
      TotpAuthenticator::generate_code(secret2->span(), t_pre_confirm / 1000LL);
  ASSERT_TRUE(new_code_confirm.has_value());
  const auto confirm_rot = auth.confirm_totp_setup(uid, *new_code_confirm, t_pre_confirm);
  ASSERT_TRUE(confirm_rot.ok());
  EXPECT_TRUE(confirm_rot.value->was_rotation);
  EXPECT_EQ(confirm_rot.value->recovery_codes.size(), 8U);

  EXPECT_EQ(
      auth.authenticate_with_resume_token("totp_alice", did, resume_before_rot, t_pre_confirm)
          .status.code,
      ProtocolErrorCode::AuthenticationFailed);

  const int64_t t_post_rot = t_pre_confirm + 60'000LL;
  const auto old_code_now_bad =
      TotpAuthenticator::generate_code(secret1b->span(), t_post_rot / 1000LL);
  const auto new_code_now_ok =
      TotpAuthenticator::generate_code(secret2->span(), t_post_rot / 1000LL);
  ASSERT_TRUE(old_code_now_bad.has_value());
  ASSERT_TRUE(new_code_now_ok.has_value());
  EXPECT_EQ(auth.authenticate_user("totp_alice", "StrongPass#2027", *old_code_now_bad, did,
                                   "alice-laptop", dev_sign.public_key, dev_dh.public_key,
                                   t_post_rot)
                .status.code,
            ProtocolErrorCode::TotpInvalid);
  ASSERT_TRUE(auth.authenticate_user("totp_alice", "StrongPass#2027", *new_code_now_ok, did,
                                     "alice-laptop", dev_sign.public_key, dev_dh.public_key,
                                     t_post_rot)
                  .ok());

  // TOTP-2: Online disable_totp MUST zero all 4 columns and revoke resume tokens.
  const int64_t t_dis = t_post_rot + 60'000LL;
  const std::string resume_before_dis = auth.issue_resume_token(uid, did, t_dis);
  const auto dis_code = TotpAuthenticator::generate_code(secret2->span(), t_dis / 1000LL);
  ASSERT_TRUE(dis_code.has_value());
  ASSERT_TRUE(auth.disable_totp(uid, "StrongPass#2027", *dis_code, t_dis).ok());

  const auto u_disabled = store.find_user_by_id(uid);
  ASSERT_TRUE(u_disabled.ok());
  EXPECT_FALSE(u_disabled.value->totp_enabled);
  EXPECT_TRUE(u_disabled.value->totp_secret_enc.empty());
  EXPECT_EQ(u_disabled.value->totp_last_step, 0);
  EXPECT_EQ(u_disabled.value->recovery_codes_hash_json, "[]");
  EXPECT_EQ(
      auth.authenticate_with_resume_token("totp_alice", did, resume_before_dis, t_dis).status.code,
      ProtocolErrorCode::AuthenticationFailed);
  ASSERT_TRUE(auth.authenticate_user("totp_alice", "StrongPass#2027", "", did, "alice-laptop",
                                     dev_sign.public_key, dev_dh.public_key, t_dis + 1000LL)
                  .ok());

  // TOTP-2 CLI: Re-enable TOTP and disable via CLI `user totp-disable` -> zeroes fields + audit log.
  const int64_t t_re = t_dis + 120'000LL;
  const auto begin_re = auth.begin_totp_setup(uid, "StrongPass#2027", "", "TelenekoTest", t_re);
  ASSERT_TRUE(begin_re.ok());
  const auto secret_re = TotpAuthenticator::base32_decode(begin_re.value->secret_base32);
  ASSERT_TRUE(secret_re.has_value());
  const auto code_re = TotpAuthenticator::generate_code(secret_re->span(), t_re / 1000LL);
  ASSERT_TRUE(code_re.has_value());
  ASSERT_TRUE(auth.confirm_totp_setup(uid, *code_re, t_re).ok());

  teleneko::cli::UserTotpDisableOptions cli_dis_opts;
  cli_dis_opts.conn.sqlite_db_path = db_path;
  cli_dis_opts.user_id = uid;
  cli_dis_opts.operator_id = "op_alice";
  std::ostringstream cli_out;
  std::ostringstream cli_err;
  const auto rc = teleneko::cli::run_cmd_user_totp_disable(
      cli_dis_opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, cli_out,
      cli_err);
  EXPECT_EQ(rc, teleneko::cli::CliExitCode::Ok) << cli_err.str();

  const auto u_after_cli = store.find_user_by_id(uid);
  ASSERT_TRUE(u_after_cli.ok());
  EXPECT_FALSE(u_after_cli.value->totp_enabled);
  EXPECT_TRUE(u_after_cli.value->totp_secret_enc.empty());
  EXPECT_EQ(u_after_cli.value->totp_last_step, 0);
  EXPECT_EQ(u_after_cli.value->recovery_codes_hash_json, "[]");

  const auto logs = store.list_audit_logs(20);
  ASSERT_TRUE(logs.ok());
  bool found_cli_disable_audit = false;
  for (const auto& l : *logs.value) {
    if (l.action_type == "CLI_USER_TOTP_DISABLED" && l.target_entity_id == uid) {
      found_cli_disable_audit = true;
    }
  }
  EXPECT_TRUE(found_cli_disable_audit);
}

// ============================================================================
// TOTP-3: Mandatory KEK enforcement and transactional KEK rotation
// ============================================================================
TEST(Batch3HardeningTests, TOTP3_MandatoryKekEnforcementAndTransactionalRotation) {
  ScopedTempDir tmp("totp3");
  const auto db_path = tmp.path / "track_a.db";
  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  // 1. CLI `user create --enable-totp --require-totp-kek` without KEK file MUST fail closed.
  {
    teleneko::cli::UserCreateOptions opts;
    opts.conn.sqlite_db_path = db_path;
    opts.conn.require_totp_kek = true;
    opts.username = "kek_denied";
    opts.password = "StrongPass#2027";
    opts.enable_totp = true;
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_create(
        opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    EXPECT_NE(rc, teleneko::cli::CliExitCode::Ok);
  }

  // 2. AuthenticationService with require_totp_kek=true and no KEK MUST refuse begin_totp_setup.
  {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = "kek_online_denied";
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("StrongPass#2027");
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = now_utc_ms();
    ASSERT_TRUE(store.create_user(u).ok());

    AuthenticationService no_kek_auth(store, std::nullopt, /*require_totp_kek=*/true);
    const auto res =
        no_kek_auth.begin_totp_setup(u.user_id, "StrongPass#2027", "", "Teleneko", now_utc_ms());
    EXPECT_EQ(res.status.code, ProtocolErrorCode::Forbidden);
  }

  // 3. Create user with KEK1 -> verify TKT1 encryption + Base32/otpauth_uri output -> rotate to KEK2.
  std::array<uint8_t, 32> kek1{};
  std::array<uint8_t, 32> kek2{};
  std::array<uint8_t, 32> kek_wrong{};
  const auto r1 = SecureByteBuffer::random(32);
  const auto r2 = SecureByteBuffer::random(32);
  const auto r3 = SecureByteBuffer::random(32);
  std::copy(r1.span().begin(), r1.span().end(), kek1.begin());
  std::copy(r2.span().begin(), r2.span().end(), kek2.begin());
  std::copy(r3.span().begin(), r3.span().end(), kek_wrong.begin());

  const auto kek1_file = tmp.path / "kek1.key";
  const auto kek2_file = tmp.path / "kek2.key";
  const auto kek_wrong_file = tmp.path / "kek_wrong.key";
  write_hex_key_file(kek1_file, kek1);
  write_hex_key_file(kek2_file, kek2);
  write_hex_key_file(kek_wrong_file, kek_wrong);

  std::string created_uid;
  std::string base32_seed;
  {
    teleneko::cli::UserCreateOptions opts;
    opts.conn.sqlite_db_path = db_path;
    opts.conn.totp_kek_file = kek1_file;
    opts.conn.require_totp_kek = true;
    opts.username = "kek_bob";
    opts.password = "StrongPass#2027";
    opts.enable_totp = true;
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_create(
        opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    ASSERT_EQ(rc, teleneko::cli::CliExitCode::Ok) << err.str();
    const auto j = nlohmann::json::parse(out.str());
    created_uid = j.at("user_id").get<std::string>();
    base32_seed = j.at("totp_secret_base32").get<std::string>();
    EXPECT_EQ(j.at("otpauth_uri").get<std::string>().rfind("otpauth://totp/", 0), 0U);
  }

  const auto u_before = store.find_user_by_id(created_uid);
  ASSERT_TRUE(u_before.ok());
  EXPECT_TRUE(TotpAuthenticator::is_encrypted_totp_secret(u_before.value->totp_secret_enc));
  EXPECT_TRUE(
      TotpAuthenticator::decrypt_totp_secret(u_before.value->totp_secret_enc, kek1, created_uid)
          .has_value());

  // Rotate KEK1 -> KEK2 via CLI.
  {
    teleneko::cli::UserTotpRotateKekOptions rot_opts;
    rot_opts.conn.sqlite_db_path = db_path;
    rot_opts.old_kek_file = kek1_file;
    rot_opts.new_kek_file = kek2_file;
    rot_opts.operator_id = "op_kek";
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_totp_rotate_kek(
        rot_opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    ASSERT_EQ(rc, teleneko::cli::CliExitCode::Ok) << err.str();
  }

  const auto u_after = store.find_user_by_id(created_uid);
  ASSERT_TRUE(u_after.ok());
  EXPECT_FALSE(
      TotpAuthenticator::decrypt_totp_secret(u_after.value->totp_secret_enc, kek1, created_uid)
          .has_value());
  EXPECT_TRUE(
      TotpAuthenticator::decrypt_totp_secret(u_after.value->totp_secret_enc, kek2, created_uid)
          .has_value());

  // Wrong old KEK MUST fail cleanly without corrupting KEK2 ciphertext.
  {
    teleneko::cli::UserTotpRotateKekOptions bad_rot;
    bad_rot.conn.sqlite_db_path = db_path;
    bad_rot.old_kek_file = kek_wrong_file;
    bad_rot.new_kek_file = kek1_file;
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_totp_rotate_kek(
        bad_rot, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    EXPECT_NE(rc, teleneko::cli::CliExitCode::Ok);
  }
  const auto u_still_ok = store.find_user_by_id(created_uid);
  ASSERT_TRUE(u_still_ok.ok());
  EXPECT_TRUE(
      TotpAuthenticator::decrypt_totp_secret(u_still_ok.value->totp_secret_enc, kek2, created_uid)
          .has_value());

  // Online login under KEK2 using decoded Base32 seed MUST succeed.
  AuthenticationService auth_kek2(store, kek2, /*require_totp_kek=*/true);
  const auto raw_seed = TotpAuthenticator::base32_decode(base32_seed);
  ASSERT_TRUE(raw_seed.has_value());
  const int64_t t_login = 1'780'010'000'000LL;
  const auto code = TotpAuthenticator::generate_code(raw_seed->span(), t_login / 1000LL);
  ASSERT_TRUE(code.has_value());
  const auto login_res = auth_kek2.authenticate_user(
      "kek_bob", "StrongPass#2027", *code, "", "bob-dev",
      Ed25519KeyPair::generate().public_key, X25519KeyPair::generate().public_key, t_login);
  ASSERT_TRUE(login_res.ok()) << login_res.status.message;

  const auto logs = store.list_audit_logs(20);
  ASSERT_TRUE(logs.ok());
  bool found_kek_audit = false;
  for (const auto& l : *logs.value) {
    if (l.action_type == "CLI_TOTP_KEK_ROTATED") found_kek_audit = true;
  }
  EXPECT_TRUE(found_kek_audit);
}

// ============================================================================
// TOTP-4: Concurrent TOTP & recovery-code replay race protection
// ============================================================================
TEST(Batch3HardeningTests, TOTP4_ConcurrentTotpAndRecoveryCodeReplayRace) {
  ScopedTempDir tmp("totp4");
  SqliteTrackAStore store((tmp.path / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  AuthenticationService auth(store);
  const int64_t t0 = 1'780'020'000'000LL;
  const auto inv = auth.issue_invite_token("u_admin", 1, 3600, "race", t0);
  ASSERT_TRUE(inv.ok());
  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto reg = auth.register_user_with_invite(inv.value->plaintext_token, "race_user",
                                                  "RacePass#2027", "race-dev", sign_kp.public_key,
                                                  dh_kp.public_key, t0);
  ASSERT_TRUE(reg.ok());
  const std::string uid = reg.value->principal_id;
  const std::string did = reg.value->device_id;

  const auto b = auth.begin_totp_setup(uid, "RacePass#2027", "", "Teleneko", t0);
  ASSERT_TRUE(b.ok());
  const auto raw_secret = TotpAuthenticator::base32_decode(b.value->secret_base32);
  ASSERT_TRUE(raw_secret.has_value());
  const auto c0 = TotpAuthenticator::generate_code(raw_secret->span(), t0 / 1000LL);
  ASSERT_TRUE(c0.has_value());
  const auto confirmed = auth.confirm_totp_setup(uid, *c0, t0);
  ASSERT_TRUE(confirmed.ok());
  ASSERT_EQ(confirmed.value->recovery_codes.size(), 8U);

  // 1. Dual-thread race on the EXACT same 6-digit TOTP code -> strictly 1 PASS, 1 FAIL.
  {
    const int64_t t_race = t0 + 90'000LL;
    const auto race_code = TotpAuthenticator::generate_code(raw_secret->span(), t_race / 1000LL);
    ASSERT_TRUE(race_code.has_value());

    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::atomic<int> ok_count{0};
    std::atomic<int> fail_count{0};

    auto worker = [&]() {
      ready.fetch_add(1, std::memory_order_release);
      while (!go.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      const auto res = auth.authenticate_user("race_user", "RacePass#2027", *race_code, did,
                                              "race-dev", sign_kp.public_key, dh_kp.public_key,
                                              t_race);
      if (res.ok()) {
        ok_count.fetch_add(1, std::memory_order_relaxed);
      } else {
        fail_count.fetch_add(1, std::memory_order_relaxed);
      }
    };

    std::thread th1(worker);
    std::thread th2(worker);
    while (ready.load(std::memory_order_acquire) < 2) {
      std::this_thread::yield();
    }
    go.store(true, std::memory_order_release);
    th1.join();
    th2.join();

    EXPECT_EQ(ok_count.load(), 1);
    EXPECT_EQ(fail_count.load(), 1);
  }

  // 2. Dual-thread race on the EXACT same recovery code -> strictly 1 PASS, 1 FAIL, 7 left.
  {
    const std::string target_rc = confirmed.value->recovery_codes[0];
    const int64_t t_rc = t0 + 180'000LL;

    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::atomic<int> ok_count{0};
    std::atomic<int> fail_count{0};

    auto worker = [&]() {
      ready.fetch_add(1, std::memory_order_release);
      while (!go.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      const auto res = auth.authenticate_user("race_user", "RacePass#2027", target_rc, did,
                                              "race-dev", sign_kp.public_key, dh_kp.public_key,
                                              t_rc);
      if (res.ok()) {
        ok_count.fetch_add(1, std::memory_order_relaxed);
      } else {
        fail_count.fetch_add(1, std::memory_order_relaxed);
      }
    };

    std::thread th1(worker);
    std::thread th2(worker);
    while (ready.load(std::memory_order_acquire) < 2) {
      std::this_thread::yield();
    }
    go.store(true, std::memory_order_release);
    th1.join();
    th2.join();

    EXPECT_EQ(ok_count.load(), 1);
    EXPECT_EQ(fail_count.load(), 1);

    const auto u_after = store.find_user_by_id(uid);
    ASSERT_TRUE(u_after.ok());
    const auto arr = nlohmann::json::parse(u_after.value->recovery_codes_hash_json);
    EXPECT_EQ(arr.size(), 7U);
  }
}

// ============================================================================
// TOTP-5: Recovery code password change + disabled-user recovery reset rejection
// ============================================================================
TEST(Batch3HardeningTests, TOTP5_RecoveryCodePasswordChangeAndDisabledResetRejection) {
  ScopedTempDir tmp("totp5");
  const auto db_path = tmp.path / "track_a.db";
  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  AuthenticationService auth(store);
  const int64_t t0 = 1'780'030'000'000LL;
  const auto inv = auth.issue_invite_token("u_admin", 1, 3600, "t5", t0);
  ASSERT_TRUE(inv.ok());
  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto reg = auth.register_user_with_invite(inv.value->plaintext_token, "t5_user",
                                                  "OldPass#2027", "t5-dev", sign_kp.public_key,
                                                  dh_kp.public_key, t0);
  ASSERT_TRUE(reg.ok());
  const std::string uid = reg.value->principal_id;
  const std::string did = reg.value->device_id;

  // Before TOTP is enabled, CLI `user reset-recovery-codes` MUST fail closed.
  {
    teleneko::cli::UserResetRecoveryCodesOptions opts;
    opts.conn.sqlite_db_path = db_path;
    opts.user_id = uid;
    opts.count = 8;
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_reset_recovery_codes(
        opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    EXPECT_NE(rc, teleneko::cli::CliExitCode::Ok);
  }

  // Enable TOTP.
  const auto b = auth.begin_totp_setup(uid, "OldPass#2027", "", "Teleneko", t0);
  ASSERT_TRUE(b.ok());
  const auto seed = TotpAuthenticator::base32_decode(b.value->secret_base32);
  ASSERT_TRUE(seed.has_value());
  const auto c0 = TotpAuthenticator::generate_code(seed->span(), t0 / 1000LL);
  ASSERT_TRUE(c0.has_value());
  const auto conf = auth.confirm_totp_setup(uid, *c0, t0);
  ASSERT_TRUE(conf.ok());
  ASSERT_EQ(conf.value->recovery_codes.size(), 8U);

  // Change password using a single-use recovery code -> MUST succeed and consume that code.
  const std::string used_rc = conf.value->recovery_codes[0];
  ASSERT_TRUE(auth.change_user_password(uid, "OldPass#2027", "NewPass#2027", used_rc, t0 + 30'000LL)
                  .ok());

  // Reusing the same recovery code MUST fail with TotpInvalid.
  EXPECT_EQ(auth.authenticate_user("t5_user", "NewPass#2027", used_rc, did, "t5-dev",
                                   sign_kp.public_key, dh_kp.public_key, t0 + 60'000LL)
                .status.code,
            ProtocolErrorCode::TotpInvalid);

  // Logging in with new password + valid 6-digit TOTP MUST succeed.
  const auto c_new = TotpAuthenticator::generate_code(seed->span(), (t0 + 60'000LL) / 1000LL);
  ASSERT_TRUE(c_new.has_value());
  ASSERT_TRUE(auth.authenticate_user("t5_user", "NewPass#2027", *c_new, did, "t5-dev",
                                     sign_kp.public_key, dh_kp.public_key, t0 + 60'000LL)
                  .ok());

  // With TOTP enabled, CLI `user reset-recovery-codes` MUST succeed and append audit log.
  {
    teleneko::cli::UserResetRecoveryCodesOptions opts;
    opts.conn.sqlite_db_path = db_path;
    opts.user_id = uid;
    opts.count = 8;
    opts.operator_id = "op_t5";
    std::ostringstream out;
    std::ostringstream err;
    const auto rc = teleneko::cli::run_cmd_user_reset_recovery_codes(
        opts, teleneko::cli::OutputStyle{.enable_ansi = false, .json_output = true}, out, err);
    ASSERT_EQ(rc, teleneko::cli::CliExitCode::Ok) << err.str();
    const auto j = nlohmann::json::parse(out.str());
    EXPECT_EQ(j.at("recovery_codes").size(), 8U);
  }

  const auto logs = store.list_audit_logs(20);
  ASSERT_TRUE(logs.ok());
  bool found_reset_audit = false;
  for (const auto& l : *logs.value) {
    if (l.action_type == "CLI_USER_RECOVERY_CODES_RESET" && l.target_entity_id == uid) {
      found_reset_audit = true;
    }
  }
  EXPECT_TRUE(found_reset_audit);
}

// ============================================================================
// GPG-1 + GPG-2 + GPG-3: Key history, PoP bind/rotate/revoke, v2 context binding
// ============================================================================
TEST(Batch3HardeningTests, GPG1_GPG2_GPG3_KeyHistoryPoPBindRotateRevokeAndV2Context) {
  ScopedTempDir tmp("gpg123");
  SqliteTrackAStore store((tmp.path / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  AuthenticationService auth(store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  const int64_t t0 = 1'780'040'000'000LL;
  UserRecord alice;
  alice.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  alice.username = "gpg_alice";
  alice.password_hash = *TotpAuthenticator::hash_secret_argon2id("GpgPass#2027");
  alice.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
  alice.status = "active";
  alice.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(alice).ok());

  // Always-on pure unit assertions: v2 canonical document binds chat/sender/ts/scope.
  StructuredMessageContent msg;
  msg.kind = MessageContentKind::Text;
  msg.body = "Signed contract statement";
  const GpgSignContext ctx_a{"c_01950000000070008000000000000001", alice.user_id, t0, "message"};
  const GpgSignContext ctx_b{"c_01950000000070008000000000000002", alice.user_id, t0, "message"};
  const GpgSignContext ctx_sender{"c_01950000000070008000000000000001", "u_other", t0, "message"};
  const GpgSignContext ctx_ts{"c_01950000000070008000000000000001", alice.user_id, t0 + 1, "message"};
  const GpgSignContext ctx_scope{"c_01950000000070008000000000000001", alice.user_id, t0,
                                 "announcement"};
  const std::string doc_a = MessageContentCodec::canonical_gpg_signable_text_v2(msg, ctx_a);
  EXPECT_NE(doc_a, MessageContentCodec::canonical_gpg_signable_text_v2(msg, ctx_b));
  EXPECT_NE(doc_a, MessageContentCodec::canonical_gpg_signable_text_v2(msg, ctx_sender));
  EXPECT_NE(doc_a, MessageContentCodec::canonical_gpg_signable_text_v2(msg, ctx_ts));
  EXPECT_NE(doc_a, MessageContentCodec::canonical_gpg_signable_text_v2(msg, ctx_scope));

  // begin_gpg_key_bind MUST reject wrong password.
  EXPECT_EQ(auth.begin_gpg_key_bind(alice.user_id, "WrongPass", "", t0).status.code,
            ProtocolErrorCode::AuthenticationFailed);

  // Plain profile update MUST reject mutating GPG fields (closes PoP bypass).
  const auto bypass_res = track_a.update_user_profile(
      alice.user_id, "Alice", "", "bio",
      "0123456789ABCDEF0123456789ABCDEF01234567",
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n", t0);
  EXPECT_EQ(bypass_res.status.code, ProtocolErrorCode::Forbidden);

  // Real GnuPG PoP bind, multi-key/mismatch rejection, rotate, historical verify, revoke, v2 anti-replay.
  if (!GpgDetachedSigner::is_gpg_available()) {
    GTEST_SKIP() << "gpg binary unavailable on this host; pure GPG parser tests ran above.";
  }

  const auto gpg_home1 = tmp.path / "gnupg_k1";
  const auto gpg_home2 = tmp.path / "gnupg_k2";
  EphemeralGpgKey key1;
  EphemeralGpgKey key2;
  ASSERT_TRUE(generate_ephemeral_gpg_key(gpg_home1, "Alice Key1", "alice1@example.test", key1));
  ASSERT_TRUE(generate_ephemeral_gpg_key(gpg_home2, "Alice Key2", "alice2@example.test", key2));

  // GPG-2: Begin PoP challenge.
  const auto ch1 = auth.begin_gpg_key_bind(alice.user_id, "GpgPass#2027", "", t0);
  ASSERT_TRUE(ch1.ok());
  const auto pop1 =
      GpgDetachedSigner::sign_detached(ch1.value->challenge_text, key1.fingerprint, gpg_home1.string());
  ASSERT_TRUE(pop1.ok) << pop1.diagnostic;

  // Reject fingerprint mismatch (key1 fpr + key2 pubkey).
  EXPECT_EQ(auth.commit_gpg_key_bind(alice.user_id, key1.fingerprint, key2.armored_pubkey,
                                     pop1.armored_signature, t0)
                .status.code,
            ProtocolErrorCode::InvalidIdentifier);

  // Reject forged/unrelated signature (key2 signs challenge, declared as key1).
  const auto forged_pop =
      GpgDetachedSigner::sign_detached(ch1.value->challenge_text, key2.fingerprint, gpg_home2.string());
  ASSERT_TRUE(forged_pop.ok);
  EXPECT_EQ(auth.commit_gpg_key_bind(alice.user_id, key1.fingerprint, key1.armored_pubkey,
                                     forged_pop.armored_signature, t0)
                .status.code,
            ProtocolErrorCode::InvalidSignature);

  // Reject multi-key armored block (pub1 + pub2 concatenated).
  const std::string multi_key_block = key1.armored_pubkey + "\n" + key2.armored_pubkey;
  EXPECT_EQ(auth.commit_gpg_key_bind(alice.user_id, key1.fingerprint, multi_key_block,
                                     pop1.armored_signature, t0)
                .status.code,
            ProtocolErrorCode::InvalidIdentifier);

  // Commit valid Key1 PoP -> succeeds and records active key.
  const auto committed1 = auth.commit_gpg_key_bind(
      alice.user_id, key1.fingerprint, key1.armored_pubkey, pop1.armored_signature, t0);
  ASSERT_TRUE(committed1.ok()) << committed1.status.message;
  EXPECT_EQ(committed1.value->status, "active");

  // Profile edit with empty GPG fields MUST preserve existing PoP-bound key.
  const auto prof_ok = track_a.update_user_profile(alice.user_id, "Alice Renamed", "", "hello", "",
                                                   "", t0 + 100);
  ASSERT_TRUE(prof_ok.ok());
  EXPECT_EQ(prof_ok.value->gpg_key_fingerprint, key1.fingerprint);

  // GPG-1: Sign M1 with Key1 under v2 context.
  StructuredMessageContent m1;
  m1.kind = MessageContentKind::Text;
  m1.body = "Historical message signed by Key1";
  ASSERT_TRUE(GpgDetachedSigner::sign_message_content_v2(m1, ctx_a, key1.fingerprint,
                                                         gpg_home1.string())
                  .ok);

  // Rotate to Key2 via PoP -> Key1 automatically becomes `retired`, Key2 becomes `active`.
  const auto ch2 = auth.begin_gpg_key_bind(alice.user_id, "GpgPass#2027", "", t0 + 2000);
  ASSERT_TRUE(ch2.ok());
  const auto pop2 =
      GpgDetachedSigner::sign_detached(ch2.value->challenge_text, key2.fingerprint, gpg_home2.string());
  ASSERT_TRUE(pop2.ok);
  const auto committed2 = auth.commit_gpg_key_bind(
      alice.user_id, key2.fingerprint, key2.armored_pubkey, pop2.armored_signature, t0 + 2000);
  ASSERT_TRUE(committed2.ok()) << committed2.status.message;

  const auto history = auth.list_user_gpg_keys(alice.user_id);
  ASSERT_TRUE(history.ok());
  ASSERT_EQ(history.value->second.size(), 2U);
  std::string k1_status;
  std::string k2_status;
  for (const auto& k : history.value->second) {
    if (k.fingerprint == key1.fingerprint) k1_status = k.status;
    if (k.fingerprint == key2.fingerprint) k2_status = k.status;
  }
  EXPECT_EQ(k1_status, "retired");
  EXPECT_EQ(k2_status, "active");

  // Sign M2 with Key2 under v2 context.
  StructuredMessageContent m2;
  m2.kind = MessageContentKind::Text;
  m2.body = "Fresh message signed by Key2";
  ASSERT_TRUE(GpgDetachedSigner::sign_message_content_v2(m2, ctx_a, key2.fingerprint,
                                                         gpg_home2.string())
                  .ok);

  // Verify M1 against retired Key1 -> ValidExpiredHistorical; M2 against active Key2 -> Valid.
  const auto v_m1_retired = GpgDetachedSigner::verify_message_content_v2(
      m1, ctx_a, key1.armored_pubkey, key1.fingerprint, "retired");
  EXPECT_TRUE(v_m1_retired.valid);
  EXPECT_EQ(v_m1_retired.status, GpgVerifyStatus::ValidExpiredHistorical);

  const auto v_m2_active = GpgDetachedSigner::verify_message_content_v2(
      m2, ctx_a, key2.armored_pubkey, key2.fingerprint, "active");
  EXPECT_TRUE(v_m2_active.valid);
  EXPECT_EQ(v_m2_active.status, GpgVerifyStatus::Valid);

  // GPG-3: Cross-chat / cross-sender / cross-timestamp / cross-scope replay MUST fail!
  EXPECT_FALSE(GpgDetachedSigner::verify_message_content_v2(m2, ctx_b, key2.armored_pubkey,
                                                            key2.fingerprint, "active")
                   .valid);
  EXPECT_FALSE(GpgDetachedSigner::verify_message_content_v2(m2, ctx_sender, key2.armored_pubkey,
                                                            key2.fingerprint, "active")
                   .valid);
  EXPECT_FALSE(GpgDetachedSigner::verify_message_content_v2(m2, ctx_ts, key2.armored_pubkey,
                                                            key2.fingerprint, "active")
                   .valid);
  EXPECT_FALSE(GpgDetachedSigner::verify_message_content_v2(m2, ctx_scope, key2.armored_pubkey,
                                                            key2.fingerprint, "active")
                   .valid);

  // Revoke Key1 -> M1 MUST be strictly rejected with RevokedKeyRejected.
  ASSERT_TRUE(auth.revoke_gpg_key(alice.user_id, key1.fingerprint, "GpgPass#2027", "", t0 + 5000).ok());
  const auto k1_rec = store.find_user_gpg_key(alice.user_id, key1.fingerprint);
  ASSERT_TRUE(k1_rec.ok());
  EXPECT_EQ(k1_rec.value->status, "revoked");

  const auto v_m1_revoked = GpgDetachedSigner::verify_message_content_v2(
      m1, ctx_a, key1.armored_pubkey, key1.fingerprint, k1_rec.value->status);
  EXPECT_FALSE(v_m1_revoked.valid);
  EXPECT_EQ(v_m1_revoked.status, GpgVerifyStatus::RevokedKeyRejected);
}

// ============================================================================
// GPG-5: Strict status-fd parser (REVKEYSIG / EXPKEYSIG / EXPSIG) + timeout kill
// ============================================================================
TEST(Batch3HardeningTests, GPG5_StatusParserRevokedExpiredAndSubprocessTimeoutKill) {
  const std::string fpr = "0123456789ABCDEF0123456789ABCDEF01234567";

  // 1. REVKEYSIG MUST be rejected in BOTH Live and Historical modes even if VALIDSIG is present.
  const std::string rev_status =
      "[GNUPG:] REVKEYSIG 0123456789ABCDEF Alice <a@b.c>\n"
      "[GNUPG:] VALIDSIG " + fpr + " 2026-01-01 1767225600 0 4 0 22 8 00 " + fpr + "\n";
  const auto rev_live = GpgDetachedSigner::parse_status_output(rev_status, fpr, GpgVerifyMode::Live);
  EXPECT_FALSE(rev_live.valid);
  EXPECT_EQ(rev_live.status, GpgVerifyStatus::RevokedKeyRejected);

  const auto rev_hist =
      GpgDetachedSigner::parse_status_output(rev_status, fpr, GpgVerifyMode::Historical);
  EXPECT_FALSE(rev_hist.valid);
  EXPECT_EQ(rev_hist.status, GpgVerifyStatus::RevokedKeyRejected);

  // 2. EXPKEYSIG / EXPSIG MUST fail in Live mode and return ValidExpiredHistorical in Historical mode.
  const std::string exp_key_status =
      "[GNUPG:] EXPKEYSIG 0123456789ABCDEF Alice <a@b.c>\n"
      "[GNUPG:] VALIDSIG " + fpr + " 2026-01-01 1767225600 0 4 0 22 8 00 " + fpr + "\n";
  const auto ek_live =
      GpgDetachedSigner::parse_status_output(exp_key_status, fpr, GpgVerifyMode::Live);
  EXPECT_FALSE(ek_live.valid);
  EXPECT_EQ(ek_live.status, GpgVerifyStatus::ExpiredKeyRejected);

  const auto ek_hist =
      GpgDetachedSigner::parse_status_output(exp_key_status, fpr, GpgVerifyMode::Historical);
  EXPECT_TRUE(ek_hist.valid);
  EXPECT_EQ(ek_hist.status, GpgVerifyStatus::ValidExpiredHistorical);

  const std::string exp_sig_status =
      "[GNUPG:] EXPSIG 0123456789ABCDEF Alice <a@b.c>\n"
      "[GNUPG:] VALIDSIG " + fpr + " 2026-01-01 1767225600 0 4 0 22 8 00 " + fpr + "\n";
  EXPECT_EQ(
      GpgDetachedSigner::parse_status_output(exp_sig_status, fpr, GpgVerifyMode::Live).status,
      GpgVerifyStatus::ExpiredKeyRejected);
  EXPECT_EQ(GpgDetachedSigner::parse_status_output(exp_sig_status, fpr, GpgVerifyMode::Historical)
                .status,
            GpgVerifyStatus::ValidExpiredHistorical);

  // 3. Colon public key listing parser rejects revoked, expired, and multi-key blocks.
  const std::string revoked_pub =
      "pub:r:255:22:0123456789ABCDEF:1700000000:::-:::scESC::::::23::0:\n"
      "fpr:::::::::" + fpr + ":\n";
  const auto rev_insp = GpgDetachedSigner::parse_colon_public_key_listing(revoked_pub);
  EXPECT_FALSE(rev_insp.ok);
  EXPECT_TRUE(rev_insp.is_revoked);

  const std::string multi_pub =
      "pub:u:255:22:0123456789ABCDEF:1700000000:::-:::scESC::::::23::0:\n"
      "fpr:::::::::" + fpr + ":\n"
      "pub:u:255:22:FEDCBA9876543210:1700000000:::-:::scESC::::::23::0:\n"
      "fpr:::::::::FEDCBA9876543210FEDCBA9876543210FEDCBA98:\n";
  const auto multi_insp = GpgDetachedSigner::parse_colon_public_key_listing(multi_pub);
  EXPECT_FALSE(multi_insp.ok);
  EXPECT_EQ(multi_insp.primary_key_count, 2U);

  // 4. Hard subprocess timeout kills blocking child cleanly within bounded wall time.
#if defined(_WIN32)
  const std::string slow_exe = "C:\\Windows\\System32\\ping.exe";
  const std::vector<std::string> slow_args = {"-n", "6", "127.0.0.1"};
#else
  std::string slow_exe = "/bin/sleep";
  if (!std::filesystem::exists(slow_exe)) {
    slow_exe = "/usr/bin/sleep";
  }
  const std::vector<std::string> slow_args = {"5"};
#endif
  const auto start_tp = std::chrono::steady_clock::now();
  const auto proc =
      GpgDetachedSigner::run_executable_with_timeout(slow_exe, slow_args, std::nullopt, 200U);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - start_tp)
                              .count();
  EXPECT_TRUE(proc.launched);
  EXPECT_TRUE(proc.timed_out);
  EXPECT_EQ(proc.exit_code, -1);
  EXPECT_LT(elapsed_ms, 2500);
}

// ============================================================================
// BD-1: Offline disable / revoke & HTTP admin invalidation kill live TLS
// ============================================================================
TEST(Batch3HardeningTests, BD1_OfflineDisableAndAdminSessionInvalidateImmediatelyKillLiveTls) {
  const std::string admin_tok = "bd1-super-secret-admin-token";
  LiveBatch3Server srv("bd1", admin_tok);
  const std::string alice_id = srv.seed_user("bd1_alice", "AlicePass#2027");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine dev1(cfg);
  ASSERT_TRUE(dev1.connect().ok);
  const auto a1 = dev1.login("bd1_alice", "AlicePass#2027", "", "alice-d1");
  ASSERT_TRUE(a1.ok) << a1.error;
  const std::string dev1_id = a1.value->device_id;
  const std::string rt_before_disable = srv.auth_svc.issue_resume_token(alice_id, dev1_id, now_utc_ms());

  // 1. Offline DB user disable -> next live TLS frame MUST return Forbidden and close stream.
  ASSERT_TRUE(srv.store.update_user_status(alice_id, "disabled").ok());
  const auto after_dis = dev1.refresh_chats(std::chrono::milliseconds(2000));
  EXPECT_FALSE(after_dis.ok);
  EXPECT_EQ(after_dis.code, ProtocolErrorCode::Forbidden);
  EXPECT_TRUE(wait_until([&]() { return !dev1.snapshot().connected; }));

  // Resume token MUST be rejected while disabled.
  EXPECT_EQ(srv.auth_svc
                .authenticate_with_resume_token("bd1_alice", dev1_id, rt_before_disable, now_utc_ms())
                .status.code,
            ProtocolErrorCode::AuthenticationFailed);

  // 2. Re-enable Alice, connect 2 devices, test authenticated POST /v1/admin/sessions/invalidate.
  ASSERT_TRUE(srv.store.update_user_status(alice_id, "active").ok());
  dev1.disconnect();
  ASSERT_TRUE(dev1.connect().ok);
  const auto a1b = dev1.login("bd1_alice", "AlicePass#2027", "", "alice-d1");
  ASSERT_TRUE(a1b.ok) << a1b.error;
  const std::string rt_d1 = srv.auth_svc.issue_resume_token(alice_id, dev1_id, now_utc_ms());

  ClientAppEngine dev2(cfg);
  ASSERT_TRUE(dev2.connect().ok);
  const auto a2 = dev2.login("bd1_alice", "AlicePass#2027", "", "alice-d2");
  ASSERT_TRUE(a2.ok) << a2.error;
  const std::string dev2_id = a2.value->device_id;

  const std::string body =
      nlohmann::json({{"user_id", alice_id}, {"device_id", dev1_id}}).dump();

  // Missing / wrong Bearer token -> 401.
  const auto unauth = send_http_request(
      srv.http_port,
      "POST /v1/admin/sessions/invalidate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " +
          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
  EXPECT_EQ(unauth.status_code, 401);

  const auto wrong_tok = send_http_request(
      srv.http_port,
      "POST /v1/admin/sessions/invalidate HTTP/1.1\r\nHost: 127.0.0.1\r\n"
      "Authorization: Bearer wrong-token\r\nContent-Length: " +
          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
  EXPECT_EQ(wrong_tok.status_code, 401);

  // Valid admin Bearer token -> 200, kills dev1 live TLS + revokes dev1 resume token, keeps dev2 alive!
  const auto ok_inv = send_http_request(
      srv.http_port,
      "POST /v1/admin/sessions/invalidate HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " +
          admin_tok + "\r\nContent-Length: " + std::to_string(body.size()) +
          "\r\nConnection: close\r\n\r\n" + body);
  EXPECT_EQ(ok_inv.status_code, 200);
  EXPECT_EQ(ok_inv.json_body.value("invalidated_sessions", 0), 1);

  EXPECT_TRUE(wait_until([&]() { return !dev1.snapshot().connected; }));
  EXPECT_EQ(
      srv.auth_svc.authenticate_with_resume_token("bd1_alice", dev1_id, rt_d1, now_utc_ms()).status.code,
      ProtocolErrorCode::AuthenticationFailed);
  EXPECT_TRUE(dev2.refresh_chats().ok);

  // 3. Offline DB revoke of dev2 -> next live frame returns DeviceRevoked, closes stream,
  //    and immediately purges dev2's resume tokens.
  const std::string rt_d2 = srv.auth_svc.issue_resume_token(alice_id, dev2_id, now_utc_ms());
  ASSERT_TRUE(srv.store.revoke_device(dev2_id, now_utc_ms()).ok());
  const auto d2_after = dev2.refresh_chats(std::chrono::milliseconds(2000));
  EXPECT_FALSE(d2_after.ok);
  EXPECT_EQ(d2_after.code, ProtocolErrorCode::DeviceRevoked);
  EXPECT_TRUE(wait_until([&]() { return !dev2.snapshot().connected; }));
  EXPECT_EQ(
      srv.auth_svc.authenticate_with_resume_token("bd1_alice", dev2_id, rt_d2, now_utc_ms()).status.code,
      ProtocolErrorCode::AuthenticationFailed);
  // Also verify offline-revoked device whose resume token was NOT yet purged returns DeviceRevoked.
  const std::string rt_d2_offline =
      srv.auth_svc.issue_resume_token(alice_id, dev2_id, now_utc_ms());
  EXPECT_EQ(srv.auth_svc
                .authenticate_with_resume_token("bd1_alice", dev2_id, rt_d2_offline, now_utc_ms())
                .status.code,
            ProtocolErrorCode::DeviceRevoked);
}

// ============================================================================
// BD-3: Device revocation immediately rotates epochs & excludes revoked device
// ============================================================================
TEST(Batch3HardeningTests, BD3_DeviceRevokeRotatesAllActiveChatsAndExcludesRevokedDevice) {
  LiveBatch3Server srv("bd3");
  const std::string alice_id = srv.seed_user("bd3_alice", "AlicePass#2027");
  const std::string bob_id = srv.seed_user("bd3_bob", "BobPass#2027");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice_d1(cfg);
  ClientAppEngine alice_d2(cfg);
  ClientAppEngine bob_d1(cfg);

  ASSERT_TRUE(alice_d1.connect().ok);
  ASSERT_TRUE(alice_d2.connect().ok);
  ASSERT_TRUE(bob_d1.connect().ok);

  const auto a1 = alice_d1.login("bd3_alice", "AlicePass#2027", "", "alice-d1");
  const auto a2 = alice_d2.login("bd3_alice", "AlicePass#2027", "", "alice-d2");
  const auto b1 = bob_d1.login("bd3_bob", "BobPass#2027", "", "bob-d1");
  ASSERT_TRUE(a1.ok && a2.ok && b1.ok);
  const std::string d1_id = a1.value->device_id;
  const std::string d2_id = a2.value->device_id;

  // Create both a public_channel and a private group.
  const auto pub_chat = alice_d1.create_chat("public_channel", "Town Square", {});
  ASSERT_TRUE(pub_chat.ok) << pub_chat.error;
  ASSERT_TRUE(bob_d1.join_public_chat(*pub_chat.value).ok);

  const auto grp_chat = alice_d1.create_chat("group", "Private Core", {bob_id});
  ASSERT_TRUE(grp_chat.ok) << grp_chat.error;

  // Record epochs immediately before revocation and verify d2 is present in public_channel bundle.
  const auto pub_before = srv.store.find_chat(*pub_chat.value);
  const auto grp_before = srv.store.find_chat(*grp_chat.value);
  ASSERT_TRUE(pub_before.ok() && grp_before.ok());
  const uint64_t pub_epoch_before = pub_before.value->current_epoch;
  const uint64_t grp_epoch_before = grp_before.value->current_epoch;

  const auto pub_mem_before = srv.store.find_chat_member(*pub_chat.value, alice_id);
  ASSERT_TRUE(pub_mem_before.ok());
  const auto dec_before = EpochKeyDistributor::decode_device_key_bundle(
      pub_mem_before.value->wrapped_epoch_key_for_devices);
  ASSERT_TRUE(dec_before.has_value());
  bool d2_in_e1 = false;
  for (const auto& entry : *dec_before) {
    if (entry.device_id == d2_id) d2_in_e1 = true;
  }
  EXPECT_TRUE(d2_in_e1);

  // Revoke alice_d2 via ControlDeviceRevoke.
  ASSERT_TRUE(alice_d1.revoke_device(d2_id).ok);
  EXPECT_TRUE(wait_until([&]() { return !alice_d2.snapshot().connected; }));

  // Both chats MUST have rotated to old_epoch + 1.
  const auto pub_after = srv.store.find_chat(*pub_chat.value);
  const auto grp_after = srv.store.find_chat(*grp_chat.value);
  ASSERT_TRUE(pub_after.ok() && grp_after.ok());
  EXPECT_EQ(pub_after.value->current_epoch, pub_epoch_before + 1U);
  EXPECT_EQ(grp_after.value->current_epoch, grp_epoch_before + 1U);

  // In public_channel: epoch-2 bundle MUST contain d1 and MUST NOT contain revoked d2.
  const auto pub_mem_after = srv.store.find_chat_member(*pub_chat.value, alice_id);
  ASSERT_TRUE(pub_mem_after.ok());
  const auto dec_after = EpochKeyDistributor::decode_device_key_bundle(
      pub_mem_after.value->wrapped_epoch_key_for_devices);
  ASSERT_TRUE(dec_after.has_value());
  bool d1_in_e2 = false;
  bool d2_in_e2 = false;
  for (const auto& entry : *dec_after) {
    if (entry.device_id == d1_id) d1_in_e2 = true;
    if (entry.device_id == d2_id) d2_in_e2 = true;
  }
  EXPECT_TRUE(d1_in_e2);
  EXPECT_FALSE(d2_in_e2);

  // In private group: BD-3 + BD-4 zero-plaintext invariant sets needs_epoch_rotation == true
  // and clears Alice's stale bundle containing d2.
  EXPECT_TRUE(grp_after.value->needs_epoch_rotation);
  const auto grp_mem_after = srv.store.find_chat_member(*grp_chat.value, alice_id);
  ASSERT_TRUE(grp_mem_after.ok());
  EXPECT_TRUE(grp_mem_after.value->wrapped_epoch_key_for_devices.empty());

  // Epoch-2 message encrypted under new key cannot be opened by an old epoch-1 key.
  const auto k_epoch1 = SecureByteBuffer::random(32);
  const auto k_epoch2 = SecureByteBuffer::random(32);
  const auto tak_kp = X25519KeyPair::generate();
  const auto msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string plaintext = "Post-revocation secret";
  const DualKeyEnvelopeContext env_ctx{*pub_chat.value, msg_id, 2, 1};
  const auto env = seal_dual_key_envelope(
      env_ctx,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
      k_epoch2.span(), tak_kp.public_key);
  ASSERT_TRUE(env.has_value());
  EXPECT_FALSE(open_dual_key_envelope_as_member(env_ctx, *env, k_epoch1.span()).has_value());
  EXPECT_TRUE(open_dual_key_envelope_as_member(env_ctx, *env, k_epoch2.span()).has_value());
}

// ============================================================================
// BD-4: Private chats zero-plaintext server invariant & lazy rotation barrier
// ============================================================================
TEST(Batch3HardeningTests, BD4_PrivateChatsZeroPlaintextAndLazyRotationBarrier) {
  ScopedTempDir tmp("bd4");
  SqliteTrackAStore store((tmp.path / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  const auto tak_kp = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.audit_policy_mode = AuditPolicyMode::Single;
  pol.active_audit_auditors = {AuditorPublicKey{"default", tak_kp.public_key}};
  pol.updated_at_ms = now_utc_ms();
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  const int64_t t0 = now_utc_ms();
  auto make_user_and_device = [&](const std::string& uname, Ed25519KeyPair& out_sign,
                                  X25519KeyPair& out_dh, std::string& out_dev_id) -> std::string {
    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = uname;
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("Pass#2027");
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.status = "active";
    u.created_at_ms = t0;
    EXPECT_TRUE(store.create_user(u).ok());

    out_sign = Ed25519KeyPair::generate();
    out_dh = X25519KeyPair::generate();
    out_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    DeviceRecord d;
    d.device_id = out_dev_id;
    d.user_id = u.user_id;
    d.device_name = uname + "-dev";
    d.sign_ed25519_pub = out_sign.public_key;
    d.dh_x25519_pub = out_dh.public_key;
    d.created_at_ms = t0;
    EXPECT_TRUE(store.register_device(d).ok());
    return u.user_id;
  };

  Ed25519KeyPair a_sign, b_sign, c_sign;
  X25519KeyPair a_dh, b_dh, c_dh;
  std::string a_dev, b_dev, c_dev;
  const std::string alice_id = make_user_and_device("bd4_alice", a_sign, a_dh, a_dev);
  const std::string bob_id = make_user_and_device("bd4_bob", b_sign, b_dh, b_dev);
  const std::string carol_id = make_user_and_device("bd4_carol", c_sign, c_dh, c_dev);

  // 1. Private chats without client_wrapped_keys MUST fail closed with BadFrameHeader.
  EXPECT_EQ(track_a.create_chat_online(alice_id, "group", "NoKeyGroup", {bob_id}, t0).status.code,
            ProtocolErrorCode::BadFrameHeader);
  EXPECT_EQ(
      track_a.create_chat_online(alice_id, "direct", "DirectWithBob", {bob_id}, t0).status.code,
      ProtocolErrorCode::BadFrameHeader);
  EXPECT_EQ(track_a.create_chat_online(alice_id, "private_room", "Room", {bob_id}, t0).status.code,
            ProtocolErrorCode::BadFrameHeader);

  // Helper to build client-sealed bundles for a given chat_id + epoch.
  auto make_bundles = [&](const std::string& cid, uint64_t epoch,
                          const std::vector<std::tuple<std::string, std::string, std::array<uint8_t, 32>>>& targets,
                          SecureByteBuffer& out_key) {
    out_key = SecureByteBuffer::random(32);
    TrackAChatService::ClientWrappedEpochKeyMap m;
    for (const auto& [uid, did, dh_pub] : targets) {
      const auto blob = EpochKeyDistributor::seal_for_device(cid, epoch, did, out_key.span(), dh_pub);
      EXPECT_TRUE(blob.has_value());
      m[uid] = EpochKeyDistributor::encode_device_key_bundle({DeviceWrappedEpochKey{did, *blob}});
    }
    return m;
  };

  // 2. Create private group WITH client-sealed epoch-1 bundles -> succeeds.
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  SecureByteBuffer k1;
  const auto b1 = make_bundles(chat_id, 1,
                               {{alice_id, a_dev, a_dh.public_key},
                                {bob_id, b_dev, b_dh.public_key},
                                {carol_id, c_dev, c_dh.public_key}},
                               k1);
  const auto created = track_a.create_chat_online(alice_id, "group", "ZeroPlaintextGroup",
                                                  {bob_id, carol_id}, t0, nullptr, chat_id, &b1);
  ASSERT_TRUE(created.ok()) << created.status.message;
  EXPECT_FALSE(created.value->chat.needs_epoch_rotation);

  // 3. Online kick WITHOUT client_wrapped_keys MUST fail closed with BadFrameHeader.
  EXPECT_EQ(track_a.kick_member_and_rotate_epoch(chat_id, alice_id, carol_id, t0 + 1000, nullptr, false)
                .status.code,
            ProtocolErrorCode::BadFrameHeader);

  // 4. Offline CLI kick (allow_lazy_rotation_for_offline_cli = true) sets needs_epoch_rotation = true.
  const auto kick_ep =
      track_a.kick_member_and_rotate_epoch(chat_id, alice_id, carol_id, t0 + 2000, nullptr, true);
  ASSERT_TRUE(kick_ep.ok());
  EXPECT_EQ(*kick_ep.value, 2U);
  const auto chat_locked = store.find_chat(chat_id);
  ASSERT_TRUE(chat_locked.ok());
  EXPECT_TRUE(chat_locked.value->needs_epoch_rotation);

  // Helper to construct a valid signed TrackAMessageRecord for Alice.
  auto make_signed_msg = [&](uint64_t epoch, const SecureByteBuffer& key, int64_t ts) {
    TrackAMessageRecord m;
    m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    m.chat_id = chat_id;
    m.epoch = epoch;
    m.sender_id = alice_id;
    m.sender_device_id = a_dev;
    m.created_at_ms = ts;
    m.audit_key_version = 1;
    const std::string body = "hello";
    const DualKeyEnvelopeContext env_ctx{chat_id, m.message_id, epoch, 1};
    const auto env = seal_dual_key_envelope(
        env_ctx,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
        key.span(), tak_kp.public_key);
    EXPECT_TRUE(env.has_value());
    m.ciphertext = env->ciphertext;
    m.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
    m.wrapped_dek_group = env->wrapped_dek_group;
    m.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
    m.wrapped_dek_audit = env->wrapped_dek_audit;
    const auto canonical = canonical_track_a_message_payload(
        m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
        m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
        m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
    const auto sig = ed25519_sign(canonical, a_sign.secret_key);
    EXPECT_TRUE(sig.has_value());
    m.sig_sender = *sig;
    return m;
  };

  // Sending while needs_epoch_rotation == true MUST fail closed with Forbidden.
  EXPECT_EQ(track_a.send_message(make_signed_msg(2, k1, t0 + 3000), t0 + 3000).status.code,
            ProtocolErrorCode::Forbidden);

  // 5. Alice distributes fresh client-sealed epoch-2 keys -> clears needs_epoch_rotation, send succeeds!
  SecureByteBuffer k2;
  const auto b2 = make_bundles(
      chat_id, 2, {{alice_id, a_dev, a_dh.public_key}, {bob_id, b_dev, b_dh.public_key}}, k2);
  const auto dist2 = track_a.distribute_epoch_keys(chat_id, alice_id, 2, b2, t0 + 4000);
  ASSERT_TRUE(dist2.ok()) << dist2.status.message;
  EXPECT_FALSE(store.find_chat(chat_id).value->needs_epoch_rotation);
  EXPECT_TRUE(track_a.send_message(make_signed_msg(2, k2, t0 + 5000), t0 + 5000).ok());

  // 6. Bob leaves voluntarily -> epoch == 3, needs_epoch_rotation == true -> send blocked until re-sealed.
  const auto leave_ep = track_a.leave_chat_and_rotate_epoch(chat_id, bob_id, t0 + 6000);
  ASSERT_TRUE(leave_ep.ok());
  EXPECT_EQ(*leave_ep.value, 3U);
  EXPECT_TRUE(store.find_chat(chat_id).value->needs_epoch_rotation);
  EXPECT_EQ(track_a.send_message(make_signed_msg(3, k2, t0 + 7000), t0 + 7000).status.code,
            ProtocolErrorCode::Forbidden);

  SecureByteBuffer k3;
  const auto b3 = make_bundles(chat_id, 3, {{alice_id, a_dev, a_dh.public_key}}, k3);
  ASSERT_TRUE(track_a.distribute_epoch_keys(chat_id, alice_id, 3, b3, t0 + 8000).ok());
  EXPECT_FALSE(store.find_chat(chat_id).value->needs_epoch_rotation);
  EXPECT_TRUE(track_a.send_message(make_signed_msg(3, k3, t0 + 9000), t0 + 9000).ok());
}

// ============================================================================
// ST-6: End-to-end encrypted & signed Track A announcements (no DB plaintext)
// ============================================================================
TEST(Batch3HardeningTests, ST6_EncryptedAnnouncementHidesPlaintextAndRejectsTamper) {
  LiveBatch3Server srv("st6");
  const std::string alice_id = srv.seed_user("st6_alice", "AlicePass#2027");
  const std::string bob_id = srv.seed_user("st6_bob", "BobPass#2027");

  const auto cfg = srv.make_client_cfg();
  ClientAppEngine alice(cfg);
  ClientAppEngine bob(cfg);
  ASSERT_TRUE(alice.connect().ok);
  ASSERT_TRUE(bob.connect().ok);
  ASSERT_TRUE(alice.login("st6_alice", "AlicePass#2027", "", "alice-d1").ok);
  ASSERT_TRUE(bob.login("st6_bob", "BobPass#2027", "", "bob-d1").ok);

  const auto cid_res = alice.create_chat("group", "Classified Ops", {bob_id});
  ASSERT_TRUE(cid_res.ok) << cid_res.error;
  const std::string chat_id = *cid_res.value;

  const std::string secret_notice = "Top Secret Launch Plan 2027";
  const auto set_res = alice.set_encrypted_announcement(chat_id, secret_notice);
  ASSERT_TRUE(set_res.ok) << set_res.error;

  // Verify DB stores ciphertext only (starts with "TKA1", zero plaintext substring, 64B Ed25519 sig).
  const auto chat_row = srv.store.find_chat(chat_id);
  ASSERT_TRUE(chat_row.ok());
  ASSERT_TRUE(chat_row.value->announcement_id.has_value());
  EXPECT_TRUE(
      EncryptedAnnouncementCodec::is_encrypted_announcement_blob(chat_row.value->announcement_blob));
  EXPECT_EQ(chat_row.value->announcement_sig.size(), 64U);
  const std::string raw_blob_str(
      reinterpret_cast<const char*>(chat_row.value->announcement_blob.data()),
      chat_row.value->announcement_blob.size());
  EXPECT_EQ(raw_blob_str.find(secret_notice), std::string::npos);

  // Bob refreshes and decrypts + verifies Ed25519 signature -> exact plaintext recovered.
  ASSERT_TRUE(bob.refresh_chats().ok);
  const auto opened = bob.decrypt_chat_announcement(chat_id);
  ASSERT_TRUE(opened.ok) << opened.error;
  EXPECT_EQ(opened.value->body, secret_notice);
  EXPECT_EQ(opened.value->sender_id, alice_id);

  // Tamper 1 byte in DB announcement_blob -> decryption MUST fail!
  const auto orig_blob = chat_row.value->announcement_blob;
  const auto orig_sig = chat_row.value->announcement_sig;
  const std::string ann_id = *chat_row.value->announcement_id;
  auto tampered_blob = orig_blob;
  tampered_blob.back() ^= 0x01U;
  ASSERT_TRUE(srv.store.set_chat_announcement(chat_id, ann_id, tampered_blob, orig_sig).ok());
  ASSERT_TRUE(bob.refresh_chats().ok);
  EXPECT_FALSE(bob.decrypt_chat_announcement(chat_id).ok);

  // Restore blob & tamper 1 byte in DB announcement_sig -> Ed25519 verification MUST fail!
  auto tampered_sig = orig_sig;
  tampered_sig[0] ^= 0x80U;
  ASSERT_TRUE(srv.store.set_chat_announcement(chat_id, ann_id, orig_blob, tampered_sig).ok());
  ASSERT_TRUE(bob.refresh_chats().ok);
  EXPECT_FALSE(bob.decrypt_chat_announcement(chat_id).ok);
}

// ============================================================================
// KEY-4: Signed checkpoint key rotation cert smooth upgrade & forgery reject
// ============================================================================
TEST(Batch3HardeningTests, KEY4_CheckpointKeyRotationCertSmoothUpgradeAndForgeryReject) {
  ScopedTempDir tmp("key4");
  SqliteTrackAStore store((tmp.path / "track_a.db").string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema_sql()).ok());

  auto kp_v1 = Ed25519KeyPair::generate();
  const auto pub_v1 = kp_v1.public_key;
  auto kp_v2 = Ed25519KeyPair::generate();
  const auto pub_v2 = kp_v2.public_key;
  const auto kp_evil = Ed25519KeyPair::generate();

  TrackAChatService track_a(store, std::move(kp_v1));
  const int64_t t0 = now_utc_ms();

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ChatRecord chat;
  chat.chat_id = chat_id;
  chat.chat_type = "public_channel";
  chat.title = "Ckpt Rotation";
  chat.current_epoch = 1;
  chat.created_at_ms = t0;
  ASSERT_TRUE(store.create_chat(chat).ok());

  auto to_view = [](const MerkleCheckpointRecord& r) {
    ClientCheckpointView v;
    v.chat_id = r.chat_id;
    v.checkpoint_seq = r.checkpoint_seq;
    v.epoch = r.epoch;
    v.range_start_seq = r.range_start_seq;
    v.range_end_seq = r.range_end_seq;
    v.prev_checkpoint_hash = r.prev_checkpoint_hash;
    v.merkle_root = r.merkle_root;
    v.server_sig = r.server_sig;
    v.created_at_ms = r.created_at_ms;
    return v;
  };

  // 1. Server signs checkpoint #1 with key_v1 -> client pinned to pub_v1 verifies == true.
  std::array<uint8_t, 32> leaf1{};
  leaf1.fill(0x11U);
  const auto ck1_res = track_a.create_signed_checkpoint(chat_id, 1, 1, {leaf1}, t0);
  ASSERT_TRUE(ck1_res.ok());
  const auto ck1_view = to_view(*ck1_res.value);

  MerkleCheckpointVerifier verifier(pub_v1);
  EXPECT_TRUE(verifier.verify_checkpoint(ck1_view, std::nullopt));

  // 2. Server rotates checkpoint key to kp_v2 -> persists signed rotation cert & signs ckpt #2.
  const auto cert_res = track_a.rotate_checkpoint_signing_key(std::move(kp_v2), 2, t0 + 1000);
  ASSERT_TRUE(cert_res.ok()) << cert_res.status.message;
  EXPECT_EQ(track_a.checkpoint_public_key(), pub_v2);

  const auto persisted_certs = store.list_checkpoint_key_rotations();
  ASSERT_TRUE(persisted_certs.ok());
  ASSERT_EQ(persisted_certs.value->size(), 1U);
  EXPECT_EQ((*persisted_certs.value)[0].key_version, 2U);
  EXPECT_EQ((*persisted_certs.value)[0].old_ed25519_pub, pub_v1);
  EXPECT_EQ((*persisted_certs.value)[0].new_ed25519_pub, pub_v2);

  std::array<uint8_t, 32> leaf2{};
  leaf2.fill(0x22U);
  const auto ck2_res = track_a.create_signed_checkpoint(chat_id, 2, 2, {leaf2}, t0 + 2000);
  ASSERT_TRUE(ck2_res.ok());
  const auto ck2_view = to_view(*ck2_res.value);

  // Before applying rotation cert, verifier pinned to pub_v1 MUST reject ckpt #2.
  EXPECT_FALSE(verifier.verify_checkpoint(ck2_view, ck1_view));

  // Applying valid cert smoothly upgrades pinned key to pub_v2 and ckpt #2 verifies == true.
  EXPECT_TRUE(verifier.apply_key_rotation_cert(*cert_res.value));
  EXPECT_EQ(verifier.pinned_public_key(), pub_v2);
  EXPECT_TRUE(verifier.verify_checkpoint(ck2_view, ck1_view));

  // 3. Forged rotation cert signed by attacker's key MUST be rejected, leaving pub_v2 intact!
  const auto kp_evil_new = Ed25519KeyPair::generate();
  auto forged_cert = sign_checkpoint_key_rotation(kp_evil, kp_evil_new.public_key, 3, t0 + 3000);
  ASSERT_TRUE(forged_cert.has_value());
  forged_cert->old_ed25519_pub = pub_v2;  // lie about old pubkey, signature still from kp_evil
  EXPECT_FALSE(verifier.apply_key_rotation_cert(*forged_cert));
  EXPECT_EQ(verifier.pinned_public_key(), pub_v2);

  // Checkpoint signed by kp_evil MUST verify == false.
  TrackAChatService evil_track_a(store, Ed25519KeyPair::generate());
  std::array<uint8_t, 32> leaf3{};
  leaf3.fill(0x33U);
  const auto evil_ck = evil_track_a.create_signed_checkpoint(chat_id, 3, 3, {leaf3}, t0 + 4000);
  ASSERT_TRUE(evil_ck.ok());
  EXPECT_FALSE(verifier.verify_checkpoint(to_view(*evil_ck.value), ck2_view));
}

}  // namespace
