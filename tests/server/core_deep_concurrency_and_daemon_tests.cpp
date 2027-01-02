/**
 * @file core_deep_concurrency_and_daemon_tests.cpp
 * @brief High-concurrency contention, CAS GC race, TLS 1.3 client storm, and live
 *        `teleneko-server` daemon black-box SIGTERM verification tests.
 *
 * Every test enforces strict boolean pass/fail assertions and is designed to run
 * cleanly under Release (-Werror), ASan+UBSan, and ThreadSanitizer (TSan).
 */

#include <asio.hpp>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"
#include "track_a_frames.pb.h"

namespace {

using namespace teleneko::client::network;
using namespace teleneko::server::auth;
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
                             reinterpret_cast<const unsigned char*>("TelenekoDeepTestCA"), -1, -1, 0);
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
                             reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  X509_sign(srv_cert, ca_key, EVP_sha256());

  out.ca_cert_pem = dir / "ca.crt";
  out.server_cert_pem = dir / "server.crt";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* c) {
    FILE* f = std::fopen(p.string().c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, c) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pkey = [](const std::filesystem::path& p, EVP_PKEY* k) {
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

uint16_t reserve_free_tcp_port() {
  asio::io_context io;
  asio::ip::tcp::acceptor acc(io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  return acc.local_endpoint().port();
}

TrackAMessageRecord make_signed_msg(const std::string& chat_id,
                                    const std::string& sender_id,
                                    const std::string& device_id,
                                    const Ed25519KeyPair& kp,
                                    int64_t ts_ms,
                                    const std::vector<std::string>& media_refs = {}) {
  TrackAMessageRecord m;
  m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  m.chat_id = chat_id;
  m.sender_id = sender_id;
  m.sender_device_id = device_id;
  m.epoch = 1;
  m.created_at_ms = ts_ms;
  m.ciphertext = {0xDE, 0xAD, 0xBE, 0xEF};
  m.content_nonce.assign(24, 0x11);
  m.wrapped_dek_group.assign(48, 0x22);
  m.group_wrap_nonce.assign(24, 0x33);
  m.wrapped_dek_audit.assign(92, 0x44);
  m.audit_key_version = 1;
  m.media_sha256_refs = media_refs;
  const auto pre = canonical_track_a_message_payload(
      m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
      m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
      m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
  m.sig_sender = *ed25519_sign(pre, kp.secret_key);
  return m;
}

// =============================================================================
// 1. Track A High-Concurrency Write + Recall + Reaction + Checkpoint + Audit
// =============================================================================
TEST(CoreDeepConcurrencyTest, TrackAConcurrentWriteRecallReactionCheckpointAndAuditChain) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_deep_conc_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto db_path = tmp / "deep_conc.db";

  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'725'000'000'000LL;
  const auto tak_kp = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.self_recall_window_sec = 300;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const auto server_ckpt_kp = Ed25519KeyPair::generate();
  const auto ckpt_pub = server_ckpt_kp.public_key;
  TrackAChatService track_a(store, Ed25519KeyPair{server_ckpt_kp.public_key,
                                                  SecureByteBuffer(server_ckpt_kp.secret_key.span())});

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "DeepConcGroup", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());

  struct SenderCtx {
    std::string user_id;
    std::string device_id;
    Ed25519KeyPair sign_kp;
  };
  std::vector<SenderCtx> senders;
  for (int i = 0; i < 4; ++i) {
    SenderCtx s;
    s.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    s.device_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
    s.sign_kp = Ed25519KeyPair::generate();
    UserRecord u;
    u.user_id = s.user_id;
    u.username = "conc_u_" + std::to_string(i);
    u.password_hash = "unused";
    u.identity_ed25519_pub = s.sign_kp.public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    DeviceRecord d;
    d.device_id = s.device_id;
    d.user_id = s.user_id;
    d.device_name = "dev";
    d.sign_ed25519_pub = s.sign_kp.public_key;
    d.dh_x25519_pub = X25519KeyPair::generate().public_key;
    d.last_seen_ms = t0;
    d.created_at_ms = t0;
    ASSERT_TRUE(store.register_device(d).ok());
    const ChatRole role = (i == 0) ? ChatRole::Owner : ChatRole::Member;
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, s.user_id, role, default_permission_mask(role), 1, "active", {}, t0})
                    .ok());
    senders.push_back(std::move(s));
  }

  std::mutex seq_mu;
  std::vector<uint64_t> all_seqs;
  std::vector<std::string> all_msg_ids;
  std::vector<std::array<uint8_t, 32>> all_leaves;
  std::atomic<int> send_failures{0};
  std::atomic<int> audit_failures{0};

  constexpr int kMsgsPerSender = 15;
  std::vector<std::thread> threads;

  // 4 concurrent message senders (60 messages total)
  for (size_t s_idx = 0; s_idx < 4; ++s_idx) {
    threads.emplace_back([&, s_idx]() {
      for (int j = 0; j < kMsgsPerSender; ++j) {
        const auto m = make_signed_msg(chat_id, senders[s_idx].user_id, senders[s_idx].device_id,
                                       senders[s_idx].sign_kp,
                                       t0 + static_cast<int64_t>(s_idx) * 1000 + j * 10);
        std::array<uint8_t, 32> leaf{};
        const auto res = track_a.send_message(
            m, t0 + static_cast<int64_t>(s_idx) * 1000 + j * 10, &leaf);
        if (!res.ok()) {
          ++send_failures;
          continue;
        }
        std::lock_guard<std::mutex> lk(seq_mu);
        all_seqs.push_back(*res.value);
        all_msg_ids.push_back(m.message_id);
        all_leaves.push_back(leaf);
      }
    });
  }

  // 2 concurrent reaction + audit writers hammering the same DB simultaneously
  for (size_t a_idx = 0; a_idx < 2; ++a_idx) {
    threads.emplace_back([&, a_idx]() {
      for (int k = 0; k < 20; ++k) {
        const auto st = track_a.record_audit_event(
            senders[0].user_id, "admin", "CONC_AUDIT_TICK", chat_id, std::nullopt,
            "{\"k\":" + std::to_string(k) + "}",
            t0 + 50'000 + static_cast<int64_t>(a_idx) * 100 + k);
        if (!st.ok()) {
          ++audit_failures;
        }
        std::string target_mid;
        {
          std::lock_guard<std::mutex> lk(seq_mu);
          if (!all_msg_ids.empty()) {
            target_mid = all_msg_ids.back();
          }
        }
        if (!target_mid.empty()) {
          (void)track_a.toggle_reaction(chat_id, target_mid, senders[a_idx + 1].user_id, "👍", true,
                                        t0 + 60'000 + k);
        }
      }
    });
  }

  for (auto& t : threads) {
    t.join();
  }

  EXPECT_EQ(send_failures.load(), 0);
  EXPECT_EQ(audit_failures.load(), 0);
  ASSERT_EQ(all_seqs.size(), static_cast<size_t>(4 * kMsgsPerSender));

  // Strict uniqueness & contiguous monotonicity 1..60
  std::set<uint64_t> uniq_seqs(all_seqs.begin(), all_seqs.end());
  ASSERT_EQ(uniq_seqs.size(), static_cast<size_t>(4 * kMsgsPerSender));
  EXPECT_EQ(*uniq_seqs.begin(), 1U);
  EXPECT_EQ(*uniq_seqs.rbegin(), static_cast<uint64_t>(4 * kMsgsPerSender));

  // Seal Merkle checkpoint over the committed leaves and strictly verify its Ed25519 signature.
  const auto ckpt = track_a.create_signed_checkpoint(
      chat_id, 1, static_cast<uint64_t>(all_leaves.size()), all_leaves, t0 + 90'000);
  ASSERT_TRUE(ckpt.ok());
  CanonicalSerializer ckpt_ser("teleneko.v1.merkle.ckpt");
  ckpt_ser.write_string(ckpt.value->chat_id);
  ckpt_ser.write_u64(ckpt.value->checkpoint_seq);
  ckpt_ser.write_u64(ckpt.value->epoch);
  ckpt_ser.write_u64(ckpt.value->range_start_seq);
  ckpt_ser.write_u64(ckpt.value->range_end_seq);
  ckpt_ser.write_fixed_bytes(ckpt.value->prev_checkpoint_hash);
  ckpt_ser.write_fixed_bytes(ckpt.value->merkle_root);
  ckpt_ser.write_i64(ckpt.value->created_at_ms);
  EXPECT_TRUE(ed25519_verify(ckpt_ser.span(), ckpt.value->server_sig, ckpt_pub));

  // Verify unbroken tamper-evident audit chain across ALL concurrent writes:
  // Regardless of synthetic timestamp ordering, the set of audit_logs rows MUST form a single
  // linear hash chain with 0 forks starting from the all-zero genesis prev_log_hash.
  const auto logs = store.list_audit_logs(500);
  ASSERT_TRUE(logs.ok());
  ASSERT_GE(logs.value->size(), 40U);
  std::map<std::array<uint8_t, 32>, std::array<uint8_t, 32>> next_by_prev;
  for (const auto& entry : *logs.value) {
    // Strictly reject any fork (two entries sharing the same prev_log_hash).
    const auto [it, inserted] = next_by_prev.emplace(entry.prev_log_hash, entry.entry_hash);
    EXPECT_TRUE(inserted) << "Fork detected in concurrent audit_logs hash chain!";
  }
  std::array<uint8_t, 32> cursor{};
  size_t walked = 0;
  for (auto it = next_by_prev.find(cursor); it != next_by_prev.end();
       it = next_by_prev.find(cursor)) {
    cursor = it->second;
    ++walked;
    ASSERT_LE(walked, logs.value->size());
  }
  EXPECT_EQ(walked, logs.value->size());

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 2. CAS Media Concurrent Dedup + Recall Retention + GC Race
// =============================================================================
TEST(CoreDeepConcurrencyTest, CasMediaConcurrentDedupRecallRetentionAndGcRace) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_deep_cas_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto db_path = tmp / "cas.db";
  const auto media_dir = tmp / "media";

  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'725'000'000'000LL;
  ServerPolicyRecord pol;
  pol.default_retention_days = 1;
  pol.max_retention_days = 30;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  CasMediaStorage cas(media_dir, store);
  TrackAChatService track_a(store, Ed25519KeyPair::generate());

  const std::string owner_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const auto sign_kp = Ed25519KeyPair::generate();

  UserRecord u;
  u.user_id = owner_id;
  u.username = "cas_owner";
  u.password_hash = "unused";
  u.identity_ed25519_pub = sign_kp.public_key;
  u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(u).ok());
  DeviceRecord d;
  d.device_id = dev_id;
  d.user_id = owner_id;
  d.device_name = "dev";
  d.sign_ed25519_pub = sign_kp.public_key;
  d.dh_x25519_pub = X25519KeyPair::generate().public_key;
  d.last_seen_ms = t0;
  d.created_at_ms = t0;
  ASSERT_TRUE(store.register_device(d).ok());
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "CasGroup", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store
                  .upsert_chat_member(ChatMemberRecord{
                      chat_id, owner_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                      1, "active", {}, t0})
                  .ok());

  // 6 threads concurrently upload the EXACT same encrypted media bytes -> must deduplicate cleanly.
  const std::vector<uint8_t> shared_blob(4096, 0x5A);
  std::vector<std::string> shas(6);
  std::vector<std::string> rel_paths(6);
  std::atomic<int> upload_errs{0};
  {
    std::vector<std::thread> workers;
    for (size_t i = 0; i < 6; ++i) {
      workers.emplace_back([&, i]() {
        const auto res =
            cas.store_encrypted_blob(shared_blob, "image/png", t0 + static_cast<int64_t>(i), owner_id);
        if (!res.ok()) {
          ++upload_errs;
          return;
        }
        shas[i] = res.value->sha256_hex;
        rel_paths[i] = res.value->storage_rel_path;
      });
    }
    for (auto& w : workers) w.join();
  }
  ASSERT_EQ(upload_errs.load(), 0);
  for (size_t i = 1; i < 6; ++i) {
    EXPECT_EQ(shas[i], shas[0]);
    EXPECT_EQ(rel_paths[i], rel_paths[0]);
  }

  // Upload a second, unrelated blob that will ONLY be referenced by an expired non-recalled message.
  const std::vector<uint8_t> orphan_blob(2048, 0xA5);
  const auto orphan_res =
      cas.store_encrypted_blob(orphan_blob, "application/octet-stream", t0, owner_id);
  ASSERT_TRUE(orphan_res.ok());

  const auto shared_disk_path = media_dir / rel_paths[0];
  const auto orphan_disk_path = media_dir / orphan_res.value->storage_rel_path;
  ASSERT_TRUE(std::filesystem::exists(shared_disk_path));
  ASSERT_TRUE(std::filesystem::exists(orphan_disk_path));

  // Message 1 references shared_blob and is recalled -> RECALLED_RETAINED.
  const auto msg_recalled =
      make_signed_msg(chat_id, owner_id, dev_id, sign_kp, t0, {shas[0]});
  ASSERT_TRUE(track_a.send_message(msg_recalled, t0).ok());
  ASSERT_TRUE(track_a.recall_message(chat_id, msg_recalled.message_id, owner_id, 1, t0 + 100).ok());

  // Message 2 references BOTH shared_blob and orphan_blob, and is NOT recalled (will expire).
  const auto msg_expired = make_signed_msg(chat_id, owner_id, dev_id, sign_kp, t0 + 10,
                                           {shas[0], orphan_res.value->sha256_hex});
  ASSERT_TRUE(track_a.send_message(msg_expired, t0 + 10).ok());

  // Run prune + GC concurrently across 4 threads after retention cutoff passes.
  const int64_t cutoff_ms = t0 + 10 * 86'400'000LL;
  std::atomic<int> gc_errs{0};
  {
    std::vector<std::thread> gc_workers;
    for (int i = 0; i < 4; ++i) {
      gc_workers.emplace_back([&]() {
        if (!store.prune_expired_messages(chat_id, cutoff_ms).ok()) {
          ++gc_errs;
        }
        if (!cas.prune_unreferenced_blobs(256).ok()) {
          ++gc_errs;
        }
      });
    }
    for (auto& w : gc_workers) w.join();
  }
  EXPECT_EQ(gc_errs.load(), 0);

  // Strict invariants:
  // 1) shared_blob MUST survive on disk (preserved for offline audit via RECALLED_RETAINED).
  EXPECT_TRUE(std::filesystem::exists(shared_disk_path));
  // 2) Normal client download of shared_blob MUST be rejected (not ACTIVE).
  EXPECT_FALSE(cas.load_authorized_blob(chat_id, shas[0], t0).ok());
  // 3) orphan_blob MUST be physically unlinked from disk.
  EXPECT_FALSE(std::filesystem::exists(orphan_disk_path));

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 3. TLS 1.3 Gateway Concurrent Client Storm, Slow Mode & Abrupt Disconnect
// =============================================================================
TEST(CoreDeepConcurrencyTest, TlsGatewayConcurrentClientStormSlowModeAndAbruptDisconnect) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_deep_tls_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  const auto db_path = tmp / "tls_storm.db";
  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'725'000'000'000LL;
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = X25519KeyPair::generate().public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  TrackAChatService track_a(store, Ed25519KeyPair::generate());
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas(tmp / "media", store);
  AuthenticationService auth(store);
  TrackIsolationRouter router(track_a, track_b, &cas);
  router.set_auth_service(&auth);

  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  ASSERT_TRUE(store
                  .create_chat(ChatRecord{chat_id, "group", "StormGroup", 1, std::nullopt,
                                          std::nullopt, {}, {}, t0, 3})
                  .ok());

  const std::string pwd_hash = *TotpAuthenticator::hash_secret_argon2id("storm-pass-123");
  constexpr int kNumClients = 8;
  for (int i = 0; i < kNumClients; ++i) {
    const std::string uid = PrefixedUuidV7::generate(EntityPrefix::User).str();
    UserRecord u;
    u.user_id = uid;
    u.username = "storm_u_" + std::to_string(i);
    u.password_hash = pwd_hash;
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(u).ok());
    ASSERT_TRUE(store
                    .upsert_chat_member(ChatMemberRecord{
                        chat_id, uid, ChatRole::Member, default_permission_mask(ChatRole::Member),
                        1, "active", {}, t0})
                    .ok());
  }

  asio::io_context io_ctx;
  TlsGatewayConfig gcfg;
  gcfg.bind_address = "127.0.0.1";
  gcfg.port = 0;
  gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
  gcfg.private_key_pem_path = pki.server_key_pem.string();
  gcfg.max_connections = 64;

  TlsFrameGateway gateway(io_ctx, gcfg, store, auth, track_a, track_b, router);
  gateway.start();
  const uint16_t port = gateway.bound_port();
  ASSERT_NE(port, 0U);
  std::thread srv_thread([&io_ctx]() { io_ctx.run(); });

  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();

  std::atomic<int> login_ok{0};
  std::atomic<int> ack_ok{0};
  std::atomic<int> slow_mode_hit{0};

  // Spawn 8 concurrent TLS clients; client 0 tests slow mode (3 ok + 1 RateLimited),
  // clients 1..7 login, send a read cursor update (ControlAck), and half abruptly drop mid-flight.
  std::vector<std::thread> clients;
  for (int i = 0; i < kNumClients; ++i) {
    clients.emplace_back([&, i]() {
      TlsBinaryClient cli(ccfg);
      std::string err;
      if (!cli.connect("127.0.0.1", port, &err)) return;
      const auto sign_kp = Ed25519KeyPair::generate();
      const auto dh_kp = X25519KeyPair::generate();
      const auto login = cli.login("storm_u_" + std::to_string(i), "storm-pass-123", "", "",
                                   "storm-dev", sign_kp.public_key, dh_kp.public_key);
      if (!login.has_value()) {
        cli.close();
        return;
      }
      ++login_ok;

      if (i == 0) {
        // Send 4 valid signed messages rapidly; chat slow_mode_max_msgs_per_min == 3.
        for (int m_idx = 0; m_idx < 4; ++m_idx) {
          const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count();
          teleneko::proto::track_a::SendMessageRequest sreq;
          sreq.set_message_id(PrefixedUuidV7::generate(EntityPrefix::Message).str());
          sreq.set_chat_id(chat_id);
          sreq.set_epoch(1);
          sreq.set_created_at_ms(now_ms);
          auto* env = sreq.mutable_envelope();
          env->set_ciphertext("hello");
          env->set_content_nonce(std::string(24, '\x01'));
          env->set_wrapped_dek_group(std::string(48, '\x02'));
          env->set_group_wrap_nonce(std::string(24, '\x03'));
          env->set_wrapped_dek_audit(std::string(92, '\x04'));
          env->set_audit_key_version(1);
          const auto pre = canonical_track_a_message_payload(
              sreq.chat_id(), sreq.message_id(), login->user_id(), login->device_id(), 1, now_ms,
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(env->ciphertext().data()),
                                       env->ciphertext().size()),
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(env->content_nonce().data()),
                                       env->content_nonce().size()),
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(env->wrapped_dek_group().data()),
                                       env->wrapped_dek_group().size()),
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(env->group_wrap_nonce().data()),
                                       env->group_wrap_nonce().size()),
              std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(env->wrapped_dek_audit().data()),
                                       env->wrapped_dek_audit().size()),
              1, {});
          const auto sig = *ed25519_sign(pre, sign_kp.secret_key);
          sreq.set_sig_sender(sig.data(), sig.size());
          std::string wire;
          sreq.SerializeToString(&wire);
          cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
                         std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()),
                                                  wire.size()),
                         0, static_cast<uint16_t>(100 + m_idx));

          // Drain any interleaved TrackAMessagePush frames until our correlated response arrives.
          for (int tries = 0; tries < 20; ++tries) {
            const auto f = cli.read_frame();
            if (!f.has_value()) break;
            if (f->header.msg_type == FrameMsgType::TrackAMessagePush) continue;
            if (f->header.msg_type == FrameMsgType::TrackASendMessageAck) {
              ++ack_ok;
            } else if (f->header.msg_type == FrameMsgType::ControlError) {
              teleneko::proto::control::ErrorResponse er;
              if (er.ParseFromArray(f->payload.data(), static_cast<int>(f->payload.size())) &&
                  er.error_code() == static_cast<uint32_t>(ProtocolErrorCode::RateLimited)) {
                ++slow_mode_hit;
              }
            }
            break;
          }
        }
      } else {
        teleneko::proto::track_a::ReadCursorUpdateRequest rc;
        rc.set_chat_id(chat_id);
        rc.set_last_read_seq(1);
        std::string wire;
        rc.SerializeToString(&wire);
        cli.send_frame(FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
                       std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()),
                                                wire.size()),
                       0, static_cast<uint16_t>(200 + i));
        if (i % 2 == 0) {
          // Wait for ControlAck
          for (int tries = 0; tries < 20; ++tries) {
            const auto f = cli.read_frame();
            if (!f.has_value()) break;
            if (f->header.msg_type == FrameMsgType::TrackAMessagePush) continue;
            if (f->header.msg_type == FrameMsgType::ControlAck) {
              ++ack_ok;
            }
            break;
          }
        }
        // Odd clients abruptly close immediately without reading response.
      }
      cli.close();
    });
  }

  for (auto& c : clients) c.join();

  EXPECT_EQ(login_ok.load(), kNumClients);
  EXPECT_EQ(slow_mode_hit.load(), 1);
  // 3 slow-mode sends + 3 even-numbered cursor acks (clients 2, 4, 6) == 6
  EXPECT_EQ(ack_ok.load(), 6);

  // Wait up to 2s for all server session coroutines to clean up disconnected sockets.
  for (int i = 0; i < 40 && gateway.active_connection_count() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  EXPECT_EQ(gateway.active_connection_count(), 0U);

  asio::post(io_ctx, [&gateway]() { gateway.stop(); });
  io_ctx.stop();
  srv_thread.join();

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

// =============================================================================
// 4. Live `teleneko-server` Daemon Black-Box E2E & SIGTERM Graceful Shutdown
// =============================================================================
TEST(CoreDeepDaemonTest, LiveServerDaemonBlackBoxTlsHttpAndSigtermGracefulExit) {
  const std::filesystem::path server_bin(TELENEKO_SERVER_BIN);
  ASSERT_TRUE(std::filesystem::exists(server_bin)) << "Missing binary: " << server_bin;

  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_deep_daemon_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  EphemeralTestPki pki;
  ASSERT_TRUE(generate_ephemeral_pki(tmp, pki));

  const auto db_path = tmp / "daemon.db";
  const auto media_dir = tmp / "media";
  const auto toml_path = tmp / "server.toml";
  const std::string bearer_token = "deep-test-admin-token-999";

  // Pre-seed SQLite DB with schema, policy, and a registered user.
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    ServerPolicyRecord pol;
    pol.guest_enabled = false;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = X25519KeyPair::generate().public_key;
    pol.updated_at_ms = 1'725'000'000'000LL;
    ASSERT_TRUE(store.upsert_policy(pol).ok());

    UserRecord u;
    u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
    u.username = "daemon_user";
    u.password_hash = *TotpAuthenticator::hash_secret_argon2id("daemon-pass-123");
    u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
    u.created_at_ms = 1'725'000'000'000LL;
    ASSERT_TRUE(store.create_user(u).ok());
  }

  const uint16_t tls_port = reserve_free_tcp_port();
  const uint16_t http_port = reserve_free_tcp_port();
  {
    std::ofstream ofs(toml_path);
    ofs << "[tls]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << tls_port << "\n"
        << "cert_pem = \"" << pki.server_cert_pem.string() << "\"\n"
        << "key_pem = \"" << pki.server_key_pem.string() << "\"\n"
        << "[storage]\n"
        << "db_path = \"" << db_path.string() << "\"\n"
        << "media_root = \"" << media_dir.string() << "\"\n"
        << "[control_plane]\n"
        << "bind = \"127.0.0.1\"\n"
        << "port = " << http_port << "\n"
        << "bearer_token = \"" << bearer_token << "\"\n"
        << "[keys]\n"
        << "checkpoint_key_file = \"" << (tmp / "checkpoint_ed25519.key").string() << "\"\n"
        << "totp_kek_file = \"" << (tmp / "totp_kek.key").string() << "\"\n"
        << "[logging]\n"
        << "format = \"jsonl\"\n"
        << "level = \"info\"\n";
  }

  const pid_t pid = ::fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    ::execl(server_bin.string().c_str(), server_bin.string().c_str(),
            "--config", toml_path.string().c_str(), static_cast<char*>(nullptr));
    ::_exit(127);
  }
  struct DaemonKillGuard {
    pid_t child = -1;
    ~DaemonKillGuard() {
      if (child > 0) {
        ::kill(child, SIGKILL);
        int st = 0;
        (void)::waitpid(child, &st, 0);
      }
    }
  } daemon_guard{pid};

  // Wait for TLS port to come online (up to 5 seconds).
  TlsClientConfig ccfg;
  ccfg.ca_bundle_pem_path = pki.ca_cert_pem.string();
  TlsBinaryClient cli(ccfg);
  bool connected = false;
  std::string err;
  for (int i = 0; i < 100; ++i) {
    if (cli.connect("127.0.0.1", tls_port, &err)) {
      connected = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(connected) << "Failed to connect to live teleneko-server: " << err;

  // 1) Black-box TLS 1.3 login -> create chat -> update read cursor -> assert ControlAck.
  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto login = cli.login("daemon_user", "daemon-pass-123", "", "", "bb-client",
                               sign_kp.public_key, dh_kp.public_key);
  ASSERT_TRUE(login.has_value());

  teleneko::proto::track_a::CreateChatRequest creq;
  creq.set_chat_type("group");
  creq.set_title("BlackBoxGroup");
  const std::vector<uint8_t> opaque_bundle = {0x01, 0x02, 0x03, 0x04};
  auto* kw = creq.add_client_wrapped_epoch_keys();
  kw->set_principal_id(login->user_id());
  kw->set_wrapped_epoch_key_for_devices(opaque_bundle.data(), opaque_bundle.size());
  std::string cwire;
  ASSERT_TRUE(creq.SerializeToString(&cwire));
  ASSERT_TRUE(cli.send_frame(
      FrameTrack::TrackA, FrameMsgType::TrackACreateChat,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(cwire.data()), cwire.size()), 0, 11));
  const auto cresp = cli.read_frame();
  ASSERT_TRUE(cresp.has_value());
  ASSERT_EQ(cresp->header.msg_type, FrameMsgType::TrackACreateChat);
  teleneko::proto::track_a::CreateChatResponse created;
  ASSERT_TRUE(created.ParseFromArray(cresp->payload.data(), static_cast<int>(cresp->payload.size())));
  ASSERT_FALSE(created.chat_id().empty());

  teleneko::proto::track_a::ReadCursorUpdateRequest rc;
  rc.set_chat_id(created.chat_id());
  rc.set_last_read_seq(0);
  std::string rc_wire;
  ASSERT_TRUE(rc.SerializeToString(&rc_wire));
  ASSERT_TRUE(cli.send_frame(
      FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rc_wire.data()), rc_wire.size()),
      0, 12));
  const auto rc_ack = cli.read_frame();
  ASSERT_TRUE(rc_ack.has_value());
  EXPECT_EQ(rc_ack->header.msg_type, FrameMsgType::ControlAck);
  EXPECT_EQ(rc_ack->header.request_id, 12U);
  cli.close();

  // 2) Black-box HTTP Control Plane MCP `initialize` with Bearer auth + X-Request-Id.
  {
    asio::io_context hio;
    asio::ip::tcp::socket sock(hio);
    sock.connect(asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), http_port));
    const std::string body =
        R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"bb","version":"1.0"}}})";
    const std::string http_req =
        "POST /mcp HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Authorization: Bearer " + bearer_token + "\r\n"
        "Content-Type: application/json\r\n"
        "X-Request-Id: bb-req-001\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n\r\n" + body;
    asio::write(sock, asio::buffer(http_req));
    std::string http_resp;
    asio::error_code rec;
    char buf[1024];
    while (true) {
      const size_t n = sock.read_some(asio::buffer(buf), rec);
      if (n > 0) http_resp.append(buf, n);
      if (rec) break;
    }
    EXPECT_NE(http_resp.find("200 OK"), std::string::npos);
    EXPECT_NE(http_resp.find("2025-03-26"), std::string::npos);
    EXPECT_NE(http_resp.find("bb-req-001"), std::string::npos);
  }

  // 3) Send SIGTERM and strictly assert graceful exit code 0.
  ASSERT_EQ(::kill(pid, SIGTERM), 0);
  int status = 0;
  ASSERT_EQ(::waitpid(pid, &status, 0), pid);
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
